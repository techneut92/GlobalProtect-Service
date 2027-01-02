//! What each source of Windows says. Whatever is not there, or has a value
//! that nobody documents, is not known.

use std::sync::Once;

use jiff::{civil::DateTime, tz::TimeZone};
use netdev::Interface;
use serde::{Deserialize, de::DeserializeOwned};
use windows::Win32::System::{
  Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoIncrementMTAUsage, CoInitializeEx,
    CoInitializeSecurity, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
  },
  SecurityCenter::{
    IWSCProductList, WSC_SECURITY_PRODUCT_STATE_EXPIRED, WSC_SECURITY_PRODUCT_STATE_OFF, WSC_SECURITY_PRODUCT_STATE_ON,
    WSC_SECURITY_PRODUCT_STATE_SNOOZED, WSC_SECURITY_PROVIDER, WSC_SECURITY_PROVIDER_ANTIVIRUS,
    WSC_SECURITY_PROVIDER_FIREWALL, WSCProductList,
  },
};
use wmi::{AuthLevel, WMIConnection};

use super::Failure;
use crate::document::{Adapter, Defender, Encryption, FullScan, Product, Volume};

/// COM for the threads that do not ask for it themselves. Without the second
/// call WMI may only learn who asks, and refuses.
pub(super) fn com() {
  static ONCE: Once = Once::new();
  #[expect(unsafe_code, reason = "calls of COM")]
  ONCE.call_once(|| {
    // SAFETY: they take numbers alone. What fails here shows in the calls that
    // need it, and a process that has set its security keeps its own.
    unsafe {
      let _ = CoIncrementMTAUsage();
      let _ = CoInitializeSecurity(
        None,
        -1,
        None,
        None,
        RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        None,
        EOAC_NONE,
        None,
      );
    }
  });
}

fn wmi(namespace: &str) -> Result<WMIConnection, Failure> {
  com();
  Ok(WMIConnection::with_namespace_path(namespace)?)
}

fn one<T: DeserializeOwned>(namespace: &str) -> Result<T, Failure> {
  Ok(wmi(namespace)?.get()?)
}

/// `text` when it says something. Defender has zeros where it has no version.
fn told(text: Option<String>) -> Option<String> {
  text.filter(|text| text.contains(|c: char| !matches!(c, '0' | '.' | ' ')))
}

#[derive(Deserialize)]
#[serde(rename = "Win32_OperatingSystem", rename_all = "PascalCase")]
pub(super) struct System {
  pub caption: Option<String>,
  pub version: Option<String>,
}

pub(super) fn system() -> Result<System, Failure> {
  one(r"ROOT\CIMV2")
}

/// The domain, or an empty text for a machine that is in none.
pub(super) fn domain() -> Result<String, Failure> {
  #[derive(Deserialize)]
  #[serde(rename = "Win32_ComputerSystem", rename_all = "PascalCase")]
  struct Computer {
    part_of_domain: Option<bool>,
    domain: Option<String>,
  }
  let computer: Computer = one(r"ROOT\CIMV2")?;
  match computer.part_of_domain {
    // The field has the workgroup then.
    Some(false) => Ok(String::new()),
    Some(true) => told(computer.domain).ok_or_else(|| "it has no name".into()),
    None => Err("Windows does not say whether there is one".into()),
  }
}

pub(super) fn adapters() -> Result<Vec<Interface>, Failure> {
  let mut adapters: Vec<_> = netdev::interfaces().collect();
  // It says nothing of an error.
  if adapters.is_empty() {
    return Err("there are none".into());
  }
  adapters.retain(|adapter| adapter.is_up() && !adapter.is_loopback());
  Ok(adapters)
}

/// The adapters for the report. The addresses of the tunnel tell its own from
/// the one that the traffic leaves by.
pub(super) fn with_default(adapters: Vec<Interface>, tunnel: Option<&str>, tunnel6: Option<&str>) -> Vec<Adapter> {
  let tunnel = tunnel.and_then(|address| address.parse().ok());
  let tunnel6 = tunnel6.and_then(|address| address.parse().ok());
  let leaves = |adapter: &&Interface| {
    adapter.gateway.is_some()
      && !adapter.ipv4.iter().any(|net| Some(net.addr()) == tunnel)
      && !adapter.ipv6.iter().any(|net| Some(net.addr()) == tunnel6)
  };
  let default = adapters
    .iter()
    .find(|adapter| adapter.default && leaves(adapter))
    .or_else(|| adapters.iter().find(leaves))
    .map(|adapter| adapter.index);
  adapters
    .into_iter()
    .map(|adapter| Adapter {
      default: default == Some(adapter.index),
      name: adapter.name,
      description: adapter.description,
      mac: adapter
        .mac_addr
        .map(|mac| mac.address().replace(':', "-").to_uppercase()),
      ipv4: adapter.ipv4.iter().map(|net| net.addr().to_string()).collect(),
      ipv6: adapter.ipv6.iter().map(|net| net.addr().to_string()).collect(),
    })
    .collect()
}

/// The antivirus products. Those against spyware alone are not among them.
pub(super) fn antivirus() -> Result<Vec<Product>, Failure> {
  security_center(WSC_SECURITY_PROVIDER_ANTIVIRUS)
}

pub(super) fn firewalls() -> Result<Vec<Product>, Failure> {
  security_center(WSC_SECURITY_PROVIDER_FIREWALL)
}

#[expect(unsafe_code, reason = "calls of COM")]
fn security_center(kind: WSC_SECURITY_PROVIDER) -> Result<Vec<Product>, Failure> {
  /// The list wants a thread that is its own apartment.
  struct Apartment;
  impl Drop for Apartment {
    fn drop(&mut self) {
      // SAFETY: it undoes the call that made this value, on the same thread.
      unsafe { CoUninitialize() };
    }
  }

  com();
  // SAFETY: the thread is new, and what it gets from COM goes before the
  // apartment does.
  unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok()?;
  let _apartment = Apartment;
  // SAFETY: the class has this interface.
  let list: IWSCProductList = unsafe { CoCreateInstance(&WSCProductList, None, CLSCTX_INPROC_SERVER) }?;
  // SAFETY: the list is new, and it is set up once.
  let count = unsafe {
    list.Initialize(kind)?;
    list.Count()?
  };
  let count = u32::try_from(count).map_err(|_| "it counts less than none")?;
  let mut products = Vec::new();
  for index in 0..count {
    // SAFETY: the list has this many products.
    let (name, id, state) = unsafe {
      let product = list.get_Item(index)?;
      (product.ProductName()?, product.ProductGuid(), product.ProductState())
    };
    products.push(Product {
      name: name.to_string(),
      id: id.ok().map(|id| id.to_string()),
      on: match state {
        Ok(WSC_SECURITY_PRODUCT_STATE_ON) => Some(true),
        Ok(
          WSC_SECURITY_PRODUCT_STATE_OFF | WSC_SECURITY_PRODUCT_STATE_SNOOZED | WSC_SECURITY_PRODUCT_STATE_EXPIRED,
        ) => Some(false),
        _ => None,
      },
    });
  }
  // That of Windows itself is always there.
  if products.is_empty() {
    return Err("it lists none".into());
  }
  Ok(products)
}

#[derive(Deserialize, Default)]
#[serde(rename = "MSFT_MpComputerStatus", rename_all = "PascalCase")]
pub(super) struct ComputerStatus {
  #[serde(rename = "AMProductVersion")]
  pub product_version: Option<String>,
  #[serde(rename = "AMEngineVersion")]
  pub engine_version: Option<String>,
  #[serde(rename = "AMRunningMode")]
  pub running_mode: Option<String>,
  pub antivirus_enabled: Option<bool>,
  pub antivirus_signature_version: Option<String>,
  pub antivirus_signature_last_updated: Option<String>,
  pub real_time_protection_enabled: Option<bool>,
  pub full_scan_age: Option<u32>,
  pub full_scan_end_time: Option<String>,
}

pub(super) fn defender() -> Result<Defender, Failure> {
  let status: ComputerStatus = one(r"ROOT\Microsoft\Windows\Defender")?;
  Ok(status.into())
}

impl From<ComputerStatus> for Defender {
  fn from(status: ComputerStatus) -> Defender {
    /// The age in days of a scan that never was.
    const NEVER: u32 = u32::MAX;
    let ended = status.full_scan_end_time.as_deref().and_then(local);
    Defender {
      version: told(status.product_version),
      engine: told(status.engine_version),
      definitions: told(status.antivirus_signature_version),
      definitions_date: status.antivirus_signature_last_updated.as_deref().and_then(local),
      enabled: status.antivirus_enabled,
      real_time: status.real_time_protection_enabled,
      active: told(status.running_mode).map(|mode| mode == "Normal"),
      full_scan: match ended {
        Some(time) => Some(FullScan::At(time)),
        None => (status.full_scan_age == Some(NEVER)).then_some(FullScan::Never),
      },
    }
  }
}

/// A time of WMI, `yyyymmddHHMMSS.ffffff+mmm` with the minutes east of UTC, as
/// the clock on the wall had it.
pub(super) fn local(time: &str) -> Option<DateTime> {
  let (time, minutes) = time.split_at_checked(21)?;
  let time = DateTime::strptime("%Y%m%d%H%M%S%.f", time).ok()?;
  let offset = jiff::tz::Offset::from_seconds(minutes.parse::<i32>().ok()?.checked_mul(60)?).ok()?;
  let time = offset.to_timestamp(time).ok()?;
  // Windows has the first year it knows where it has no time.
  (time.as_second() > 0).then(|| time.to_zoned_datetime(TimeZone::system()).datetime())
}

/// What is in force, group policies too, for each profile.
pub(super) fn firewall_profiles() -> Result<Vec<Option<bool>>, Failure> {
  #[derive(Deserialize)]
  #[serde(rename = "MSFT_NetFirewallProfile", rename_all = "PascalCase")]
  struct Profile {
    enabled: Option<u32>,
  }
  let mut wmi = wmi(r"ROOT\StandardCimv2")?;
  wmi.ctx().set_value("PolicyStore", "ActiveStore")?;
  let profiles: Vec<Profile> = wmi.query()?;
  // Of the domain, private and public networks.
  if profiles.len() != 3 {
    return Err("it does not have its three profiles".into());
  }
  let enabled = profiles.into_iter().map(|profile| match profile.enabled {
    Some(0) => Some(false),
    Some(1) => Some(true),
    // 2 is not configured.
    _ => None,
  });
  Ok(enabled.collect())
}

#[derive(Deserialize)]
#[serde(rename = "Win32_EncryptableVolume", rename_all = "PascalCase")]
pub(super) struct EncryptableVolume {
  /// The name that a volume has without a letter, `\\?\Volume{...}\`.
  #[serde(rename = "DeviceID")]
  pub device_id: String,
  pub drive_letter: Option<String>,
  pub volume_type: Option<u32>,
  pub conversion_status: Option<u32>,
  pub protection_status: Option<u32>,
}

/// The volumes that stay in the machine, one that is mounted in a folder too.
/// Windows tells it to administrators and services alone.
pub(super) fn volumes() -> Result<Vec<Volume>, Failure> {
  let wmi = wmi(r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption")?;
  wmi.set_proxy_blanket(AuthLevel::PktPrivacy)?;
  let volumes: Vec<EncryptableVolume> = wmi.query()?;
  let volumes: Vec<_> = volumes.into_iter().filter_map(volume).collect();
  if volumes.is_empty() {
    return Err("it names no volume".into());
  }
  Ok(volumes)
}

pub(super) fn volume(volume: EncryptableVolume) -> Option<Volume> {
  const REMOVABLE: u32 = 2;
  if volume.volume_type == Some(REMOVABLE) {
    return None;
  }
  Some(Volume {
    drive: told(volume.drive_letter).map_or(volume.device_id, |letter| letter + "\\"),
    encryption: match volume.conversion_status {
      Some(0) => Some(Encryption::None),
      Some(1) => Some(Encryption::Full),
      // On its way to one of the two, or stopped there.
      Some(2..=5) => Some(Encryption::Partial),
      _ => None,
    },
    protected: match volume.protection_status {
      Some(0) => Some(false),
      Some(1) => Some(true),
      _ => None,
    },
  })
}
