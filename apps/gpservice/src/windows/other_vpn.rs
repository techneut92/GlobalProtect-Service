//! Another VPN that is up on this machine. Two of them fight over the routes and
//! the DNS settings, and can get the same address.
//!
//! Windows does not say which adapter is one of a VPN. This goes by what most of
//! them are, and by the names of the drivers that call themselves a network card.
//! A connection of the VPN client of Windows itself is not recognised: it looks
//! like a connection over PPPoE, which is how some networks reach the internet.

use std::io;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
  FreeMibTable, GetIfTable2, IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL, MIB_IF_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{
  IfOperStatusUp, TUNNEL_TYPE_6TO4, TUNNEL_TYPE_ISATAP, TUNNEL_TYPE_TEREDO,
};

/// In the description of an adapter that has the type of a network card.
const DRIVERS: [&str; 2] = ["PANGP Virtual Ethernet Adapter", "TAP-Windows Adapter"];
/// A driver that lies on an adapter has a row too, which looks like that adapter
/// (`FilterInterface`, the second bit).
const FILTER: u8 = 1 << 1;

/// The adapter of another VPN that is up, by its name and description. `ours` is
/// the LUID of our own.
pub(crate) fn find(ours: Option<u64>) -> io::Result<Option<String>> {
  Ok(first(&rows()?, ours))
}

fn first(rows: &[MIB_IF_ROW2], ours: Option<u64>) -> Option<String> {
  let other = rows.iter().find(|row| is_vpn(row) && Some(luid(row)) != ours)?;
  Some(format!("{} ({})", text(&other.Alias), text(&other.Description)))
}

fn is_vpn(row: &MIB_IF_ROW2) -> bool {
  let kind = match row.Type {
    IF_TYPE_PROP_VIRTUAL => true,
    // These carry IPv6 for Windows itself.
    IF_TYPE_TUNNEL => ![TUNNEL_TYPE_6TO4, TUNNEL_TYPE_ISATAP, TUNNEL_TYPE_TEREDO].contains(&row.TunnelType),
    _ => {
      let description = text(&row.Description);
      DRIVERS.iter().any(|driver| description.contains(driver))
    }
  };
  kind && row.OperStatus == IfOperStatusUp && row.InterfaceAndOperStatusFlags._bitfield & FILTER == 0
}

#[expect(unsafe_code, reason = "a union")]
fn luid(row: &MIB_IF_ROW2) -> u64 {
  // SAFETY: both members are the same 64 bits.
  unsafe { row.InterfaceLuid.Value }
}

/// What is before the first zero.
fn text(units: &[u16]) -> String {
  let end = units.iter().position(|&unit| unit == 0);
  String::from_utf16_lossy(&units[..end.unwrap_or(units.len())])
}

/// Every interface that Windows has.
#[expect(unsafe_code, reason = "asks the system")]
fn rows() -> io::Result<Vec<MIB_IF_ROW2>> {
  let mut table = null_mut();
  // SAFETY: the call sets the pointer to a table with as many rows as it says,
  // which is freed once.
  unsafe {
    let result = GetIfTable2(&raw mut table);
    if result != NO_ERROR {
      return Err(io::Error::from_raw_os_error(result.cast_signed()));
    }
    let first = (&raw const (*table).Table).cast();
    let rows = std::slice::from_raw_parts(first, (*table).NumEntries as usize).to_vec();
    FreeMibTable(table.cast());
    Ok(rows)
  }
}

#[cfg(test)]
mod tests {
  use windows_sys::Win32::NetworkManagement::IpHelper::{IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP};
  use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusDown, TUNNEL_TYPE_NONE, TUNNEL_TYPE_OTHER};

  use super::*;

  /// The adapter "Office" with the LUID 7, which is up.
  fn row(kind: u32, description: &str) -> MIB_IF_ROW2 {
    let mut row = MIB_IF_ROW2 {
      Type: kind,
      OperStatus: IfOperStatusUp,
      ..MIB_IF_ROW2::default()
    };
    row.InterfaceLuid.Value = 7;
    for (to, unit) in row.Alias.iter_mut().zip("Office".encode_utf16()) {
      *to = unit;
    }
    for (to, unit) in row.Description.iter_mut().zip(description.encode_utf16()) {
      *to = unit;
    }
    row
  }

  #[test]
  fn an_adapter_of_a_vpn_is_named() {
    for (kind, description) in [
      (IF_TYPE_PROP_VIRTUAL, "Example Tunnel"),
      (IF_TYPE_TUNNEL, "Example Tunnel"),
      (IF_TYPE_ETHERNET_CSMACD, "PANGP Virtual Ethernet Adapter Secure"),
      (IF_TYPE_ETHERNET_CSMACD, "TAP-Windows Adapter V9 #2"),
    ] {
      let network = row(IF_TYPE_ETHERNET_CSMACD, "Example Network Card");
      let found = first(&[network, row(kind, description)], Some(8));
      assert_eq!(found, Some(format!("Office ({description})")));
    }
  }

  #[test]
  fn an_adapter_that_is_no_vpn_or_not_up_or_ours_is_passed_over() {
    let vpn = row(IF_TYPE_PROP_VIRTUAL, "Example Tunnel");
    assert!(first(&[vpn], None).is_some());
    let down = MIB_IF_ROW2 {
      OperStatus: IfOperStatusDown,
      ..vpn
    };
    let mut filter = vpn;
    filter.InterfaceAndOperStatusFlags._bitfield = FILTER;
    let of_windows = |tunnel| MIB_IF_ROW2 {
      TunnelType: tunnel,
      ..row(IF_TYPE_TUNNEL, "Example Tunnel")
    };
    assert!(first(&[of_windows(TUNNEL_TYPE_NONE), of_windows(TUNNEL_TYPE_OTHER)], None).is_some());
    let rows = [
      down,
      filter,
      of_windows(TUNNEL_TYPE_6TO4),
      of_windows(TUNNEL_TYPE_ISATAP),
      of_windows(TUNNEL_TYPE_TEREDO),
      row(IF_TYPE_ETHERNET_CSMACD, "Example Virtual Ethernet Adapter"),
      row(IF_TYPE_IEEE80211, "Example Wireless Card"),
      row(IF_TYPE_PPP, "Example Connection"),
    ];
    assert_eq!(first(&rows, None), None);
    assert_eq!(first(&[vpn], Some(7)), None, "it is our own");
  }

  #[test]
  fn windows_tells_its_interfaces() {
    let rows = rows().unwrap();
    assert!(!rows.is_empty() && rows.iter().all(|row| luid(row) != 0));
    assert!(find(None).is_ok());
  }
}
