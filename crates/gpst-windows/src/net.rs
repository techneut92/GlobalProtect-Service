//! The calls that read and change the network of Windows, most of IP Helper. A
//! change needs an administrator.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{
  collections::HashMap,
  io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  ptr, slice,
  thread::sleep,
  time::{Duration, Instant},
};

use ipnet::IpNet;
use windows_sys::Win32::{
  Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR},
  NetworkManagement::{
    IpHelper::{
      ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
      DeleteUnicastIpAddressEntry, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, GetIpInterfaceTable,
      InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
      MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
    },
    Ndis::NET_LUID_LH,
  },
  Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, RouterDiscoveryDisabled, SOCKADDR_INET,
  },
};

use crate::{
  dns::Rule,
  machine::{Others, System},
  route::{Route, Row},
};

mod dns;

/// How long the IP part of a new adapter is waited for, and how often it is
/// asked for.
const APPEARS: Duration = Duration::from_secs(3);
const AGAIN: Duration = Duration::from_millis(20);

/// The network of this machine.
pub(crate) struct IpHelper;

fn done(result: WIN32_ERROR) -> io::Result<()> {
  match result {
    NO_ERROR => Ok(()),
    // Windows takes the bits of the number either way.
    error => Err(io::Error::from_raw_os_error(error.cast_signed())),
  }
}

fn family(v6: bool) -> ADDRESS_FAMILY {
  if v6 { AF_INET6 } else { AF_INET }
}

fn socket_address(address: IpAddr) -> SOCKADDR_INET {
  let mut to = SOCKADDR_INET::default();
  match address {
    IpAddr::V4(address) => {
      to.Ipv4.sin_family = AF_INET;
      to.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
    }
    IpAddr::V6(address) => {
      to.Ipv6.sin6_family = AF_INET6;
      to.Ipv6.sin6_addr.u.Byte = address.octets();
    }
  }
  to
}

fn ip_address(from: &SOCKADDR_INET) -> Option<IpAddr> {
  #[expect(unsafe_code, reason = "a union")]
  // SAFETY: the family is the first field of each member and says which one is
  // there. Any bits are an address.
  unsafe {
    match from.si_family {
      AF_INET => Some(Ipv4Addr::from(from.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
      AF_INET6 => Some(Ipv6Addr::from(from.Ipv6.sin6_addr.u.Byte).into()),
      _ => None,
    }
  }
}

fn value(luid: NET_LUID_LH) -> u64 {
  #[expect(unsafe_code, reason = "a union")]
  // SAFETY: both members are the same 64 bits.
  unsafe {
    luid.Value
  }
}

fn forward_row(route: &Route, metric: u32) -> MIB_IPFORWARD_ROW2 {
  let mut row = MIB_IPFORWARD_ROW2::default();
  #[expect(unsafe_code, reason = "a call of Windows")]
  // SAFETY: it only fills the row.
  unsafe {
    InitializeIpForwardEntry(&raw mut row);
  }
  row.InterfaceLuid.Value = route.interface;
  row.DestinationPrefix.Prefix = socket_address(route.to.addr());
  row.DestinationPrefix.PrefixLength = route.to.prefix_len();
  row.NextHop = socket_address(route.via);
  row.Metric = metric;
  row
}

fn route(row: &MIB_IPFORWARD_ROW2) -> Option<Route> {
  let to = IpNet::new(
    ip_address(&row.DestinationPrefix.Prefix)?,
    row.DestinationPrefix.PrefixLength,
  );
  Some(Route {
    to: to.ok()?.trunc(),
    via: ip_address(&row.NextHop)?,
    interface: value(row.InterfaceLuid),
  })
}

fn address_row(interface: u64, address: IpAddr) -> MIB_UNICASTIPADDRESS_ROW {
  let mut row = MIB_UNICASTIPADDRESS_ROW::default();
  #[expect(unsafe_code, reason = "a call of Windows")]
  // SAFETY: it only fills the row.
  unsafe {
    InitializeUnicastIpAddressEntry(&raw mut row);
  }
  row.InterfaceLuid.Value = interface;
  row.Address = socket_address(address);
  row.OnLinkPrefixLength = if address.is_ipv4() { 32 } else { 128 };
  // Without this it cannot be used for some seconds.
  row.DadState = IpDadStatePreferred;
  row
}

/// The IP part of the interface. Right after an adapter is made it can still be
/// missing.
fn interface_row(interface: u64, v6: bool) -> io::Result<MIB_IPINTERFACE_ROW> {
  let started = Instant::now();
  loop {
    let mut row = MIB_IPINTERFACE_ROW {
      Family: family(v6),
      InterfaceLuid: NET_LUID_LH { Value: interface },
      ..Default::default()
    };
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: the row names the interface, and the call fills the rest.
    let result = unsafe { GetIpInterfaceEntry(&raw mut row) };
    match result {
      ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND if started.elapsed() < APPEARS => sleep(AGAIN),
      result => return done(result).map(|()| row),
    }
  }
}

fn interface_rows() -> io::Result<Vec<MIB_IPINTERFACE_ROW>> {
  let mut table = ptr::null_mut();
  #[expect(unsafe_code, reason = "a table of Windows")]
  // SAFETY: when the call succeeds, there is a table with this number of rows
  // behind each other, until it is freed.
  unsafe {
    done(GetIpInterfaceTable(AF_UNSPEC, &raw mut table))?;
    let first = (&raw const (*table).Table).cast();
    let rows = slice::from_raw_parts(first, (*table).NumEntries as usize).to_vec();
    FreeMibTable(table.cast_const().cast());
    Ok(rows)
  }
}

fn forward_rows() -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
  let mut table = ptr::null_mut();
  #[expect(unsafe_code, reason = "a table of Windows")]
  // SAFETY: as in `interface_rows`.
  unsafe {
    done(GetIpForwardTable2(AF_UNSPEC, &raw mut table))?;
    let first = (&raw const (*table).Table).cast();
    let rows = slice::from_raw_parts(first, (*table).NumEntries as usize).to_vec();
    FreeMibTable(table.cast_const().cast());
    Ok(rows)
  }
}

impl System for IpHelper {
  fn interface(&self, name: &str) -> io::Result<u64> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: the name ends with a zero, and both live through the call.
    done(unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &raw mut luid) })?;
    Ok(value(luid))
  }

  fn rows(&self) -> io::Result<Vec<Row>> {
    let interfaces = interface_rows()?.into_iter().map(|row| {
      let key = (value(row.InterfaceLuid), row.Family);
      (key, (row.Connected != 0, row.Metric))
    });
    let interfaces: HashMap<_, _> = interfaces.collect();
    let rows = forward_rows()?;
    let rows = rows.iter().filter_map(|row| {
      let route = route(row)?;
      let key = (route.interface, family(route.to.addr().is_ipv6()));
      let (connected, interface_metric) = interfaces.get(&key).copied().unwrap_or_default();
      Some(Row {
        route,
        metric: row.Metric,
        interface_metric,
        connected,
        loopback: row.Loopback != 0,
      })
    });
    Ok(rows.collect())
  }

  fn set_interface(&self, interface: u64, v6: bool, mtu: u32, metric: Option<u32>) -> io::Result<()> {
    let mut row = interface_row(interface, v6)?;
    row.NlMtu = mtu;
    if let Some(metric) = metric {
      row.UseAutomaticMetric = 0;
      row.Metric = metric;
    }
    // Nobody on the tunnel answers these, so the address would wait in vain.
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.DadTransmits = 0;
    row.ManagedAddressConfigurationSupported = 0;
    row.OtherStatefulConfigurationSupported = 0;
    if !v6 {
      // The call fails with any other value, also with the one that it gave.
      row.SitePrefixLength = 0;
    }
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: Windows filled the row, and it lives through the call.
    done(unsafe { SetIpInterfaceEntry(&raw mut row) })
  }

  fn add_address(&self, interface: u64, address: IpAddr) -> io::Result<()> {
    let row = address_row(interface, address);
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: the row is filled, and it lives through the call.
    match unsafe { CreateUnicastIpAddressEntry(&raw const row) } {
      ERROR_OBJECT_ALREADY_EXISTS => Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "an adapter has it already",
      )),
      result => done(result),
    }
  }

  fn delete_address(&self, interface: u64, address: IpAddr) -> io::Result<()> {
    let row = address_row(interface, address);
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: as in `add_address`.
    match unsafe { DeleteUnicastIpAddressEntry(&raw const row) } {
      ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
      result => done(result),
    }
  }

  fn add_route(&self, route: &Route, metric: u32) -> io::Result<bool> {
    let row = forward_row(route, metric);
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: the row is filled, and it lives through the call.
    match unsafe { CreateIpForwardEntry2(&raw const row) } {
      ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
      result => done(result).map(|()| true),
    }
  }

  fn delete_route(&self, route: &Route) -> io::Result<bool> {
    // Windows does not look at the metric.
    let row = forward_row(route, 0);
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: as in `add_route`.
    match unsafe { DeleteIpForwardEntry2(&raw const row) } {
      ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(false),
      result => done(result).map(|()| true),
    }
  }

  fn others(&self) -> io::Result<Others> {
    dns::others()
  }

  fn set_dns(&self, interface: u64, v6: bool, servers: &str, search: &str) -> io::Result<()> {
    dns::set_adapter(interface, v6, servers, search)
  }

  fn add_rule(&self, rule: &Rule) -> io::Result<()> {
    dns::add_rule(rule)
  }

  fn delete_rule(&self, key: &str) -> io::Result<bool> {
    dns::delete_rule(key)
  }

  fn refresh_dns(&self) -> io::Result<()> {
    dns::refresh()
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod live;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
  use std::collections::BTreeSet;

  use windows_sys::Win32::NetworkManagement::IpHelper::GetBestRoute2;

  use super::*;
  use crate::route::{OURS, Table, Way};

  /// The route that Windows takes to `to`, if any.
  pub fn best_route(to: IpAddr) -> Option<Route> {
    let (mut row, mut source) = (MIB_IPFORWARD_ROW2::default(), SOCKADDR_INET::default());
    let to = socket_address(to);
    #[expect(unsafe_code, reason = "a call of Windows")]
    // SAFETY: no interface and no source address, and the others live through the
    // call.
    let result = unsafe {
      GetBestRoute2(
        ptr::null(),
        0,
        ptr::null(),
        &raw const to,
        0,
        &raw mut row,
        &raw mut source,
      )
    };
    done(result).ok()?;
    route(&row)
  }

  #[test]
  fn a_route_comes_back_as_it_went_in() {
    for (to, via) in [
      ("192.0.2.10/32", "10.1.0.1"),
      ("10.20.0.0/16", "0.0.0.0"),
      ("0.0.0.0/0", "0.0.0.0"),
      ("2001:db8::10/128", "fe80::1"),
      ("::/0", "::"),
    ] {
      let expected = Route {
        to: to.parse().unwrap(),
        via: via.parse().unwrap(),
        interface: 0x0035_0000_0200_0000,
      };
      for metric in [0, OURS] {
        let row = forward_row(&expected, metric);
        assert_eq!((route(&row), row.Metric), (Some(expected), metric));
      }
    }
    assert_eq!(route(&MIB_IPFORWARD_ROW2::default()), None);
  }

  #[test]
  fn an_adapter_that_does_not_exist_has_no_number() {
    assert!(IpHelper.interface("no adapter has this name").is_err());
  }

  /// Only reads, and holds in any network, also without one.
  #[test]
  fn the_way_is_the_one_that_windows_takes() {
    let rows = IpHelper.rows().unwrap();
    let loopback = "127.0.0.0/8".parse().unwrap();
    let loopback = rows.iter().find(|row| row.route.to == loopback).unwrap();
    assert!(loopback.connected && loopback.route.via.is_unspecified());

    let table = Table::new(rows.clone(), 0, &BTreeSet::new());
    // Between equally good ones Windows is free to choose, so these decide.
    let rank = |found: &dyn Fn(&Row) -> bool| {
      let rows = rows.iter().filter(|row| found(row));
      let ranks = rows.map(|row| {
        (
          row.route.to.prefix_len(),
          u64::from(row.metric) + u64::from(row.interface_metric),
        )
      });
      ranks.max_by_key(|(length, metric)| (*length, u64::MAX - metric))
    };
    for to in ["192.0.2.10", "198.18.0.9", "2001:db8::10", "127.0.0.1"] {
      let to: IpAddr = to.parse().unwrap();
      let windows = best_route(to);
      match table.way(to.into()) {
        Way::Over { route: ours, .. } => {
          let theirs = windows.map(|theirs| rank(&|row| row.route == theirs));
          let holds = |row: &Row| row.route.to.contains(&to);
          let ours = rank(&|row| holds(row) && (row.route.via, row.route.interface) == (ours.via, ours.interface));
          assert_eq!(theirs, Some(ours), "{to}");
        }
        Way::Here => assert!(windows.is_some(), "{to}"),
        Way::None => assert_eq!(windows, None, "{to}"),
      }
    }
  }
}
