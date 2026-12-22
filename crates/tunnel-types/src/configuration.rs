//! The gateway's settings as a [`Configuration`], within the openconnect
//! crate's budget (`crates/openconnect/src/ffi/tunnel.rs`), with the routes
//! normalised as openconnect's C glue normalises them (`vpn_split_route`).

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::net::Ipv4Addr;

use crate::{
  Configuration, InterfaceAddress,
  cparse::{inet_aton, inet_pton6, is_space, strtol},
};

/// The longest text copied, in bytes.
pub const MAX_TEXT: usize = 1024;
/// The most entries copied of one list.
pub const MAX_ENTRIES: usize = 256;
/// The most text copied of one configuration, in bytes.
pub const MAX_TOTAL: usize = 16 * 1024;

/// The gateway's settings in the form of openconnect's `struct oc_ip_info`.
#[derive(Debug, Clone, Copy, Default)]
pub struct IpInfo<'a> {
  pub addr: Option<&'a str>,
  pub netmask: Option<&'a str>,
  pub addr6: Option<&'a str>,
  /// The IPv6 address and its prefix length, as in `2001:db8::1/64`.
  pub netmask6: Option<&'a str>,
  pub dns: [Option<&'a str>; 3],
  /// Search domains, separated by white space.
  pub domain: Option<&'a str>,
  pub mtu: i64,
  pub split_dns: &'a [String],
  pub split_includes: &'a [String],
  pub split_excludes: &'a [String],
  /// The numeric address of the gateway the tunnel connected to.
  pub gateway_addr: Option<&'a str>,
}

/// What is left to copy of the gateway's settings, which the gateway sizes.
struct Budget {
  left: usize,
  truncated: bool,
}

impl Budget {
  fn take(&mut self, text: &str) -> Option<String> {
    if text.is_empty() {
      return None;
    }
    if text.len() > MAX_TEXT || text.len() > self.left {
      self.truncated = true;
      return None;
    }
    self.left = self.left.saturating_sub(text.len());
    Some(text.to_owned())
  }

  fn all<'a>(&mut self, texts: impl IntoIterator<Item = Option<&'a str>>) -> Vec<String> {
    let mut copied = Vec::new();
    for (index, text) in texts.into_iter().enumerate() {
      if index == MAX_ENTRIES {
        self.truncated = true;
        break;
      }
      copied.extend(text.and_then(|text| self.take(text)));
    }
    copied
  }

  /// `first`, then the entries of `list` as `map` gives them, each once.
  fn list(&mut self, first: Option<String>, list: &[String], map: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut listed: Vec<String> = first
      .as_deref()
      .and_then(|first| self.take(first))
      .into_iter()
      .collect();
    for entry in list {
      if listed.len() == MAX_ENTRIES {
        self.truncated = true;
        break;
      }
      if let Some(value) = map(entry).filter(|value| !listed.contains(value)) {
        listed.extend(self.take(&value));
      }
    }
    listed
  }
}

/// The network the vpnc-script routes into the tunnel for the gateway's IPv4
/// netmask. None for a host netmask, whose route the address already gives,
/// and when the netmask or the address does not parse, or the netmask is not
/// contiguous.
fn ipv4_network(address: &str, netmask: &str) -> Option<String> {
  let address = u32::from(address.parse::<Ipv4Addr>().ok()?);
  let netmask = u32::from(netmask.parse::<Ipv4Addr>().ok()?);
  let length = netmask.leading_ones();
  (length < 32 && length.checked_add(netmask.trailing_zeros()) == Some(32))
    .then(|| format!("{}/{length}", Ipv4Addr::from(address & netmask)))
}

fn ipv6_address(address: String, with_prefix: Option<&str>) -> InterfaceAddress {
  let prefix_length = with_prefix
    .and_then(|value| value.rsplit_once('/'))
    .and_then(|(_, length)| length.parse::<u8>().ok())
    .filter(|length| *length <= 128)
    .unwrap_or(128);
  InterfaceAddress { address, prefix_length }
}

/// The [`Configuration`] of `info` on `interface`, with routes as
/// [`split_route`] gives them.
pub fn build(interface: &str, info: &IpInfo<'_>) -> Configuration {
  build_with(interface, info, split_route)
}

/// The [`Configuration`] of `info` on `interface`, with routes as `route`
/// gives them; None leaves a route out.
pub fn build_with(interface: &str, info: &IpInfo<'_>, route: impl Fn(&str) -> Option<String>) -> Configuration {
  let mut budget = Budget {
    left: MAX_TOTAL,
    truncated: false,
  };
  let interface = budget.take(interface).unwrap_or_default();
  let ipv4 = info.addr.and_then(|address| budget.take(address));
  let network = ipv4
    .as_deref()
    .zip(info.netmask)
    .and_then(|(address, netmask)| ipv4_network(address, netmask));
  let ipv4 = ipv4.map(|address| InterfaceAddress {
    address,
    prefix_length: 32,
  });
  let ipv6 = info
    .addr6
    .and_then(|address| budget.take(address))
    .map(|address| ipv6_address(address, info.netmask6));
  let gateway_ip = info.gateway_addr.and_then(|address| budget.take(address));
  let dns = budget.all(info.dns);
  let search_domains = budget.all(info.domain.unwrap_or_default().split_whitespace().map(Some));
  let split_dns = budget.list(None, info.split_dns, |domain| Some(domain.to_owned()));
  let included_routes = budget.list(network, info.split_includes, &route);
  let excluded_routes = budget.list(None, info.split_excludes, &route);
  Configuration {
    interface,
    ipv4,
    ipv6,
    gateway_ip,
    mtu: u32::try_from(info.mtu).ok().filter(|mtu| *mtu > 0),
    dns,
    search_domains,
    split_dns,
    included_routes,
    excluded_routes,
    truncated: budget.truncated,
  }
}

/// The netmask of an IPv4 prefix length from 0 to 32.
fn ipv4_netmask(length: u32) -> u32 {
  u32::MAX.checked_shl(32u32.saturating_sub(length)).unwrap_or(0)
}

/// The prefix length of an IPv6 netmask made of whole bytes, or None.
fn ipv6_netmask_length(netmask: [u8; 16]) -> Option<i32> {
  let ones = netmask.iter().take_while(|byte| **byte == 0xff).count();
  let rest = netmask.get(ones..).unwrap_or_default();
  rest
    .iter()
    .all(|byte| *byte == 0)
    .then(|| i32::try_from(ones.saturating_mul(8)).ok())
    .flatten()
}

/// The prefix length `strtol` reads at the start of `mask`, as openconnect
/// stores it in an int, and the byte after it.
fn mask_length(mask: &[u8]) -> (i32, u8) {
  let (value, used) = strtol(mask, 10);
  // The C keeps the low 32 bits of the long.
  (value as i32, mask.get(used).copied().unwrap_or(0))
}

/// A split route as openconnect hands it to the vpnc-script
/// (`vpn_split_route`, after `process_split_xxclude()` of its script.c): an
/// IPv4 network with its host bits cleared, or an IPv6 address as given,
/// each with a prefix length. None for a route openconnect discards.
pub fn split_route(route: &str) -> Option<String> {
  if route.contains('\0') {
    return None;
  }
  let bytes = route.as_bytes();
  let slash = bytes.iter().position(|byte| *byte == b'/');
  let mask = slash.and_then(|at| bytes.get(at.checked_add(1)?..));
  if bytes.contains(&b':') {
    let length = match mask {
      None => 128,
      Some(mask) => match mask_length(mask) {
        (length, end) if length <= 128 && (end == 0 || is_space(end)) => length,
        _ => ipv6_netmask_length(inet_pton6(mask)?.octets())?,
      },
    };
    if length < 0 {
      return None;
    }
    let address = route.get(..slash.unwrap_or(route.len()))?;
    return Some(format!("{address}/{length}"));
  }
  // openconnect copies at most 19 bytes of the address into its buffer.
  let address = bytes.get(..slash.unwrap_or(bytes.len()).min(19))?;
  let network = u32::from(inet_aton(address)?);
  let length = match mask {
    None => 32,
    Some(mask) => match mask_length(mask) {
      (length, end) if length <= 32 && end != b'.' => length,
      _ => {
        let netmask = u32::from(inet_aton(mask)?);
        let length = netmask.leading_ones();
        if ipv4_netmask(length) != netmask {
          return None;
        }
        i32::try_from(length).ok()?
      }
    },
  };
  let length = u32::try_from(length).ok()?;
  Some(format!("{}/{length}", Ipv4Addr::from(network & ipv4_netmask(length))))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
  }

  fn info<'a>(includes: &'a [String], excludes: &'a [String], split_dns: &'a [String]) -> IpInfo<'a> {
    IpInfo {
      addr: Some("10.1.2.3"),
      netmask: Some("255.255.240.0"),
      addr6: Some("fd00::3"),
      netmask6: Some("fd00::3/64"),
      dns: [Some("10.0.0.53"), None, Some("10.0.1.53")],
      domain: Some("corp.example.com  example.com"),
      mtu: 1300,
      split_dns,
      split_includes: includes,
      split_excludes: excludes,
      gateway_addr: Some("198.51.100.7"),
    }
  }

  #[test]
  fn maps_the_gateway_settings() {
    let includes = strings(&["10.0.0.0/8", "192.168.10.0/24"]);
    let excludes = strings(&["10.9.0.0/16"]);
    let split_dns = strings(&["corp.example.com"]);
    let configuration = build("tun0", &info(&includes, &excludes, &split_dns));
    assert_eq!(
      configuration,
      Configuration {
        interface: "tun0".to_string(),
        ipv4: Some(InterfaceAddress {
          address: "10.1.2.3".to_string(),
          prefix_length: 32
        }),
        ipv6: Some(InterfaceAddress {
          address: "fd00::3".to_string(),
          prefix_length: 64
        }),
        gateway_ip: Some("198.51.100.7".to_string()),
        mtu: Some(1300),
        dns: strings(&["10.0.0.53", "10.0.1.53"]),
        search_domains: strings(&["corp.example.com", "example.com"]),
        split_dns: strings(&["corp.example.com"]),
        included_routes: strings(&["10.1.0.0/20", "10.0.0.0/8", "192.168.10.0/24"]),
        excluded_routes: strings(&["10.9.0.0/16"]),
        truncated: false,
      }
    );
  }

  #[test]
  fn routes_are_listed_once_as_the_vpnc_script_gets_them() {
    let includes = strings(&[
      "10.20.30.40/16",
      "10.1.0.0/255.255.240.0",
      "192.168.10.0/24",
      "192.168.10.7/255.255.255.0",
      "172.16.5.9",
      "bogus",
      "fd00:1::/64",
    ]);
    let excludes = strings(&["10.9.8.7/255.255.0.0", "10.9.0.0/16", "10.9.0.0/255.0.255.0"]);
    let configuration = build("tun0", &info(&includes, &excludes, &[]));
    assert_eq!(
      configuration.included_routes,
      [
        "10.1.0.0/20",
        "10.20.0.0/16",
        "192.168.10.0/24",
        "172.16.5.9/32",
        "fd00:1::/64"
      ]
    );
    assert_eq!(configuration.excluded_routes, ["10.9.0.0/16"]);
    assert!(!configuration.truncated);
  }

  #[test]
  fn missing_settings_stay_empty() {
    assert_eq!(build("", &IpInfo::default()), Configuration::default());
    assert_eq!(ipv6_address("fd00::1".to_string(), Some("fd00::1")).prefix_length, 128);
    let host = IpInfo {
      addr: Some("10.1.2.3"),
      netmask: Some("255.255.255.255"),
      mtu: -1,
      ..IpInfo::default()
    };
    let configuration = build("tun0", &host);
    assert!(configuration.included_routes.is_empty());
    assert_eq!(configuration.mtu, None);
  }

  #[test]
  fn a_gateway_that_sends_too_much_gets_routes_cut_first() {
    let many: Vec<String> = (0..MAX_ENTRIES + 10)
      .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256))
      .collect();
    let excludes = strings(&["10.9.0.0/16"]);
    let configuration = build("tun0", &info(&many, &excludes, &[]));
    assert_eq!(configuration.included_routes.len(), MAX_ENTRIES);
    assert!(configuration.truncated);
    assert_eq!(configuration.dns.len(), 2);

    let wide: Vec<String> = (0..64).map(|n| format!("{n:0>1000}::")).collect();
    let configuration = build("tun0", &info(&wide, &excludes, &[]));
    assert!(configuration.truncated);
    assert_eq!(configuration.included_routes[0], "10.1.0.0/20");
    assert_eq!(configuration.included_routes.len(), 1 + 16, "whole routes only");
    assert_eq!(
      configuration.excluded_routes,
      ["10.9.0.0/16"],
      "a smaller one still fits"
    );
    assert_eq!(configuration.gateway_ip.as_deref(), Some("198.51.100.7"));

    let long = "x".repeat(MAX_TEXT + 1);
    let split_dns = strings(&[long.as_str(), "corp.example.com"]);
    let configuration = build("tun0", &info(&[], &[], &split_dns));
    assert_eq!(configuration.split_dns, ["corp.example.com"]);
  }

  /// The cases the openconnect crate holds its C function to.
  #[test]
  fn split_routes_are_what_the_vpnc_script_gets() {
    for (given, expected) in [
      ("10.20.0.0/16", "10.20.0.0/16"),
      ("10.20.30.40/16", "10.20.0.0/16"),
      ("172.16.5.0/255.255.255.0", "172.16.5.0/24"),
      ("172.16.5.9/255.255.240.0", "172.16.0.0/20"),
      ("172.16.5.9", "172.16.5.9/32"),
      ("0.0.0.0/0", "0.0.0.0/0"),
      ("10.1/16", "10.0.0.0/16"),
      ("10", "0.0.0.10/32"),
      ("fd00:1::/64", "fd00:1::/64"),
      ("fd00:1::5/64", "fd00:1::5/64"),
      ("fd00:1::5", "fd00:1::5/128"),
      ("fd00:1::/ffff:ffff:ffff:ffff::", "fd00:1::/64"),
      ("10.20.0.0/", "0.0.0.0/0"),
      ("10.20.0.0/16 x", "10.20.0.0/16"),
      ("10.20.0.0/4294967312", "10.20.0.0/16"),
      ("fd00::/-99999999999999999999", "fd00::/0"),
      ("fd00::/ x", "fd00::/0"),
    ] {
      assert_eq!(split_route(given).as_deref(), Some(expected), "{given}");
    }
    for discarded in [
      "",
      "not-a-route",
      "10.20.0.0/33",
      "10.20.0.0/255.0.255.0",
      "10.20.0.0/-1",
      "300.1.2.3/8",
      "fd00:1::/129",
      "fd00:1::/ffff:fe00::",
      "fd00:1::/-1",
      "10.20.0.0/24.5",
      "10.2\0.0.0/16",
    ] {
      assert_eq!(split_route(discarded), None, "{discarded}");
    }
  }
}
