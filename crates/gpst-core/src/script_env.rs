//! The environment of the vpnc-script (design §5.3), quirks included: the
//! scripts in use read it this way.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{collections::BTreeMap, net::Ipv4Addr};

use tunnel_types::cparse::{inet_aton, inet_pton6, is_space, strtol};

use crate::{Line, settings::Settings};

/// The log level the script is told: trace.
pub const LOG_LEVEL: i32 = 3;

/// The environment, in the order in which the names were first set. A name set
/// to None is unset in the script's environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
  vars: Vec<(String, Option<String>)>,
  /// Where each name is in `vars`. A list of routes can set a few hundred
  /// thousand.
  places: BTreeMap<String, usize>,
}

impl Environment {
  /// Replaces the value, or with `append` adds `value` after a space to a
  /// value already set. `truncate` cuts a new entry's value to that many
  /// bytes; an entry already listed takes the whole value.
  fn set(&mut self, name: &str, value: Option<&str>, truncate: usize, append: bool) {
    if let Some((_, old)) = self.places.get(name).and_then(|at| self.vars.get_mut(*at)) {
      match (append, old.as_mut(), value) {
        (true, Some(old), Some(value)) => {
          old.push(' ');
          old.push_str(value);
        }
        (true, Some(_), None) => {}
        _ => *old = value.map(str::to_owned),
      }
      return;
    }
    let value = value.map(|value| {
      let cut = if truncate == 0 { None } else { value.get(..truncate) };
      cut.unwrap_or(value).to_owned()
    });
    self.places.insert(name.to_owned(), self.vars.len());
    self.vars.push((name.to_owned(), value));
  }

  fn set_int(&mut self, name: &str, value: i64) {
    self.set(name, Some(&value.to_string()), 0, false);
  }

  /// The value of `name`, if it is set.
  pub fn get(&self, name: &str) -> Option<&str> {
    let (_, value) = self.vars.get(*self.places.get(name)?)?;
    value.as_deref()
  }

  /// Every name with its value, None for one to unset.
  pub fn vars(&self) -> &[(String, Option<String>)] {
    &self.vars
  }

  /// The tun device's name, None before it exists.
  pub fn set_tundev(&mut self, tundev: Option<&str>) {
    self.set("TUNDEV", tundev, 0, false);
  }
}

/// What only the driver knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inputs<'a> {
  /// The numeric address of the gateway.
  pub gateway_ip: Option<&'a str>,
  pub pid: u32,
  pub tundev: Option<&'a str>,
  /// The scoped DNS domains, comma-joined.
  pub dns_domains: Option<&'a str>,
}

/// The leading one bits of a word.
fn cls(word: u32) -> u32 {
  word.leading_ones()
}

/// The mask of a prefix length. The shift count wraps at 32, so a length of -1
/// gives the mask of 31, and -32 that of 32.
fn netmaskbits(length: i32) -> u32 {
  if length == 0 {
    0
  } else {
    u32::MAX.wrapping_shl(32i32.wrapping_sub(length) as u32)
  }
}

/// The leading one bits of a mask.
fn netmasklen6(mask: [u8; 16]) -> u32 {
  let mut length = 0u32;
  for word in mask.as_chunks::<4>().0 {
    let value = u32::from_be_bytes(*word);
    if value != u32::MAX {
      return length.saturating_add(cls(value));
    }
    length = length.saturating_add(32);
  }
  128
}

/// Whether `mask` is `length` ones and then zeros. The byte where it ends must
/// be 0, so a mask that ends inside a byte is refused.
fn ipv6_mask_valid(mask: [u8; 16], length: u32) -> bool {
  let first = usize::try_from(length >> 3).unwrap_or(16);
  let tail = 0xffu8 >> (length & 7);
  mask.iter().enumerate().skip(first).all(|(index, byte)| {
    if index == first && !*byte != tail {
      return false;
    }
    *byte == 0
  })
}

/// The number at the start of `text`, cut to an int, and the byte behind it.
fn int_prefix(text: &[u8]) -> (i32, u8) {
  let (value, used) = strtol(text, 10);
  (value as i32, text.get(used).copied().unwrap_or(0))
}

struct Counts {
  v4: i64,
  v6: i64,
}

/// One route's variables, or a line and nothing counted for a route that is
/// discarded.
fn split_route(env: &mut Environment, include: bool, route: &str, counts: &mut Counts, lines: &mut Vec<Line>) {
  let in_ex = if include { "IN" } else { "EX" };
  let bytes = route.as_bytes();
  let slash = bytes.iter().position(|byte| *byte == b'/');
  let mask = slash.and_then(|at| bytes.get(at.checked_add(1)?..));
  let bad = |lines: &mut Vec<Line>| {
    let kind = if include { "include" } else { "exclude" };
    lines.push(Line::error(format!("Discard bad split {kind}: \"{route}\"")));
  };

  if bytes.contains(&b':') {
    let index = counts.v6;
    env.set(
      &format!("CISCO_IPV6_SPLIT_{in_ex}C_{index}_ADDR"),
      Some(route),
      slash.unwrap_or(0),
      false,
    );
    let name = format!("CISCO_IPV6_SPLIT_{in_ex}C_{index}_MASKLEN");
    match mask {
      None => env.set_int(&name, 128),
      Some(mask) => {
        let (length, next) = int_prefix(mask);
        if length <= 128 && (next == 0 || is_space(next)) {
          env.set_int(&name, i64::from(length));
        } else {
          let Some(netmask) = inet_pton6(mask) else {
            return bad(lines);
          };
          let netmask = netmask.octets();
          let length = netmasklen6(netmask);
          if !ipv6_mask_valid(netmask, length) {
            return bad(lines);
          }
          env.set_int(&name, i64::from(length));
        }
      }
    }
    counts.v6 = counts.v6.saturating_add(1);
    return;
  }

  let address = bytes.get(..slash.unwrap_or(bytes.len()).min(19)).unwrap_or_default();
  let Some(address) = inet_aton(address) else {
    return bad(lines);
  };
  let (length, netmask) = match mask {
    None => (32, netmaskbits(32)),
    Some(mask) => {
      let (length, next) = int_prefix(mask);
      if length <= 32 && next != b'.' {
        (length, netmaskbits(length))
      } else {
        let Some(netmask) = inet_aton(mask) else {
          return bad(lines);
        };
        let netmask = u32::from(netmask);
        let length = cls(netmask) as i32;
        if netmaskbits(length) != netmask {
          return bad(lines);
        }
        (length, netmask)
      }
    }
  };
  let mut network = u32::from(address);
  if network & !netmask != 0 {
    network &= netmask;
    let kind = if include { "include" } else { "exclude" };
    lines.push(Line::error(format!(
      "WARNING: Split {kind} \"{route}\" has host bits set, replacing with \"{}/{length}\".",
      Ipv4Addr::from(network)
    )));
  }
  let index = counts.v4;
  env.set(
    &format!("CISCO_SPLIT_{in_ex}C_{index}_ADDR"),
    Some(&Ipv4Addr::from(network).to_string()),
    0,
    false,
  );
  env.set(
    &format!("CISCO_SPLIT_{in_ex}C_{index}_MASK"),
    Some(&Ipv4Addr::from(netmask).to_string()),
    0,
    false,
  );
  env.set_int(&format!("CISCO_SPLIT_{in_ex}C_{index}_MASKLEN"), i64::from(length));
  counts.v4 = counts.v4.saturating_add(1);
}

/// The IPv4 network of the interface, or a line that says why there is none.
fn ipv4_network(env: &mut Environment, addr: &str, netmask: &str, lines: &mut Vec<Line>) {
  let Some(address) = inet_aton(addr.as_bytes()) else {
    lines.push(Line::error(format!(
      "Ignoring legacy network because address \"{addr}\" is invalid."
    )));
    return;
  };
  let mask = inet_aton(netmask.as_bytes()).map(u32::from);
  let length = mask.map(|mask| cls(mask) as i32);
  let (Some(mask), Some(length)) = (mask, length) else {
    lines.push(Line::error(format!(
      "Ignoring legacy network because netmask \"{netmask}\" is invalid."
    )));
    return;
  };
  if netmaskbits(length) != mask {
    lines.push(Line::error(format!(
      "Ignoring legacy network because netmask \"{netmask}\" is invalid."
    )));
    return;
  }
  let network = Ipv4Addr::from(u32::from(address) & mask).to_string();
  env.set("INTERNAL_IP4_NETADDR", Some(&network), 0, false);
  env.set("INTERNAL_IP4_NETMASK", Some(netmask), 0, false);
  env.set_int("INTERNAL_IP4_NETMASKLEN", i64::from(length));
}

/// The environment for `settings`, the first setup's (design §5.3).
pub fn build(settings: &Settings, inputs: &Inputs<'_>, lines: &mut Vec<Line>) -> Environment {
  let mut env = Environment::default();
  if let Some(gateway) = inputs.gateway_ip {
    env.set("VPNGATEWAY", Some(gateway), 0, false);
  }
  env.set("CISCO_BANNER", None, 0, false);
  env.set("CISCO_SPLIT_INC", None, 0, false);
  env.set("CISCO_SPLIT_EXC", None, 0, false);
  env.set_int("INTERNAL_IP4_MTU", i64::from(settings.mtu));
  env.set_int("VPNPID", i64::from(inputs.pid));
  env.set_int("LOG_LEVEL", i64::from(LOG_LEVEL));
  match settings.idle_timeout {
    Some(seconds) if seconds != 0 => env.set_int("IDLE_TIMEOUT", i64::from(seconds)),
    _ => env.set("IDLE_TIMEOUT", None, 0, false),
  }

  if let Some(addr) = &settings.addr {
    env.set("INTERNAL_IP4_ADDRESS", Some(addr), 0, false);
    if let Some(netmask) = &settings.netmask {
      ipv4_network(&mut env, addr, netmask, lines);
    }
  }
  if let Some(addr6) = &settings.addr6 {
    env.set("INTERNAL_IP6_ADDRESS", Some(addr6), 0, false);
  }
  if let Some(netmask6) = &settings.netmask6 {
    env.set("INTERNAL_IP6_NETMASK", Some(netmask6), 0, false);
    if settings.addr6.is_none()
      && let Some(slash) = netmask6.find('/')
    {
      env.set("INTERNAL_IP6_ADDRESS", Some(netmask6), slash, false);
    }
  }

  let mut dns = settings.dns.iter();
  env.set("INTERNAL_IP4_DNS", dns.next().map(String::as_str), 0, false);
  for server in dns.take(2) {
    env.set("INTERNAL_IP4_DNS", Some(server), 0, true);
  }
  // A badly configured gateway sends an empty entry or 0.0.0.0 for none.
  let servers = settings.nbns.iter().flatten().map(String::as_str);
  let mut servers = servers.filter(|server| !matches!(*server, "" | "0.0.0.0"));
  env.set("INTERNAL_IP4_NBNS", servers.next(), 0, false);
  for server in servers {
    env.set("INTERNAL_IP4_NBNS", Some(server), 0, true);
  }
  env.set("CISCO_DEF_DOMAIN", settings.domain.as_deref(), 0, false);

  for (include, routes) in [(true, &settings.split_includes), (false, &settings.split_excludes)] {
    if routes.is_empty() {
      continue;
    }
    let mut counts = Counts { v4: 0, v6: 0 };
    for route in routes {
      split_route(&mut env, include, route, &mut counts, lines);
    }
    let in_ex = if include { "INC" } else { "EXC" };
    if counts.v4 != 0 {
      env.set_int(&format!("CISCO_SPLIT_{in_ex}"), counts.v4);
    }
    if counts.v6 != 0 {
      env.set_int(&format!("CISCO_IPV6_SPLIT_{in_ex}"), counts.v6);
    }
  }

  let options: Vec<String> = settings
    .options
    .iter()
    .map(|(name, value)| format!("{name}={value}"))
    .collect();
  env.set("CISCO_CSTP_OPTIONS", Some(&options.join("\n")), 0, false);
  env.set("GP_DNS_DOMAINS", Some(inputs.dns_domains.unwrap_or_default()), 0, false);
  env.set_tundev(inputs.tundev);

  for (name, value) in &mut env.vars {
    if value.as_ref().is_some_and(|value| value.contains('\0')) {
      *value = None;
      lines.push(Line::warning(format!(
        "Leaving {name} out of the script environment: its value holds a NUL byte"
      )));
    }
  }
  env
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
  use super::*;
  use crate::Level;

  fn routes(include: &[&str]) -> (Environment, Vec<Line>) {
    let settings = Settings {
      addr: Some("10.0.0.2".into()),
      split_includes: include.iter().map(|route| route.to_string()).collect(),
      ..Settings::default()
    };
    let mut lines = Vec::new();
    let env = build(&settings, &inputs(), &mut lines);
    (env, lines)
  }

  fn inputs() -> Inputs<'static> {
    Inputs {
      gateway_ip: Some("192.0.2.10"),
      pid: 4242,
      tundev: None,
      dns_domains: None,
    }
  }

  #[test]
  fn ipv4_routes_take_every_mask_form() {
    let (env, lines) = routes(&["10.1.2.3/8", "192.168.2.0/255.255.255.0", "10.40.0.0", "0.0.0.0/0"]);
    assert_eq!(env.get("CISCO_SPLIT_INC"), Some("4"));
    assert_eq!(env.get("CISCO_SPLIT_INC_0_ADDR"), Some("10.0.0.0"));
    assert_eq!(env.get("CISCO_SPLIT_INC_0_MASK"), Some("255.0.0.0"));
    assert_eq!(env.get("CISCO_SPLIT_INC_1_MASKLEN"), Some("24"));
    assert_eq!(env.get("CISCO_SPLIT_INC_2_MASKLEN"), Some("32"));
    assert_eq!(env.get("CISCO_SPLIT_INC_3_MASK"), Some("0.0.0.0"));
    assert_eq!(lines.len(), 1);
    assert_eq!(
      (lines[0].text.as_str(), lines[0].level, lines[0].cause),
      (
        "WARNING: Split include \"10.1.2.3/8\" has host bits set, replacing with \"10.0.0.0/8\".",
        Level::Error,
        true
      )
    );
  }

  #[test]
  fn a_prefix_length_below_0_wraps_at_32() {
    for (below, same) in [(-1, 31), (-31, 1), (-32, 32), (-33, 31)] {
      assert_eq!(netmaskbits(below), u32::MAX << (32 - same), "{below}");
    }
    assert_eq!(netmaskbits(0), 0);
  }

  #[test]
  fn ipv4_routes_take_every_mask_form_and_keep_the_quirks() {
    let (env, lines) = routes(&[
      "10.20.0.0/",
      "10.0.0.0/-1",
      "10.0.0.0/4294967312",
      "1.2.3.4.5.6.7.8.9.10.11/8",
      "10.0.0.0/33",
      "10.0.0.0/255.0.0.1",
      "nonsense",
    ]);
    assert_eq!(
      env.get("CISCO_SPLIT_INC_0_ADDR"),
      Some("0.0.0.0"),
      "an empty length is 0"
    );
    assert_eq!(env.get("CISCO_SPLIT_INC_0_MASKLEN"), Some("0"));
    assert_eq!(env.get("CISCO_SPLIT_INC_1_MASKLEN"), Some("-1"));
    assert_eq!(
      env.get("CISCO_SPLIT_INC_1_MASK"),
      Some("255.255.255.254"),
      "the shift by 33 wraps to 1"
    );
    assert_eq!(
      env.get("CISCO_SPLIT_INC_2_MASKLEN"),
      Some("16"),
      "the long is cut to an int"
    );
    assert_eq!(env.get("CISCO_SPLIT_INC"), Some("3"));
    let discarded: Vec<_> = lines
      .iter()
      .filter(|line| line.text.starts_with("Discard"))
      .map(|line| line.text.as_str())
      .collect();
    assert_eq!(
      discarded,
      [
        "Discard bad split include: \"1.2.3.4.5.6.7.8.9.10.11/8\"",
        "Discard bad split include: \"10.0.0.0/33\"",
        "Discard bad split include: \"10.0.0.0/255.0.0.1\"",
        "Discard bad split include: \"nonsense\""
      ]
    );
  }

  #[test]
  fn ipv6_routes_take_every_mask_form_and_keep_the_quirks() {
    let (env, lines) = routes(&[
      "fd00:30::1/64",
      "fd00:20::",
      "fd00:40::/ffff:ffff::",
      "fd00:50::/ffff:fe00::",
      "fd00:60::/-5",
      "fd00:70::/64 x",
      "/ffff::",
    ]);
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_0_ADDR"), Some("fd00:30::1"));
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_0_MASKLEN"), Some("64"));
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_1_MASKLEN"), Some("128"));
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_2_MASKLEN"), Some("32"));
    // The mask ending inside a byte is refused, and the next route, at the
    // same index, sets the address untruncated.
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_3_ADDR"), Some("fd00:60::/-5"));
    let set_twice = |(name, _): &&(String, Option<String>)| name == "CISCO_IPV6_SPLIT_INC_3_ADDR";
    assert_eq!(env.vars().iter().filter(set_twice).count(), 1);
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_3_MASKLEN"), Some("-5"));
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_4_MASKLEN"), Some("64"));
    assert_eq!(
      env.get("CISCO_IPV6_SPLIT_INC_5_ADDR"),
      Some("/ffff::"),
      "a slash first does not cut"
    );
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC_5_MASKLEN"), Some("16"));
    assert_eq!(env.get("CISCO_IPV6_SPLIT_INC"), Some("6"));
    assert_eq!(lines.iter().filter(|line| line.text.starts_with("Discard")).count(), 1);
    assert_eq!(env.get("CISCO_SPLIT_INC"), None);
  }

  #[test]
  fn dns_and_wins_servers_are_joined_and_zeros_are_no_wins_server() {
    let nbns = |servers: [Option<&str>; 3]| {
      let settings = Settings {
        addr: Some("10.0.0.2".into()),
        dns: vec!["10.0.0.53".into(), "fd00::53".into(), "10.0.0.54".into()],
        nbns: servers.map(|server| server.map(str::to_owned)),
        ..Settings::default()
      };
      let mut lines = Vec::new();
      let env = build(&settings, &inputs(), &mut lines);
      assert_eq!(env.get("INTERNAL_IP4_DNS"), Some("10.0.0.53 fd00::53 10.0.0.54"));
      let named = |(name, _): &&(String, Option<String>)| name == "INTERNAL_IP4_NBNS";
      assert_eq!(env.vars().iter().filter(named).count(), 1, "set or unset, once");
      (env.get("INTERNAL_IP4_NBNS").map(str::to_owned), lines.len())
    };
    let [one, two, three] = ["10.0.0.60", "10.0.0.61", "10.0.0.62"].map(Some);
    let zeros = Some("0.0.0.0");
    for (servers, value) in [
      ([one, None, None], one),
      ([one, two, three], Some("10.0.0.60 10.0.0.61 10.0.0.62")),
      ([zeros, two, three], Some("10.0.0.61 10.0.0.62")),
      ([one, zeros, three], Some("10.0.0.60 10.0.0.62")),
      ([zeros, zeros, three], three),
      ([Some(""), two, Some("")], two),
      ([one, one, None], Some("10.0.0.60 10.0.0.60")),
      ([zeros, None, None], None),
      ([zeros; 3], None),
      ([Some(""), zeros, None], None),
      ([None; 3], None),
    ] {
      assert_eq!(nbns(servers), (value.map(str::to_owned), 0), "{servers:?}");
    }
    assert_eq!(
      nbns([one, Some("10.0.0\0.61"), None]),
      (None, 1),
      "a NUL in one unsets the variable, with a line"
    );
  }

  #[test]
  fn the_interface_network_needs_a_valid_address_and_netmask() {
    let check = |addr: &str, netmask: &str| {
      let settings = Settings {
        addr: Some(addr.into()),
        netmask: Some(netmask.into()),
        ..Settings::default()
      };
      let mut lines = Vec::new();
      let env = build(&settings, &inputs(), &mut lines);
      (
        env.get("INTERNAL_IP4_NETADDR").map(str::to_owned),
        env.get("INTERNAL_IP4_NETMASKLEN").map(str::to_owned),
        lines,
      )
    };
    let (netaddr, length, _) = check("10.0.1.2", "255.255.0.0");
    assert_eq!((netaddr.as_deref(), length.as_deref()), (Some("10.0.0.0"), Some("16")));
    let (netaddr, _, lines) = check("10.0.1.x", "255.255.0.0");
    assert_eq!(netaddr, None);
    assert_eq!(
      lines[0].text,
      "Ignoring legacy network because address \"10.0.1.x\" is invalid."
    );
    let (netaddr, _, lines) = check("10.0.1.2", "255.0.255.0");
    assert_eq!(netaddr, None);
    assert_eq!(
      lines[0].text,
      "Ignoring legacy network because netmask \"255.0.255.0\" is invalid."
    );
    let (netaddr, length, _) = check("10.0.1.2", "0.0.0.0");
    assert_eq!((netaddr.as_deref(), length.as_deref()), (Some("0.0.0.0"), Some("0")));
  }

  #[test]
  fn cstp_options_drop_the_last_newline() {
    let settings = Settings {
      options: vec![
        ("netmask".into(), "255.255.255.255".into()),
        ("ipaddr".into(), "10.0.0.2".into()),
      ],
      ..Settings::default()
    };
    let env = build(&settings, &inputs(), &mut Vec::new());
    assert_eq!(
      env.get("CISCO_CSTP_OPTIONS"),
      Some("netmask=255.255.255.255\nipaddr=10.0.0.2")
    );
    let env = build(&Settings::default(), &inputs(), &mut Vec::new());
    assert_eq!(env.get("CISCO_CSTP_OPTIONS"), Some(""));
  }

  #[test]
  fn driver_values_and_unset_names() {
    let settings = Settings {
      mtu: 1400,
      idle_timeout: Some(0),
      ..Settings::default()
    };
    let with = Inputs {
      tundev: Some("tun0"),
      dns_domains: Some("corp.example.com,example.com"),
      ..inputs()
    };
    let env = build(&settings, &with, &mut Vec::new());
    assert_eq!(env.get("VPNGATEWAY"), Some("192.0.2.10"));
    assert_eq!(env.get("VPNPID"), Some("4242"));
    assert_eq!(env.get("LOG_LEVEL"), Some("3"));
    assert_eq!(env.get("INTERNAL_IP4_MTU"), Some("1400"));
    assert_eq!(env.get("TUNDEV"), Some("tun0"));
    assert_eq!(env.get("GP_DNS_DOMAINS"), Some("corp.example.com,example.com"));
    let unset: Vec<_> = env
      .vars()
      .iter()
      .filter(|(_, value)| value.is_none())
      .map(|(name, _)| name.as_str())
      .collect();
    assert_eq!(
      unset,
      [
        "CISCO_BANNER",
        "CISCO_SPLIT_INC",
        "CISCO_SPLIT_EXC",
        "IDLE_TIMEOUT",
        "INTERNAL_IP4_DNS",
        "INTERNAL_IP4_NBNS",
        "CISCO_DEF_DOMAIN"
      ]
    );
    let mut env = env;
    env.set_tundev(None);
    assert_eq!(env.get("TUNDEV"), None);
  }

  #[test]
  fn a_value_with_a_nul_is_left_out_with_a_warning() {
    let settings = Settings {
      domain: Some("corp\0example".into()),
      ..Settings::default()
    };
    let mut lines = Vec::new();
    let env = build(&settings, &inputs(), &mut lines);
    assert_eq!(env.get("CISCO_DEF_DOMAIN"), None);
    assert_eq!(lines.len(), 1);
    assert_eq!((lines[0].level, lines[0].cause), (Level::Error, false));
    assert!(lines[0].text.contains("CISCO_DEF_DOMAIN"));
  }
}
