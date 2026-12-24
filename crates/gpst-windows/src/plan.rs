//! What a tunnel needs of the network of the machine, read from the environment
//! that the vpnc-script gets on Linux (design §5.3), as that script reads it.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{
  collections::HashMap,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
  /// The address that the connections go to: with a proxy, the proxy's.
  pub gateway: IpAddr,
  /// The MTU for both families.
  pub mtu: u32,
  /// At most one of each family. The network of one is among the inclusions.
  pub addresses: Vec<IpAddr>,
  /// The networks that keep the way they have now, to set before the inclusions.
  pub exclusions: Vec<IpNet>,
  /// The networks that go into the tunnel, without the default routes. The DNS
  /// servers are among them, each with a route of its own.
  pub inclusions: Vec<IpNet>,
  pub default_v4: bool,
  pub default_v6: bool,
  /// The DNS servers that the tunnel carries, in the gateway's order. Without
  /// any, the DNS of the machine stays as it is.
  pub servers: Vec<IpAddr>,
  /// The gateway's own domains, the search list.
  pub search: Vec<String>,
  /// The domains that the user chose: only names in these and in `search` go to
  /// the tunnel's servers. None for every name.
  pub scope: Option<Vec<String>>,
  /// What was refused and is in none of the lists, for the log. So it says the
  /// kind and never the value, which is a part of the configuration of the gateway.
  pub left_out: Vec<String>,
}

type Vars<'a> = HashMap<&'a str, &'a str>;

/// The least MTU that IPv6 works with.
const IPV6_MTU: u32 = 1280;

/// The address and the prefix length of each route in the list whose number of
/// routes is in `count`, empty where one is missing.
fn routes<'a>(vars: &Vars<'a>, count: &str, left_out: &mut Vec<String>) -> Vec<(&'a str, &'a str)> {
  let Some(text) = vars.get(count) else {
    return Vec::new();
  };
  let Ok(number) = text.parse::<usize>() else {
    left_out.push(format!("the list {count}, which does not say how long it is"));
    return Vec::new();
  };
  let get = |index: usize, part: &str| {
    let name = format!("{count}_{index}_{part}");
    vars.get(name.as_str()).copied().unwrap_or_default()
  };
  // There are no more than this, whatever the number says.
  (0..number.min(vars.len()))
    .map(|index| (get(index, "ADDR"), get(index, "MASKLEN")))
    .collect()
}

/// The network of a route, without the bits behind its prefix, or what to say of
/// one that is refused: a length can be below 0. An IPv6 address can still have
/// its length behind it.
fn network(address: &str, length: &str) -> Result<IpNet, String> {
  let alone = address.split_once('/').map_or(address, |(alone, _)| alone);
  let parsed = alone.parse().ok().zip(length.parse().ok());
  parsed
    .and_then(|(address, length)| IpNet::new(address, length).ok())
    .map(|network| network.trunc())
    .ok_or_else(|| "a route that is no network".to_owned())
}

/// An IPv6 address with its prefix length, 128 when there is none.
fn ipv6_address(text: &str) -> Option<Ipv6Net> {
  let alone = || text.parse::<Ipv6Addr>().ok().map(Ipv6Net::from);
  text.parse().ok().or_else(alone)
}

/// `text` as a domain in lower case, without a dot at either end. An empty one
/// is refused, as a rule for it would hold for every name, and so is an IPv4
/// address.
fn domain(text: &str) -> Option<String> {
  let name = text.trim_matches('.');
  let label = |label: &str| {
    (1..=63).contains(&label.len())
      && !label.starts_with('-')
      && !label.ends_with('-')
      && label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
  };
  let last = name.rsplit('.').next().unwrap_or_default();
  let number = last.bytes().all(|byte| byte.is_ascii_digit());
  (name.len() <= 253 && name.split('.').all(label) && !number).then(|| name.to_ascii_lowercase())
}

/// Whether `address` can be that of a server somewhere else.
fn is_server(address: &IpAddr) -> bool {
  let broadcast = *address == IpAddr::V4(Ipv4Addr::BROADCAST);
  !(address.is_unspecified() || address.is_loopback() || address.is_multicast() || broadcast)
}

impl Plan {
  /// The plan for `env`, or why no tunnel works with it.
  pub fn read(env: &[(String, Option<String>)]) -> Result<Plan, String> {
    // To the script an empty value is one that is not set.
    let vars: Vars = env
      .iter()
      .filter_map(|(name, value)| Some((name.as_str(), value.as_deref()?)))
      .filter(|(_, value)| !value.is_empty())
      .collect();
    let get = |name: &str| vars.get(name).copied();

    let gateway: Option<IpAddr> = get("VPNGATEWAY").and_then(|text| text.parse().ok());
    let mtu = get("INTERNAL_IP4_MTU").and_then(|text| text.parse().ok());
    let mtu: u32 = mtu.filter(|mtu| *mtu > 0).ok_or("the tunnel has no MTU")?;
    let no_address = || "the address for the tunnel cannot be read".to_owned();
    let v4 = get("INTERNAL_IP4_ADDRESS")
      .map(|text| text.parse::<Ipv4Addr>().map_err(|_| no_address()))
      .transpose()?;
    // The first has the address with its prefix length, in spite of its name.
    let v6 = get("INTERNAL_IP6_NETMASK").or(get("INTERNAL_IP6_ADDRESS")).map(|text| {
      let address = ipv6_address(text).ok_or_else(no_address)?;
      (mtu >= IPV6_MTU)
        .then_some(address)
        .ok_or_else(|| format!("an MTU of {mtu} is too small for it"))
    });
    // Beside IPv4 it is left out, as the script goes on without it too. IPv4
    // never is: the tunnel would look fine with most of the traffic beside it.
    let (v6, without_v6) = match v6.transpose() {
      Ok(v6) => (v6, None),
      Err(why) if v4.is_some() => (None, Some(why)),
      Err(why) => return Err(why),
    };
    let addresses: Vec<IpAddr> = [v4.map(IpAddr::from), v6.map(|v6| v6.addr().into())]
      .into_iter()
      .flatten()
      .collect();
    if addresses.is_empty() {
      return Err("the gateway gave no address for the tunnel".to_owned());
    }

    let mut plan = Plan {
      gateway: gateway.ok_or("the address of the gateway is not known")?.to_canonical(),
      mtu,
      addresses,
      exclusions: Vec::new(),
      inclusions: Vec::new(),
      // Without a route of its own a family goes into the tunnel as a whole.
      default_v4: v4.is_some() && get("CISCO_SPLIT_INC").is_none(),
      default_v6: v6.is_some() && get("CISCO_IPV6_SPLIT_INC").is_none(),
      servers: Vec::new(),
      search: Vec::new(),
      scope: None,
      left_out: Vec::new(),
    };

    for list in ["CISCO_SPLIT_EXC", "CISCO_IPV6_SPLIT_EXC"] {
      for (address, length) in routes(&vars, list, &mut plan.left_out) {
        match network(address, length) {
          Ok(IpNet::V4(network)) if matches!(network.addr().octets(), [0 | 127, ..] | [169, 254, ..]) => {
            plan.left_out.push("an exclusion that no router forwards".to_owned());
          }
          Ok(network) => plan.exclusions.push(network),
          Err(refused) => plan.left_out.push(refused),
        }
      }
    }
    // The network of an address goes into the tunnel too. Windows makes the
    // route of the address itself.
    if let Some((address, length)) = get("INTERNAL_IP4_NETADDR").zip(get("INTERNAL_IP4_NETMASKLEN"))
      && length != "32"
    {
      plan.include(network(address, length));
    }
    if let Some(v6) = v6.filter(|v6| v6.prefix_len() < 128) {
      plan.include(Ok(v6.trunc().into()));
    }
    for list in ["CISCO_SPLIT_INC", "CISCO_IPV6_SPLIT_INC"] {
      for (address, length) in routes(&vars, list, &mut plan.left_out) {
        // The script takes this address for the default route, whatever the length.
        let length = if address == "0.0.0.0" { "0" } else { length };
        plan.include(network(address, length));
      }
    }

    for text in get("INTERNAL_IP4_DNS").unwrap_or_default().split_whitespace() {
      let server = text.parse().ok().map(|server: IpAddr| server.to_canonical());
      let Some(server) = server.filter(is_server) else {
        plan.left_out.push("a DNS server that is no address of one".to_owned());
        continue;
      };
      // Windows would ask it beside the tunnel, where it is not or is another one.
      let carried = plan.addresses.iter().any(|own| own.is_ipv4() == server.is_ipv4());
      if !carried || plan.pinned() == Some(server.into()) {
        plan
          .left_out
          .push("a DNS server that the tunnel does not carry".to_owned());
        continue;
      }
      plan.servers.push(server);
      // The resolver of Linux asks a server over the interface that it belongs to,
      // and Windows follows the routes. One like it outside the tunnel goes.
      plan.exclusions.retain(|net| *net != server.into());
      if !plan.inclusions.contains(&server.into()) {
        plan.inclusions.push(server.into());
      }
    }
    plan.search = plan.domains(get("CISCO_DEF_DOMAIN").unwrap_or_default());
    // A choice of which no domain is left never comes to mean every name.
    plan.scope = get("GP_DNS_DOMAINS").map(|text| plan.domains(text));
    if let Some(why) = without_v6 {
      plan.without_ipv6();
      plan.left_out.push(format!("IPv6: {why}"));
    }
    // No tunnel carries the connection that it runs on.
    if let Some(gateway) = plan.pinned()
      && plan.inclusions.contains(&gateway)
    {
      plan.inclusions.retain(|route| *route != gateway);
      plan.left_out.push("a route to the gateway itself".to_owned());
    }
    Ok(plan)
  }

  /// Leaves IPv6 beside the tunnel, as it is with a gateway that gives no
  /// address of it.
  pub fn without_ipv6(&mut self) {
    self.addresses.retain(IpAddr::is_ipv4);
    self.exclusions.retain(|network| network.addr().is_ipv4());
    self.inclusions.retain(|network| network.addr().is_ipv4());
    self.servers.retain(IpAddr::is_ipv4);
    self.default_v6 = false;
  }

  fn include(&mut self, network: Result<IpNet, String>) {
    match network {
      Ok(IpNet::V4(network)) if network.prefix_len() == 0 => self.default_v4 = true,
      Ok(IpNet::V6(network)) if network.prefix_len() == 0 => self.default_v6 = true,
      Ok(network) => self.inclusions.push(network),
      Err(refused) => self.left_out.push(refused),
    }
  }

  fn domains(&mut self, text: &str) -> Vec<String> {
    let texts = text.split(|next: char| next == ',' || next.is_whitespace());
    let mut domains = Vec::new();
    for text in texts.filter(|text| !text.is_empty()) {
      match domain(text) {
        Some(domain) => domains.push(domain),
        None => self.left_out.push("a domain that is not one".to_owned()),
      }
    }
    domains
  }

  /// The route to the gateway, which has to stay outside the tunnel. None for a
  /// proxy on a loopback address, which needs none.
  pub fn pinned(&self) -> Option<IpNet> {
    (!self.gateway.is_loopback()).then(|| self.gateway.into())
  }

  /// The routes into the tunnel, the default routes as the last.
  pub fn into_tunnel(&self) -> impl Iterator<Item = IpNet> {
    let v4 = self.default_v4.then(|| Ipv4Net::default().into());
    let v6 = self.default_v6.then(|| Ipv6Net::default().into());
    self.inclusions.iter().copied().chain(v4).chain(v6)
  }

  /// Whether the tunnel takes the connection to the gateway, unless a route of
  /// its own keeps that outside.
  pub fn takes_gateway(&self) -> bool {
    let gateway = self.pinned();
    gateway.is_some_and(|gateway| self.into_tunnel().any(|route| route.contains(&gateway)))
  }

  /// All that is not inside `range`, for a run that may touch nothing else. An
  /// exclusion and the route to the gateway can be inside it and still lie on an
  /// adapter that is not ours.
  pub fn outside(&self, range: IpNet) -> Vec<String> {
    let whole = [
      (self.default_v4, "the default route of IPv4"),
      (self.default_v6, "the default route of IPv6"),
      (!self.servers.is_empty(), "the DNS servers"),
    ];
    let whole = whole
      .into_iter()
      .filter(|(set, _)| *set)
      .map(|(_, what)| what.to_owned());
    let addresses = self.addresses.iter().map(|address| IpNet::from(*address));
    let parts = addresses
      .map(|address| ("the address", address))
      .chain(self.pinned().map(|route| ("the route to the gateway", route)))
      .chain(self.exclusions.iter().map(|route| ("the exclusion", *route)))
      .chain(self.inclusions.iter().map(|route| ("the route", *route)))
      .filter(|(_, network)| !range.contains(network))
      .map(|(what, network)| format!("{what} {network}"));
    whole.chain(parts).collect()
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
  use std::{collections::BTreeMap, path::Path};

  use gpst_core::{
    script_env::{self, Inputs},
    settings::Settings,
  };

  use super::*;

  type Env = Vec<(String, Option<String>)>;

  fn nets(text: &str) -> Vec<IpNet> {
    text.split_whitespace().map(|net| net.parse().unwrap()).collect()
  }

  fn ips(text: &str) -> Vec<IpAddr> {
    text.split_whitespace().map(|ip| ip.parse().unwrap()).collect()
  }

  fn texts(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
  }

  /// The settings of a gateway that names one address and no route.
  fn settings() -> Settings {
    Settings {
      addr: Some("10.0.0.2".into()),
      mtu: 1400,
      ..Settings::default()
    }
  }

  fn env(settings: &Settings, dns_domains: Option<&str>) -> Env {
    let inputs = Inputs {
      gateway_ip: Some("192.0.2.10"),
      pid: 4242,
      tundev: Some("test"),
      dns_domains,
    };
    script_env::build(settings, &inputs, &mut Vec::new()).vars().to_vec()
  }

  fn read(settings: &Settings) -> Plan {
    Plan::read(&env(settings, None)).unwrap()
  }

  fn including(routes: &str) -> Plan {
    read(&Settings {
      split_includes: texts(routes),
      ..settings()
    })
  }

  /// The plan of [`settings`] with `changes` to its environment.
  fn changed(changes: &[(&str, &str)]) -> Result<Plan, String> {
    let mut env = env(&settings(), None);
    for (name, value) in changes {
      env.retain(|(set, _)| set != name);
      env.push((name.to_string(), Some(value.to_string())));
    }
    Plan::read(&env)
  }

  #[test]
  fn the_golden_vectors_give_their_plans() {
    let split = || Plan {
      gateway: "127.0.0.1".parse().unwrap(),
      mtu: 1400,
      addresses: ips("10.0.0.2"),
      exclusions: Vec::new(),
      inclusions: Vec::new(),
      default_v4: false,
      default_v6: false,
      servers: Vec::new(),
      search: Vec::new(),
      scope: None,
      left_out: Vec::new(),
    };
    let full = || Plan {
      default_v4: true,
      ..split()
    };
    let mut expected = BTreeMap::from([
      ("01-minimal", full()),
      (
        "02-full-ipv4",
        Plan {
          exclusions: nets("10.20.5.0/24"),
          inclusions: nets("192.168.10.0/24 10.30.0.0/16 10.20.0.0/16 10.0.0.53/32 10.0.0.54/32"),
          servers: ips("10.0.0.53 10.0.0.54"),
          search: texts("corp.example.com example.com"),
          ..split()
        },
      ),
      (
        "03-dual-stack",
        Plan {
          mtu: 1300,
          addresses: ips("10.0.0.2 fd00::2"),
          exclusions: nets("fd00:20:5::/64"),
          inclusions: nets("10.20.0.0/16 fd00:30::/64 fd00:20::/48 10.0.0.53/32 fd00::53/128"),
          servers: ips("10.0.0.53 fd00::53"),
          search: texts("corp.example.com"),
          ..split()
        },
      ),
      (
        "04-route-order",
        Plan {
          exclusions: nets("192.168.1.0/24 172.16.0.0/16"),
          inclusions: nets(
            "10.0.0.0/16 10.50.0.0/16 10.40.0.0/32 192.168.2.0/24 192.168.1.77/32 172.16.0.0/12 10.0.0.0/8",
          ),
          ..full()
        },
      ),
      (
        "05-dns-limits",
        Plan {
          inclusions: nets("10.0.0.53/32 10.0.0.54/32"),
          servers: ips("10.0.0.53 10.0.0.54"),
          search: texts("a.example.com b.example.com c.example.com"),
          left_out: vec!["a DNS server that the tunnel does not carry".into()],
          ..full()
        },
      ),
      (
        "06-mtu-zero",
        Plan {
          mtu: 1295,
          inclusions: nets("10.20.0.0/16"),
          ..split()
        },
      ),
      (
        "07-later-overrides",
        Plan {
          search: texts("second.example.com"),
          ..full()
        },
      ),
      ("08-non-standard-tunnel-path", full()),
      ("09-unknown-and-odd-elements", full()),
      (
        "10-no-netmask",
        Plan {
          inclusions: nets("10.20.0.0/16 10.0.0.53/32"),
          servers: ips("10.0.0.53"),
          ..split()
        },
      ),
    ]);
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../gpst-core/tests/vectors/env");
    for file in std::fs::read_dir(vectors).unwrap() {
      let file = file.unwrap().path();
      let text = std::fs::read_to_string(&file).unwrap();
      // The one value that is escaped is not in the plan.
      let env: Env = text
        .lines()
        .filter_map(|line| line.strip_prefix("env ")?.split_once('='))
        .map(|(name, value)| (name.to_owned(), Some(value.to_owned())))
        .collect();
      let name = file.file_stem().unwrap().to_str().unwrap();
      let expected = expected.remove(name).unwrap_or_else(|| panic!("{name} is new"));
      assert_eq!(Plan::read(&env), Ok(expected), "{name}");
    }
    assert_eq!(expected, BTreeMap::new(), "vectors that there are not");
  }

  #[test]
  fn a_prefix_length_that_is_none_refuses_the_route() {
    let plan = including("10.0.0.0/-1 fd00:60::/-5 10.20.0.0/16 fd00:20::/48");
    assert_eq!(plan.inclusions, nets("10.20.0.0/16 fd00:20::/48"));
    assert_eq!(
      plan.left_out,
      ["a route that is no network", "a route that is no network",]
    );
    for (family, address, lengths) in [
      ("", "10.0.0.0", ["33", "256", "x"]),
      ("IPV6_", "fd00::", ["129", "256", "x"]),
    ] {
      for length in lengths {
        let [count, addr, masklen] = ["", "_0_ADDR", "_0_MASKLEN"].map(|name| format!("CISCO_{family}SPLIT_EXC{name}"));
        let plan = changed(&[(&count, "1"), (&addr, address), (&masklen, length)]).unwrap();
        assert_eq!(
          (plan.exclusions.len(), plan.left_out.len()),
          (0, 1),
          "{address}/{length}"
        );
      }
    }
  }

  #[test]
  fn an_ipv6_route_can_have_its_length_behind_the_address() {
    // The core leaves it there after a route with a mask that it refused.
    let plan = including("fd00:50::/ffff:fe00:: fd00:60::/48");
    assert_eq!(plan.inclusions, nets("fd00:60::/48"));
    let environment = env(
      &Settings {
        split_includes: texts("fd00:50::/ffff:fe00:: fd00:60::/48"),
        ..settings()
      },
      None,
    );
    let address = (
      "CISCO_IPV6_SPLIT_INC_0_ADDR".to_owned(),
      Some("fd00:60::/48".to_owned()),
    );
    assert!(environment.contains(&address), "the case is there");
  }

  #[test]
  fn the_bits_behind_a_prefix_are_cleared() {
    let plan = read(&Settings {
      split_includes: texts("10.1.2.3/8 fd00:30::1/64"),
      split_excludes: texts("172.16.9.9/16 fd00:20:5::1/64"),
      ..settings()
    });
    assert_eq!(plan.inclusions, nets("10.0.0.0/8 fd00:30::/64"));
    assert_eq!(plan.exclusions, nets("172.16.0.0/16 fd00:20:5::/64"));
  }

  #[test]
  fn the_network_of_the_address_goes_into_the_tunnel() {
    let netmask = |netmask: &str| {
      let plan = read(&Settings {
        netmask: Some(netmask.into()),
        split_includes: texts("192.168.10.0/24"),
        ..settings()
      });
      (plan.inclusions, plan.default_v4)
    };
    assert_eq!(netmask("255.255.0.0"), (nets("10.0.0.0/16 192.168.10.0/24"), false));
    assert_eq!(netmask("255.255.255.255"), (nets("192.168.10.0/24"), false));
    assert_eq!(netmask("0.0.0.0"), (nets("192.168.10.0/24"), true));
  }

  #[test]
  fn the_default_route_goes_into_the_tunnel_unless_routes_are_named() {
    let dual = |routes: &str| {
      let plan = read(&Settings {
        addr6: Some("fd00::2".into()),
        split_includes: texts(routes),
        ..settings()
      });
      (plan.default_v4, plan.default_v6)
    };
    assert_eq!(dual(""), (true, true));
    assert_eq!(dual("10.20.0.0/16 fd00:20::/48"), (false, false));
    assert_eq!(dual("fd00:20::/48"), (true, false), "only IPv6 has routes");
    assert_eq!(dual("10.20.0.0/16"), (false, true), "only IPv4 has routes");
    assert_eq!(dual("nonsense 10.0.0.0/33"), (true, true), "the core discards them all");
    assert_eq!(dual("10.20.0.0/16 0.0.0.0/0 fd00:20::/48 ::/0"), (true, true));
    assert_eq!(
      dual("0.0.0.0/8 fd00:20::/48"),
      (true, false),
      "any length is the default"
    );
    assert_eq!(dual("0.0.0.0/-1 fd00:20::/48"), (true, false));
    assert_eq!(
      dual("10.0.0.0/-1 fd00:60::/-5"),
      (false, false),
      "the script fails to set them"
    );
    assert!(!including("").default_v6, "there is no IPv6 address");
  }

  #[test]
  fn an_ipv4_exclusion_that_no_router_forwards_is_left_out() {
    let plan = read(&Settings {
      split_excludes: texts("0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 169.253.0.0/16 fe80::/10 ::1/128"),
      ..settings()
    });
    assert_eq!(plan.exclusions, nets("169.253.0.0/16 fe80::/10 ::1/128"));
    assert_eq!(plan.left_out.len(), 3);
    assert_eq!(
      including("169.254.0.0/16").inclusions,
      nets("169.254.0.0/16"),
      "an inclusion stays"
    );
  }

  #[test]
  fn the_ipv6_address_can_come_with_its_network() {
    let netmask6 = |text: &str| {
      changed(&[
        ("INTERNAL_IP6_NETMASK", text),
        ("INTERNAL_IP6_ADDRESS", "fd00::9"),
        ("CISCO_IPV6_SPLIT_INC", "1"),
        ("CISCO_IPV6_SPLIT_INC_0_ADDR", "fd00:20::"),
        ("CISCO_IPV6_SPLIT_INC_0_MASKLEN", "48"),
      ])
      .map(|plan| (plan.addresses, plan.inclusions))
    };
    let (v4_and_2, list) = (ips("10.0.0.2 fd00::2"), "fd00:20::/48");
    assert_eq!(
      netmask6("fd00::2/64"),
      Ok((v4_and_2.clone(), nets(&format!("fd00::/64 {list}"))))
    );
    assert_eq!(netmask6("fd00::2/128"), Ok((v4_and_2.clone(), nets(list))));
    assert_eq!(netmask6("fd00::2"), Ok((v4_and_2, nets(list))));
    assert_eq!(netmask6(""), Ok((ips("10.0.0.2 fd00::9"), nets(list))));
    assert_eq!(netmask6("fd00::2/129"), Ok((ips("10.0.0.2"), Vec::new())));
  }

  #[test]
  fn an_ipv6_that_does_not_work_is_left_out_beside_ipv4() {
    let dual = [
      ("INTERNAL_IP6_ADDRESS", "fd00::2"),
      ("INTERNAL_IP4_DNS", "10.0.0.53 fd00::53"),
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
      ("CISCO_IPV6_SPLIT_INC", "2"),
      ("CISCO_IPV6_SPLIT_INC_0_ADDR", "fd00:20::"),
      ("CISCO_IPV6_SPLIT_INC_0_MASKLEN", "48"),
      ("CISCO_IPV6_SPLIT_INC_1_ADDR", "::"),
      ("CISCO_IPV6_SPLIT_INC_1_MASKLEN", "0"),
      ("CISCO_IPV6_SPLIT_EXC", "1"),
      ("CISCO_IPV6_SPLIT_EXC_0_ADDR", "fd00:20:5::"),
      ("CISCO_IPV6_SPLIT_EXC_0_MASKLEN", "64"),
    ];
    let with = |change: (&str, &str)| changed(&[&dual[..], &[change]].concat());
    let both = changed(&dual).unwrap();
    assert_eq!((both.addresses.len(), both.default_v6), (2, true));
    assert_eq!(with(("INTERNAL_IP4_MTU", "1280")).unwrap().addresses.len(), 2);
    for (name, value, why) in [
      (
        "INTERNAL_IP6_ADDRESS",
        "fd00::x",
        "IPv6: the address for the tunnel cannot be read",
      ),
      ("INTERNAL_IP4_MTU", "1279", "IPv6: an MTU of 1279 is too small for it"),
    ] {
      let plan = with((name, value)).unwrap();
      let expected = Plan {
        mtu: plan.mtu,
        addresses: ips("10.0.0.2"),
        exclusions: Vec::new(),
        inclusions: nets("10.20.0.0/16 10.0.0.53/32"),
        default_v6: false,
        servers: ips("10.0.0.53"),
        left_out: vec!["a DNS server that the tunnel does not carry".to_owned(), why.to_owned()],
        ..both.clone()
      };
      assert_eq!(plan, expected);
      let alone = [&dual[..], &[(name, value), ("INTERNAL_IP4_ADDRESS", "")]].concat();
      assert!(changed(&alone).is_err(), "{name}={value}");
    }
  }

  #[test]
  fn an_incomplete_route_hides_none_behind_it() {
    let plan = changed(&[
      ("CISCO_SPLIT_INC", "4000000000"),
      ("CISCO_SPLIT_INC_0_ADDR", "10.1.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
      ("CISCO_SPLIT_INC_1_ADDR", "10.2.0.0"),
      ("CISCO_SPLIT_INC_2_ADDR", "10.3.0.0"),
      ("CISCO_SPLIT_INC_2_MASKLEN", "16"),
      ("CISCO_SPLIT_EXC", "x"),
    ])
    .unwrap();
    assert_eq!(plan.inclusions, nets("10.1.0.0/16 10.3.0.0/16"));
    assert!(!plan.default_v4);
    assert_eq!(
      plan.left_out[..3],
      [
        "the list CISCO_SPLIT_EXC, which does not say how long it is",
        "a route that is no network",
        "a route that is no network",
      ]
    );
  }

  #[test]
  fn the_dns_servers_of_both_families_keep_their_order() {
    let servers = |text: &str| {
      let plan = changed(&[("INTERNAL_IP6_ADDRESS", "fd00::2"), ("INTERNAL_IP4_DNS", text)]).unwrap();
      (plan.servers, plan.left_out)
    };
    let four = "10.0.0.53 fd00::53 10.0.0.54 fd00::54";
    assert_eq!(servers(four), (ips(four), Vec::new()));
    assert_eq!(servers(""), (Vec::new(), Vec::new()));
    assert_eq!(servers("::ffff:10.0.0.53").0, ips("10.0.0.53"));
    let refused = "0.0.0.0 :: dns.example.com 10.0.0.53, 127.0.0.1 ::1 224.0.0.251 ff02::fb 255.255.255.255";
    let (good, left_out) = servers(&format!("{refused} 10.0.0.53"));
    assert_eq!((good, left_out.len()), (ips("10.0.0.53"), 9));
  }

  #[test]
  fn a_dns_server_gets_a_route_into_the_tunnel_or_is_left_out() {
    let with = |more: &[(&str, &str)]| {
      let split = [
        ("CISCO_SPLIT_INC", "1"),
        ("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0"),
        ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
      ];
      let plan = changed(&[&split, more].concat()).unwrap();
      (plan.servers, plan.inclusions, plan.left_out.len())
    };
    let v6 = ("INTERNAL_IP6_ADDRESS", "fd00::2");
    for (more, servers, routes, left_out) in [
      // Outside the routes, inside one, and named as a route already.
      (
        &[("INTERNAL_IP4_DNS", "10.0.0.53")][..],
        "10.0.0.53",
        "10.20.0.0/16 10.0.0.53/32",
        0,
      ),
      (
        &[("INTERNAL_IP4_DNS", "10.20.0.53")],
        "10.20.0.53",
        "10.20.0.0/16 10.20.0.53/32",
        0,
      ),
      (
        &[
          ("INTERNAL_IP4_DNS", "10.20.0.53 10.20.0.53"),
          ("CISCO_SPLIT_INC_0_ADDR", "10.20.0.53"),
          ("CISCO_SPLIT_INC_0_MASKLEN", "32"),
        ],
        "10.20.0.53 10.20.0.53",
        "10.20.0.53/32",
        0,
      ),
      // Of a family that is not in the tunnel, and that is.
      (&[("INTERNAL_IP4_DNS", "fd00::53")], "", "10.20.0.0/16", 1),
      (
        &[("INTERNAL_IP4_DNS", "fd00::53"), v6],
        "fd00::53",
        "10.20.0.0/16 fd00::53/128",
        0,
      ),
      (
        &[
          ("INTERNAL_IP4_DNS", "10.0.0.53 fd00::53"),
          v6,
          ("INTERNAL_IP4_ADDRESS", ""),
        ],
        "fd00::53",
        "10.20.0.0/16 fd00::53/128",
        1,
      ),
      // The gateway itself.
      (
        &[("INTERNAL_IP4_DNS", "192.0.2.10 10.0.0.53")],
        "10.0.0.53",
        "10.20.0.0/16 10.0.0.53/32",
        1,
      ),
    ] {
      assert_eq!(with(more), (ips(servers), nets(routes), left_out), "{more:?}");
    }

    let plan = changed(&[
      ("INTERNAL_IP4_DNS", "10.0.0.53"),
      ("CISCO_SPLIT_EXC", "2"),
      ("CISCO_SPLIT_EXC_0_ADDR", "10.0.0.53"),
      ("CISCO_SPLIT_EXC_0_MASKLEN", "32"),
      ("CISCO_SPLIT_EXC_1_ADDR", "10.0.0.0"),
      ("CISCO_SPLIT_EXC_1_MASKLEN", "24"),
    ]);
    let plan = plan.unwrap();
    assert_eq!(
      (plan.exclusions, plan.inclusions),
      (nets("10.0.0.0/24"), nets("10.0.0.53/32"))
    );
  }

  #[test]
  fn the_domains_of_the_user_stand_beside_those_of_the_gateway() {
    let domains = |gateway: &str, user: Option<&str>| {
      let settings = Settings {
        domain: Some(gateway.into()),
        ..settings()
      };
      let plan = Plan::read(&env(&settings, user)).unwrap();
      (plan.search, plan.scope, plan.left_out.len())
    };
    let user = Some("a.example,B.Example.");
    assert_eq!(
      domains("corp.example.com example.com", user),
      (
        texts("corp.example.com example.com"),
        Some(texts("a.example b.example")),
        0
      )
    );
    assert_eq!(domains("example.com", None), (texts("example.com"), None, 0));
    assert_eq!(domains("", Some("")), (Vec::new(), None, 0));
    assert_eq!(
      domains("example.com", Some("~.")),
      (texts("example.com"), Some(Vec::new()), 1),
      "never every name"
    );
  }

  #[test]
  fn a_text_that_is_no_domain_is_refused() {
    let long = "a".repeat(64);
    let longer = vec!["abcdefg"; 32].join(".");
    for text in [
      "",
      ".",
      "~.",
      "a..b",
      "*.example.com",
      "10.0.0.1",
      "7",
      "-a.example",
      "a-.example",
      "a;b",
      "\u{e9}.example",
      &long,
      &longer,
    ] {
      assert_eq!(domain(text), None, "{text:?}");
    }
    for text in ["example", "_a-b.example.com", "1.example", ".example.com."] {
      assert_eq!(domain(text).as_deref(), Some(text.trim_matches('.')), "{text}");
    }
    assert_eq!(domain(&longer[2..]).map(|name| name.len()), Some(253));
  }

  #[test]
  fn there_is_no_plan_without_address_mtu_or_gateway() {
    for (name, value) in [
      ("INTERNAL_IP4_ADDRESS", ""),
      ("INTERNAL_IP4_ADDRESS", "10.0.0.x"),
      ("INTERNAL_IP4_MTU", ""),
      ("INTERNAL_IP4_MTU", "0"),
      ("INTERNAL_IP4_MTU", "-1"),
      ("VPNGATEWAY", ""),
      ("VPNGATEWAY", "gateway"),
    ] {
      assert!(changed(&[(name, value)]).is_err(), "{name}={value}");
    }
    assert!(changed(&[]).is_ok());
    assert!(Plan::read(&[]).is_err());
  }

  #[test]
  fn a_run_inside_a_range_names_what_is_outside() {
    let range = "198.18.0.0/15".parse().unwrap();
    let inside = [
      ("VPNGATEWAY", "127.0.0.1"),
      ("INTERNAL_IP4_ADDRESS", "198.18.0.2"),
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "198.18.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "15"),
      ("CISCO_SPLIT_EXC", "1"),
      ("CISCO_SPLIT_EXC_0_ADDR", "198.19.5.0"),
      ("CISCO_SPLIT_EXC_0_MASKLEN", "24"),
    ];
    let outside = |changes: &[(&str, &str)]| changed(&[&inside, changes].concat()).unwrap().outside(range);
    assert_eq!(outside(&[]), [""; 0]);
    assert_eq!(outside(&[("VPNGATEWAY", "198.18.255.1")]), [""; 0]);
    for (changes, named) in [
      (&[("CISCO_SPLIT_INC", "")][..], "the default route of IPv4"),
      (
        &[
          ("CISCO_IPV6_SPLIT_INC", "1"),
          ("CISCO_IPV6_SPLIT_INC_0_ADDR", "::"),
          ("CISCO_IPV6_SPLIT_INC_0_MASKLEN", "0"),
        ],
        "the default route of IPv6",
      ),
      (&[("INTERNAL_IP4_DNS", "198.18.0.53")], "the DNS servers"),
      (&[("INTERNAL_IP4_ADDRESS", "10.0.0.2")], "the address 10.0.0.2/32"),
      (
        &[("VPNGATEWAY", "192.0.2.10")],
        "the route to the gateway 192.0.2.10/32",
      ),
      (
        &[("VPNGATEWAY", "2001:db8::10")],
        "the route to the gateway 2001:db8::10/128",
      ),
      (
        &[("CISCO_SPLIT_EXC_0_ADDR", "192.168.1.0")],
        "the exclusion 192.168.1.0/24",
      ),
      (&[("CISCO_SPLIT_INC_0_MASKLEN", "14")], "the route 198.16.0.0/14"),
    ] {
      assert_eq!(outside(changes), [named]);
    }
  }

  #[test]
  fn a_gateway_inside_a_route_of_the_tunnel_is_seen() {
    let with = |gateway: &str, routes: &str| {
      let settings = Settings {
        addr6: Some("fd00::2".into()),
        split_includes: texts(routes),
        ..settings()
      };
      let mut env = env(&settings, None);
      env.retain(|(name, _)| name != "VPNGATEWAY");
      env.push(("VPNGATEWAY".into(), Some(gateway.into())));
      Plan::read(&env).unwrap()
    };
    for (gateway, routes, taken) in [
      ("192.0.2.10", "", true),
      ("2001:db8::10", "", true),
      ("127.0.0.1", "", false),
      ("192.0.2.10", "192.0.0.0/16 fd00:20::/48", true),
      ("192.0.2.10", "10.20.0.0/16 fd00:20::/48", false),
      ("192.0.2.10", "10.20.0.0/16", false),
      ("2001:db8::10", "10.20.0.0/16", true),
    ] {
      assert_eq!(with(gateway, routes).takes_gateway(), taken, "{gateway} in {routes}");
    }
    let itself = with("192.0.2.10", "192.0.2.10/32 10.20.0.0/16 fd00:20::/48");
    assert_eq!(itself.inclusions, nets("10.20.0.0/16 fd00:20::/48"));
    assert_eq!(itself.left_out, ["a route to the gateway itself"]);
    assert!(!itself.takes_gateway());
    let all = with("192.0.2.10", "");
    assert_eq!(all.into_tunnel().collect::<Vec<_>>(), nets("0.0.0.0/0 ::/0"));
  }

  #[test]
  fn a_gateway_on_loopback_gets_no_route() {
    for (gateway, route) in [
      ("192.0.2.10", Some("192.0.2.10/32")),
      ("2001:db8::10", Some("2001:db8::10/128")),
      ("::ffff:192.0.2.10", Some("192.0.2.10/32")),
      ("127.8.0.1", None),
      ("::1", None),
      ("::ffff:127.0.0.1", None),
    ] {
      let plan = changed(&[("VPNGATEWAY", gateway)]).unwrap();
      assert_eq!(plan.pinned(), route.map(|route| route.parse().unwrap()), "{gateway}");
    }
  }
}
