//! The DNS settings of a tunnel: the values for the adapter, and those of the
//! rules in the Name Resolution Policy Table.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{collections::BTreeSet, net::IpAddr};

use crate::plan::Plan;

/// `Version` of a rule, as [MS-GPNRPT] has it.
pub const RULE_VERSION: u32 = 1;
/// `ConfigOptions` of a rule: only `GenericDNSServers` counts.
pub const RULE_OPTIONS: u32 = 8;

/// More names do not work in one rule. Windows does not document it; Tailscale
/// found it.
const NAMES_IN_A_RULE: usize = 50;
/// A bound on what a gateway can have us write. Never less than in an earlier
/// version, or the rules of that one stay behind.
const RULES: usize = 16;

/// A rule: a key of the registry with these values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
  pub key: String,
  /// `Name`: a domain with a dot in front for all names that end in it, one
  /// without for that name alone, or a dot alone for every name.
  pub names: Vec<String>,
  /// `GenericDNSServers`, separated by semicolons.
  pub servers: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dns {
  /// The servers of the adapter for each family, separated by commas. Empty
  /// where only some names go into the tunnel: Windows could ask them any name.
  /// Without one of IPv6 Windows gives an adapter fec0:0:0:ffff::1, ::2 and ::3 by
  /// itself. A test for the owner of a machine shows whether it asks those.
  pub servers_v4: String,
  pub servers_v6: String,
  /// The search list of the adapter, separated by commas. OpenVPN gives an adapter
  /// servers so that Windows takes its list, so without them it may not (not
  /// tested).
  pub search: String,
  pub rules: Vec<Rule>,
  /// How many names no rule had room for, for the log.
  pub left_out: usize,
}

/// The keys of all rules that we can have made. A rule outlives the process, so
/// these are fixed, and what is under them is ours to delete.
pub fn rule_keys() -> impl Iterator<Item = String> {
  (0..RULES).map(|index| format!("{{F2F10E2E-10AE-499C-B76C-5E4D585DDD8{index:X}}}"))
}

/// What a rule has for `domain`. Microsoft says of the one with a dot in front
/// that it holds for each name that ends in it, and not whether the domain itself
/// is one. Without any dot a name stands for a host in every domain.
fn names(domain: &str) -> impl Iterator<Item = String> {
  let itself = domain.contains('.').then(|| domain.to_owned());
  [format!(".{domain}")].into_iter().chain(itself)
}

fn joined<'a>(servers: impl Iterator<Item = &'a IpAddr>, separator: &str) -> String {
  servers.map(IpAddr::to_string).collect::<Vec<_>>().join(separator)
}

impl Dns {
  /// None when the DNS of the machine stays as it is.
  pub fn of(plan: &Plan) -> Option<Dns> {
    if plan.servers.is_empty() {
      return None;
    }
    // Each name once, as two rules for the same one can cancel each other.
    let names: BTreeSet<String> = match &plan.scope {
      None => BTreeSet::from([".".to_owned()]),
      Some(scope) => scope
        .iter()
        .chain(&plan.search)
        .flat_map(|domain| names(domain))
        .collect(),
    };
    let names: Vec<String> = names.into_iter().collect();
    let servers = joined(plan.servers.iter(), ";");
    let rules: Vec<Rule> = names
      .chunks(NAMES_IN_A_RULE)
      .zip(rule_keys())
      .map(|(names, key)| Rule {
        key,
        names: names.to_vec(),
        servers: servers.clone(),
      })
      .collect();
    let of_the_adapter = |v6: bool| {
      let servers = plan.servers.iter().filter(|server| server.is_ipv6() == v6);
      joined(servers.filter(|_| plan.scope.is_none()), ",")
    };
    Some(Dns {
      servers_v4: of_the_adapter(false),
      servers_v6: of_the_adapter(true),
      search: plan.search.join(","),
      rules,
      left_out: names.len().saturating_sub(NAMES_IN_A_RULE * RULES),
    })
  }

  /// What is left where Windows ignores our rules. Of a choice of domains that is
  /// nothing: the search list would only make names that no server outside the
  /// tunnel knows.
  pub fn without_rules(self) -> Dns {
    if self.servers_v4.is_empty() && self.servers_v6.is_empty() {
      return Dns::default();
    }
    Dns {
      rules: Vec::new(),
      left_out: 0,
      ..self
    }
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
  use super::*;

  /// The DNS settings with `servers` and the domains of the gateway and the user.
  fn dns(servers: &str, search: &str, scope: Option<&str>) -> Option<Dns> {
    let env = [
      ("VPNGATEWAY", "192.0.2.10"),
      ("INTERNAL_IP4_MTU", "1400"),
      ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
      ("INTERNAL_IP6_ADDRESS", "fd00::2"),
      ("INTERNAL_IP4_DNS", servers),
      ("CISCO_DEF_DOMAIN", search),
      ("GP_DNS_DOMAINS", scope.unwrap_or_default()),
    ];
    let env = env.map(|(name, value)| (name.to_owned(), Some(value.to_owned())));
    Dns::of(&Plan::read(&env).unwrap())
  }

  #[test]
  fn without_servers_the_dns_of_the_machine_stays() {
    assert_eq!(dns("", "example.com", None), None);
    assert_eq!(dns("", "example.com", Some("corp.example.com")), None);
    assert_eq!(dns("0.0.0.0", "", None), None);
  }

  #[test]
  fn every_name_goes_to_the_servers_when_the_user_chose_none() {
    let four = "10.0.0.53 fd00::53 10.0.0.54 fd00::54";
    assert_eq!(
      dns(four, "corp.example.com example.com", None),
      Some(Dns {
        servers_v4: "10.0.0.53,10.0.0.54".into(),
        servers_v6: "fd00::53,fd00::54".into(),
        search: "corp.example.com,example.com".into(),
        rules: vec![Rule {
          key: "{F2F10E2E-10AE-499C-B76C-5E4D585DDD80}".into(),
          names: vec![".".into()],
          servers: "10.0.0.53;fd00::53;10.0.0.54;fd00::54".into(),
        }],
        left_out: 0,
      })
    );
    let one = dns("fd00::53", "", None).unwrap();
    assert_eq!((one.servers_v4.as_str(), one.servers_v6.as_str()), ("", "fd00::53"));
    assert_eq!(one.rules[0].servers, "fd00::53");
  }

  #[test]
  fn chosen_domains_and_those_of_the_gateway_get_a_rule_and_the_adapter_no_servers() {
    assert_eq!(
      dns("10.0.0.53 fd00::53", "example.com", Some("a.example,Example.com")),
      Some(Dns {
        servers_v4: String::new(),
        servers_v6: String::new(),
        search: "example.com".into(),
        rules: vec![Rule {
          key: "{F2F10E2E-10AE-499C-B76C-5E4D585DDD80}".into(),
          names: [".a.example", ".example.com", "a.example", "example.com"]
            .map(String::from)
            .into(),
          servers: "10.0.0.53;fd00::53".into(),
        }],
        left_out: 0,
      })
    );
  }

  #[test]
  fn a_choice_without_a_usable_domain_does_not_come_to_mean_every_name() {
    let none = dns("10.0.0.53", "", Some("~.")).unwrap();
    assert_eq!((none.servers_v4.as_str(), none.rules.len()), ("", 0));
    let gateway = dns("10.0.0.53", "example.com .", Some("~.")).unwrap();
    assert_eq!(gateway.rules.len(), 1);
    assert_eq!(gateway.rules[0].names, [".example.com", "example.com"]);
  }

  #[test]
  fn a_domain_without_a_dot_never_stands_for_a_host() {
    let one = dns("10.0.0.53", "", Some("corp")).unwrap();
    assert_eq!(one.rules[0].names, [".corp"]);
  }

  #[test]
  fn without_rules_only_a_tunnel_for_every_name_keeps_its_servers() {
    let all = dns("10.0.0.53 fd00::53", "example.com", None).unwrap();
    let expected = Dns {
      rules: Vec::new(),
      ..all.clone()
    };
    assert_eq!(all.without_rules(), expected);
    let some = dns("10.0.0.53 fd00::53", "example.com", Some("a.example")).unwrap();
    assert_eq!(some.without_rules(), Dns::default());
  }

  #[test]
  fn many_domains_are_spread_over_a_fixed_set_of_rules() {
    let many = |number: usize| {
      let domains: Vec<String> = (0..number).map(|index| format!("d{index}.example")).collect();
      let dns = dns("10.0.0.53", "", Some(&domains.join(","))).unwrap();
      let sizes: Vec<usize> = dns.rules.iter().map(|rule| rule.names.len()).collect();
      (sizes, dns.left_out, dns.rules)
    };
    // Two names for each.
    assert_eq!(many(25).0, [50]);
    let (sizes, left_out, rules) = many(26);
    assert_eq!((sizes, left_out), (vec![50, 2], 0));
    assert_ne!(rules[0].key, rules[1].key);
    let (sizes, left_out, rules) = many(403);
    assert_eq!((sizes, left_out), (vec![50; 16], 6));
    let keys: Vec<String> = rules.into_iter().map(|rule| rule.key).collect();
    assert_eq!(keys, rule_keys().collect::<Vec<_>>(), "all are found again");
  }
}
