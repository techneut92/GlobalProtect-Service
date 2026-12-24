//! The settings and the script environment of each getconfig document against
//! the golden vectors (design §8.7).

mod common;

use std::collections::BTreeMap;

use gpst_core::{
  Limits,
  codec::xml::{Context, getconfig_answer},
  esp::PathInfo,
  script_env,
  settings::{self, Attempt, Inputs},
};
use tunnel_types::{Configuration, InterfaceAddress};

const PEER: &str = "127.0.0.1";
const PID: u32 = 4242;

fn address(value: &str) -> Option<InterfaceAddress> {
  if value == "none" {
    return None;
  }
  let (address, length) = value.split_once('/').unwrap();
  Some(InterfaceAddress {
    address: address.to_owned(),
    prefix_length: length.parse().unwrap(),
  })
}

struct Capture {
  user_mtu: Option<u32>,
  configuration: Configuration,
  env: BTreeMap<String, String>,
}

fn capture(text: &str) -> Capture {
  let mut user_mtu = None;
  let mut configuration = Configuration::default();
  let mut env = BTreeMap::new();
  for line in common::blocks(text).concat() {
    let (name, value) = line.split_once(' ').unwrap_or((line, ""));
    match name {
      "user-mtu" => user_mtu = value.parse().ok(),
      "interface" => configuration.interface = value.to_owned(),
      "ipv4" => configuration.ipv4 = address(value),
      "ipv6" => configuration.ipv6 = address(value),
      "gateway-ip" => configuration.gateway_ip = Some(value.to_owned()),
      "mtu" => configuration.mtu = value.parse().ok(),
      "dns" => configuration.dns.push(value.to_owned()),
      "search-domain" => configuration.search_domains.push(value.to_owned()),
      "split-dns" => configuration.split_dns.push(value.to_owned()),
      "included-route" => configuration.included_routes.push(value.to_owned()),
      "excluded-route" => configuration.excluded_routes.push(value.to_owned()),
      "truncated" => configuration.truncated = value == "true",
      "env" => {
        let (name, value) = value.split_once('=').unwrap();
        let value = String::from_utf8(common::unescape(value)).unwrap();
        if name != "VPNFD" {
          env.insert(name.to_owned(), value.replace("{pid}", &PID.to_string()));
        }
      }
      other => panic!("unknown capture line {other}"),
    }
  }
  Capture {
    user_mtu,
    configuration,
    env,
  }
}

/// The variables of `env-differences.txt`, by document.
fn differences() -> BTreeMap<String, BTreeMap<String, String>> {
  let text = include_str!("vectors/env-differences.txt");
  let blocks = common::blocks(text).into_iter();
  blocks
    .map(|block| {
      let (document, variables) = block.split_first().unwrap();
      let variables = variables.iter().map(|line| {
        let (name, value) = line.strip_prefix("env ").unwrap().split_once('=').unwrap();
        (name.to_owned(), value.to_owned())
      });
      let document = document.strip_prefix("document ").unwrap();
      (document.to_owned(), variables.collect())
    })
    .collect()
}

#[test]
fn settings_and_environments_equal_the_golden_vectors() {
  let mut differences = differences();
  for file in common::files("env", "txt") {
    let stem = file.file_stem().unwrap().to_str().unwrap();
    let document = file
      .parent()
      .unwrap()
      .parent()
      .unwrap()
      .join("getconfig")
      .join(format!("{stem}.xml"));
    let body = std::fs::read(&document).unwrap();
    let mut expected = capture(&common::read(&file));
    for (name, value) in differences.remove(stem).unwrap_or_default() {
      let captured = expected.env.insert(name.clone(), value.clone());
      assert_ne!(captured, Some(value), "{stem}: {name} is no difference");
    }

    let mut lines = Vec::new();
    let context = Context {
      ipv6: true,
      esp: true,
      peer: Some(PEER),
    };
    let config =
      getconfig_answer(Some(&body), context, &mut lines).unwrap_or_else(|failure| panic!("{stem}: {failure:?}"));
    let inputs = Inputs {
      peer: PEER.parse().unwrap(),
      esp: true,
      user_mtu: expected.user_mtu,
      path: PathInfo::default(),
      dpd: None,
      default_dpd: Limits::DEFAULT.dpd,
    };
    let applied = settings::apply(&mut Attempt::default(), config, &inputs, &mut lines).unwrap();
    let configuration = applied.settings.configuration("(script)", Some(PEER));
    assert_eq!(configuration, expected.configuration, "{stem}: the configuration");

    let script_inputs = script_env::Inputs {
      gateway_ip: Some(PEER),
      pid: PID,
      tundev: None,
      dns_domains: None,
    };
    let env = script_env::build(&applied.settings, &script_inputs, &mut lines);
    let env: BTreeMap<String, String> = env
      .vars()
      .iter()
      .filter_map(|(name, value)| Some((name.clone(), value.clone()?)))
      .collect();
    assert_eq!(env, expected.env, "{stem}: the environment");
  }
  assert_eq!(differences, BTreeMap::new(), "documents that there are not");
}
