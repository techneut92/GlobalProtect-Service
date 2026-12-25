//! What the runs through a proxy rest on: the proxy of this machine has no
//! part in any test, and a password is found wherever a run could leave it.

use std::{env, fs, path::Path, process::Command, time::Duration};

use gp_testgw::{
  Fault, Gateway, Scenario, Setup,
  proxy::{
    Credentials, PROXY_VARIABLES, ProxyKind, ProxySetup, connections_to_a_proxy_of_the_machine, is_proxy_variable,
  },
};
use gpst::{Spec, TestHooks};
use tunnel_compare::run::{self, Run, Tools};

fn tools() -> Tools {
  Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare"),
  )
}

/// A tunnel through a proxy up to its first answer, with a HIP report. A slow
/// machine takes longer and fails nothing.
fn short_run(tools: &Tools, prepare: impl FnOnce(&mut Spec, &mut TestHooks)) -> Run {
  let setup = Setup::tls_only().fault(Fault::HipReportNeeded);
  let mut scenario = Scenario::new("short", Duration::from_secs(60), setup);
  scenario.client.no_esp = true;
  scenario.proxy = Some(ProxySetup::new(ProxyKind::Http));
  let gateway = Gateway::start(scenario.gateway_for(7).strict());
  let run = run::run_until_answered(gateway, &scenario, tools, prepare);
  assert!(run.measures.answers > 0, "{}", run.summary());
  run
}

/// Runs in a process of its own, which was started with every one of
/// [`PROXY_VARIABLES`]: neither it nor the programs it starts have one, and
/// its tunnel comes up.
#[test]
#[ignore = "started by no_test_uses_the_proxy_of_this_machine"]
fn in_a_process_with_proxy_variables() {
  let given = fs::read("/proc/self/environ").unwrap();
  let given = String::from_utf8_lossy(&given);
  for name in PROXY_VARIABLES {
    assert!(
      given
        .split('\0')
        .any(|variable| variable.starts_with(&format!("{name}="))),
      "started without {name}"
    );
  }
  let left: Vec<_> = env::vars_os().filter(|(name, _)| is_proxy_variable(name)).collect();
  assert_eq!(left, []);

  let run = short_run(&tools(), |_, _| ());
  let environment = run.environment.as_ref().expect("no environment of the tun program");
  assert!(environment.iter().any(|(name, _)| name == "VPNFD"), "{environment:?}");
  assert!(
    !environment.iter().any(|(name, _)| is_proxy_variable(name)),
    "{environment:?}"
  );
}

#[test]
fn no_test_uses_the_proxy_of_this_machine() {
  let tests = ["in_a_process_with_proxy_variables"];
  assert_eq!(connections_to_a_proxy_of_the_machine(&tests), 0);

  // The control: a program without the guard gets the variables.
  let mut shell = Command::new("/bin/sh");
  shell
    .args(["-c", "export -p"])
    .envs(PROXY_VARIABLES.map(|name| (name, "http://127.0.0.1:9")));
  let shell = String::from_utf8(shell.output().unwrap().stdout).unwrap();
  for name in PROXY_VARIABLES {
    assert!(shell.contains(&format!("{name}=")), "{name}: {shell}");
  }
}

/// The control of the check in every run through a proxy: a text that does
/// go into the log, the requests, the command lines and the environments is
/// found there, in the parts a run has.
#[test]
fn a_password_is_found_wherever_a_run_leaves_it() {
  let tools = tools();
  let run = short_run(&tools, |spec, _| {
    spec.user_agent = "tamarind-orchard".to_owned();
    spec.client_version = Some("mulberry-harbour".to_owned());
  });
  let places = |marker: &str| run.places_of(&Credentials::new("jdoe", marker)).join("\n");
  let contains = |marker: &str, expected: &[&str]| {
    let places = places(marker);
    for place in expected {
      assert!(places.contains(place), "{marker} is not in {place}: {places}");
    }
  };
  contains(
    "tamarind-orchard",
    &[
      "the report, as it is",
      "the proxy's records, as it is",
      "the log, as it is",
      "the gateway's requests, as it is",
    ],
  );
  contains("mulberry-harbour", &["the HIP wrapper's", "the gateway's requests"]);
  // A variable of the tun program, part of its name, and an option of the HIP
  // wrapper.
  contains("INTERNAL_IP4_NETMASKLEN", &["the tun program's environment, as it is"]);
  contains("tun-recorder", &["a command line, as it is"]);
  contains("--client-ip", &["the HIP wrapper's"]);
  assert_eq!(places("nowhere at all"), "");
}
