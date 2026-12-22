//! What the runs through a proxy rest on: the proxy of this machine has no
//! part in any test, and a password is found wherever a run could leave it.

use std::{env, ffi::OsStr, fs, io::ErrorKind, net::TcpListener, path::Path, process::Command, time::Duration};

use gp_testgw::{
  Fault, Gateway, Scenario, Setup,
  matrix::{PROXY_ROWS, proxies},
  proxy::{Credentials, ProxyKind, ProxySetup, is_proxy_variable},
};
use tunnel_compare::{
  build_id,
  run::{self, Openconnect, Run, Tools},
  vectors,
};

/// Every form in which programs look for a proxy.
const VARIABLES: [&str; 9] = [
  "http_proxy",
  "HTTP_PROXY",
  "https_proxy",
  "HTTPS_PROXY",
  "all_proxy",
  "ALL_PROXY",
  "ftp_proxy",
  "no_proxy",
  "NO_PROXY",
];

fn tools() -> Tools {
  Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare"),
  )
}

/// Half a second of a tunnel through a proxy, with a HIP report.
fn short_run(tools: &Tools, prepare: impl FnOnce(openconnect::VpnBuilder) -> openconnect::VpnBuilder) -> Run {
  let setup = Setup::tls_only().fault(Fault::HipReportNeeded);
  let mut scenario = Scenario::new("short", Duration::from_millis(500), setup);
  scenario.client.no_esp = true;
  scenario.proxy = Some(ProxySetup::new(ProxyKind::Http));
  let gateway = Gateway::start(scenario.gateway_for(7).strict());
  let run = run::run_on(gateway, &scenario, 7, Openconnect::Connect, tools, prepare);
  assert!(run.measures.answers > 0, "{}", run.summary());
  run
}

/// Runs in a process of its own, which was started with every variable of
/// [`VARIABLES`]: neither it nor the programs it starts have one, and its
/// tunnel comes up.
#[test]
#[ignore = "started by no_test_uses_the_proxy_of_this_machine"]
fn in_a_process_with_proxy_variables() {
  let given = fs::read("/proc/self/environ").unwrap();
  let given = String::from_utf8_lossy(&given);
  for name in VARIABLES {
    assert!(
      given
        .split('\0')
        .any(|variable| variable.starts_with(&format!("{name}="))),
      "started without {name}"
    );
  }
  let left: Vec<_> = env::vars_os().filter(|(name, _)| is_proxy_variable(name)).collect();
  assert_eq!(left, []);

  let run = short_run(&tools(), |builder| builder);
  let environment = run.environment.as_ref().expect("no environment of the tun program");
  assert!(environment.iter().any(|(name, _)| name == "VPNFD"), "{environment:?}");
  assert!(
    !environment.iter().any(|(name, _)| is_proxy_variable(name)),
    "{environment:?}"
  );
}

/// The variables lead to a listener of this test, which nobody may reach.
#[test]
fn no_test_uses_the_proxy_of_this_machine() {
  let decoy = TcpListener::bind("127.0.0.1:0").unwrap();
  decoy.set_nonblocking(true).unwrap();
  let url = format!("http://{}", decoy.local_addr().unwrap());
  let mut child = Command::new(env::current_exe().unwrap());
  child.args(["--ignored", "--exact", "in_a_process_with_proxy_variables"]);
  child.envs(VARIABLES.map(|name| (name, url.as_str())));
  let output = child.output().unwrap();
  let text = String::from_utf8_lossy(&output.stdout);
  assert!(output.status.success(), "{text}");
  assert!(text.contains("test result: ok. 1 passed"), "{text}");
  let reached = decoy.accept().map(|(_, from)| from);
  assert_eq!(reached.unwrap_err().kind(), ErrorKind::WouldBlock);

  // The controls: the listener sees who comes, and a program without this
  // crate gets the variables.
  std::net::TcpStream::connect(decoy.local_addr().unwrap()).unwrap();
  assert!(decoy.accept().is_ok());
  let mut shell = Command::new("/bin/sh");
  shell
    .args(["-c", "export -p"])
    .envs(VARIABLES.map(|name| (name, url.as_str())));
  let shell = String::from_utf8(shell.output().unwrap().stdout).unwrap();
  for name in VARIABLES {
    assert!(shell.contains(&format!("{name}=")), "{name}: {shell}");
  }
}

/// The control of the check in every run through a proxy: a text that does
/// go into the log, the requests, the command lines and the environments is
/// found there, in the parts a run has.
#[test]
fn a_password_is_found_wherever_a_run_leaves_it() {
  let tools = tools();
  let run = short_run(&tools, |builder| {
    builder
      .user_agent("tamarind-orchard".to_owned())
      .dns_domains("mulberry-harbour.example".to_owned())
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
  contains(
    "mulberry-harbour.example",
    &["the tun program's environment, as it is", "the HIP wrapper's"],
  );
  // Part of the tun program's name, and of the HIP wrapper's options.
  contains("tun-recorder", &["a command line, as it is"]);
  contains("--client-ip", &["the HIP wrapper's"]);
  assert_eq!(places("nowhere at all"), "");
}

#[test]
fn no_baseline_holds_a_password() {
  let files = vectors::files(
    &build_id::root().join("crates/tunnel-compare/baseline/openconnect"),
    "txt",
  );
  let of_proxies = files.iter().filter(|path| {
    path
      .file_stem()
      .and_then(OsStr::to_str)
      .is_some_and(|row| row.starts_with("proxy_"))
  });
  assert_eq!(of_proxies.count(), PROXY_ROWS.len());
  for path in files {
    let text = fs::read_to_string(&path).unwrap();
    for login in [proxies::login(), proxies::wrong_login()] {
      assert_eq!(login.found_in(&text), None, "{}", path.display());
    }
  }
}
