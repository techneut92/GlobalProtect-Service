//! L4: every row of the scenario matrix of design §8.5 in real time, with a
//! script tun, as gpservice runs both clients. Each run writes a report under
//! `target/tmp/tunnel-compare/`.
//!
//! - `openconnect_alone::<row>` asserts what is known of openconnect in the
//!   row. With `RECORD_REFERENCE=1`, a row whose assertions held writes its runs
//!   to `crates/tunnel-compare/reference/matrix/<row>.txt`.
//! - `engine::<row>` runs each seed with openconnect and then with the engine.
//!   It asserts what §8.5 expects of the row, and beside that run and the
//!   recorded one the rules of §8.6, and that nothing else differs but what
//!   [`INTENDED`] lists.
//! - `engine_alone::<row>` is for what the engine alone has: the other rekey
//!   policies and a proxy. No other run stands beside it, so the rows with a
//!   proxy assert all that the engine sends, reports and sets up.
//! - `broken_engine::<fault>` runs an engine with a fault, which the rows have to
//!   find.
//!
//! Every test asserts that the row's fault took effect, and that no ping was
//! lost outside the fault window.
//!
//! The rows measure time, so they run one at a time, also under
//! `cargo test -p tunnel-compare --test matrix -- --ignored`; one row runs with
//! `--exact engine::<row>`. Each prints the build it ran: a table of the rows
//! holds for one build only.

use std::{
  collections::{BTreeMap, BTreeSet},
  ffi::OsString,
  net::{Ipv4Addr, TcpStream},
  path::Path,
  slice,
  sync::{Arc, Mutex, MutexGuard, PoisonError},
  time::Duration,
};

use gp_testgw::{
  Carrier, Certificates, ClientEspDrops, Gateway, RequestKind, Scenario,
  certs::HOST,
  esp::{EspCodec, OpenError, Opened, OpensslEsp, Sa},
  matrix::proxies,
  nlb::{VIP, VIP6},
  proxy::{Exchange, Login},
  scenario::ClientAction,
};
use gpst::{Spec, TestHooks};
use tunnel_compare::{
  build_id::build_id,
  compare::{self, Difference},
  matrix,
  observed::{self, Counters, Observed},
  reference::{self, Recorded},
  rules::{self, Broken, Numbers, Terms},
  run::{self, Client, ProxyRun, Run, Tools},
  vectors, watch,
};
use tunnel_types::{Configuration, ConnectEnd, InterfaceAddress, Transport, VpnSessionInfo};

use RequestKind::{
  Getconfig as GETCONFIG, HipCheck as HIP_CHECK, HipReport as HIP_REPORT, Logout as LOGOUT, TunnelGet as TUNNEL_GET,
};

/// Held by the row that runs: design §8.6 has runs never overlap.
static MATRIX: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
  MATRIX.lock().unwrap_or_else(PoisonError::into_inner)
}

fn tools() -> Tools {
  tools_in("tunnel-compare")
}

/// With the reports in `dir` of the target's directory for tests.
fn tools_in(dir: &str) -> Tools {
  Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join(dir),
  )
}

/// Runs `scenario` with `client` and writes the report.
fn run(scenario: &Scenario, seed: u64, client: Client, tools: &Tools, build: &str) -> Run {
  reported(run::run(scenario, seed, client, tools), tools, build)
}

fn reported(run: Run, tools: &Tools, build: &str) -> Run {
  let report = run.write_report(&tools.reports, build);
  println!(
    "{} with {}\n  build: {build}\n  report: {}",
    run.summary(),
    run.client.name(),
    report.display()
  );
  run
}

/// Runs the scenarios of a row with openconnect and checks them. With
/// `RECORD_REFERENCE=1` the row then writes its runs.
fn openconnect_row(name: &'static str, check: fn(&[Run])) {
  let _alone = alone();
  let (tools, build) = (tools(), build_id());
  let mut runs = Vec::new();
  for scenario in matrix::scenarios(name) {
    for seed in scenario.seeds.clone() {
      runs.push(run(&scenario, seed, Client::Openconnect, &tools, &build));
    }
  }
  for run in &runs {
    assert_eq!(run.measures.lost_outside_window, 0, "{}", run.summary());
  }
  check(&runs);
  if reference::is_recorded() {
    record(name, &runs);
  }
}

fn record(name: &str, runs: &[Run]) {
  let runs = runs
    .iter()
    .map(|run| (format!("numbers {}\n", run.summary()), Observed::of(run)));
  let what = format!("Row {name} of the scenario matrix (design §8.5), as the reference engine ran it.");
  reference::write(&reference::row(name), &what, &runs.collect::<Vec<_>>());
}

/// One thing in which the engine's run is not openconnect's, or a rule of §8.6
/// that it breaks.
#[derive(Debug, Clone)]
struct Finding {
  /// The name of a [`compare::Difference`] or of a rule.
  what: String,
  theirs: String,
  ours: String,
  text: String,
}

impl Finding {
  fn difference(beside: &str, seed: u64, difference: Difference) -> Finding {
    Finding {
      text: format!("beside {beside}, seed {seed}: {difference}"),
      what: difference.what,
      theirs: difference.theirs,
      ours: difference.ours,
    }
  }

  fn rule(beside: &str, rule: Broken) -> Finding {
    Finding {
      text: format!("beside {beside}: {rule}"),
      what: rule.what.to_owned(),
      theirs: rule.theirs,
      ours: rule.ours,
    }
  }
}

/// A difference that is meant: its name, and what openconnect and the engine
/// give there. openconnect's is [`ANY`] where it depends on its timers.
type Listed = (&'static str, Option<&'static str>, &'static str);

const ANY: Option<&str> = None;

/// The differences that are meant in some scenarios. Each of them has to show,
/// with these values, and nothing else may.
struct Intended {
  scenarios: &'static [&'static str],
  what: &'static [Listed],
}

/// The getconfig of a reconnect as [`Difference`] shows it, with the client's
/// address in it.
macro_rules! getconfig_again {
  ($pad:literal, $length:literal, $address:literal) => {
    concat!(
      r#""POST /ssl-vpn/getconfig.esp HTTP/1.1\r\nHost: 127.0.0.1:<port>\r\nUser-Agent: PAN GlobalProtect\r\n"#,
      r#"X-Pad: "#,
      $pad,
      r#"\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "#,
      $length,
      r#"\r\n\r\nclient-type=1&protocol-version=p1&internal=no&app-version=6.3.0-33&ipv6-support=yes&clientos=Linux"#,
      "&os-version=linux&hmac-algo=sha1%2c&enc-algo=aes-256-gcm%2caes-128-gcm%2caes-128-cbc%2c",
      "&clientgpversion=6.3.0-33&preferred-ip=",
      $address,
      "&preferred-ipv6=&authcookie=0123456789abcdef0123456789abcdef",
      "&persistent-cookie=fedcba9876543210fedcba9876543210&portal=portal.example.com&user=jdoe&domain=EXAMPLE",
      r#"&computer=host""#,
    )
  };
}

/// The same for the HIP check after it.
macro_rules! hip_check_again {
  ($pad:literal, $length:literal, $address:literal) => {
    concat!(
      r#""POST /ssl-vpn/hipreportcheck.esp HTTP/1.1\r\nHost: 127.0.0.1:<port>\r\nUser-Agent: PAN GlobalProtect\r\n"#,
      r#"X-Pad: "#,
      $pad,
      r#"\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "#,
      $length,
      r#"\r\n\r\nclient-role=global-protect-full&authcookie=0123456789abcdef0123456789abcdef"#,
      "&persistent-cookie=fedcba9876543210fedcba9876543210&portal=portal.example.com&user=jdoe&domain=EXAMPLE",
      "&preferred-ip=10.0.0.7&preferred-ipv6=fd00%3A%3A7&computer=host&client-ip=",
      $address,
      r#"&md5=6f8b10c9749add7bfbc7d3257bf7c17f""#,
    )
  };
}

/// openconnect's error after a request it gave up.
const NOT_OPENED: Option<&str> = Some(r#"Some("Failed to open HTTPS connection to 127.0.0.1")"#);

const INTENDED: &[Intended] = &[
  // §6.3: "The gateway did not answer {what} within 30 s" for "Failed
  // select()" and what openconnect makes of it.
  Intended {
    scenarios: &["silent_at_handshake"],
    what: &[(
      "last error line",
      NOT_OPENED,
      r#"Some("The gateway did not answer the configuration request within 30 s")"#,
    )],
  },
  Intended {
    scenarios: &["silent_at_getconfig"],
    what: &[(
      "last error line",
      Some(r#"Some("Error reading HTTP response: Input/output error")"#),
      r#"Some("The gateway did not answer the configuration request within 30 s")"#,
    )],
  },
  // openconnect tries the check again on a new connection, for which no time
  // is left.
  Intended {
    scenarios: &["silent_at_hip_check"],
    what: &[
      (
        "last error line",
        NOT_OPENED,
        r#"Some("The gateway did not answer the HIP check within 30 s")"#,
      ),
      (
        "events",
        Some(r#"["PROBLEM no answer in time", "PROBLEM Failed to reconnect"]"#),
        r#"["PROBLEM no answer in time"]"#,
      ),
    ],
  },
  // §3.4 and §3.17, row 26: the engine names the status. openconnect names
  // Basic authentication at a 401, whatever the gateway asked for.
  Intended {
    scenarios: &["unauthorized_at_a_reconnect"],
    what: &[(
      "last error line",
      Some(r#"Some("Server '127.0.0.1' requested Basic authentication which is disabled by default")"#),
      r#"Some("Unexpected 401 result from server")"#,
    )],
  },
  // §6.3: the engine names the pause.
  Intended {
    scenarios: &["pause_at_handshake", "pause_at_hip_check"],
    what: &[(
      "last error line",
      NOT_OPENED,
      r#"Some("The tunnel was paused before it was up")"#,
    )],
  },
  Intended {
    scenarios: &["pause_at_getconfig"],
    what: &[(
      "last error line",
      Some(r#"Some("Error reading HTTP response: Interrupted system call")"#),
      r#"Some("The tunnel was paused before it was up")"#,
    )],
  },
  // §6.3: the engine logs no error at a stop, so the line before it stays:
  // none, or that of the configuration it had.
  Intended {
    scenarios: &["disconnect_at_handshake"],
    what: &[("last error line", NOT_OPENED, "None")],
  },
  Intended {
    scenarios: &["disconnect_at_getconfig"],
    what: &[(
      "last error line",
      Some(r#"Some("Error reading HTTP response: Interrupted system call")"#),
      "None",
    )],
  },
  Intended {
    scenarios: &["disconnect_at_hip_check"],
    what: &[(
      "last error line",
      NOT_OPENED,
      r#"Some("No MTU received. Calculated 65478 for SSL tunnel. No ESP keys received")"#,
    )],
  },
  // openconnect tries the check again, which the pause or the stop fails at
  // once.
  Intended {
    scenarios: &["pause_at_hip_check", "disconnect_at_hip_check"],
    what: &[("events", Some(r#"["PROBLEM Failed to reconnect"]"#), "[]")],
  },
  // §3.18, N6: no route to the private gateway on a full tunnel.
  Intended {
    scenarios: &[
      "nlb_on_esp_as_a_full_tunnel",
      "nlb_answer_lost_twice",
      "nlb_without_an_answer",
      "nlb_on_tls",
      "nlb_on_tls_with_a_longer_line",
      "nlb_rekey",
      "nlb_outage_18_s",
      "nlb_pause",
      "nlb_110_line_without_elements",
      "nlb_first_address_repeated",
      "nlb_first_address_repeated_at_a_rekey",
    ],
    what: &[("included_routes", Some(r#"["10.107.0.1/32"]"#), "[]")],
  },
  Intended {
    scenarios: &["nlb_on_tls_ipv6"],
    what: &[
      ("included_routes", Some(r#"["fd00:107::1/128", "10.107.0.1/32"]"#), "[]"),
      ("CISCO_IPV6_SPLIT_INC", Some(r#"Some("1")"#), "None"),
      ("CISCO_IPV6_SPLIT_INC_0_ADDR", Some(r#"Some("fd00:107::1")"#), "None"),
      ("CISCO_IPV6_SPLIT_INC_0_MASKLEN", Some(r#"Some("128")"#), "None"),
      (
        "CISCO_CSTP_OPTIONS",
        Some(
          r#"Some("split-include=fd00:107::1/128\nsplit-include=10.107.0.1/32\nipaddr6=fd00:107::108\nnetmask=255.255.255.255\nipaddr=10.107.0.108")"#,
        ),
        r#"Some("ipaddr6=fd00:107::108\nnetmask=255.255.255.255\nipaddr=10.107.0.108")"#,
      ),
    ],
  },
  Intended {
    scenarios: &[
      "nlb_on_esp_as_a_full_tunnel",
      "nlb_answer_lost_twice",
      "nlb_without_an_answer",
      "nlb_on_tls",
      "nlb_on_tls_with_a_longer_line",
      "nlb_on_tls_ipv6",
      "nlb_rekey",
      "nlb_outage_18_s",
      "nlb_pause",
      "nlb_110_line_without_elements",
      "nlb_first_address_repeated",
      "nlb_first_address_repeated_at_a_rekey",
    ],
    what: &[
      ("CISCO_SPLIT_INC", Some(r#"Some("1")"#), "None"),
      ("CISCO_SPLIT_INC_0_ADDR", Some(r#"Some("10.107.0.1")"#), "None"),
      ("CISCO_SPLIT_INC_0_MASK", Some(r#"Some("255.255.255.255")"#), "None"),
      ("CISCO_SPLIT_INC_0_MASKLEN", Some(r#"Some("32")"#), "None"),
    ],
  },
  Intended {
    scenarios: &[
      "nlb_on_esp_as_a_full_tunnel",
      "nlb_answer_lost_twice",
      "nlb_rekey",
      "nlb_outage_18_s",
      "nlb_pause",
      "nlb_first_address_repeated_at_a_rekey",
    ],
    what: &[(
      "CISCO_CSTP_OPTIONS",
      Some(
        r#"Some("split-include=10.107.0.1/32\nDNS=10.107.0.54\nDNS=10.107.0.53\nnetmask=255.255.255.255\nipaddr=10.107.0.108")"#,
      ),
      r#"Some("DNS=10.107.0.54\nDNS=10.107.0.53\nnetmask=255.255.255.255\nipaddr=10.107.0.108")"#,
    )],
  },
  Intended {
    scenarios: &[
      "nlb_without_an_answer",
      "nlb_on_tls",
      "nlb_on_tls_with_a_longer_line",
      "nlb_110_line_without_elements",
      "nlb_first_address_repeated",
    ],
    what: &[(
      "CISCO_CSTP_OPTIONS",
      Some(r#"Some("split-include=10.107.0.1/32\nnetmask=255.255.255.255\nipaddr=10.107.0.108")"#),
      r#"Some("netmask=255.255.255.255\nipaddr=10.107.0.108")"#,
    )],
  },
  // §3.17, row 1: without ESP, one setup with TLS's MTU, here that of
  // loopback. openconnect does a setup for ESP, takes its connection for a dead
  // peer and does another.
  Intended {
    scenarios: &[
      "nlb_on_tls",
      "nlb_on_tls_with_a_longer_line",
      "nlb_on_tls_ipv6",
      "nlb_110_line_without_elements",
      "nlb_first_address_repeated",
    ],
    what: &[
      ("mtu", Some("Some(65454)"), "Some(65478)"),
      ("INTERNAL_IP4_MTU", Some(r#"Some("65454")"#), r#"Some("65478")"#),
    ],
  },
  Intended {
    scenarios: &["nlb_on_tls", "nlb_on_tls_with_a_longer_line", "nlb_on_tls_ipv6"],
    what: &[
      (
        "requests",
        Some("[[Getconfig, HipCheck], [Getconfig, HipCheck, TunnelGet], [Logout]]"),
        "[[Getconfig, HipCheck, TunnelGet], [Logout]]",
      ),
      ("events", Some(r#"["PROBLEM dead peer"]"#), "[]"),
      (
        "last error line",
        ANY,
        r#"Some("No MTU received. Calculated 65478 for SSL tunnel. ESP disabled")"#,
      ),
    ],
  },
  // The same row: the second getconfig of openconnect is still one of the
  // connect, that of the engine one of the reconnect, with the VIP in it. The
  // reconnect itself is that of N2 and N5: openconnect's fails.
  Intended {
    scenarios: &["nlb_110_line_without_elements", "nlb_first_address_repeated"],
    what: &[
      (
        "Getconfig number 1",
        Some(getconfig_again!(
          "0000000000000000000000000000000000000000",
          "408",
          "10.0.0.2"
        )),
        getconfig_again!("000000000000000000000000000000000000", "412", "10.107.0.108"),
      ),
      ("reconnects", Some("0"), "1"),
      (
        "last error line",
        Some(r#"Some("Reconnect failed")"#),
        r#"Some("Read error on SSL session: the gateway closed the connection")"#,
      ),
    ],
  },
  Intended {
    scenarios: &["nlb_110_line_without_elements"],
    what: &[
      (
        "requests",
        Some("[[Getconfig, HipCheck], [Getconfig, HipCheck, TunnelGet], [Getconfig, Getconfig, Getconfig], [Logout]]"),
        "[[Getconfig, HipCheck, TunnelGet], [Getconfig, HipCheck, TunnelGet], [Logout]]",
      ),
      (
        "HipCheck number 1",
        Some(hip_check_again!("000000000000000000000000", "296", "10.0.0.2")),
        hip_check_again!("00000000000000000000", "300", "10.107.0.108"),
      ),
      (
        "events",
        Some(
          r#"["PROBLEM dead peer", "event remaining timeout", "event remaining timeout", "PROBLEM Reconnect failed"]"#,
        ),
        r#"["event Tunnel re-established"]"#,
      ),
    ],
  },
  Intended {
    scenarios: &["nlb_first_address_repeated"],
    what: &[
      (
        "requests",
        Some("[[Getconfig, HipCheck], [Getconfig, HipCheck, TunnelGet], [Getconfig], [Logout]]"),
        "[[Getconfig, HipCheck, TunnelGet], [Getconfig, HipCheck, TunnelGet], [Logout]]",
      ),
      (
        "events",
        Some(r#"["PROBLEM dead peer", "PROBLEM no longer valid", "PROBLEM Reconnect failed"]"#),
        r#"["event Tunnel re-established"]"#,
      ),
    ],
  },
  // N3: a setup over TLS, where openconnect ends.
  Intended {
    scenarios: &["nlb_incomplete"],
    what: &[
      (
        "requests",
        Some("[[Getconfig]]"),
        "[[Getconfig, HipCheck, TunnelGet], [Logout]]",
      ),
      ("transports", Some("[]"), "[Tls]"),
      ("HIP checks", Some("0"), "1"),
      ("logouts", Some("0"), "1"),
      ("settings", Some("given: false"), "given: true"),
      (
        "session",
        Some("None"),
        r#"Some(VpnSessionInfo { lifetime_secs: None, user_expires: None, lifetime_warning: None, tun_iface: Some("(script)"), ipv4: Some("10.107.0.108"), ipv6: None })"#,
      ),
      ("tun program", Some("ran: false"), "ran: true"),
      (
        "last error line",
        Some(r#"Some("NLB requires a 256-bit hs-key for the tunnel-control exchange")"#),
        r#"Some("No MTU received. Calculated 65478 for SSL tunnel. No ESP keys received")"#,
      ),
    ],
  },
  // N4: the client keeps its address.
  Intended {
    scenarios: &["nlb_plain_start_tunnel"],
    what: &[
      (
        "ipv4",
        Some(r#"Some(InterfaceAddress { address: "10.99.0.1", prefix_length: 32 })"#),
        r#"Some(InterfaceAddress { address: "10.0.0.2", prefix_length: 32 })"#,
      ),
      (
        "session",
        Some(
          r#"Some(VpnSessionInfo { lifetime_secs: None, user_expires: None, lifetime_warning: None, tun_iface: Some("(script)"), ipv4: Some("10.99.0.1"), ipv6: None })"#,
        ),
        r#"Some(VpnSessionInfo { lifetime_secs: None, user_expires: None, lifetime_warning: None, tun_iface: Some("(script)"), ipv4: Some("10.0.0.2"), ipv6: None })"#,
      ),
      (
        "CISCO_CSTP_OPTIONS",
        Some(r#"Some("netmask=255.255.255.255\nipaddr=10.99.0.1")"#),
        r#"Some("netmask=255.255.255.255\nipaddr=10.0.0.2")"#,
      ),
      (
        "INTERNAL_IP4_ADDRESS",
        Some(r#"Some("10.99.0.1")"#),
        r#"Some("10.0.0.2")"#,
      ),
      (
        "INTERNAL_IP4_NETADDR",
        Some(r#"Some("10.99.0.1")"#),
        r#"Some("10.0.0.2")"#,
      ),
    ],
  },
  // N5: the rekey goes through, where openconnect ends.
  Intended {
    scenarios: &["nlb_first_address_repeated_at_a_rekey"],
    what: &[
      (
        "requests",
        Some("[[Getconfig, HipCheck], [HipCheck, Getconfig], [Logout]]"),
        "[[Getconfig, HipCheck], [HipCheck, Getconfig, HipCheck], [Logout]]",
      ),
      (
        "events",
        Some(
          r#"["event ESP tunnel connected", "event rekey due", "event rekey due", "PROBLEM no longer valid", "PROBLEM Reconnect failed"]"#,
        ),
        r#"["event ESP tunnel connected", "event rekey due", "event rekey due", "event Tunnel re-established", "event ESP tunnel connected"]"#,
      ),
      (
        "transports",
        Some("[Negotiating, Esp]"),
        "[Negotiating, Esp, Negotiating, Esp]",
      ),
      ("reconnects", Some("0"), "1"),
      (
        "last error line",
        Some(r#"Some("Reconnect failed")"#),
        r#"Some("No MTU received. Calculated 65454 for ESP tunnel")"#,
      ),
    ],
  },
];

/// `findings` of `scenario` without those that [`INTENDED`] lists, and with
/// each of its differences that does not show.
fn unintended(scenario: &str, findings: Vec<Finding>) -> Vec<Finding> {
  let entries = INTENDED.iter();
  let entries = entries.filter(|intended| intended.scenarios.contains(&scenario));
  let listed: Vec<&Listed> = entries.flat_map(|intended| intended.what).collect();
  let shows = |what: &str| findings.iter().any(|finding| finding.what == what);
  let missing = listed.iter().filter(|(what, ..)| !shows(what));
  let missing = missing.map(|(what, _, ours)| Finding {
    what: (*what).to_owned(),
    theirs: String::new(),
    ours: String::new(),
    text: format!("{what}: the intended difference does not show, {ours} of the engine"),
  });
  let missing: Vec<Finding> = missing.collect();
  let others = findings.into_iter().filter_map(|finding| {
    let Some((_, theirs, ours)) = listed.iter().find(|(what, ..)| *what == finding.what) else {
      return Some(finding);
    };
    if finding.ours == *ours && theirs.is_none_or(|theirs| finding.theirs == theirs) {
      return None;
    }
    let theirs = theirs.unwrap_or("anything");
    let text = format!(
      "{}\n  where INTENDED lists\n    openconnect {theirs}\n    engine      {ours}",
      finding.text
    );
    Some(Finding { text, ..finding })
  });
  others.chain(missing).collect()
}

/// The findings that [`INTENDED`] lists for `scenario`.
fn as_listed(scenario: &str) -> Vec<Finding> {
  let entries = INTENDED.iter();
  let entries = entries.filter(|intended| intended.scenarios.contains(&scenario));
  let listed = entries.flat_map(|intended| intended.what);
  listed
    .map(|(what, theirs, ours)| Finding {
      what: (*what).to_owned(),
      theirs: theirs.unwrap_or("whatever its timers give").to_owned(),
      ours: (*ours).to_owned(),
      text: format!("{what} differs"),
    })
    .collect()
}

fn names(findings: &[Finding]) -> Vec<&str> {
  findings.iter().map(|finding| finding.what.as_str()).collect()
}

#[test]
fn a_listed_difference_has_to_show_and_covers_no_other() {
  let finding = |what: &str| Finding {
    what: what.to_owned(),
    theirs: "2".to_owned(),
    ours: "1".to_owned(),
    text: format!("{what}: 1, not 2"),
  };
  let scenarios = INTENDED.iter().flat_map(|intended| intended.scenarios);
  let scenarios: BTreeSet<&str> = scenarios.copied().collect();
  assert!(scenarios.contains("nlb_on_tls"));
  for scenario in scenarios {
    let all = as_listed(scenario);
    assert!(unintended(scenario, all.clone()).is_empty(), "{scenario}");
    let mut more = all.clone();
    more.push(finding("dns"));
    assert_eq!(names(&unintended(scenario, more)), ["dns"], "{scenario}");
    for (index, listed) in all.iter().enumerate() {
      let mut fewer = all.clone();
      fewer.remove(index);
      let left = unintended(scenario, fewer);
      assert_eq!(names(&left), [listed.what.as_str()], "{scenario}");
      assert!(left[0].text.contains("does not show"), "{}", left[0].text);
      // The name alone excuses nothing.
      let mut other = all.clone();
      other[index].ours.push('x');
      let left = unintended(scenario, other);
      assert_eq!(names(&left), [listed.what.as_str()], "{scenario}");
      assert!(left[0].text.contains(&listed.ours), "{}", left[0].text);
    }
  }
  let mut others = as_listed("nlb_incomplete");
  let ended = others.iter_mut().find(|finding| finding.what == "last error line");
  ended.unwrap().theirs = r#"Some("Reconnect failed")"#.to_owned();
  assert_eq!(names(&unintended("nlb_incomplete", others)), ["last error line"]);
  assert_eq!(
    names(&unintended("hip_check_beside_esp", vec![finding("mtu")])),
    ["mtu"]
  );
  assert!(unintended("hip_check_beside_esp", Vec::new()).is_empty());
}

/// A scenario that no row has, or a second value for a name, would go
/// unnoticed.
#[test]
fn the_design_lists_each_difference_of_a_scenario_once() {
  let scenarios = RUN_BY_BOTH.iter().flat_map(|row| matrix::scenarios(row));
  let scenarios: BTreeSet<String> = scenarios.map(|scenario| scenario.name).collect();
  for (scenario, _) in compare::BY_CHANCE {
    assert!(scenarios.contains(scenario), "{scenario}");
  }
  for scenario in INTENDED.iter().flat_map(|intended| intended.scenarios) {
    assert!(scenarios.contains(*scenario), "{scenario}");
    let listed = as_listed(scenario);
    let once: BTreeSet<&str> = names(&listed).into_iter().collect();
    assert_eq!(once.len(), listed.len(), "{scenario}: {:?}", names(&listed));
  }
}

/// openconnect's runs of a scenario, one for each seed.
struct Theirs {
  /// Which runs these are.
  beside: &'static str,
  numbers: Vec<Numbers>,
  runs: Vec<Observed>,
}

impl Theirs {
  /// Those just made.
  fn live(runs: &[Run]) -> Theirs {
    Theirs {
      beside: "the run before it",
      numbers: numbers(runs),
      runs: runs.iter().map(Observed::of).collect(),
    }
  }

  /// Those of `scenario` in the recording of its row.
  fn recorded(row: &[Recorded], scenario: &Scenario) -> Theirs {
    let recorded = row.iter().filter(|recorded| recorded.run.scenario == scenario.name);
    let (numbers, runs) = recorded
      .map(|recorded| (recorded.numbers(), recorded.run.clone()))
      .unzip();
    Theirs {
      beside: "the recorded run",
      numbers,
      runs,
    }
  }
}

fn numbers(runs: &[Run]) -> Vec<Numbers> {
  let lines = runs.iter().map(Run::summary);
  lines.map(|line| Numbers::parse(&line).unwrap()).collect()
}

/// What §8.6 has to say about the engine's runs of `scenario`, one for each
/// seed: how they differ from each of `theirs`, and the rules they break beside
/// those.
fn judged(scenario: &Scenario, theirs: &[Theirs], ours: &[Run]) -> Vec<Finding> {
  let mut found: Vec<Finding> = ours.iter().filter_map(bad_esp).collect();
  let terms = Terms {
    duration: scenario.duration.as_secs_f64(),
    paused_early: matches!(scenario.actions[..], [(at, ClientAction::Pause)] if at < secs(5.0)),
  };
  let (our_numbers, ours) = (numbers(ours), ours.iter().map(Observed::of).collect::<Vec<_>>());
  for Theirs { beside, numbers, runs } in theirs {
    let rules = rules::broken_by_seeds(numbers, &our_numbers, terms).into_iter();
    let mut findings: Vec<Finding> = rules.map(|rule| Finding::rule(beside, rule)).collect();
    for (theirs, ours) in runs.iter().zip(&ours) {
      let differences = compare::differences(theirs, ours).into_iter();
      findings.extend(differences.map(|difference| Finding::difference(beside, ours.seed, difference)));
    }
    found.extend(unintended(&scenario.name, findings));
  }
  found
}

/// Runs the scenarios of a row with the engine, each seed right after a run
/// of openconnect, and holds it to that run and to the recorded one.
fn engine_row(name: &'static str, check: fn(&[Run])) {
  let _alone = alone();
  let (tools, build) = (tools(), build_id());
  let recorded = reference::read(&reference::row(name));
  let mut runs = Vec::new();
  let mut findings = 0;
  for scenario in matrix::scenarios(name) {
    let both = scenario.seeds.iter().map(|seed| {
      let openconnect = run(&scenario, *seed, Client::Openconnect, &tools, &build);
      (openconnect, run(&scenario, *seed, Client::Engine, &tools, &build))
    });
    let (theirs, ours): (Vec<Run>, Vec<Run>) = both.unzip();
    let theirs = [Theirs::recorded(&recorded, &scenario), Theirs::live(&theirs)];
    for finding in judged(&scenario, &theirs, &ours) {
      println!("{}: {}", scenario.name, finding.text);
      findings += 1;
    }
    runs.extend(ours);
  }
  check(&runs);
  println!("{name}: findings {findings}, build {build}");
  assert_eq!(findings, 0);
}

/// Runs a row of what the engine alone has.
fn engine_only_row(name: &'static str, check: fn(&[Run])) {
  let _alone = alone();
  let (tools, build) = (tools(), build_id());
  let mut runs = Vec::new();
  for scenario in matrix::scenarios(name) {
    for seed in scenario.seeds.clone() {
      runs.push(run(&scenario, seed, Client::Engine, &tools, &build));
    }
  }
  for run in &runs {
    assert_eq!(run.measures.lost_outside_window, 0, "{}", run.summary());
    assert!(bad_esp(run).is_none(), "{:?}: {}", bad_esp(run), run.summary());
  }
  check(&runs);
  println!("{name}: findings 0, build {build}");
}

/// The ESP that the engine dropped without a cause in the scenario. Two of
/// them have answers on an SPI that the client does not know, and each of those
/// has to be counted, but for the last ones on their way. Nothing else sends
/// what the engine cannot take.
fn bad_esp(run: &Run) -> Option<Finding> {
  const ON_THEIR_WAY: u64 = 3;
  let drops = run.measures.esp_drops;
  let unknown_spi = match run.scenario.as_str() {
    "loss_answered_with_an_unknown_spi" | "stray_packets_on_old_spis" => strays(run) as u64,
    _ => 0,
  };
  let counted = unknown_spi.saturating_sub(ON_THEIR_WAY)..=unknown_spi;
  let expected = ClientEspDrops {
    unknown_spi: drops.unknown_spi,
    ..ClientEspDrops::default()
  };
  if drops == expected && counted.contains(&drops.unknown_spi) {
    return None;
  }
  Some(Finding {
    what: "ESP".to_owned(),
    theirs: format!("{unknown_spi} on an unknown SPI"),
    ours: format!("{drops:?}"),
    text: format!(
      "seed {}: ESP: dropped {} with an unknown SPI of {unknown_spi}, {} not authentic, {} old or repeated, {} malformed",
      run.seed, drops.unknown_spi, drops.forged, drops.replayed, drops.malformed
    ),
  })
}

/// Each guard of an engine row finds what it is there for: the engine or its
/// gateway has a fault, and the run goes through the judges of the row.
mod broken_engine {
  use super::*;

  /// The first scenario of `row` with openconnect, and with an engine that
  /// `prepare` changed, whose gateway has `codec`.
  fn judged_with_a_fault(
    row: &str,
    codec: impl EspCodec + 'static,
    prepare: impl FnOnce(&mut Spec, &mut TestHooks),
  ) -> (Vec<Finding>, Run) {
    let _alone = alone();
    let (tools, build) = (tools_in("tunnel-compare/broken-engine"), build_id());
    let scenario = matrix::scenarios(row).remove(0);
    let seed = scenario.seeds[0];
    let openconnect = run(&scenario, seed, Client::Openconnect, &tools, &build);
    let setup = scenario.gateway_for(seed).strict();
    let gateway = Gateway::with_codec(setup, Arc::new(Certificates::issue()), Box::new(codec));
    let engine = run::run_engine_on(gateway, &scenario, seed, &tools, prepare);
    let engine = [reported(engine, &tools, &build)];
    let recorded = reference::read(&reference::row(row));
    let theirs = [
      Theirs::recorded(&recorded, &scenario),
      Theirs::live(slice::from_ref(&openconnect)),
    ];
    let findings = judged(&scenario, &theirs, &engine);
    for finding in &findings {
      println!("{}: {}", scenario.name, finding.text);
    }
    let [engine] = engine;
    (findings, engine)
  }

  /// Dead peer detection at 10 s where the scenario has 3 s.
  #[test]
  #[ignore = "L4, 2 x 30 s"]
  fn that_leaves_a_dead_esp_late_is_found() {
    let (findings, engine) = judged_with_a_fault("total_silence", OpensslEsp, |spec, _| spec.dpd = 10);
    let to_tls = engine.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 15.0, 25.0), "{}", engine.summary());
    let found = names(&findings);
    // Beside the recorded run and beside the one before it.
    for rule in ["time_to_tls", "gap_rtt", "gap_up"] {
      let times = found.iter().filter(|what| **what == rule).count();
      assert_eq!(times, 2, "{rule}: {found:?}");
    }
  }

  #[test]
  #[ignore = "L4, 1 s"]
  fn that_sends_another_request_is_found() {
    let another = "another-system";
    let (findings, _) = judged_with_a_fault("getconfig_redirected_to_another_host", OpensslEsp, |spec, _| {
      spec.os_version = Some(another.to_owned());
    });
    // Beside the recorded run and beside the one before it.
    assert_eq!(names(&findings), ["Getconfig number 0"; 2]);
    for finding in &findings {
      let given = [&finding.theirs, &finding.ours].map(|request| request.contains(another));
      assert_eq!(given, [false, true], "{}", finding.text);
    }
  }

  /// The rows of the engine alone have the golden vectors beside them.
  #[test]
  #[ignore = "L4, 3 s"]
  fn that_sends_another_request_through_a_proxy_is_found() {
    let _alone = alone();
    let (tools, build) = (tools_in("tunnel-compare/broken-engine"), build_id());
    let scenario = matrix::scenarios("proxy_addresses").remove(0);
    let gateway = Gateway::start(scenario.gateway_for(7).strict());
    let another = "another-system";
    let run = run::run_engine_on(gateway, &scenario, 7, &tools, |spec, _| {
      spec.os_version = Some(another.to_owned());
    });
    let unlike = unlike_the_vectors(&reported(run, &tools, &build), "127.0.0.1");
    assert_eq!(unlike.len(), 1, "{unlike:?}");
    assert!(
      unlike[0].starts_with("Getconfig: ") && unlike[0].contains(another),
      "{unlike:?}"
    );
  }

  /// It sends nothing on that connection, so no request tells of it.
  #[test]
  #[ignore = "L4, 1 s"]
  fn that_connects_past_the_proxy_is_found() {
    let _alone = alone();
    let (tools, build) = (tools_in("tunnel-compare/broken-engine"), build_id());
    let scenario = matrix::scenarios("proxy_closes").remove(0);
    let gateway = Gateway::start(scenario.gateway_for(7).strict());
    let address = (Ipv4Addr::LOCALHOST, gateway.port());
    let run = run::run_engine_on(gateway, &scenario, 7, &tools, |_, _| {
      drop(TcpStream::connect(address).unwrap());
    });
    let run = reported(run, &tools, &build);
    assert_eq!(run.records.requests_per_connection(), [[]], "{}", run.summary());
    assert_eq!(past_the_proxy(&run), 1, "{}", run.summary());
  }

  /// OpenSSL's, but for some answers to the pings, each kind of them one in 30.
  #[derive(Default)]
  struct Damaging {
    answers: u32,
    damaged: Arc<Mutex<ClientEspDrops>>,
  }

  impl EspCodec for Damaging {
    fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
      // The answer to a probe is the shortest packet; ESP is to come up.
      if inner.len() <= 80 {
        return OpensslEsp.seal(sa, seq, iv, inner, next_header);
      }
      self.answers += 1;
      let mut damaged = self.damaged.lock().unwrap();
      match self.answers % 30 {
        10 => {
          damaged.forged += 1;
          let mut datagram = OpensslEsp.seal(sa, seq, iv, inner, next_header);
          *datagram.last_mut().unwrap() ^= 1;
          datagram
        }
        20 => {
          damaged.malformed += 1;
          OpensslEsp.seal(sa, seq, iv, inner, 0x63)
        }
        0 => {
          damaged.replayed += 1;
          OpensslEsp.seal(sa, seq - 1, iv, inner, next_header)
        }
        _ => OpensslEsp.seal(sa, seq, iv, inner, next_header),
      }
    }

    fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError> {
      OpensslEsp.open(sa, datagram)
    }
  }

  #[test]
  #[ignore = "L4, 2 x 20 s"]
  fn that_cannot_take_some_datagrams_is_found() {
    let codec = Damaging::default();
    let damaged = Arc::clone(&codec.damaged);
    let (findings, engine) = judged_with_a_fault("hip_report_needed", codec, |_, _| ());
    let damaged = *damaged.lock().unwrap();
    assert!(damaged.forged >= 10, "{damaged:?}");
    assert_eq!(engine.measures.esp_drops, damaged, "{}", engine.summary());
    let esp = findings.iter().find(|finding| finding.what == "ESP");
    let text = &esp.expect("no finding about ESP").text;
    for kind in [
      format!("{} not authentic", damaged.forged),
      format!("{} old or repeated", damaged.replayed),
      format!("{} malformed", damaged.malformed),
    ] {
      assert!(text.contains(&kind), "{kind}: {text}");
    }
    let found = names(&findings);
    assert!(found.contains(&"lost outside the window"), "{found:?}");
  }
}

/// Whether the run is the engine's, for the rows in which openconnect does not
/// do what §8.5 expects.
fn is_ours(run: &Run) -> bool {
  run.client == Client::Engine
}

fn secs(seconds: f64) -> Duration {
  Duration::from_secs_f64(seconds)
}

/// Whether `duration` lies within `from..to` seconds.
fn within(duration: Duration, from: f64, to: f64) -> bool {
  (secs(from)..secs(to)).contains(&duration)
}

fn gap(run: &Run) -> Duration {
  run.measures.longest_gap_rtt.expect("no answer at all")
}

fn assert_gap_below(runs: &[Run], limit: f64) {
  for run in runs {
    assert!(gap(run) < secs(limit), "{}", run.summary());
  }
}

fn assert_gap_within(runs: &[Run], from: f64, to: f64) {
  for run in runs {
    assert!(within(gap(run), from, to), "{}", run.summary());
  }
}

/// The tunnel carried the pings, one every 50 ms, without a break.
fn assert_no_gap(runs: &[Run]) {
  assert_gap_below(runs, 0.2);
}

/// What §8.5 expects, where openconnect's gap can be longer.
fn assert_our_gap_at_most(runs: &[Run], limit: f64) {
  for run in runs.iter().filter(|run| is_ours(run)) {
    assert!(gap(run) <= secs(limit), "{}", run.summary());
  }
}

fn assert_running(runs: &[Run]) {
  for run in runs {
    assert_eq!(run.measures.end, None, "{}", run.summary());
    assert!(run.measures.answers > 0, "{}", run.summary());
  }
}

fn assert_stays_on_esp(runs: &[Run]) {
  for run in runs {
    assert_eq!(run.measures.switches, 0, "{}", run.summary());
  }
  assert_running(runs);
}

/// How the attempt ended within the run, and when.
fn end(run: &Run) -> (&str, Duration) {
  let (code, at) = run.measures.end.as_ref().unwrap_or_else(|| panic!("{}", run.summary()));
  (code.as_str(), *at)
}

fn exited(errno: i32) -> String {
  format!("Exited({})", -errno)
}

/// The attempt ended with `code` within `from..to` seconds.
fn assert_end(run: &Run, code: &str, from: f64, to: f64) {
  let (ended, at) = end(run);
  assert_eq!(ended, code, "{}", run.summary());
  assert!(within(at, from, to), "{}", run.summary());
}

fn requests(run: &Run, conn: usize) -> Vec<RequestKind> {
  run.records.requests_on(conn)
}

fn logged(run: &Run, text: &str) -> bool {
  run.log.iter().any(|line| line.contains(text))
}

/// When openconnect logged `text`, in seconds from the gateway's start.
fn logged_at(run: &Run, text: &str) -> Vec<f64> {
  run
    .log
    .iter()
    .filter(|line| line.contains(text))
    .filter_map(|line| line.split_whitespace().next()?.parse().ok())
    .collect()
}

/// `times` are `expected`, each within `slack` seconds.
fn assert_times(run: &Run, times: &[f64], expected: &[f64], slack: f64) {
  assert_eq!(times.len(), expected.len(), "{times:?}: {}", run.summary());
  for (time, expected) in times.iter().zip(expected) {
    assert!((time - expected).abs() < slack, "{times:?}: {}", run.summary());
  }
}

fn accepted(run: &Run, conn: usize) -> Duration {
  run.records.connections[conn].accepted
}

/// How long the client waited for the first answer on connection `conn`: up
/// to its next request there, or to its close.
fn first_wait(run: &Run, conn: usize) -> Duration {
  let connection = &run.records.connections[conn];
  let next = connection.requests.get(1).map(|request| request.at);
  next.or(connection.closed_by_client).expect("still waiting") - connection.requests[0].at
}

/// The gateway lost at least `count` ESP packets in each run.
fn assert_lost_at_the_gateway(runs: &[Run], count: u64) {
  for run in runs {
    let lost = run.records.esp.lost;
    assert!(lost >= count, "{lost} lost: {}", run.summary());
  }
}

/// P0020 leaves ESP only once six probes went unanswered and one probe was
/// answered after ESP came up; five answers, or no such answer, keep it. So
/// whether a seed of a loss row leaves ESP depends on which probes it loses.
/// A verdict within 10 min of a rekey keeps the tunnel on TLS until the next
/// login.
fn assert_lossy_verdicts_stay_on_tls(runs: &[Run]) {
  for run in runs {
    if run.measures.switches > 0 {
      assert!(logged(run, "ESP loses most packets"), "{}", run.summary());
      assert!(logged(run, "using HTTPS until the next login"), "{}", run.summary());
      assert_eq!(run.measures.time_back_to_esp, None, "{}", run.summary());
    }
  }
}

/// Each HIP check after the first ran on a connection of its own, beside
/// the tunnel, and the gateway took 7 s to answer the first of them.
fn assert_hip_checks_beside_the_tunnel(runs: &[Run]) {
  for run in runs {
    assert!(run.records.count(HIP_CHECK) >= 2, "{}", run.summary());
    assert_eq!(requests(run, 1), [HIP_CHECK], "{}", run.summary());
    assert!(first_wait(run, 1) > secs(6.9), "{}", run.summary());
    assert!(logged(run, "GlobalProtect HIP check done"), "{}", run.summary());
  }
}

fn hip_check_beside_esp(runs: &[Run]) {
  assert_no_gap(runs);
  assert_our_gap_at_most(runs, 0.1);
  assert_stays_on_esp(runs);
  assert_hip_checks_beside_the_tunnel(runs);
}

fn hip_check_beside_tls(runs: &[Run]) {
  assert_no_gap(runs);
  assert_our_gap_at_most(runs, 0.1);
  assert_running(runs);
  assert_hip_checks_beside_the_tunnel(runs);
}

fn rekey_beside_tls(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  assert!(runs[0].configs().len() >= 2, "{}", runs[0].summary());
  assert!(first_wait(&runs[0], 1) > secs(6.9), "{}", runs[0].summary());
  assert_our_gap_at_most(runs, 0.1);
  for run in runs {
    let rekey = [HIP_CHECK, GETCONFIG, HIP_CHECK, TUNNEL_GET];
    assert_eq!(requests(run, 1), rekey, "{}", run.summary());
  }
}

fn rekey_beside_esp_with_a_slow_gateway(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  for run in runs {
    assert_eq!(requests(run, 0), [GETCONFIG, HIP_CHECK]);
    assert_eq!(requests(run, 1), [HIP_CHECK, GETCONFIG, HIP_CHECK]);
    assert!(first_wait(run, 1) > secs(2.9), "{}", run.summary());
  }
}

fn total_silence(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 5.0, 9.5);
  for run in runs {
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 5.0, 9.0), "{}", run.summary());
    // Twice the 3 s of dead peer detection, and 1 s.
    assert!(!is_ours(run) || to_tls <= secs(7.0), "{}", run.summary());
  }
}

/// The outage took one reconnect, with one getconfig.
fn assert_one_reconnect(runs: &[Run]) {
  for run in runs {
    assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
    assert_eq!(run.measures.gateway_load.getconfigs, 2, "{}", run.summary());
  }
}

fn outage_18_s(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 18.0, 25.0);
  assert_one_reconnect(runs);
  for run in runs {
    let back = run.measures.time_back_to_esp.expect("ESP not back");
    assert!(back < secs(1.5), "{}", run.summary());
  }
}

fn outage_right_after_a_rekey(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 12.5, 15.0);
  for run in runs {
    // The time to TLS is that of the kernel's SYN, so it does not show how soon
    // the client noticed: twice the 3 s of dead peer detection after the last
    // packet, and with openconnect's clock up to 1 s more.
    let latest = if is_ours(run) { 26.1 } else { 27.1 };
    let dead = logged_at(run, "ESP detected dead peer");
    assert!(
      dead.len() == 1 && (25.9..latest).contains(&dead[0]),
      "{dead:?}: {}",
      run.summary()
    );
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 12.5, 15.0), "{}", run.summary());
    // With the rekey 18 s after the second configuration, which openconnect
    // makes up to a second earlier.
    let back = run.measures.time_back_to_esp.expect("ESP not back");
    assert!(within(back, 2.5, 5.0), "{}", run.summary());
    assert_eq!(run.measures.switches, 2, "{}", run.summary());
  }
}

fn loss_25_percent(runs: &[Run]) {
  assert_lost_at_the_gateway(runs, 150);
  assert_stays_on_esp(runs);
  assert_gap_below(runs, 1.0);
}

/// Both clients say once in ten minutes that ESP works after all, as the gateway
/// answers the fifth probe on one association while few packets come in (§3.8).
/// Only a new association in the same moment keeps the line back.
fn assert_five_answers_are_told(runs: &[Run]) {
  for run in runs {
    let mut answered: BTreeMap<Option<u32>, Vec<f64>> = BTreeMap::new();
    for arrival in &run.records.arrivals {
      // Those from 0 to 2 bring ESP up.
      if arrival.probe && arrival.echo.is_some_and(|(_, number)| number > 2) {
        let at = arrival.at.as_secs_f64();
        answered.entry(arrival.spi).or_default().push(at);
      }
    }
    let fifth = answered.values().filter_map(|at| at.get(4)).copied().reduce(f64::min);
    let told = logged_at(run, "Few ESP packets came in, but the gateway answered 5 of ");
    let shown = format!("told at {told:?}, the fifth answer at {fifth:?}");
    println!("{} seed {} with {}: {shown}", run.scenario, run.seed, run.client.name());
    assert_eq!(told.len(), logged_at(run, "Few ESP packets").len(), "{shown}");
    match (fifth, &told[..]) {
      (None, []) => {}
      (Some(fifth), [at]) => assert!((fifth - 0.01..fifth + 0.1).contains(at), "{shown}"),
      (Some(fifth), []) => {
        let configs = run.configs();
        let mut configs = configs.iter().map(Duration::as_secs_f64);
        assert!(configs.any(|at| (fifth - 0.01..fifth + 0.1).contains(&at)), "{shown}");
      }
      _ => panic!("{shown}"),
    }
  }
}

fn loss_60_percent(runs: &[Run]) {
  assert_lost_at_the_gateway(runs, 200);
  assert_five_answers_are_told(runs);
  assert_running(runs);
  assert_lossy_verdicts_stay_on_tls(runs);
  assert_gap_below(runs, 1.5);
}

fn loss_90_percent(runs: &[Run]) {
  assert_running(runs);
  assert!(runs.iter().any(|run| run.measures.switches > 0), "no lossy verdict");
  assert_lossy_verdicts_stay_on_tls(runs);
  assert_gap_below(runs, 5.0);
}

fn loss_95_percent(runs: &[Run]) {
  assert_running(runs);
  for run in runs {
    assert_eq!(run.measures.switches, 1, "a verdict in every seed: {}", run.summary());
    assert!(logged(run, "ESP loses most packets"), "{}", run.summary());
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 5.0, 30.0), "{}", run.summary());
  }
  assert_gap_below(runs, 6.0);
}

fn loss_answered_with_an_unknown_spi(runs: &[Run]) {
  assert_running(runs);
  assert!(runs.iter().any(|run| run.measures.switches > 0), "no lossy verdict");
  for run in runs {
    let departures = run.records.departures.iter();
    let unknown = departures.filter(|departure| departure.spi == Some(0xbad)).count();
    assert!(unknown > 100, "{unknown} answers on the SPI: {}", run.summary());
    if run.measures.switches > 0 {
      assert!(
        logged(run, "with an unknown SPI (last 0x00000bad)"),
        "{}",
        run.summary()
      );
    }
  }
  assert_gap_below(runs, 5.0);
}

fn one_way_traffic(runs: &[Run]) {
  assert_stays_on_esp(runs);
  assert_gap_within(runs, 29.0, 32.0);
  for run in runs {
    assert!(run.measures.longest_gap_up.unwrap() < secs(0.2), "{}", run.summary());
    assert!(
      logged(run, "Few ESP packets came in, but the gateway answered 5 of 5 probes"),
      "{}",
      run.summary()
    );
  }
}

/// The ESP answers the gateway sent under the inbound SPI of a configuration
/// before the latest one.
fn strays(run: &Run) -> usize {
  let configs = &run.records.configs;
  run
    .records
    .departures
    .iter()
    .filter(|departure| departure.carrier == Carrier::Esp)
    .filter(|departure| {
      let latest = configs.iter().rev().find(|config| config.at <= departure.at);
      latest.is_some_and(|config| config.s2c.as_ref().map(|sa| sa.spi) != departure.spi)
    })
    .count()
}

fn stray_packets_on_old_spis(runs: &[Run]) {
  assert_stays_on_esp(runs);
  assert_no_gap(runs);
  assert_our_gap_at_most(runs, 0.15);
  for run in runs {
    assert!(run.configs().len() >= 2, "{}", run.summary());
    assert!(strays(run) > 0, "no stray: {}", run.summary());
  }
}

fn upload_with_few_answers(runs: &[Run]) {
  assert_stays_on_esp(runs);
  assert_gap_below(runs, 1.0);
  for run in runs {
    // Three of four pings from 3 s on, and every probe.
    assert!(run.measures.lost > 500, "{}", run.summary());
    let (from, _) = run.window.expect("a fault window");
    let (arrivals, departures) = (run.records.arrivals.iter(), run.records.departures.iter());
    let probes = arrivals.filter(|probe| probe.probe && probe.at >= from).count();
    let answered = departures.filter(|answer| answer.probe && answer.at >= from).count();
    assert!(
      probes >= 6 && answered == 0,
      "{answered} of {probes} probes answered: {}",
      run.summary()
    );
  }
}

fn probes_answered_only_while_esp_comes_up(runs: &[Run]) {
  assert_running(runs);
  assert_gap_below(runs, 3.0);
  for run in runs {
    assert_eq!(requests(run, 0), [GETCONFIG, HIP_CHECK]);
    assert_eq!(requests(run, 1), [HIP_CHECK, GETCONFIG, HIP_CHECK], "the first rekey");
    assert_eq!(requests(run, 2), [TUNNEL_GET], "instead of ESP");
    assert_eq!(
      requests(run, 3),
      [HIP_CHECK, GETCONFIG, HIP_CHECK, TUNNEL_GET],
      "the second rekey"
    );
    let carriers: Vec<Carrier> = run.records.data().map(|arrival| arrival.carrier).collect();
    let first_tls = carriers.iter().position(|carrier| *carrier == Carrier::Tls).unwrap();
    assert!(
      carriers[first_tls..].iter().all(|carrier| *carrier == Carrier::Tls),
      "ESP came back"
    );
    assert_eq!(run.measures.switches, 1, "{}", run.summary());
  }
}

/// The tunnel carried the pings until the session ended; the last gap has the
/// logout in it.
fn assert_no_gap_before_the_end(runs: &[Run]) {
  assert_gap_below(runs, 0.3);
}

/// The background HIP check failed, its retry 60 s later failed too, and the
/// session ended with a logout and -EINVAL at about 74.5 s.
fn assert_hip_check_retried_then_given_up(runs: &[Run]) {
  assert_no_gap_before_the_end(runs);
  for run in runs {
    assert_eq!(requests(run, 1), [HIP_CHECK], "{}", run.summary());
    assert_eq!(requests(run, 2), [HIP_CHECK], "{}", run.summary());
    assert_eq!(requests(run, 3), [LOGOUT], "{}", run.summary());
    let retry = accepted(run, 2) - accepted(run, 1);
    assert!(within(retry, 59.5, 60.5), "{retry:?}: {}", run.summary());
    assert!(
      logged(run, "GlobalProtect HIP check failed; trying again in 60 seconds"),
      "{}",
      run.summary()
    );
    assert_end(run, &exited(libc::EINVAL), 73.0, 77.0);
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
  }
}

fn hip_check_dropped(runs: &[Run]) {
  assert_hip_check_retried_then_given_up(runs);
}

fn hip_check_redirected(runs: &[Run]) {
  assert_hip_check_retried_then_given_up(runs);
}

fn hip_check_refused(runs: &[Run]) {
  assert_no_gap_before_the_end(runs);
  for run in runs {
    assert_eq!(requests(run, 1), [HIP_CHECK], "{}", run.summary());
    assert_eq!(requests(run, 2), [LOGOUT], "no retry: {}", run.summary());
    assert_end(run, &exited(libc::EPERM), 13.0, 16.0);
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
  }
}

fn hip_report_needed(runs: &[Run]) {
  assert_running(runs);
  assert_no_gap(runs);
  for run in runs {
    assert_eq!(run.records.count(RequestKind::HipReport), 1, "{}", run.summary());
  }
}

fn gateway_gone_after_the_first_connection(runs: &[Run]) {
  assert_running(runs);
  assert_no_gap(runs);
  for run in runs {
    let failed = logged_at(run, "GlobalProtect HIP check failed; trying again in 60 seconds");
    assert_eq!(failed.len(), 2, "{failed:?}: {}", run.summary());
    assert!((13.0..17.0).contains(&failed[0]), "{failed:?}: {}", run.summary());
    assert!((failed[1] - failed[0] - 60.0).abs() < 0.5, "{failed:?}");
    assert_eq!(run.measures.gateway_load.connections, 1, "{}", run.summary());
  }
}

fn assert_given_up_after_30_s(runs: &[Run]) {
  for run in runs {
    assert_end(run, &exited(libc::EIO), 30.0, 33.0);
    assert_eq!(run.measures.gateway_load.logouts, 0, "{}", run.summary());
  }
}

fn silent_at_handshake(runs: &[Run]) {
  assert_given_up_after_30_s(runs);
}

fn silent_at_getconfig(runs: &[Run]) {
  assert_given_up_after_30_s(runs);
}

fn silent_at_hip_check(runs: &[Run]) {
  assert_given_up_after_30_s(runs);
}

fn no_listener(runs: &[Run]) {
  for run in runs {
    assert_end(run, &exited(libc::EIO), 0.0, 2.0);
  }
}

fn full_backlog(runs: &[Run]) {
  for run in runs {
    assert_end(run, &exited(libc::EIO), 10.0, 13.0);
  }
}

fn udp_port_unreachable(runs: &[Run]) {
  assert_running(runs);
  for run in runs {
    assert!(logged(run, "ESP receive error"), "{}", run.summary());
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(to_tls < secs(1.0), "{}", run.summary());
    assert_eq!(run.measures.switches, 1, "ESP not back: {}", run.summary());
    assert_eq!(
      run.transports.last().map(|(_, transport)| *transport),
      Some(Transport::Tls)
    );
    assert!(run.measures.lost <= 2, "{}", run.summary());
  }
}

fn unanswered_logout(runs: &[Run]) {
  for run in runs {
    assert_end(run, "Cancelled", 15.0, 17.5);
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert!(logged(run, "Logout failed."), "{}", run.summary());
  }
}

fn pause_and_disconnect_at_each_stage(runs: &[Run]) {
  let eio = exited(libc::EIO);
  let eintr = exited(libc::EINTR);
  for run in runs {
    // The client acts at 2 s in the setup, and at 5 s on a running tunnel.
    match run.scenario.as_str() {
      // Row 12 of design §3.17: the engine names the pause at each stage.
      "pause_at_handshake" | "pause_at_hip_check" if !is_ours(run) => assert_end(run, &eio, 2.0, 3.0),
      "pause_at_handshake" | "pause_at_hip_check" => assert_end(run, &eintr, 2.0, 3.0),
      "pause_at_getconfig" => assert_end(run, &eintr, 2.0, 3.0),
      "pause_on_a_running_tunnel" => {
        assert_running(slice::from_ref(run));
        assert_no_gap(slice::from_ref(run));
        let reconnect = *run.reconnects.first().expect("no reconnect");
        assert!(within(reconnect, 5.0, 5.5), "{}", run.summary());
      }
      "disconnect_on_a_running_tunnel" => assert_end(run, "Cancelled", 5.0, 6.0),
      _ => assert_end(run, "Cancelled", 2.0, 3.0),
    }
  }
}

fn pause_on_esp(runs: &[Run]) {
  assert_running(runs);
  for run in runs {
    let reconnect = *run.reconnects.first().expect("no reconnect");
    assert!(within(reconnect, 20.0, 20.5), "reconnected at once: {}", run.summary());
    if run.scenario == "pause_on_esp" {
      assert_eq!(run.measures.switches, 0, "ESP again: {}", run.summary());
      assert_no_gap(slice::from_ref(run));
    } else {
      assert_eq!(run.measures.switches, 1, "onto TLS: {}", run.summary());
      assert!(
        logged(run, "Failed to connect ESP tunnel; using HTTPS instead"),
        "{}",
        run.summary()
      );
      assert!(within(gap(run), 2.9, 3.5), "{}", run.summary());
      let to_tls = run.measures.time_to_tls.expect("no TLS");
      assert!(within(to_tls, 2.5, 4.0), "{}", run.summary());
    }
  }
}

fn getconfig_redirected_to_another_host(runs: &[Run]) {
  // openconnect asks for the configuration without following redirects.
  for run in runs {
    assert_end(run, &exited(libc::EINVAL), 0.0, 1.0);
    assert!(
      run
        .records
        .connections
        .iter()
        .all(|connection| connection.listener == 0),
      "{}",
      run.summary()
    );
  }
}

fn outage_on_tls(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 25.0, 28.0);
  assert_one_reconnect(runs);
  for run in runs {
    let dead_peer = logged_at(run, "GPST Dead Peer Detection detected dead peer!");
    assert_eq!(dead_peer.len(), 1, "{dead_peer:?}: {}", run.summary());
    assert!((15.0..17.5).contains(&dead_peer[0]), "{dead_peer:?}");
    let timed_out = logged_at(run, "Connection timed out");
    assert_times(run, &timed_out, &[dead_peer[0] + 10.0], 0.5);
    assert!(within(run.reconnects[0], 35.5, 37.5), "{}", run.summary());
  }
}

fn reconnect_budget_spent(runs: &[Run]) {
  for run in runs {
    let tries = logged_at(run, "/ssl-vpn/getconfig.esp");
    assert_times(run, &tries[1..], &[10.0, 20.0, 40.0, 70.0], 0.5);
    for wait in [
      "sleep 10s, remaining timeout 60s",
      "sleep 20s, remaining timeout 50s",
      "sleep 30s, remaining timeout 30s",
    ] {
      assert!(logged(run, wait), "{wait}: {}", run.summary());
    }
    assert!(logged(run, "Reconnect failed"), "{}", run.summary());
    assert!(logged(run, "Logout failed."), "{}", run.summary());
    assert_eq!(run.measures.gateway_load.logouts, 0, "{}", run.summary());
    assert_end(run, &exited(libc::EIO), 69.5, 72.0);
  }
}

fn refused_at_a_reconnect(runs: &[Run]) {
  for run in runs {
    assert!(
      logged(run, "Cookie is no longer valid, ending session"),
      "{}",
      run.summary()
    );
    assert_eq!(run.measures.gateway_load.getconfigs, 2, "one try: {}", run.summary());
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert_end(run, &exited(libc::EPERM), 10.0, 11.0);
  }
}

fn bad_credentials_at_a_reconnect(runs: &[Run]) {
  tried_again(runs);
}

/// openconnect has nothing to authenticate with, and -EINVAL does not end its
/// reconnect loop.
fn unauthorized_at_a_reconnect(runs: &[Run]) {
  tried_again(runs);
}

/// The first getconfig of the reconnect is refused, the second one, 10 s
/// later, brings the tunnel back.
fn tried_again(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 9.5, 11.0);
  for run in runs {
    assert_eq!(
      requests(run, 1),
      [GETCONFIG, GETCONFIG, HIP_CHECK, TUNNEL_GET],
      "{}",
      run.summary()
    );
    let tries = &run.records.connections[1].requests;
    assert!(
      within(tries[1].at - tries[0].at, 9.5, 11.0),
      "the second try 10 s after the first: {}",
      run.summary()
    );
    assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
    assert!(within(run.reconnects[0], 19.5, 21.0), "{}", run.summary());
  }
}

fn pause_during_the_reconnect_loop(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 4.5, 6.0);
  for run in runs {
    let tunnel = run.records.connections[1].tunnel.expect("no tunnel");
    assert!(within(tunnel, 15.0, 15.5), "up at the pause: {}", run.summary());
    assert_eq!(
      run.measures.gateway_load.getconfigs,
      2,
      "no try at 20 s: {}",
      run.summary()
    );
  }
}

fn rekey_policy_gateway(runs: &[Run]) {
  assert_running(runs);
  assert_no_gap(runs);
  for run in runs {
    let configs = run.configs();
    let rekeys: Vec<f64> = configs[1..].iter().map(|at| (*at - configs[0]).as_secs_f64()).collect();
    // openconnect keeps the rekey time in whole seconds.
    assert_times(run, &rekeys, &[15.0, 30.0, 45.0], 1.2);
    let connections = run.records.connections.len();
    assert!(
      (0..connections).all(|conn| requests(run, conn) != [HIP_CHECK]),
      "no HIP check beside the tunnel: {}",
      run.summary()
    );
  }
}

/// The rekeys, and the HIP checks beside the tunnel, in seconds from the
/// first configuration.
fn assert_rekeys_and_checks(runs: &[Run], rekeys: &[f64], checks: &[f64]) {
  assert_running(runs);
  assert_no_gap(runs);
  for run in runs {
    let configs = run.configs();
    let since = |at: Duration| (at - configs[0]).as_secs_f64();
    let times: Vec<f64> = configs[1..].iter().map(|at| since(*at)).collect();
    assert_times(run, &times, rekeys, 0.5);
    let connections = 0..run.records.connections.len();
    let beside = connections.filter(|conn| requests(run, *conn) == [HIP_CHECK]);
    let times: Vec<f64> = beside.map(|conn| since(accepted(run, conn))).collect();
    assert_times(run, &times, checks, 0.5);
  }
}

fn rekey_policy_lifetime(runs: &[Run]) {
  assert_rekeys_and_checks(runs, &[25.0, 50.0], &[20.0, 45.0]);
}

fn rekey_policy_interval(runs: &[Run]) {
  assert_rekeys_and_checks(runs, &[12.0, 24.0, 36.0, 48.0], &[]);
}

fn rekey_policy_off(runs: &[Run]) {
  assert_rekeys_and_checks(runs, &[], &[20.0, 40.0]);
}

/// The gateway drops the keys at 20 s. TLS takes over as in `total_silence`,
/// and 10 s later one rekey brings ESP back.
fn rekey_policy_on_loss(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 5.0, 9.5);
  for run in runs {
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 5.0, 7.0), "{}", run.summary());
    let asked = logged_at(run, "ESP was lost; fetching new keys in 10 seconds");
    let rekeys = logged_at(run, "GlobalProtect rekey due; preparing it beside the tunnel");
    assert!(asked.len() == 1 && rekeys.len() == 1, "{}", run.summary());
    assert_times(run, &rekeys, &[asked[0] + 10.0], 0.5);
    assert_eq!(run.configs().len(), 2, "{}", run.summary());
    let back = run.measures.time_back_to_esp.expect("ESP not back");
    assert!(back < secs(1.5), "{}", run.summary());
  }
}

/// The addresses, the DNS servers and the access routes the client set up.
fn assert_set_up_with(run: &Run, ip: &str, ipv6: Option<&str>, dns: Option<&str>, routes: &[&str]) {
  assert_eq!(run.variable("INTERNAL_IP4_ADDRESS"), Some(ip), "{}", run.summary());
  assert_eq!(run.variable("INTERNAL_IP6_ADDRESS"), ipv6, "{}", run.summary());
  assert_eq!(run.variable("INTERNAL_IP4_DNS"), dns, "{}", run.summary());
  assert_eq!(run.split_routes(), routes, "{}", run.summary());
}

/// The control requests of configuration `config` came `expected` seconds
/// after it, each with its time, and only the last was answered, or none.
fn assert_control_requests(run: &Run, config: u32, expected: &[f64], last_answered: bool) {
  let start = run.configs()[config as usize - 1];
  let requests = run.records.control_requests.iter();
  let requests = requests.filter(|request| request.config == config);
  for request in requests.clone() {
    assert!(
      run::has_its_time(request, run.started),
      "{request:?}: {}",
      run.summary()
    );
  }
  let (times, answered): (Vec<f64>, Vec<bool>) = requests
    .map(|request| ((request.at - start).as_secs_f64(), request.answered))
    .unzip();
  assert_times(run, &times, expected, 0.5);
  let unanswered = expected.len() - usize::from(last_answered);
  assert!(
    answered[..unanswered].iter().all(|answered| !answered),
    "{}",
    run.summary()
  );
  assert!(
    answered[unanswered..].iter().all(|answered| *answered),
    "{}",
    run.summary()
  );
}

/// Over TLS from the start, openconnect asks for its configuration twice and
/// the engine once (design §3.17, row 1), and neither for its addresses.
fn assert_no_control_request_but_getconfigs(run: &Run) {
  assert!(run.records.control_requests.is_empty(), "{}", run.summary());
  let getconfigs = if is_ours(run) { 1 } else { 2 };
  assert_eq!(run.measures.gateway_load.getconfigs, getconfigs, "{}", run.summary());
}

/// When the gateway handed out each configuration from `from` on, in
/// seconds.
fn configs_from(run: &Run, from: f64) -> Vec<f64> {
  let configs = run.configs().into_iter().map(|at| at.as_secs_f64());
  configs.filter(|at| *at >= from).collect()
}

/// openconnect fell back to TLS 5 s after the configuration, for want of an
/// answer to its three control requests; the tun came up a second later.
fn assert_tls_after_an_unanswered_exchange(run: &Run) {
  assert_control_requests(run, 1, &[0.0, 1.0, 2.0], false);
  let failed = "NLB tunnel-control failed: no valid response after 3 requests";
  assert_times(run, &logged_at(run, failed), &[3.0], 0.5);
  for line in [
    "NLB tunnel control did not complete after 3 request(s)",
    "Failed to connect ESP tunnel; using HTTPS instead",
  ] {
    assert_times(run, &logged_at(run, line), &[5.0], 0.5);
  }
  assert_eq!(
    run.transports.last().map(|(_, transport)| *transport),
    Some(Transport::Tls)
  );
  assert!(
    within(run.measures.first_answer.unwrap(), 5.0, 6.5),
    "{}",
    run.summary()
  );
}

/// openconnect's only access route on a full tunnel, to the private gateway;
/// the engine has none (design §3.18, N6).
fn private_route_alone(run: &Run) -> &'static [&'static str] {
  if is_ours(run) { &[] } else { &[PRIVATE_ROUTE] }
}

const PRIVATE_ROUTE: &str = "10.107.0.1/32";
const PRIVATE_ROUTE6: &str = "fd00:107::1/128";
const CONTROL_DNS: Option<&str> = Some("10.107.0.53 10.107.0.54");
const HS_KEY_NEEDED: &str = "NLB requires a 256-bit hs-key for the tunnel-control exchange";
const ESTABLISHED: &str = "NLB tunnel-control established: vip=10.107.0.108 inner_gw=10.107.0.1";

fn nlb_on_esp(runs: &[Run]) {
  assert_no_gap(runs);
  assert_stays_on_esp(runs);
  for run in runs {
    assert_control_requests(run, 1, &[0.0], true);
    let routes: &[&str] = if run.scenario == "nlb_on_esp" {
      &[PRIVATE_ROUTE, "10.1.0.0/16", "10.107.0.0/24"]
    } else {
      private_route_alone(run)
    };
    assert_set_up_with(run, VIP, None, CONTROL_DNS, routes);
    assert!(logged(run, ESTABLISHED), "{}", run.summary());
    assert!(run.measures.first_answer.unwrap() < secs(1.0), "{}", run.summary());
  }
}

fn nlb_answer_lost_twice(runs: &[Run]) {
  assert_no_gap(runs);
  assert_stays_on_esp(runs);
  for run in runs {
    assert_control_requests(run, 1, &[0.0, 1.0, 2.0], true);
    assert_set_up_with(run, VIP, None, CONTROL_DNS, private_route_alone(run));
    let first_answer = run.measures.first_answer.unwrap();
    assert!(within(first_answer, 2.0, 2.5), "{}", run.summary());
  }
}

fn nlb_without_an_answer(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  for run in runs {
    assert_tls_after_an_unanswered_exchange(run);
    assert_eq!(run.nlb_lines().len(), 1, "{}", run.summary());
    assert_set_up_with(run, VIP, None, None, private_route_alone(run));
  }
}

fn nlb_on_tls(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  for run in runs {
    assert_no_control_request_but_getconfigs(run);
    assert_eq!(run.nlb_lines().len(), 1, "{}", run.summary());
    assert_set_up_with(run, VIP, None, None, private_route_alone(run));
  }
}

fn nlb_on_tls_ipv6(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  for run in runs {
    assert_no_control_request_but_getconfigs(run);
    assert_eq!(run.nlb_lines().len(), 1, "{}", run.summary());
    let routes: &[&str] = if is_ours(run) {
      &[]
    } else {
      &[PRIVATE_ROUTE, PRIVATE_ROUTE6]
    };
    assert_set_up_with(run, VIP, Some(VIP6), None, routes);
  }
}

fn nlb_rekey(runs: &[Run]) {
  assert_no_gap(runs);
  assert_stays_on_esp(runs);
  for run in runs {
    assert_eq!(run.configs().len(), 3, "{}", run.summary());
    for config in 1..=3 {
      assert_control_requests(run, config, &[0.0], true);
    }
    assert_set_up_with(run, VIP, None, CONTROL_DNS, private_route_alone(run));
  }
}

fn nlb_outage_18_s(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 18.0, 25.0);
  for run in runs {
    let back = run.measures.time_back_to_esp.expect("ESP not back");
    assert!(back < secs(1.5), "{}", run.summary());
    let restoration = "NLB tunnel restoration did not receive a valid ESP response";
    assert!(logged(run, restoration), "{}", run.summary());
    for config in 1..=run.configs().len() as u32 {
      assert_control_requests(run, config, &[0.0], true);
    }
    assert_eq!(run.configs().len(), 2, "{}", run.summary());
  }
}

fn nlb_pause(runs: &[Run]) {
  assert_no_gap(runs);
  assert_stays_on_esp(runs);
  for run in runs {
    let reconnect = *run.reconnects.first().expect("no reconnect");
    assert!(within(reconnect, 20.0, 20.5), "reconnected at once: {}", run.summary());
    assert_control_requests(run, 1, &[0.0], true);
    assert_eq!(run.configs().len(), 1, "{}", run.summary());
    let restored = "NLB tunnel restored by ESP keepalive; tunnel-control exchange not required";
    assert_times(run, &logged_at(run, restored), &[20.0], 0.5);
  }
}

/// The first try of the only reconnect, at `from` seconds, brought the tunnel
/// back.
fn assert_reconnects_at_once(run: &Run, from: f64) {
  assert_running(slice::from_ref(run));
  assert_gap_below(slice::from_ref(run), 0.5);
  assert_eq!(configs_from(run, from - 0.5).len(), 1, "one try: {}", run.summary());
  assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
  assert!(within(run.reconnects[0], from, from + 1.0), "{}", run.summary());
}

/// N2 of design §3.18.
fn nlb_110_line_without_elements(runs: &[Run]) {
  for run in runs {
    let lines = run.nlb_lines();
    assert!(lines[0] < secs(10.0), "{}", run.summary());
    if is_ours(run) {
      assert_set_up_with(run, VIP, None, None, private_route_alone(run));
      assert!(run.records.control_requests.is_empty(), "{}", run.summary());
      assert!(!logged(run, HS_KEY_NEEDED), "{}", run.summary());
      assert_reconnects_at_once(run, 10.0);
      assert_eq!(lines.len(), 2, "{}", run.summary());
      continue;
    }
    assert_eq!(lines.len(), 1, "{}", run.summary());
    assert_set_up_with(run, VIP, None, None, private_route_alone(run));
    assert!(run.records.control_requests.is_empty(), "{}", run.summary());
    let tries = [10.0, 20.0, 40.0];
    assert_times(run, &configs_from(run, 9.5), &tries, 0.5);
    assert_times(run, &logged_at(run, HS_KEY_NEEDED), &tries, 0.5);
    assert_times(run, &logged_at(run, "Reconnect failed"), &[40.0], 0.5);
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert_end(run, &exited(libc::EINVAL), 39.5, 42.0);
  }
}

/// N4 of design §3.18: openconnect's address is the getconfig's `gw-address`.
fn nlb_plain_start_tunnel(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  for run in runs {
    assert_tls_after_an_unanswered_exchange(run);
    assert!(run.nlb_lines().is_empty(), "{}", run.summary());
    assert_eq!(run.records.count(TUNNEL_GET), 1, "{}", run.summary());
    let address = if is_ours(run) { "10.0.0.2" } else { "10.99.0.1" };
    assert_set_up_with(run, address, None, None, &[]);
  }
}

/// N3 of design §3.18.
fn nlb_incomplete(runs: &[Run]) {
  for run in runs {
    assert!(logged(run, HS_KEY_NEEDED), "{}", run.summary());
    if is_ours(run) {
      assert_running(slice::from_ref(run));
      assert_no_gap(slice::from_ref(run));
      assert_eq!(
        requests(run, 0),
        [GETCONFIG, HIP_CHECK, TUNNEL_GET],
        "{}",
        run.summary()
      );
      assert!(run.records.control_requests.is_empty(), "{}", run.summary());
      assert_set_up_with(run, VIP, None, None, private_route_alone(run));
      continue;
    }
    let all_requests = run.records.requests_per_connection();
    assert_eq!(
      all_requests,
      [[GETCONFIG]],
      "no HIP check, no logout: {}",
      run.summary()
    );
    assert!(run.environment.is_none(), "a tun: {}", run.summary());
    assert_eq!(run.measures.first_answer, None, "{}", run.summary());
    assert_end(run, &exited(libc::EINVAL), 0.0, 1.0);
  }
}

/// N5 of design §3.18.
fn nlb_first_address_repeated(runs: &[Run]) {
  for run in runs {
    let (dns, from) = if run.scenario == "nlb_first_address_repeated" {
      (None, 9.5)
    } else {
      (CONTROL_DNS, 14.0)
    };
    assert_set_up_with(run, VIP, None, dns, private_route_alone(run));
    if is_ours(run) {
      assert!(!logged(run, "different Legacy IP"), "{}", run.summary());
      assert_reconnects_at_once(run, from + 0.5);
      continue;
    }
    let different = "Reconnect gave different Legacy IP address (10.0.0.2 != 10.107.0.108)";
    assert!(logged(run, different), "{}", run.summary());
    assert_eq!(configs_from(run, from).len(), 1, "one try: {}", run.summary());
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert_end(run, &exited(libc::EPERM), from, from + 1.5);
  }
}

fn proxy(run: &Run) -> &ProxyRun {
  run.proxy.as_ref().expect("a run without a proxy")
}

/// The scenario `name` of the row.
fn named<'a>(runs: &'a [Run], name: &str) -> &'a Run {
  let mut runs = runs.iter();
  runs
    .find(|run| run.scenario == name)
    .unwrap_or_else(|| panic!("no {name}"))
}

/// What an HTTP proxy got on each request: its connection, whether the login
/// came with it and was taken, and the status.
fn connects(run: &Run) -> Vec<(usize, Option<bool>, Option<u16>)> {
  let requests = proxy(run).records.requests.iter();
  let connects = requests.map(|request| match &request.exchange {
    Exchange::Connect { login, answer, .. } => (request.conn, login.map(|login| login.taken), *answer),
    Exchange::Socks5 { .. } => panic!("SOCKS5 to an HTTP proxy"),
  });
  connects.collect()
}

/// What a SOCKS5 proxy got on each connection: the methods, whether the login
/// was taken, the address type, and the answer.
type Socks = (Vec<u8>, Option<bool>, Option<u8>, Option<u8>);

fn socks(run: &Run) -> Vec<Socks> {
  let requests = proxy(run).records.requests.iter();
  let exchanges = requests.map(|request| match &request.exchange {
    Exchange::Socks5 {
      methods,
      login,
      target,
      answer,
      ..
    } => (
      methods.clone(),
      login.map(|login| login.taken),
      target.as_ref().map(|(kind, _)| *kind),
      *answer,
    ),
    Exchange::Connect { .. } => panic!("an HTTP proxy in place of SOCKS5"),
  });
  exchanges.collect()
}

/// The host and port of each request to connect.
fn targets(run: &Run) -> Vec<String> {
  let seen = proxy(run);
  let targets = seen.records.requests.iter().map(|request| match &request.exchange {
    Exchange::Connect { target, .. } => target.clone(),
    Exchange::Socks5 { target, .. } => target.as_ref().expect("no CONNECT").1.clone(),
  });
  targets.map(|target| seen.without_ports(&target)).collect()
}

fn logins(run: &Run) -> Vec<Login> {
  let requests = proxy(run).records.requests.iter();
  let logins = requests.filter_map(|request| match &request.exchange {
    Exchange::Connect { login, .. } | Exchange::Socks5 { login, .. } => *login,
  });
  logins.collect()
}

/// The requests of a setup without a HIP report.
const SET_UP: &[RequestKind] = &[GETCONFIG, HIP_CHECK, TUNNEL_GET];
const NOT_OPENED_BY_PROXY: &str = "Failed to open HTTPS connection to gateway.gp-testgw.test";

/// The last error line of a tunnel that had no trouble: a gateway of these
/// rows gives no MTU, so it is that of loopback less what TLS takes.
fn esp_is_off(run: &Run) -> String {
  format!("No MTU received. Calculated {} for SSL tunnel. ESP disabled", mtu(run))
}

fn mtu(run: &Run) -> u32 {
  if proxy(run).ip.is_ipv6() { 65459 } else { 65478 }
}

/// The error line for the user, and what the script that watches a run reports
/// of it (design §6.5), both with names for the ports.
fn assert_tells(run: &Run, last_error: Option<&str>, events: &[&str]) {
  let told = run.last_error_line.as_deref().map(|line| run.without_ports(line));
  assert_eq!(told.as_deref(), last_error, "{}", run.summary());
  let reported: Vec<String> = watch::events(run).into_iter().map(|(_, event)| event).collect();
  assert_eq!(reported, events, "{}", run.summary());
}

/// The requests to the gateway `host` that are not, byte for byte, the golden
/// vector of their kind. The address that a getconfig prefers is that of the
/// cookie in the first one, and the tunnel's in the later ones.
fn unlike_the_vectors(run: &Run, host: &str) -> Vec<String> {
  let recorded = vectors::requests("linux");
  let gateway = format!("{host}:{}", run.gateway_port);
  let requests = run
    .records
    .connections
    .iter()
    .flat_map(|connection| &connection.requests);
  let mut configured = false;
  let unlike = requests.filter_map(|request| {
    let later = usize::from(request.kind == GETCONFIG && configured);
    configured |= request.kind == GETCONFIG;
    let kind = format!("{:?}", request.kind);
    let mut of_its_kind = recorded.iter().filter(|(recorded, _)| *recorded == kind);
    let (_, expected) = of_its_kind.nth(later).unwrap_or_else(|| panic!("no vector of {kind}"));
    let expected = String::from_utf8_lossy(expected).replace("{gateway}", &gateway);
    let sent = String::from_utf8_lossy(&request.http.raw);
    (sent != expected).then(|| format!("{kind}: {sent:?}, not {expected:?}"))
  });
  unlike.collect()
}

/// The tunnel to the gateway `host` came up at once, over TLS and nothing else,
/// with what the gateway gave. In the settings and in the environment of the
/// script the gateway's address is the proxy's, which has to stay outside the
/// tunnel (design §3.19).
fn assert_set_up(run: &Run, host: &str) {
  assert_eq!(unlike_the_vectors(run, host), [""; 0], "{}", run.summary());
  let first_answer = run.measures.first_answer.expect("no answer at all");
  assert!(first_answer < secs(1.0), "{}", run.summary());
  let transports: Vec<Transport> = run.transports.iter().map(|(_, transport)| *transport).collect();
  assert_eq!(transports, [Transport::Tls], "{}", run.summary());
  let mut arrivals = run.records.arrivals.iter();
  assert!(
    !arrivals.any(|arrival| arrival.carrier == Carrier::Esp),
    "{}",
    run.summary()
  );
  assert_eq!(run.records.esp, Default::default(), "{}", run.summary());

  let (address, outside, mtu) = ("10.0.0.2", proxy(run).ip.to_string(), mtu(run));
  let configuration = Configuration {
    interface: "(script)".to_owned(),
    ipv4: Some(InterfaceAddress {
      address: address.to_owned(),
      prefix_length: 32,
    }),
    gateway_ip: Some(outside.clone()),
    mtu: Some(mtu),
    ..Configuration::default()
  };
  assert_eq!(run.configuration, Some(configuration), "{}", run.summary());
  let session = VpnSessionInfo {
    tun_iface: Some("(script)".to_owned()),
    ipv4: Some(address.to_owned()),
    ..VpnSessionInfo::default()
  };
  assert_eq!(run.session, Some(session), "{}", run.summary());
  let given = observed::given(run.environment.as_ref().expect("the tun program did not run"));
  let (mtu, process) = (mtu.to_string(), std::process::id().to_string());
  let expected = [
    ("CISCO_CSTP_OPTIONS", "netmask=255.255.255.255\nipaddr=10.0.0.2"),
    ("INTERNAL_IP4_ADDRESS", address),
    ("INTERNAL_IP4_MTU", &mtu),
    ("INTERNAL_IP4_NETADDR", address),
    ("INTERNAL_IP4_NETMASK", "255.255.255.255"),
    ("INTERNAL_IP4_NETMASKLEN", "32"),
    ("LOG_LEVEL", "3"),
    ("VPNGATEWAY", &outside),
    ("VPNPID", &process),
  ];
  let expected = expected.map(|(name, value)| (name.to_owned(), OsString::from(value)));
  assert_eq!(given, BTreeMap::from(expected), "{}", run.summary());
}

/// The tunnel to the gateway `host` came up through the proxy, as every one of
/// the gateway's connections did, and the client ran to the end and logged out.
/// The gateway got `requests`, the pings were answered, and the counters have
/// each of them.
fn assert_works(run: &Run, host: &str, requests: &[&[RequestKind]]) {
  assert_running(slice::from_ref(run));
  assert_set_up(run, host);
  assert_eq!(run.records.requests_per_connection(), requests, "{}", run.summary());
  assert_eq!(past_the_proxy(run), 0, "{}", run.summary());
  assert!(
    run.measures.answers * 20 >= run.device.sent.len() * 19,
    "{}",
    run.summary()
  );
  let counted = "in: 84.0 bytes a packet, the device's: true; out: 84.0 bytes a packet, the device's: true";
  let ours = Observed::of(run).counters.map(Counters::summary);
  assert_eq!(ours.as_deref(), Some(counted), "{}", run.summary());
  let ended = run.end_after_run.as_ref().map(|(end, _)| *end);
  assert_eq!(ended, Some(ConnectEnd::Cancelled), "{}", run.summary());
}

fn assert_quick_answers(run: &Run) {
  let slowest = run.measures.rtt_p99.expect("no answer at all");
  assert!(slowest <= secs(0.05), "{}", run.summary());
}

/// One setup, some pings and a logout, with nothing to tell of them.
fn assert_just_works(run: &Run, host: &str) {
  assert_works(run, host, &[SET_UP, &[LOGOUT]]);
  assert_no_gap(slice::from_ref(run));
  assert_quick_answers(run);
  assert_eq!(run.reconnects, [], "{}", run.summary());
  assert_tells(run, Some(&esp_is_off(run)), &[]);
  let target = format!("{host}:<gateway port>");
  assert!(targets(run).iter().all(|asked| *asked == target), "{}", run.summary());
}

/// The gateway closed the tunnel at 3 s, and the one reconnect had it back at
/// `at` seconds. The pings of the outage were answered then, but for at most two
/// that the close cut off, and the others at once.
fn assert_comes_back(run: &Run, at: f64) {
  assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
  let reconnected = run.reconnects[0];
  assert!(within(reconnected, at - 0.5, at + 1.0), "{}", run.summary());
  let outage = at - 3.0;
  assert_gap_within(slice::from_ref(run), outage - 0.5, outage + 1.0);
  let to_tls = run.measures.time_to_tls.expect("no ping after the outage");
  assert!(within(to_tls, outage - 0.5, outage + 1.0), "{}", run.summary());
  for answer in &run.device.answers {
    let due = if answer.sent < secs(2.9) {
      answer.sent
    } else {
      answer.sent.max(reconnected)
    };
    assert!(answer.received < due + secs(0.2), "{answer:?}: {}", run.summary());
  }
  assert!(run.measures.lost <= 2, "{}", run.summary());
}

/// How many of the gateway's connections the proxy did not open.
fn past_the_proxy(run: &Run) -> usize {
  run.records.connections.len() - proxy(run).records.opened.len()
}

/// No tunnel came up, and the gateway got no request, and no connection but
/// those of the proxy.
fn assert_never_up(run: &Run) {
  assert_eq!(run.measures.answers, 0, "{}", run.summary());
  assert_eq!(run.transports, [], "{}", run.summary());
  assert_eq!(run.reconnects, [], "{}", run.summary());
  let given = [
    run.configuration.is_some(),
    run.session.is_some(),
    run.environment.is_some(),
  ];
  assert_eq!(given, [false; 3], "{}", run.summary());
  let requests = run.records.requests_per_connection();
  assert_eq!(requests.concat(), [], "{}", run.summary());
  assert_eq!(past_the_proxy(run), 0, "{}", run.summary());
}

/// The setup failed at the proxy between `from` and `to` seconds, with
/// `errors` before the line that says so.
fn assert_fails_within(run: &Run, errors: &[&str], from: f64, to: f64) {
  assert_end(run, &exited(libc::EIO), from, to);
  assert_never_up(run);
  let mut lines: Vec<String> = run.errors.iter().map(|line| run.without_ports(line)).collect();
  let end = lines.pop();
  assert_eq!(
    end.as_deref(),
    Some("Connecting the tunnel failed: the gateway is out of reach"),
    "{}",
    run.summary()
  );
  assert_eq!(lines, errors, "{}", run.summary());
}

/// It failed at once and without a connection to the gateway, because the proxy
/// did what `refusal` says, of which the script reports `event`.
fn assert_fails(run: &Run, refusal: &str, event: &str) {
  let reason = format!("The proxy 127.0.0.2:<proxy port> {refusal}");
  assert_fails_within(run, &[&reason, NOT_OPENED_BY_PROXY], 0.0, 1.0);
  assert_eq!(proxy(run).records.opened.len(), 0, "{}", run.summary());
  let event = format!("PROBLEM The proxy 127.0.0.2:<proxy port> {event}");
  assert_tells(run, Some(&reason), &[&event]);
}

/// The HIP check and the rekey go beside the tunnel, for which the gateway
/// takes 2 s each.
fn assert_checks_and_rekeys(run: &Run) {
  const FIRST: &[RequestKind] = &[GETCONFIG, HIP_CHECK, HIP_REPORT, TUNNEL_GET];
  const CHECK: &[RequestKind] = &[HIP_CHECK, HIP_REPORT];
  let rekey = [CHECK, FIRST].concat();
  assert_works(run, HOST, &[FIRST, CHECK, &rekey, &[LOGOUT]]);
  assert_no_gap(slice::from_ref(run));
  assert_quick_answers(run);
  assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
  assert!(within(run.reconnects[0], 13.5, 15.0), "{}", run.summary());
  let events = [
    "event HIP report submitted",
    "event HIP check due",
    "event HIP report submitted",
    "event HIP check done",
    "event rekey due",
    "event HIP report submitted",
    "event rekey due",
    "event HIP report submitted",
    "event Tunnel re-established",
  ];
  assert_tells(run, Some(&esp_is_off(run)), &events);
  assert_eq!(proxy(run).records.datagrams, Some(Vec::new()), "{}", run.summary());
}

/// What an HTTP proxy that asks for the login sees on `connections`
/// connections it keeps open.
fn asked_each_time(connections: usize) -> Vec<(usize, Option<bool>, Option<u16>)> {
  let asked = |conn| [(conn, None, Some(407)), (conn, Some(true), Some(200))];
  (0..connections).flat_map(asked).collect()
}

/// What a SOCKS5 proxy sees that takes the login, or no login.
fn granted(login: bool) -> Socks {
  let methods = if login { vec![0, 2] } else { vec![0] };
  (methods, login.then_some(true), Some(3), Some(0))
}

fn proxy_http(runs: &[Run]) {
  runs.iter().for_each(assert_checks_and_rekeys);
  let open: Vec<_> = (0..4).map(|conn| (conn, None, Some(200))).collect();
  assert_eq!(connects(&runs[0]), open);
  assert_eq!(connects(&runs[1]), asked_each_time(4));

  let head = "CONNECT gateway.gp-testgw.test:<gateway port> HTTP/1.1\r\nHost: gateway.gp-testgw.test:<gateway port>\r\n\
              User-Agent: PAN GlobalProtect\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\
              Accept-Encoding: identity\r\n";
  let without = format!("{head}\r\n");
  let with = format!("{head}Proxy-Authorization: Basic {{credentials}}\r\n\r\n");
  for (run, expected) in runs.iter().zip([vec![&*without; 4], [&*without, &*with].repeat(4)]) {
    let seen = proxy(run);
    let sent = seen.records.requests.iter().map(|request| match &request.exchange {
      Exchange::Connect { request, .. } => seen.without_ports(request),
      Exchange::Socks5 { .. } => panic!("SOCKS5 to an HTTP proxy"),
    });
    assert_eq!(sent.collect::<Vec<String>>(), expected);
  }
}

fn proxy_socks5(runs: &[Run]) {
  runs.iter().for_each(assert_checks_and_rekeys);
  assert_eq!(socks(&runs[0]), vec![granted(false); 4]);
  assert_eq!(socks(&runs[1]), vec![granted(true); 4]);
}

/// A name and an address alike go to the proxy as they stand in the URL. SOCKS5
/// has a type for each: 3 for a name, 1 and 4 for an address.
fn proxy_addresses(runs: &[Run]) {
  for (name, host, kind) in [
    ("proxy_http_for_an_ipv4_address", "127.0.0.1", None),
    ("proxy_http_for_an_ipv6_address", "[::1]", None),
    ("proxy_socks5_for_an_ipv4_address", "127.0.0.1", Some(1)),
    ("proxy_socks5_for_an_ipv6_address", "[::1]", Some(4)),
    ("proxy_http_on_ipv6", HOST, None),
    ("proxy_socks5_on_ipv6", HOST, Some(3)),
  ] {
    let run = named(runs, name);
    assert_just_works(run, host);
    match kind {
      Some(kind) => assert_eq!(socks(run), vec![(vec![0], None, Some(kind), Some(0)); 2], "{name}"),
      None => assert_eq!(connects(run), [0, 1].map(|conn| (conn, None, Some(200))), "{name}"),
    }
  }
}

/// The login goes on a new connection when the 407 says that this one closes,
/// and when it has no plain length of its body, which is then not read (design
/// §3.19).
fn proxy_407_forms(runs: &[Run]) {
  for run in runs {
    assert_just_works(run, HOST);
    let on_a_new_one = [
      (0, None, Some(407)),
      (1, Some(true), Some(200)),
      (2, None, Some(407)),
      (3, Some(true), Some(200)),
    ];
    assert_eq!(connects(run), on_a_new_one, "{}", run.scenario);
  }
}

fn proxy_answer_forms(runs: &[Run]) {
  for run in runs {
    assert_just_works(run, HOST);
  }
  let run = named(runs, "proxy_http_byte_by_byte");
  assert_eq!(connects(run), asked_each_time(2));
  let run = named(runs, "proxy_socks5_byte_by_byte");
  assert_eq!(socks(run), vec![granted(true); 2]);
  for name in [
    "proxy_socks5_bound_to_ipv6",
    "proxy_socks5_bound_to_a_name_of_127",
    "proxy_socks5_bound_to_a_name_of_128",
    "proxy_socks5_bound_to_a_name_of_255",
  ] {
    assert_eq!(socks(named(runs, name)), vec![granted(false); 2], "{name}");
  }

  let run = named(runs, "proxy_http_answers_with_a_cookie");
  let requests = run
    .records
    .connections
    .iter()
    .flat_map(|connection| &connection.requests);
  let cookies: Vec<_> = requests
    .map(|request| (request.kind, request.http.header("Cookie")))
    .collect();
  let without = [GETCONFIG, HIP_CHECK, TUNNEL_GET, LOGOUT].map(|kind| (kind, None));
  assert_eq!(cookies, without);
}

/// The proxy names another host with each answer, and the gateway refuses the
/// first getconfig of the reconnect, on a connection that stays. The next one
/// still goes to the gateway.
fn proxy_names_another_host(runs: &[Run]) {
  let run = &runs[0];
  let reconnect = [&[GETCONFIG][..], SET_UP].concat();
  assert_works(run, HOST, &[SET_UP, &reconnect, &[LOGOUT]]);
  assert_comes_back(run, 13.0);
  let events = ["event remaining timeout", "event Tunnel re-established"];
  assert_tells(run, Some("Unexpected empty response body from server"), &events);
  assert_eq!(targets(run), ["gateway.gp-testgw.test:<gateway port>"; 3]);
  let open: Vec<_> = (0..3).map(|conn| (conn, None, Some(200))).collect();
  assert_eq!(connects(run), open);
}

/// From the first getconfig of the reconnect on, the session is at the host
/// that the gateway named. The proxy gets no word of a name that SOCKS5 cannot
/// carry, at the try and at the logout.
fn proxy_redirected_to_a_long_name(runs: &[Run]) {
  assert_eq!(runs.len(), proxies::LONG_NAMES.len());
  for (run, len) in runs.iter().zip(proxies::LONG_NAMES) {
    assert_set_up(run, HOST);
    assert_quick_answers(run);
    assert_eq!(run.reconnects, [], "{}", run.summary());
    assert_eq!(
      run.records.requests_per_connection(),
      [SET_UP, &[GETCONFIG]],
      "{}",
      run.summary()
    );
    let (last, reason) = if len <= 255 {
      (
        (vec![0], None, Some(3), Some(4)),
        "did not connect to the gateway: SOCKS5 error 4, host unreachable",
      )
    } else {
      (
        (Vec::new(), None, None, None),
        "did not connect to the gateway: its name is longer than 255 bytes",
      )
    };
    assert_eq!(socks(run), [granted(false), granted(false), last.clone(), last]);
    let reasons = logged_at(run, reason);
    assert_times(run, &reasons, &[13.0, 13.0], 1.0);
    let not_connected = "PROBLEM The proxy 127.0.0.2:<proxy port> did not connect";
    let events = [
      "event remaining timeout",
      not_connected,
      "PROBLEM Reconnect failed",
      not_connected,
      "PROBLEM Logout failed",
    ];
    assert_tells(run, Some("Reconnect failed"), &events);
    assert_end(run, &exited(libc::EIO), 12.5, 14.0);
  }
}

/// The bytes go to TLS, which fails on them.
fn proxy_bytes_behind_the_answer(runs: &[Run]) {
  for run in runs {
    let errors = ["SSL connection failure: wrong version number", NOT_OPENED_BY_PROXY];
    assert_fails_within(run, &errors, 0.0, 1.0);
    assert_tells(run, Some(NOT_OPENED_BY_PROXY), &[]);
    assert_eq!(proxy(run).records.opened.len(), 1, "{}", run.summary());
  }
}

/// The password goes out once.
fn proxy_wrong_password(runs: &[Run]) {
  for run in runs {
    assert_fails(run, "refused the user name or password", "refused");
    let given: Vec<_> = logins(run).into_iter().map(|login| login.hash).collect();
    assert_eq!(given, [proxies::wrong_login().hash()], "{}", run.summary());
  }
  let run = named(runs, "proxy_http_wrong_password");
  assert_eq!(connects(run), [(0, None, Some(407)), (0, Some(false), Some(407))]);
  let run = named(runs, "proxy_socks5_wrong_password");
  assert_eq!(socks(run), [(vec![0, 2], Some(false), None, None)]);
}

/// No password goes out: there is none, or the proxy offers no scheme for it.
fn proxy_asks_for_a_login(runs: &[Run]) {
  let needed = "asks for a user name and password";
  for (name, reason) in [
    ("proxy_http_asks_for_a_password", needed),
    (
      "proxy_http_asks_for_ntlm_or_digest",
      "asks for NTLM or Digest authentication, which is not supported",
    ),
  ] {
    let run = named(runs, name);
    assert_fails(run, reason, "asks for");
    assert_eq!(connects(run), [(0, None, Some(407))], "{name}");
  }
  for (name, methods, reason) in [
    ("proxy_socks5_asks_for_a_password", vec![0], needed),
    (
      "proxy_socks5_takes_no_method",
      vec![0, 2],
      "asks for an unknown kind of authentication, which is not supported",
    ),
  ] {
    let run = named(runs, name);
    assert_fails(run, reason, "asks for");
    assert_eq!(socks(run), [(methods, None, None, None)], "{name}");
  }
  let run = named(runs, "proxy_http_asks_for_basic_among_others");
  assert_just_works(run, HOST);
  assert_eq!(connects(run), asked_each_time(2));
}

fn proxy_refuses(runs: &[Run]) {
  let run = named(runs, "proxy_http_answers_502");
  assert_fails(
    run,
    "did not connect to the gateway: HTTP 502 Bad Gateway",
    "did not connect",
  );
  assert_eq!(connects(run), [(0, None, Some(502))]);
  let run = named(runs, "proxy_socks5_answers_5");
  assert_fails(
    run,
    "did not connect to the gateway: SOCKS5 error 5, connection refused by destination host",
    "did not connect to the gateway: SOCKS5 error 5, connection refused",
  );
  assert_eq!(socks(run), [(vec![0], None, Some(3), Some(5))]);
}

/// One connection, and no second try.
fn proxy_closes(runs: &[Run]) {
  for run in runs {
    assert_fails(
      run,
      "did not connect to the gateway: it closed the connection",
      "did not connect",
    );
    assert_eq!(proxy(run).records.connections.len(), 1, "{}", run.scenario);
  }
}

/// The 30 s of the request cover the proxy's handshake.
fn proxy_silent(runs: &[Run]) {
  for name in ["proxy_http_silent", "proxy_socks5_silent"] {
    let run = named(runs, name);
    let reason = "The proxy 127.0.0.2:<proxy port> did not answer the request for the gateway within 30 s";
    assert_fails_within(run, &[reason], 29.5, 31.5);
    assert_tells(run, Some(reason), &["PROBLEM no answer in time"]);
    assert_eq!(proxy(run).records.connections.len(), 1, "{name}");
  }
  // A disconnect at 2 s ends the wait.
  for name in [
    "proxy_http_silent_and_a_disconnect",
    "proxy_socks5_silent_and_a_disconnect",
  ] {
    let run = named(runs, name);
    assert_end(run, "Cancelled", 2.0, 2.5);
    assert_never_up(run);
    assert!(!logged(run, "SSL negotiation"), "{}", run.summary());
    assert_tells(run, None, &[]);
  }
}

/// The tries of the reconnect, at 3, 13 and 33 s: two are refused, and the
/// third one brings the tunnel back.
fn proxy_gone_for_18_s(runs: &[Run]) {
  let run = &runs[0];
  assert_works(run, HOST, &[SET_UP, SET_UP, &[LOGOUT]]);
  assert_comes_back(run, 33.0);
  let refused = logged_at(run, "Failed to reconnect to proxy 127.0.0.2: Connection refused");
  assert_times(run, &refused, &[3.0, 13.0], 0.5);
  let events = [
    "PROBLEM Failed to reconnect",
    "event remaining timeout",
    "PROBLEM Failed to reconnect",
    "event remaining timeout",
    "event Tunnel re-established",
  ];
  assert_tells(run, Some(NOT_OPENED_BY_PROXY), &events);
  assert_eq!(connects(run), asked_each_time(3), "{}", run.summary());
}

/// The proxy refuses the password at the first try of the reconnect, and gets
/// it again at the next one.
fn proxy_password_refused_once(runs: &[Run]) {
  for run in runs {
    assert_works(run, HOST, &[SET_UP, SET_UP, &[LOGOUT]]);
    assert_comes_back(run, 13.0);
    let events = [
      "PROBLEM The proxy 127.0.0.2:<proxy port> refused",
      "event remaining timeout",
      "event Tunnel re-established",
    ];
    let refused = "The proxy 127.0.0.2:<proxy port> refused the user name or password";
    assert_tells(run, Some(refused), &events);
  }
  let run = named(runs, "proxy_http_password_refused_once");
  let mut asked = asked_each_time(4);
  asked[3] = (1, Some(false), Some(407));
  assert_eq!(connects(run), asked, "{}", run.summary());
  let run = named(runs, "proxy_socks5_password_refused_once");
  let refused = (vec![0, 2], Some(false), None, None);
  assert_eq!(socks(run), [granted(true), refused, granted(true), granted(true)]);
}

/// With ESP on, the engine turns it off: no datagram goes to the proxy or to
/// the gateway, also where nobody listens on the proxy's UDP port.
fn proxy_esp(runs: &[Run]) {
  for run in runs {
    assert_just_works(run, HOST);
    let off = "A proxy is set, so ESP is off and the tunnel runs over TLS";
    assert!(logged(run, off), "{}", run.summary());
  }
  assert_eq!(proxy(&runs[0]).records.datagrams, Some(Vec::new()));
  assert_eq!(proxy(&runs[1]).records.datagrams, None, "nobody counts them");
}

macro_rules! rows {
  ($($name:ident: $time:literal,)*) => {
    const RUN_BY_BOTH: &[&str] = &[$(stringify!($name)),*];
    mod openconnect_alone {
      $(#[test] #[ignore = $time] fn $name() { super::openconnect_row(stringify!($name), super::$name); })*
    }
    mod engine {
      $(#[test] #[ignore = $time] fn $name() { super::engine_row(stringify!($name), super::$name); })*
    }
  };
}

/// The rows of what the engine alone has.
macro_rules! engine_rows {
  ($($name:ident: $time:literal,)*) => {
    const RUN_BY_THE_ENGINE: &[&str] = &[$(stringify!($name)),*];
    mod engine_alone {
      $(#[test] #[ignore = $time] fn $name() { super::engine_only_row(stringify!($name), super::$name); })*
    }
  };
}

/// No row is skipped without a word: each has its test here.
#[test]
fn every_row_is_run() {
  use gp_testgw::matrix::{ENGINE_ROWS, PROXY_ROWS, ROWS};
  assert_eq!(RUN_BY_BOTH, ROWS);
  assert_eq!(RUN_BY_THE_ENGINE, [ENGINE_ROWS, PROXY_ROWS].concat());
}

rows! {
  hip_check_beside_esp: "L4, 40 s",
  hip_check_beside_tls: "L4, 30 s",
  rekey_beside_tls: "L4, 30 s",
  rekey_beside_esp_with_a_slow_gateway: "L4, 15 s",
  total_silence: "L4, 30 s",
  outage_18_s: "L4, 40 s",
  outage_right_after_a_rekey: "L4, 50 s",
  loss_25_percent: "L4, 3 x 45 s",
  loss_60_percent: "L4, 3 x 32 s and 3 x 55 s",
  loss_90_percent: "L4, 3 x 55 s",
  loss_95_percent: "L4, 3 x 38 s",
  loss_answered_with_an_unknown_spi: "L4, 3 x 30 s",
  one_way_traffic: "L4, 40 s",
  stray_packets_on_old_spis: "L4, 30 s",
  upload_with_few_answers: "L4, 45 s",
  probes_answered_only_while_esp_comes_up: "L4, 40 s",
  hip_check_dropped: "L4, 90 s",
  hip_check_redirected: "L4, 90 s",
  hip_check_refused: "L4, 90 s",
  hip_report_needed: "L4, 20 s",
  gateway_gone_after_the_first_connection: "L4, 80 s",
  silent_at_handshake: "L4, 35 s",
  silent_at_getconfig: "L4, 35 s",
  silent_at_hip_check: "L4, 35 s",
  no_listener: "L4, 1 s",
  full_backlog: "L4, 12 s",
  udp_port_unreachable: "L4, 40 s",
  unanswered_logout: "L4, 17 s",
  pause_and_disconnect_at_each_stage: "L4, 8 x 10 to 15 s",
  pause_on_esp: "L4, 2 x 35 s",
  getconfig_redirected_to_another_host: "L4, 20 s",
  outage_on_tls: "L4, 45 s",
  reconnect_budget_spent: "L4, 100 s",
  refused_at_a_reconnect: "L4, 30 s",
  bad_credentials_at_a_reconnect: "L4, 40 s",
  unauthorized_at_a_reconnect: "L4, 40 s",
  pause_during_the_reconnect_loop: "L4, 30 s",
  rekey_policy_gateway: "L4, 55 s",
  nlb_on_esp: "L4, 2 x 15 s",
  nlb_answer_lost_twice: "L4, 15 s",
  nlb_without_an_answer: "L4, 20 s",
  nlb_on_tls: "L4, 2 x 10 s",
  nlb_on_tls_ipv6: "L4, 10 s",
  nlb_rekey: "L4, 40 s",
  nlb_outage_18_s: "L4, 40 s",
  nlb_pause: "L4, 35 s",
  nlb_110_line_without_elements: "L4, 40 s",
  nlb_plain_start_tunnel: "L4, 15 s",
  nlb_incomplete: "L4, 1 s",
  nlb_first_address_repeated: "L4, 11 s and 16 s",
}

engine_rows! {
  rekey_policy_lifetime: "L4, 55 s",
  rekey_policy_interval: "L4, 55 s",
  rekey_policy_off: "L4, 55 s",
  rekey_policy_on_loss: "L4, 55 s",
  proxy_http: "L4, 2 x 17 s",
  proxy_socks5: "L4, 2 x 17 s",
  proxy_addresses: "L4, 6 x 3 s",
  proxy_407_forms: "L4, 7 x 3 s",
  proxy_answer_forms: "L4, 8 x 3 s",
  proxy_names_another_host: "L4, 16 s",
  proxy_redirected_to_a_long_name: "L4, 3 x 13 s",
  proxy_bytes_behind_the_answer: "L4, 1 s",
  proxy_wrong_password: "L4, 1 s",
  proxy_asks_for_a_login: "L4, 5 s",
  proxy_refuses: "L4, 1 s",
  proxy_closes: "L4, 1 s",
  proxy_silent: "L4, 65 s",
  proxy_gone_for_18_s: "L4, 36 s",
  proxy_password_refused_once: "L4, 2 x 16 s",
  proxy_esp: "L4, 2 x 9 s",
}
