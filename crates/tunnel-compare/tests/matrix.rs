//! L4: every row of the scenario matrix of design §8.5 in real time, with a
//! script tun, as gpservice runs both clients. Each run writes a report under
//! `target/tmp/tunnel-compare/`.
//!
//! - `openconnect_alone::<row>` asserts the openconnect column of §8.5. With
//!   `RECORD_BASELINE=1`, a row whose assertions held writes its baseline to
//!   `crates/tunnel-compare/baseline/openconnect/<row>.txt`.
//! - `engine::<row>` runs each seed with openconnect and then with the engine.
//!   It asserts the engine column, the rules of §8.6 beside that run and the
//!   baseline, and that nothing else differs but what [`INTENDED`] lists.
//! - `engine_alone::<row>` is for the rows openconnect cannot run.
//! - `openconnect_through_a_proxy::<row>` and `engine_left_out::<row>` are the
//!   `proxy_*` rows.
//!
//! Every test asserts that the row's fault took effect, and that no ping was
//! lost outside the fault window.
//!
//! The rows measure time, so they run one at a time, also under
//! `cargo test -p tunnel-compare --test matrix -- --ignored`; one row runs
//! with `--exact engine::<row>`.

use std::{
  fs,
  path::{Path, PathBuf},
  slice,
  sync::{Mutex, MutexGuard, PoisonError},
  time::Duration,
};

use gp_testgw::{
  Carrier, RequestKind, Scenario,
  matrix::proxies,
  nlb::{VIP, VIP6},
  proxy::{Exchange, Login},
  scenario::ClientAction,
};
use openconnect::Transport;
use tunnel_compare::{
  build_id::{self, build_id},
  compare, matrix,
  rules::{self, Numbers, Terms},
  run::{self, Client, ProxyRun, Run, Tools},
};

use RequestKind::{
  Getconfig as GETCONFIG, HipCheck as HIP_CHECK, HipReport as HIP_REPORT, Logout as LOGOUT, TunnelGet as TUNNEL_GET,
};

/// Held by the row that runs: design §8.6 has runs never overlap.
static MATRIX: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
  MATRIX.lock().unwrap_or_else(PoisonError::into_inner)
}

fn tools() -> Tools {
  Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare"),
  )
}

fn baselines() -> PathBuf {
  build_id::root().join("crates/tunnel-compare/baseline/openconnect")
}

/// Runs `scenario` with `client`, which may not lose a ping outside the fault
/// window, and writes the report.
fn run(scenario: &Scenario, seed: u64, client: Client, tools: &Tools, build: &str) -> Run {
  let run = run::run(scenario, seed, client, tools);
  let report = run.write_report(&tools.reports, build);
  println!(
    "{} with {}\n  report: {}",
    run.summary(),
    client.name(),
    report.display()
  );
  run
}

/// Runs the scenarios of a row with openconnect and checks them. With
/// `RECORD_BASELINE=1` the row then writes its baseline.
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
  if std::env::var_os("RECORD_BASELINE").is_some_and(|value| value == "1") {
    record(name, &build, &runs);
  }
}

fn record(name: &str, build: &str, runs: &[Run]) {
  let dir = baselines();
  fs::create_dir_all(&dir).unwrap();
  let mut text = format!("# Design §8.5, row {name}: openconnect through Vpn::connect with script_tun.\n");
  text.push_str(&format!("# build: {build}\n"));
  for run in runs {
    text.push_str(&run.summary());
    text.push('\n');
    if run.nlb {
      text.push_str(&format!("  {}\n", run.nlb_summary()));
    }
    for line in run.proxy_summary() {
      text.push_str(&format!("  {line}\n"));
    }
    if let Some(proxy) = &run.proxy {
      for error in &run.errors {
        text.push_str(&format!("  error: {}\n", proxy.without_ports(error)));
      }
    }
  }
  for login in [proxies::login(), proxies::wrong_login()] {
    assert_eq!(login.found_in(&text), None, "{name}");
  }
  let path = dir.join(format!("{name}.txt"));
  fs::write(&path, text).unwrap();
  println!("recorded {}", path.display());
}

/// What the design lists as a difference between the clients in a scenario, by
/// the names of [`compare::Difference`] and of the rules of §8.6. Each of them
/// has to show, and nothing else may.
struct Intended {
  scenarios: &'static [&'static str],
  what: &'static [&'static str],
}

const INTENDED: &[Intended] = &[
  // §6.3: "The gateway did not answer {what} within 30 s" for "Failed
  // select()" and what openconnect makes of it.
  Intended {
    scenarios: &["silent_at_handshake", "silent_at_getconfig", "silent_at_hip_check"],
    what: &["last error line"],
  },
  // §6.3: openconnect names Basic authentication at a 401, whatever the
  // gateway asked for.
  Intended {
    scenarios: &["unauthorized_at_a_reconnect"],
    what: &["last error line"],
  },
  // §6.3: the engine names the pause, and nothing after a stop.
  Intended {
    scenarios: &[
      "pause_at_handshake",
      "pause_at_getconfig",
      "pause_at_hip_check",
      "disconnect_at_handshake",
      "disconnect_at_getconfig",
      "disconnect_at_hip_check",
    ],
    what: &["last error line"],
  },
  // §6.3: openconnect tries the check again on a new connection, for which no
  // time is left, or which the pause or the stop fails at once.
  Intended {
    scenarios: &["silent_at_hip_check", "pause_at_hip_check", "disconnect_at_hip_check"],
    what: &["events"],
  },
  // §3.18, N6: no route to the private gateway on a full tunnel.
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
      "included_routes",
      "CISCO_CSTP_OPTIONS",
      "CISCO_SPLIT_INC",
      "CISCO_SPLIT_INC_0_ADDR",
      "CISCO_SPLIT_INC_0_MASK",
      "CISCO_SPLIT_INC_0_MASKLEN",
    ],
  },
  Intended {
    scenarios: &["nlb_on_tls_ipv6"],
    what: &[
      "CISCO_IPV6_SPLIT_INC",
      "CISCO_IPV6_SPLIT_INC_0_ADDR",
      "CISCO_IPV6_SPLIT_INC_0_MASKLEN",
    ],
  },
  // §3.17, row 1: without ESP, one setup with TLS's MTU. openconnect does a
  // setup for ESP, takes its connection for a dead peer and does another.
  Intended {
    scenarios: &[
      "nlb_on_tls",
      "nlb_on_tls_with_a_longer_line",
      "nlb_on_tls_ipv6",
      "nlb_110_line_without_elements",
      "nlb_first_address_repeated",
    ],
    what: &["requests", "events", "mtu", "INTERNAL_IP4_MTU", "last error line"],
  },
  // The same row: the second getconfig of openconnect is still one of the
  // connect, that of the engine one of the reconnect, with the VIP in it. The
  // reconnect itself is that of N2 and N5: openconnect's fails.
  Intended {
    scenarios: &["nlb_110_line_without_elements", "nlb_first_address_repeated"],
    what: &["Getconfig number 1"],
  },
  Intended {
    scenarios: &["nlb_110_line_without_elements"],
    what: &["HipCheck number 1"],
  },
  // N3: a setup over TLS, where openconnect ends.
  Intended {
    scenarios: &["nlb_incomplete"],
    what: &[
      "requests",
      "HIP checks",
      "logouts",
      "settings",
      "session",
      "tun program",
      "last error line",
    ],
  },
  // N4: the client keeps its address.
  Intended {
    scenarios: &["nlb_plain_start_tunnel"],
    what: &[
      "ipv4",
      "session",
      "CISCO_CSTP_OPTIONS",
      "INTERNAL_IP4_ADDRESS",
      "INTERNAL_IP4_NETADDR",
    ],
  },
  // N5: the rekey goes through, where openconnect ends.
  Intended {
    scenarios: &["nlb_first_address_repeated_at_a_rekey"],
    what: &["requests", "events", "last error line"],
  },
];

/// The name of a rule of §8.6 in its finding.
fn rule_name(finding: &str) -> &str {
  let ranks = ["Worst: ", "Median: "];
  let finding = ranks
    .iter()
    .find_map(|rank| finding.strip_prefix(rank))
    .unwrap_or(finding);
  finding.split(':').next().unwrap_or(finding)
}

/// `findings` of `scenario`, by name, without those that [`INTENDED`] lists,
/// and with each of its names that found nothing.
fn unintended(scenario: &str, findings: Vec<(String, String)>) -> Vec<String> {
  let intended = INTENDED
    .iter()
    .filter(|intended| intended.scenarios.contains(&scenario));
  let intended: Vec<&str> = intended.flat_map(|intended| intended.what).copied().collect();
  let missing = intended
    .iter()
    .filter(|name| !findings.iter().any(|(what, _)| what == *name));
  let missing: Vec<String> = missing
    .map(|name| format!("{name}: the difference that the design lists does not show"))
    .collect();
  let others = findings.into_iter();
  let others = others.filter(|(what, _)| !intended.contains(&what.as_str()));
  let others = others.map(|(_, finding)| finding).chain(missing);
  others.map(|finding| format!("{scenario}: {finding}")).collect()
}

#[test]
fn a_listed_difference_has_to_show_and_covers_no_other() {
  let finding = |what: &str| (what.to_owned(), format!("{what}: 1, not 2"));
  let listed = ["requests", "events", "mtu", "INTERNAL_IP4_MTU", "last error line"];
  let routes = INTENDED
    .iter()
    .find(|intended| intended.what.contains(&"CISCO_SPLIT_INC"));
  let routes = routes.unwrap().what;
  let all = || -> Vec<_> { listed.iter().chain(routes).map(|what| finding(what)).collect() };
  assert_eq!(unintended("nlb_on_tls", all()), [""; 0]);
  let mut more = all();
  more.push(finding("dns"));
  assert_eq!(unintended("nlb_on_tls", more), ["nlb_on_tls: dns: 1, not 2"]);
  assert_eq!(unintended("nlb_on_tls", all()[1..].to_vec()).len(), 1, "requests");
  assert_eq!(unintended("hip_check_beside_esp", vec![finding("mtu")]).len(), 1);
  assert_eq!(unintended("hip_check_beside_esp", Vec::new()), [""; 0]);
  for (rule, name) in [
    ("logouts: 1, openconnect 0", "logouts"),
    ("Worst: gap_rtt: never, openconnect 0.05 s, at most 0.31 s", "gap_rtt"),
    ("Median: lost outside the window: 1", "lost outside the window"),
  ] {
    assert_eq!(rule_name(rule), name);
  }
}

/// Runs the scenarios of a row with the engine, each seed right after a run
/// of openconnect, and holds it to that run and to the recorded baseline.
fn engine_row(name: &'static str, check: fn(&[Run])) {
  let _alone = alone();
  let (tools, build) = (tools(), build_id());
  let recorded = Numbers::baseline(&baselines(), name);
  let mut runs = Vec::new();
  let mut findings = Vec::new();
  for scenario in matrix::scenarios(name) {
    let mut found = Vec::new();
    let terms = Terms {
      duration: scenario.duration.as_secs_f64(),
      paused_early: matches!(scenario.actions[..], [(at, ClientAction::Pause)] if at < secs(5.0)),
    };
    let numbers = |run: &Run| Numbers::parse(&run.summary()).unwrap();
    let (mut theirs, mut ours) = (Vec::new(), Vec::new());
    for seed in scenario.seeds.clone() {
      let openconnect = run(&scenario, seed, Client::Openconnect, &tools, &build);
      let engine = run(&scenario, seed, Client::Engine, &tools, &build);
      theirs.push(numbers(&openconnect));
      ours.push(numbers(&engine));
      if let Some(bad) = bad_esp(&engine) {
        found.push(("ESP".to_owned(), format!("seed {seed}: {bad}")));
      }
      for difference in compare::differences(&openconnect, &engine) {
        let text = format!("seed {seed}: {difference}");
        found.push((difference.what, text));
      }
      runs.push(engine);
    }
    let baseline: Vec<Numbers> = recorded
      .iter()
      .filter(|run| run.scenario == scenario.name)
      .cloned()
      .collect();
    for (which, theirs) in [("the baseline", baseline), ("the run before it", theirs)] {
      for rule in rules::broken_by_seeds(&theirs, &ours, terms) {
        found.push((rule_name(&rule).to_owned(), format!("beside {which}: {rule}")));
      }
    }
    findings.extend(unintended(&scenario.name, found));
  }
  println!("{}", findings.join("\n"));
  check(&runs);
  assert!(findings.is_empty(), "{} findings", findings.len());
}

/// Runs a row of what openconnect does not have with the engine alone.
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
    assert_eq!(bad_esp(run), None, "{}", run.summary());
  }
  check(&runs);
}

/// Datagrams that the engine could not open or took for repeated: no scenario
/// has any.
fn bad_esp(run: &Run) -> Option<String> {
  let drops = &run.measures.esp_drops;
  let bad = [drops.forged, drops.malformed, drops.replayed];
  (bad != [0; 3]).then(|| format!("ESP not authentic, malformed, repeated: {bad:?}"))
}

/// Whether the run is the engine's, for the rows whose columns differ in
/// §8.5.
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
  assert_stays_on_esp(runs);
  assert_hip_checks_beside_the_tunnel(runs);
}

fn hip_check_beside_tls(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  assert_hip_checks_beside_the_tunnel(runs);
}

fn rekey_beside_tls(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  assert!(runs[0].configs().len() >= 2, "{}", runs[0].summary());
  assert!(first_wait(&runs[0], 1) > secs(6.9), "{}", runs[0].summary());
}

fn rekey_beside_esp_with_a_slow_gateway(runs: &[Run]) {
  assert_no_gap(runs);
  assert_running(runs);
  for run in runs {
    assert_eq!(requests(run, 0)[..2], [GETCONFIG, HIP_CHECK]);
    assert_eq!(requests(run, 1)[..3], [HIP_CHECK, GETCONFIG, HIP_CHECK]);
    assert!(first_wait(run, 1) > secs(2.9), "{}", run.summary());
  }
}

fn total_silence(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 5.0, 9.5);
  for run in runs {
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 5.0, 9.0), "{}", run.summary());
  }
}

fn outage_18_s(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 18.0, 25.0);
  for run in runs {
    let back = run.measures.time_back_to_esp.expect("ESP not back");
    assert!(back < secs(1.5), "{}", run.summary());
  }
}

fn outage_right_after_a_rekey(runs: &[Run]) {
  assert_running(runs);
  assert_gap_within(runs, 12.0, 20.0);
}

fn loss_25_percent(runs: &[Run]) {
  assert_lost_at_the_gateway(runs, 150);
  assert_stays_on_esp(runs);
  assert_gap_below(runs, 1.0);
}

fn loss_60_percent(runs: &[Run]) {
  assert_lost_at_the_gateway(runs, 200);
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

/// The background HIP check failed, its retry 60 s later failed too, and the
/// session ended with a logout and -EINVAL at about 74.5 s.
fn assert_hip_check_retried_then_given_up(runs: &[Run]) {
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
  for run in runs {
    let dead_peer = logged_at(run, "GPST Dead Peer Detection detected dead peer!");
    assert_eq!(dead_peer.len(), 1, "{dead_peer:?}: {}", run.summary());
    assert!((15.0..17.5).contains(&dead_peer[0]), "{dead_peer:?}");
    let timed_out = logged_at(run, "Connection timed out");
    assert_times(run, &timed_out, &[dead_peer[0] + 10.0], 0.5);
    assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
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

fn rekey_policy_openconnect(runs: &[Run]) {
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

fn lzo_from_the_gateway(runs: &[Run]) {
  assert_stays_on_esp(runs);
  assert_no_gap(runs);
  for run in runs {
    assert_eq!(run.measures.lost, 0, "{}", run.summary());
    let answers = &run.records.departures;
    let compressed = answers.iter().filter(|answer| answer.compressed).count();
    assert!(compressed > 300, "{compressed} compressed: {}", run.summary());
    assert!(
      answers.iter().all(|answer| answer.compressed != answer.probe),
      "every answer but a probe's: {}",
      run.summary()
    );
    assert!(
      !logged(run, "LZO decompression of ESP packet failed"),
      "{}",
      run.summary()
    );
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

/// The gateway's address in the settings and in the environment of the script
/// is the proxy's, which has to stay outside the tunnel (design §3.19).
fn assert_reports_the_proxys_address(run: &Run) {
  let address = proxy(run).ip.to_string();
  let configuration = run.configuration.as_ref().expect("no settings");
  assert_eq!(configuration.gateway_ip.as_ref(), Some(&address), "{}", run.summary());
  assert_eq!(run.variable("VPNGATEWAY"), Some(&*address), "{}", run.summary());
}

/// The tunnel came up through the proxy, every connection of the gateway
/// came from there, and the client ran to the end and logged out.
fn assert_works(run: &Run) {
  assert_running(slice::from_ref(run));
  assert!(run.measures.answers > 20, "{}", run.summary());
  assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
  assert_reports_the_proxys_address(run);
  assert_eq!(
    proxy(run).records.opened.len(),
    run.records.connections.len(),
    "{}",
    run.summary()
  );
}

/// The setup failed at the proxy between `from` and `to` seconds, after
/// `errors` and openconnect's two lines without a reason.
fn assert_fails_within(run: &Run, errors: &[&str], from: f64, to: f64) {
  assert_end(run, &exited(libc::EIO), from, to);
  let (reasons, last) = run.errors.split_at(run.errors.len().saturating_sub(2));
  assert_eq!(reasons, errors, "{}", run.summary());
  assert!(
    last[0].starts_with("Failed to open HTTPS connection to "),
    "{last:?}: {}",
    run.summary()
  );
  assert_eq!(last[1], "openconnect_make_cstp_connection failed: -5");
  let requests = run.records.requests_per_connection();
  assert_eq!(requests.concat(), [], "{}", run.summary());
}

fn assert_fails(run: &Run, errors: &[&str]) {
  assert_fails_within(run, errors, 0.0, 1.0);
}

/// A disconnect at 2 s ends an attempt that waits for the proxy, without a
/// word to the gateway.
fn assert_ends_at_the_disconnect(run: &Run) {
  assert_end(run, "Cancelled", 2.0, 2.5);
  assert!(!logged(run, "SSL negotiation"), "{}", run.summary());
  assert_eq!(run.records.requests_per_connection().concat(), [], "{}", run.summary());
}

/// The HIP check and the rekey stop the traffic for the 2 s the gateway takes
/// (design §3.17, row 23).
fn assert_works_inline(run: &Run) {
  assert_works(run);
  assert_gap_within(slice::from_ref(run), 1.9, 3.0);
  assert_eq!(
    run.records.requests_per_connection(),
    [
      vec![GETCONFIG, HIP_CHECK, HIP_REPORT, TUNNEL_GET],
      vec![HIP_CHECK, HIP_REPORT, TUNNEL_GET],
      vec![GETCONFIG, HIP_CHECK, HIP_REPORT, TUNNEL_GET],
      vec![LOGOUT]
    ],
    "{}",
    run.summary()
  );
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
  runs.iter().for_each(assert_works_inline);
  let open: Vec<_> = (0..4).map(|conn| (conn, None, Some(200))).collect();
  assert_eq!(connects(&runs[0]), open);
  assert_eq!(connects(&runs[1]), asked_each_time(4));

  let seen = proxy(&runs[1]);
  let sent = seen.records.requests.iter().map(|request| match &request.exchange {
    Exchange::Connect { request, .. } => seen.without_ports(request),
    Exchange::Socks5 { .. } => panic!("SOCKS5 to an HTTP proxy"),
  });
  let sent: Vec<String> = sent.collect();
  let head = "CONNECT gateway.gp-testgw.test:<gateway port> HTTP/1.1\r\nHost: gateway.gp-testgw.test:<gateway port>\r\n\
              User-Agent: PAN GlobalProtect\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\
              Accept-Encoding: identity\r\n";
  for pair in sent.chunks(2) {
    assert_eq!(pair[0], format!("{head}\r\n"));
    assert_eq!(
      pair[1],
      format!("{head}Proxy-Authorization: Basic {{credentials}}\r\n\r\n")
    );
  }
}

fn proxy_socks5(runs: &[Run]) {
  runs.iter().for_each(assert_works_inline);
  assert_eq!(socks(&runs[0]), vec![granted(false); 4]);
  assert_eq!(socks(&runs[1]), vec![granted(true); 4]);
}

/// A name and an address alike go to the proxy as they stand in the URL.
/// SOCKS5 gets an address as a name, an IPv6 address with its brackets, which
/// no resolver takes.
fn proxy_addresses(runs: &[Run]) {
  for (name, host) in [
    ("proxy_http_for_an_ipv4_address", "127.0.0.1"),
    ("proxy_http_for_an_ipv6_address", "[::1]"),
    ("proxy_socks5_for_an_ipv4_address", "127.0.0.1"),
    ("proxy_http_on_ipv6", "gateway.gp-testgw.test"),
    ("proxy_socks5_on_ipv6", "gateway.gp-testgw.test"),
  ] {
    let run = named(runs, name);
    assert_works(run);
    assert_eq!(targets(run), vec![format!("{host}:<gateway port>"); 2], "{name}");
  }
  let run = named(runs, "proxy_socks5_for_an_ipv4_address");
  assert_eq!(socks(run), vec![granted(false); 2]);
  let run = named(runs, "proxy_socks5_for_an_ipv6_address");
  assert_fails(run, &["SOCKS proxy error 04: host unreachable"]);
  assert_eq!(socks(run), [(vec![0], None, Some(3), Some(4))]);
  assert_eq!(targets(run), ["[::1]:<gateway port>"]);
}

/// The login goes on the same connection, or on a new one when the 407 says
/// that this one closes. Without a length of its body the 407 ends the
/// attempt, also when the connection closes behind the body.
fn proxy_407_forms(runs: &[Run]) {
  let run = named(runs, "proxy_407_in_chunks");
  assert_works(run);
  assert_eq!(connects(run), asked_each_time(2));
  for name in ["proxy_407_closes", "proxy_407_closes_by_proxy_connection"] {
    let run = named(runs, name);
    assert_works(run);
    let on_a_new_one = [
      (0, None, Some(407)),
      (1, Some(true), Some(200)),
      (2, None, Some(407)),
      (3, Some(true), Some(200)),
    ];
    assert_eq!(connects(run), on_a_new_one, "{name}");
  }
  for (name, errors) in [
    (
      "proxy_407_without_length",
      &["Cannot receive HTTP 1.0 body without closing connection"][..],
    ),
    ("proxy_407_closes_without_length", &[]),
    (
      "proxy_407_closes_unsaid",
      &["Error reading HTTP response: Connection reset by peer"],
    ),
    (
      "proxy_407_of_http_1_0",
      &["Error reading HTTP response: Connection reset by peer"],
    ),
  ] {
    let run = named(runs, name);
    assert_fails(run, errors);
    assert_eq!(connects(run), [(0, None, Some(407))], "{name}");
  }
}

/// A cookie of the proxy goes on to the gateway, from the second request on:
/// the first one was written before the proxy answered. The length of a name in the
/// SOCKS5 answer is read as a signed byte, so from 128 on openconnect waits
/// for bytes that never come.
fn proxy_answer_forms(runs: &[Run]) {
  let run = named(runs, "proxy_http_byte_by_byte");
  assert_works(run);
  assert_eq!(connects(run), asked_each_time(2));
  let run = named(runs, "proxy_socks5_byte_by_byte");
  assert_works(run);
  assert_eq!(socks(run), vec![granted(true); 2]);
  assert_works(named(runs, "proxy_http_answers_in_http_1_0"));
  for name in ["proxy_socks5_bound_to_ipv6", "proxy_socks5_bound_to_a_name_of_127"] {
    let run = named(runs, name);
    assert_works(run);
    assert_eq!(socks(run), vec![granted(false); 2], "{name}");
  }
  let run = named(runs, "proxy_socks5_bound_to_a_name_of_128");
  assert_ends_at_the_disconnect(run);
  assert_eq!(socks(run), [granted(false)]);

  let run = named(runs, "proxy_http_answers_with_a_cookie");
  assert_works(run);
  let requests = run
    .records
    .connections
    .iter()
    .flat_map(|connection| &connection.requests);
  let cookies: Vec<_> = requests
    .map(|request| (request.kind, request.http.header("Cookie")))
    .collect();
  let visited = Some("proxy=visited");
  assert_eq!(
    cookies,
    [
      (GETCONFIG, None),
      (HIP_CHECK, visited),
      (TUNNEL_GET, None),
      (LOGOUT, visited)
    ]
  );
}

/// openconnect keeps the `Location` of the proxy until the gateway answers
/// something other than 200, here the first getconfig of the reconnect, and
/// takes it for the gateway's: the later tries and the logout ask for the host
/// that the proxy named, and would give it the cookie. The proxy refuses it.
fn proxy_names_another_host(runs: &[Run]) {
  let run = &runs[0];
  assert_reports_the_proxys_address(run);
  let gateway = "gateway.gp-testgw.test:<gateway port>";
  let other = "other.gp-testgw.test:<gateway port>";
  assert_eq!(targets(run), [gateway, gateway, other, other, other]);
  let open = |conn| (conn, None, Some(200));
  let refused = |conn| (conn, None, Some(403));
  assert_eq!(connects(run), [open(0), open(1), refused(2), refused(3), refused(4)]);
  assert_eq!(
    run.records.requests_per_connection(),
    [vec![GETCONFIG, HIP_CHECK, TUNNEL_GET], vec![GETCONFIG]],
    "{}",
    run.summary()
  );
  let tries = logged_at(run, "Failed to open HTTPS connection to other.gp-testgw.test");
  assert_times(run, &tries[..2], &[13.0, 33.0], 0.5);
  assert!(run.errors.iter().any(|error| error == "Reconnect failed"));
  assert_end(run, &exited(libc::EIO), 32.5, 34.5);
}

/// The bytes go to TLS, which fails on them.
fn proxy_bytes_behind_the_answer(runs: &[Run]) {
  for run in runs {
    assert_fails(run, &["SSL connection failure: An unexpected TLS packet was received."]);
    assert_eq!(proxy(run).records.opened.len(), 1, "{}", run.summary());
  }
}

/// No line of the HTTP proxy's refusal names the password.
fn proxy_wrong_password(runs: &[Run]) {
  let run = named(runs, "proxy_http_wrong_password");
  assert_fails(run, &[]);
  assert!(
    logged(run, "No more authentication methods to try"),
    "{}",
    run.summary()
  );
  assert_eq!(
    connects(run),
    [(0, None, Some(407)), (0, Some(false), Some(407)), (1, None, Some(407))]
  );
  let run = named(runs, "proxy_socks5_wrong_password");
  assert_fails(run, &["Password authentication to SOCKS server failed"]);
  assert_eq!(socks(run), [(vec![0, 2], Some(false), None, None)]);
  for run in runs {
    let given: Vec<_> = logins(run).into_iter().map(|login| login.hash).collect();
    assert_eq!(given, [proxies::wrong_login().hash()], "{}", run.summary());
  }
}

/// No password goes out: there is none, or the proxy offers no scheme for it.
fn proxy_asks_for_a_login(runs: &[Run]) {
  for name in ["proxy_http_asks_for_a_password", "proxy_http_asks_for_ntlm_or_digest"] {
    let run = named(runs, name);
    assert_fails(run, &[]);
    assert!(
      logged(run, "No more authentication methods to try"),
      "{}",
      run.summary()
    );
    assert_eq!(connects(run), [(0, None, Some(407))], "{name}");
  }
  for (name, methods) in [
    ("proxy_socks5_asks_for_a_password", vec![0]),
    ("proxy_socks5_takes_no_method", vec![0, 2]),
  ] {
    let run = named(runs, name);
    assert_fails(run, &["SOCKS server requires authentication"]);
    assert_eq!(socks(run), [(methods, None, None, None)], "{name}");
  }
  let run = named(runs, "proxy_http_asks_for_basic_among_others");
  assert_works(run);
  assert_eq!(connects(run), asked_each_time(2));
}

fn proxy_refuses(runs: &[Run]) {
  let run = named(runs, "proxy_http_answers_502");
  assert_fails(run, &["Proxy CONNECT request failed: 502"]);
  assert_eq!(connects(run), [(0, None, Some(502))]);
  let run = named(runs, "proxy_socks5_answers_5");
  assert_fails(run, &["SOCKS proxy error 05: connection refused by destination host"]);
  assert_eq!(socks(run), [(vec![0], None, Some(3), Some(5))]);
}

/// One connection, and no second try.
fn proxy_closes(runs: &[Run]) {
  for (name, error) in [
    (
      "proxy_http_closes_at_accept",
      "Error reading HTTP response: Connection reset by peer",
    ),
    (
      "proxy_socks5_closes_at_accept",
      "Error reading auth response from SOCKS proxy: Connection reset by peer",
    ),
    (
      "proxy_http_closes_at_the_request",
      "Error reading HTTP response: Connection reset by peer",
    ),
    (
      "proxy_socks5_closes_at_the_request",
      "Error reading connect response from SOCKS proxy: Connection reset by peer",
    ),
  ] {
    let run = named(runs, name);
    assert_fails(run, &[error]);
    assert_eq!(proxy(run).records.connections.len(), 1, "{name}");
  }
}

/// The 30 s of the request cover the proxy's handshake.
fn proxy_silent(runs: &[Run]) {
  for (name, error) in [
    ("proxy_http_silent", "Error reading HTTP response: Input/output error"),
    (
      "proxy_socks5_silent",
      "Error reading auth response from SOCKS proxy: Input/output error",
    ),
  ] {
    let run = named(runs, name);
    let timed_out = "Failed select() for socket recv: Connection timed out";
    assert_fails_within(run, &[timed_out, error], 29.5, 31.5);
    assert_eq!(proxy(run).records.connections.len(), 1, "{name}");
  }
  for name in [
    "proxy_http_silent_and_a_disconnect",
    "proxy_socks5_silent_and_a_disconnect",
  ] {
    assert_ends_at_the_disconnect(named(runs, name));
  }
}

/// The tries of the reconnect, at 3, 13 and 33 s: two are refused, and the
/// third one brings the tunnel back.
fn proxy_gone_for_18_s(runs: &[Run]) {
  assert_gap_within(runs, 29.5, 31.0);
  for run in runs {
    assert_works(run);
    let refused = logged_at(run, "Failed to reconnect to proxy 127.0.0.2: Connection refused");
    assert_times(run, &refused, &[3.0, 13.0], 0.5);
    assert_eq!(connects(run), asked_each_time(3), "{}", run.summary());
    assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
    assert!(within(run.reconnects[0], 32.5, 34.0), "{}", run.summary());
    let back = run.measures.time_to_tls.expect("no ping after the outage");
    assert!(within(back, 29.5, 31.0), "{}", run.summary());
  }
}

/// Once an HTTP proxy has refused the password, openconnect never sends it
/// again, so the session ends though the proxy takes it from 8 s on. A SOCKS5
/// proxy gets it at each try.
fn proxy_password_refused_once(runs: &[Run]) {
  let run = named(runs, "proxy_http_password_refused_once");
  let unanswered = |conn| (conn, None, Some(407));
  assert_eq!(
    connects(run),
    [
      unanswered(0),
      (0, Some(true), Some(200)),
      unanswered(1),
      (1, Some(false), Some(407)),
      unanswered(2),
      unanswered(3),
      unanswered(4),
      unanswered(5)
    ],
    "{}",
    run.summary()
  );
  assert!(run.errors.iter().any(|error| error == "Reconnect failed"));
  assert_end(run, &exited(libc::EIO), 32.5, 34.5);
  assert_eq!(run.measures.gateway_load.logouts, 0, "{}", run.summary());
  assert_reports_the_proxys_address(run);

  let run = named(runs, "proxy_socks5_password_refused_once");
  assert_works(run);
  assert_gap_within(slice::from_ref(run), 9.5, 11.0);
  let refused = (vec![0, 2], Some(false), None, None);
  assert_eq!(socks(run), [granted(true), refused, granted(true), granted(true)]);
}

/// With ESP on, openconnect sends its probes to the proxy's address, never to
/// the gateway's, and only then takes TLS.
fn proxy_esp(runs: &[Run]) {
  for run in runs {
    assert_works(run);
    let transports: Vec<Transport> = run.transports.iter().map(|(_, transport)| *transport).collect();
    assert_eq!(
      transports,
      [Transport::Negotiating, Transport::Tls],
      "{}",
      run.summary()
    );
    let to_the_gateway = run
      .records
      .arrivals
      .iter()
      .filter(|arrival| arrival.carrier == Carrier::Esp);
    assert_eq!(to_the_gateway.count(), 0, "{}", run.summary());
    assert_eq!(run.records.esp, Default::default(), "{}", run.summary());
    let first_answer = run.measures.first_answer.expect("no answer at all");
    assert!(within(first_answer, 5.0, 6.5), "{}", run.summary());
    let given_up = logged_at(run, "Failed to connect ESP tunnel; using HTTPS instead.");
    assert_eq!(given_up.len(), 1, "{}", run.summary());
  }
  let datagrams = proxy(&runs[0]).records.datagrams.as_ref();
  assert!(datagrams.is_some_and(|seen| seen.len() >= 5), "{}", runs[0].summary());
  assert_eq!(proxy(&runs[1]).records.datagrams, None);
  assert!(
    logged(&runs[1], "ESP receive error: Connection refused"),
    "{}",
    runs[1].summary()
  );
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

/// The rows of what openconnect does not have.
macro_rules! engine_rows {
  ($($name:ident: $time:literal,)*) => {
    const RUN_BY_THE_ENGINE: &[&str] = &[$(stringify!($name)),*];
    mod engine_alone {
      $(#[test] #[ignore = $time] fn $name() { super::engine_only_row(stringify!($name), super::$name); })*
    }
  };
}

/// The rows through a proxy, which the engine leaves out by name until it has
/// one: `cargo test` lists each with the reason, and the first engine that
/// takes a proxy fails them.
macro_rules! proxy_rows {
  ($($name:ident: $time:literal,)*) => {
    const LEFT_OUT: &[&str] = &[$(stringify!($name)),*];
    mod openconnect_through_a_proxy {
      $(#[test] #[ignore = $time] fn $name() { super::openconnect_row(stringify!($name), super::$name); })*
    }
    mod engine_left_out {
      $(
        #[test]
        #[ignore = "left out: the engine has no proxy before pull request 11c"]
        #[should_panic(expected = "the engine has no proxy before pull request 11c")]
        fn $name() { super::engine_only_row(stringify!($name), super::$name); }
      )*
    }
  };
}

/// No row is skipped without a word: each has its test here.
#[test]
fn every_row_is_run_or_left_out_by_name() {
  use gp_testgw::matrix::{ENGINE_ROWS, PROXY_ROWS, ROWS};
  assert_eq!(RUN_BY_BOTH, ROWS);
  assert_eq!(RUN_BY_THE_ENGINE, ENGINE_ROWS);
  assert_eq!(LEFT_OUT, PROXY_ROWS);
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
  rekey_policy_openconnect: "L4, 55 s",
  lzo_from_the_gateway: "L4, 20 s",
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
}

proxy_rows! {
  proxy_http: "L4, 30 s",
  proxy_socks5: "L4, 30 s",
  proxy_addresses: "L4, 20 s",
  proxy_407_forms: "L4, 15 s",
  proxy_answer_forms: "L4, 20 s",
  proxy_names_another_host: "L4, 35 s",
  proxy_bytes_behind_the_answer: "L4, 1 s",
  proxy_wrong_password: "L4, 1 s",
  proxy_asks_for_a_login: "L4, 5 s",
  proxy_refuses: "L4, 1 s",
  proxy_closes: "L4, 1 s",
  proxy_silent: "L4, 65 s",
  proxy_gone_for_18_s: "L4, 40 s",
  proxy_password_refused_once: "L4, 55 s",
  proxy_esp: "L4, 20 s",
}
