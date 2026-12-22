//! L4 for openconnect alone: every row of the scenario matrix of design
//! §8.5 in real time, through `Vpn::connect` with `script_tun`, as gpservice
//! runs it. Each run writes a report under `target/tmp/tunnel-compare/`.
//!
//! Each test asserts what the openconnect column of §8.5 states for its row,
//! and that the row's fault took effect; [`row`] asserts for all of them that
//! no ping was lost outside the fault window.
//! With `RECORD_BASELINE=1`, a row whose assertions held writes its baseline
//! to `crates/tunnel-compare/baseline/openconnect/<row>.txt`.
//!
//! The rows measure time, so they run one at a time, also under
//! `cargo test -p tunnel-compare --test matrix -- --ignored`; one row runs
//! with `--exact <row>`.

use std::{
  fs,
  ops::Deref,
  path::Path,
  slice,
  sync::{Mutex, MutexGuard, PoisonError},
  time::Duration,
};

use gp_testgw::{
  Carrier, RequestKind,
  nlb::{VIP, VIP6},
};
use openconnect::Transport;
use tunnel_compare::{
  build_id::{self, build_id},
  matrix,
  run::{self, Openconnect, Run, Tools},
};

use RequestKind::{Getconfig as GETCONFIG, HipCheck as HIP_CHECK, Logout as LOGOUT, TunnelGet as TUNNEL_GET};

/// Held by the row that runs: design §8.6 has runs never overlap.
static MATRIX: Mutex<()> = Mutex::new(());

/// The runs of a row, which has the matrix to itself until it is dropped.
struct Row {
  name: &'static str,
  build: String,
  runs: Vec<Run>,
  _alone: MutexGuard<'static, ()>,
}

impl Deref for Row {
  type Target = [Run];

  fn deref(&self) -> &[Run] {
    &self.runs
  }
}

impl Row {
  /// To be called once the row's assertions held: with `RECORD_BASELINE=1`,
  /// writes the row's baseline.
  fn passed(self) {
    if std::env::var_os("RECORD_BASELINE").is_none_or(|value| value != "1") {
      return;
    }
    let dir = build_id::root().join("crates/tunnel-compare/baseline/openconnect");
    fs::create_dir_all(&dir).unwrap();
    let mut text = format!(
      "# Design §8.5, row {}: openconnect through Vpn::connect with script_tun.\n",
      self.name
    );
    text.push_str(&format!("# build: {}\n", self.build));
    for run in &self.runs {
      text.push_str(&run.summary());
      text.push('\n');
      if run.nlb {
        text.push_str(&format!("  {}\n", run.nlb_summary()));
      }
    }
    let path = dir.join(format!("{}.txt", self.name));
    fs::write(&path, text).unwrap();
    println!("recorded {}", path.display());
  }
}

/// Runs the scenarios of a row, none of which may lose a ping outside its
/// fault window.
fn row(name: &'static str) -> Row {
  let alone = MATRIX.lock().unwrap_or_else(PoisonError::into_inner);
  let tools = Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare"),
  );
  let build = build_id();
  let mut runs = Vec::new();
  for scenario in matrix::scenarios(name) {
    for seed in scenario.seeds.clone() {
      let run = run::run(&scenario, seed, Openconnect::Connect, &tools);
      let report = run.write_report(&tools.reports, &build);
      println!("{}\n  report: {}", run.summary(), report.display());
      runs.push(run);
    }
  }
  for run in &runs {
    assert_eq!(run.measures.lost_outside_window, 0, "{}", run.summary());
  }
  Row {
    name,
    build,
    runs,
    _alone: alone,
  }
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

#[test]
#[ignore = "L4, 40 s"]
fn hip_check_beside_esp() {
  let runs = row("hip_check_beside_esp");
  assert_no_gap(&runs);
  assert_stays_on_esp(&runs);
  assert_hip_checks_beside_the_tunnel(&runs);
  runs.passed();
}

#[test]
#[ignore = "L4, 30 s"]
fn hip_check_beside_tls() {
  let runs = row("hip_check_beside_tls");
  assert_no_gap(&runs);
  assert_running(&runs);
  assert_hip_checks_beside_the_tunnel(&runs);
  runs.passed();
}

#[test]
#[ignore = "L4, 30 s"]
fn rekey_beside_tls() {
  let runs = row("rekey_beside_tls");
  assert_no_gap(&runs);
  assert_running(&runs);
  assert!(runs[0].configs().len() >= 2, "{}", runs[0].summary());
  assert!(first_wait(&runs[0], 1) > secs(6.9), "{}", runs[0].summary());
  runs.passed();
}

#[test]
#[ignore = "L4, 15 s"]
fn rekey_beside_esp_with_a_slow_gateway() {
  let runs = row("rekey_beside_esp_with_a_slow_gateway");
  assert_no_gap(&runs);
  assert_running(&runs);
  for run in runs.iter() {
    assert_eq!(requests(run, 0)[..2], [GETCONFIG, HIP_CHECK]);
    assert_eq!(requests(run, 1)[..3], [HIP_CHECK, GETCONFIG, HIP_CHECK]);
    assert!(first_wait(run, 1) > secs(2.9), "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 30 s"]
fn total_silence() {
  let runs = row("total_silence");
  assert_running(&runs);
  assert_gap_within(&runs, 5.0, 9.5);
  for run in runs.iter() {
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 5.0, 9.0), "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 40 s"]
fn outage_18_s() {
  let runs = row("outage_18_s");
  assert_running(&runs);
  assert_gap_within(&runs, 18.0, 25.0);
  for run in runs.iter() {
    let back = run.measures.time_back_to_esp.expect("ESP not back");
    assert!(back < secs(1.5), "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 50 s"]
fn outage_right_after_a_rekey() {
  let runs = row("outage_right_after_a_rekey");
  assert_running(&runs);
  assert_gap_within(&runs, 12.0, 20.0);
  runs.passed();
}

#[test]
#[ignore = "L4, 3 x 45 s"]
fn loss_25_percent() {
  let runs = row("loss_25_percent");
  assert_lost_at_the_gateway(&runs, 150);
  assert_stays_on_esp(&runs);
  assert_gap_below(&runs, 1.0);
  runs.passed();
}

#[test]
#[ignore = "L4, 3 x 32 s and 3 x 55 s"]
fn loss_60_percent() {
  let runs = row("loss_60_percent");
  assert_lost_at_the_gateway(&runs, 200);
  assert_running(&runs);
  assert_lossy_verdicts_stay_on_tls(&runs);
  assert_gap_below(&runs, 1.5);
  runs.passed();
}

#[test]
#[ignore = "L4, 3 x 55 s"]
fn loss_90_percent() {
  let runs = row("loss_90_percent");
  assert_running(&runs);
  assert!(runs.iter().any(|run| run.measures.switches > 0), "no lossy verdict");
  assert_lossy_verdicts_stay_on_tls(&runs);
  assert_gap_below(&runs, 5.0);
  runs.passed();
}

#[test]
#[ignore = "L4, 3 x 38 s"]
fn loss_95_percent() {
  let runs = row("loss_95_percent");
  assert_running(&runs);
  for run in runs.iter() {
    assert_eq!(run.measures.switches, 1, "a verdict in every seed: {}", run.summary());
    assert!(logged(run, "ESP loses most packets"), "{}", run.summary());
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!(within(to_tls, 5.0, 30.0), "{}", run.summary());
  }
  assert_gap_below(&runs, 6.0);
  runs.passed();
}

#[test]
#[ignore = "L4, 3 x 30 s"]
fn loss_answered_with_an_unknown_spi() {
  let runs = row("loss_answered_with_an_unknown_spi");
  assert_running(&runs);
  assert!(runs.iter().any(|run| run.measures.switches > 0), "no lossy verdict");
  for run in runs.iter() {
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
  assert_gap_below(&runs, 5.0);
  runs.passed();
}

#[test]
#[ignore = "L4, 40 s"]
fn one_way_traffic() {
  let runs = row("one_way_traffic");
  assert_stays_on_esp(&runs);
  assert_gap_within(&runs, 29.0, 32.0);
  for run in runs.iter() {
    assert!(run.measures.longest_gap_up.unwrap() < secs(0.2), "{}", run.summary());
    assert!(
      logged(run, "Few ESP packets came in, but the gateway answered 5 of 5 probes"),
      "{}",
      run.summary()
    );
  }
  runs.passed();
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

#[test]
#[ignore = "L4, 30 s"]
fn stray_packets_on_old_spis() {
  let runs = row("stray_packets_on_old_spis");
  assert_stays_on_esp(&runs);
  assert_no_gap(&runs);
  for run in runs.iter() {
    assert!(run.configs().len() >= 2, "{}", run.summary());
    assert!(strays(run) > 0, "no stray: {}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 45 s"]
fn upload_with_few_answers() {
  let runs = row("upload_with_few_answers");
  assert_stays_on_esp(&runs);
  assert_gap_below(&runs, 1.0);
  for run in runs.iter() {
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
  runs.passed();
}

#[test]
#[ignore = "L4, 40 s"]
fn probes_answered_only_while_esp_comes_up() {
  let runs = row("probes_answered_only_while_esp_comes_up");
  assert_running(&runs);
  assert_gap_below(&runs, 3.0);
  for run in runs.iter() {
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
  runs.passed();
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

#[test]
#[ignore = "L4, 90 s"]
fn hip_check_dropped() {
  let runs = row("hip_check_dropped");
  assert_hip_check_retried_then_given_up(&runs);
  runs.passed();
}

#[test]
#[ignore = "L4, 90 s"]
fn hip_check_redirected() {
  let runs = row("hip_check_redirected");
  assert_hip_check_retried_then_given_up(&runs);
  runs.passed();
}

#[test]
#[ignore = "L4, 90 s"]
fn hip_check_refused() {
  let runs = row("hip_check_refused");
  for run in runs.iter() {
    assert_eq!(requests(run, 1), [HIP_CHECK], "{}", run.summary());
    assert_eq!(requests(run, 2), [LOGOUT], "no retry: {}", run.summary());
    assert_end(run, &exited(libc::EPERM), 13.0, 16.0);
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 20 s"]
fn hip_report_needed() {
  let runs = row("hip_report_needed");
  assert_running(&runs);
  assert_no_gap(&runs);
  for run in runs.iter() {
    assert_eq!(run.records.count(RequestKind::HipReport), 1, "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 80 s"]
fn gateway_gone_after_the_first_connection() {
  let runs = row("gateway_gone_after_the_first_connection");
  assert_running(&runs);
  assert_no_gap(&runs);
  for run in runs.iter() {
    let failed = logged_at(run, "GlobalProtect HIP check failed; trying again in 60 seconds");
    assert_eq!(failed.len(), 2, "{failed:?}: {}", run.summary());
    assert!((13.0..17.0).contains(&failed[0]), "{failed:?}: {}", run.summary());
    assert!((failed[1] - failed[0] - 60.0).abs() < 0.5, "{failed:?}");
    assert_eq!(run.measures.gateway_load.connections, 1, "{}", run.summary());
  }
  runs.passed();
}

fn assert_given_up_after_30_s(runs: &[Run]) {
  for run in runs {
    assert_end(run, &exited(libc::EIO), 30.0, 33.0);
  }
}

#[test]
#[ignore = "L4, 35 s"]
fn silent_at_handshake() {
  let runs = row("silent_at_handshake");
  assert_given_up_after_30_s(&runs);
  runs.passed();
}

#[test]
#[ignore = "L4, 35 s"]
fn silent_at_getconfig() {
  let runs = row("silent_at_getconfig");
  assert_given_up_after_30_s(&runs);
  runs.passed();
}

#[test]
#[ignore = "L4, 35 s"]
fn silent_at_hip_check() {
  let runs = row("silent_at_hip_check");
  assert_given_up_after_30_s(&runs);
  runs.passed();
}

#[test]
#[ignore = "L4, 1 s"]
fn no_listener() {
  let runs = row("no_listener");
  for run in runs.iter() {
    assert_end(run, &exited(libc::EIO), 0.0, 2.0);
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 12 s"]
fn full_backlog() {
  let runs = row("full_backlog");
  for run in runs.iter() {
    assert_end(run, &exited(libc::EIO), 10.0, 13.0);
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 40 s"]
fn udp_port_unreachable() {
  let runs = row("udp_port_unreachable");
  assert_running(&runs);
  for run in runs.iter() {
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
  runs.passed();
}

#[test]
#[ignore = "L4, 17 s"]
fn unanswered_logout() {
  let runs = row("unanswered_logout");
  for run in runs.iter() {
    assert_end(run, "Cancelled", 15.0, 17.5);
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert!(logged(run, "Logout failed."), "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 8 x 10 to 15 s"]
fn pause_and_disconnect_at_each_stage() {
  let runs = row("pause_and_disconnect_at_each_stage");
  let eio = exited(libc::EIO);
  let eintr = exited(libc::EINTR);
  for run in runs.iter() {
    // The client acts at 2 s in the setup, and at 5 s on a running tunnel.
    match run.scenario.as_str() {
      "pause_at_handshake" | "pause_at_hip_check" => assert_end(run, &eio, 2.0, 3.0),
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
  runs.passed();
}

#[test]
#[ignore = "L4, 2 x 35 s"]
fn pause_on_esp() {
  let runs = row("pause_on_esp");
  assert_running(&runs);
  for run in runs.iter() {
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
  runs.passed();
}

#[test]
#[ignore = "L4, 20 s"]
fn getconfig_redirected_to_another_host() {
  // openconnect asks for the configuration without following redirects.
  let runs = row("getconfig_redirected_to_another_host");
  for run in runs.iter() {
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
  runs.passed();
}

#[test]
#[ignore = "L4, 45 s"]
fn outage_on_tls() {
  let runs = row("outage_on_tls");
  assert_running(&runs);
  assert_gap_within(&runs, 25.0, 28.0);
  for run in runs.iter() {
    let dead_peer = logged_at(run, "GPST Dead Peer Detection detected dead peer!");
    assert_eq!(dead_peer.len(), 1, "{dead_peer:?}: {}", run.summary());
    assert!((15.0..17.5).contains(&dead_peer[0]), "{dead_peer:?}");
    let timed_out = logged_at(run, "Connection timed out");
    assert_times(run, &timed_out, &[dead_peer[0] + 10.0], 0.5);
    assert_eq!(run.reconnects.len(), 1, "{}", run.summary());
    assert!(within(run.reconnects[0], 35.5, 37.5), "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 100 s"]
fn reconnect_budget_spent() {
  let runs = row("reconnect_budget_spent");
  for run in runs.iter() {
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
  runs.passed();
}

#[test]
#[ignore = "L4, 30 s"]
fn refused_at_a_reconnect() {
  let runs = row("refused_at_a_reconnect");
  for run in runs.iter() {
    assert!(
      logged(run, "Cookie is no longer valid, ending session"),
      "{}",
      run.summary()
    );
    assert_eq!(run.measures.gateway_load.getconfigs, 2, "one try: {}", run.summary());
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert_end(run, &exited(libc::EPERM), 10.0, 11.0);
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 40 s"]
fn bad_credentials_at_a_reconnect() {
  tried_again("bad_credentials_at_a_reconnect");
}

/// openconnect has nothing to authenticate with, and -EINVAL does not end its
/// reconnect loop.
#[test]
#[ignore = "L4, 40 s"]
fn unauthorized_at_a_reconnect() {
  tried_again("unauthorized_at_a_reconnect");
}

/// The first getconfig of the reconnect is refused, the second one, 10 s
/// later, brings the tunnel back.
fn tried_again(name: &'static str) {
  let runs = row(name);
  assert_running(&runs);
  assert_gap_within(&runs, 9.5, 11.0);
  for run in runs.iter() {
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
  runs.passed();
}

#[test]
#[ignore = "L4, 30 s"]
fn pause_during_the_reconnect_loop() {
  let runs = row("pause_during_the_reconnect_loop");
  assert_running(&runs);
  assert_gap_within(&runs, 4.5, 6.0);
  for run in runs.iter() {
    let tunnel = run.records.connections[1].tunnel.expect("no tunnel");
    assert!(within(tunnel, 15.0, 15.5), "up at the pause: {}", run.summary());
    assert_eq!(
      run.measures.gateway_load.getconfigs,
      2,
      "no try at 20 s: {}",
      run.summary()
    );
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 55 s"]
fn rekey_policy_openconnect() {
  let runs = row("rekey_policy_openconnect");
  assert_running(&runs);
  assert_no_gap(&runs);
  for run in runs.iter() {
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
  runs.passed();
}

#[test]
#[ignore = "L4, 20 s"]
fn lzo_from_the_gateway() {
  let runs = row("lzo_from_the_gateway");
  assert_stays_on_esp(&runs);
  assert_no_gap(&runs);
  for run in runs.iter() {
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
  runs.passed();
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

/// Over TLS from the start, openconnect asks for its configuration twice
/// (design §3.17), and never for its addresses.
fn assert_no_control_request_but_two_getconfigs(run: &Run) {
  assert!(run.records.control_requests.is_empty(), "{}", run.summary());
  assert_eq!(run.measures.gateway_load.getconfigs, 2, "{}", run.summary());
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

const PRIVATE_ROUTE: &str = "10.107.0.1/32";
const PRIVATE_ROUTE6: &str = "fd00:107::1/128";
const CONTROL_DNS: Option<&str> = Some("10.107.0.53 10.107.0.54");
const HS_KEY_NEEDED: &str = "NLB requires a 256-bit hs-key for the tunnel-control exchange";
const ESTABLISHED: &str = "NLB tunnel-control established: vip=10.107.0.108 inner_gw=10.107.0.1";

#[test]
#[ignore = "L4, 2 x 15 s"]
fn nlb_on_esp() {
  let runs = row("nlb_on_esp");
  assert_no_gap(&runs);
  assert_stays_on_esp(&runs);
  for run in runs.iter() {
    assert_control_requests(run, 1, &[0.0], true);
    let routes: &[&str] = if run.scenario == "nlb_on_esp" {
      &[PRIVATE_ROUTE, "10.1.0.0/16", "10.107.0.0/24"]
    } else {
      &[PRIVATE_ROUTE]
    };
    assert_set_up_with(run, VIP, None, CONTROL_DNS, routes);
    assert!(logged(run, ESTABLISHED), "{}", run.summary());
    assert!(run.measures.first_answer.unwrap() < secs(1.0), "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 15 s"]
fn nlb_answer_lost_twice() {
  let runs = row("nlb_answer_lost_twice");
  assert_no_gap(&runs);
  assert_stays_on_esp(&runs);
  for run in runs.iter() {
    assert_control_requests(run, 1, &[0.0, 1.0, 2.0], true);
    assert_set_up_with(run, VIP, None, CONTROL_DNS, &[PRIVATE_ROUTE]);
    let first_answer = run.measures.first_answer.unwrap();
    assert!(within(first_answer, 2.0, 2.5), "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 20 s"]
fn nlb_without_an_answer() {
  let runs = row("nlb_without_an_answer");
  assert_no_gap(&runs);
  assert_running(&runs);
  for run in runs.iter() {
    assert_tls_after_an_unanswered_exchange(run);
    assert_eq!(run.nlb_lines().len(), 1, "{}", run.summary());
    assert_set_up_with(run, VIP, None, None, &[PRIVATE_ROUTE]);
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 2 x 10 s"]
fn nlb_on_tls() {
  let runs = row("nlb_on_tls");
  assert_no_gap(&runs);
  assert_running(&runs);
  for run in runs.iter() {
    assert_no_control_request_but_two_getconfigs(run);
    assert_eq!(run.nlb_lines().len(), 1, "{}", run.summary());
    assert_set_up_with(run, VIP, None, None, &[PRIVATE_ROUTE]);
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 10 s"]
fn nlb_on_tls_ipv6() {
  let runs = row("nlb_on_tls_ipv6");
  assert_no_gap(&runs);
  assert_running(&runs);
  for run in runs.iter() {
    assert_no_control_request_but_two_getconfigs(run);
    assert_eq!(run.nlb_lines().len(), 1, "{}", run.summary());
    assert_set_up_with(run, VIP, Some(VIP6), None, &[PRIVATE_ROUTE, PRIVATE_ROUTE6]);
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 40 s"]
fn nlb_rekey() {
  let runs = row("nlb_rekey");
  assert_no_gap(&runs);
  assert_stays_on_esp(&runs);
  for run in runs.iter() {
    assert_eq!(run.configs().len(), 3, "{}", run.summary());
    for config in 1..=3 {
      assert_control_requests(run, config, &[0.0], true);
    }
    assert_set_up_with(run, VIP, None, CONTROL_DNS, &[PRIVATE_ROUTE]);
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 40 s"]
fn nlb_outage_18_s() {
  let runs = row("nlb_outage_18_s");
  assert_running(&runs);
  assert_gap_within(&runs, 18.0, 25.0);
  for run in runs.iter() {
    let back = run.measures.time_back_to_esp.expect("ESP not back");
    assert!(back < secs(1.5), "{}", run.summary());
    let restoration = "NLB tunnel restoration did not receive a valid ESP response";
    assert!(logged(run, restoration), "{}", run.summary());
    for config in 1..=run.configs().len() as u32 {
      assert_control_requests(run, config, &[0.0], true);
    }
    assert_eq!(run.configs().len(), 2, "{}", run.summary());
  }
  runs.passed();
}

#[test]
#[ignore = "L4, 35 s"]
fn nlb_pause() {
  let runs = row("nlb_pause");
  assert_no_gap(&runs);
  assert_stays_on_esp(&runs);
  for run in runs.iter() {
    let reconnect = *run.reconnects.first().expect("no reconnect");
    assert!(within(reconnect, 20.0, 20.5), "reconnected at once: {}", run.summary());
    assert_control_requests(run, 1, &[0.0], true);
    assert_eq!(run.configs().len(), 1, "{}", run.summary());
    let restored = "NLB tunnel restored by ESP keepalive; tunnel-control exchange not required";
    assert_times(run, &logged_at(run, restored), &[20.0], 0.5);
  }
  runs.passed();
}

/// N2 of design §3.18.
#[test]
#[ignore = "L4, 40 s"]
fn nlb_110_line_without_elements() {
  let runs = row("nlb_110_line_without_elements");
  for run in runs.iter() {
    let lines = run.nlb_lines();
    assert_eq!(lines.len(), 1, "{}", run.summary());
    assert!(lines[0] < secs(10.0), "{}", run.summary());
    assert_set_up_with(run, VIP, None, None, &[PRIVATE_ROUTE]);
    assert!(run.records.control_requests.is_empty(), "{}", run.summary());
    let tries = [10.0, 20.0, 40.0];
    assert_times(run, &configs_from(run, 9.5), &tries, 0.5);
    assert_times(run, &logged_at(run, HS_KEY_NEEDED), &tries, 0.5);
    assert_times(run, &logged_at(run, "Reconnect failed"), &[40.0], 0.5);
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert_end(run, &exited(libc::EINVAL), 39.5, 42.0);
  }
  runs.passed();
}

/// N4 of design §3.18: the address is the getconfig's `gw-address`.
#[test]
#[ignore = "L4, 15 s"]
fn nlb_plain_start_tunnel() {
  let runs = row("nlb_plain_start_tunnel");
  assert_no_gap(&runs);
  assert_running(&runs);
  for run in runs.iter() {
    assert_tls_after_an_unanswered_exchange(run);
    assert!(run.nlb_lines().is_empty(), "{}", run.summary());
    assert_eq!(run.records.count(TUNNEL_GET), 1, "{}", run.summary());
    assert_set_up_with(run, "10.99.0.1", None, None, &[]);
  }
  runs.passed();
}

/// N3 of design §3.18.
#[test]
#[ignore = "L4, 1 s"]
fn nlb_incomplete() {
  let runs = row("nlb_incomplete");
  for run in runs.iter() {
    assert!(logged(run, HS_KEY_NEEDED), "{}", run.summary());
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
  runs.passed();
}

/// N5 of design §3.18.
#[test]
#[ignore = "L4, 11 s and 16 s"]
fn nlb_first_address_repeated() {
  let runs = row("nlb_first_address_repeated");
  for run in runs.iter() {
    let (dns, from) = if run.scenario == "nlb_first_address_repeated" {
      (None, 9.5)
    } else {
      (CONTROL_DNS, 14.0)
    };
    assert_set_up_with(run, VIP, None, dns, &[PRIVATE_ROUTE]);
    let different = "Reconnect gave different Legacy IP address (10.0.0.2 != 10.107.0.108)";
    assert!(logged(run, different), "{}", run.summary());
    assert_eq!(configs_from(run, from).len(), 1, "one try: {}", run.summary());
    assert_eq!(run.measures.gateway_load.logouts, 1, "{}", run.summary());
    assert_end(run, &exited(libc::EPERM), from, from + 1.5);
  }
  runs.passed();
}
