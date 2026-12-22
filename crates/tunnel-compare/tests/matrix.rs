//! L4 for openconnect alone: every row of the scenario matrix of design
//! §8.5 in real time, through `Vpn::connect` with `script_tun`, as gpservice
//! runs it. Each run writes a report under `target/tmp/tunnel-compare/`;
//! with `RECORD_BASELINE=1` a row also writes its baseline to
//! `crates/tunnel-compare/baseline/openconnect/<row>.txt`.
//!
//! The rows are slow: run one at a time, as
//! `cargo test -p tunnel-compare --test matrix -- --ignored --exact <row>`.
//! The assertions hold what openconnect is known to do; a row marked as
//! recorded in §8.5 only records.

use std::{fs, path::Path, time::Duration};

use gp_testgw::{Carrier, RequestKind};
use tunnel_compare::{
  build_id::{self, build_id},
  matrix,
  run::{self, Openconnect, Run, Tools},
};

use RequestKind::{Getconfig as GETCONFIG, HipCheck as HIP_CHECK, TunnelGet as TUNNEL_GET};

fn row(name: &str) -> Vec<Run> {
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
  if std::env::var_os("RECORD_BASELINE").is_some_and(|value| value == "1") {
    let dir = build_id::root().join("crates/tunnel-compare/baseline/openconnect");
    fs::create_dir_all(&dir).unwrap();
    let mut text = format!("# Design §8.5, row {name}: openconnect through Vpn::connect with script_tun.\n");
    text.push_str(&format!("# build: {build}\n"));
    for run in &runs {
      text.push_str(&run.summary());
      text.push('\n');
    }
    fs::write(dir.join(format!("{name}.txt")), text).unwrap();
  }
  runs
}

fn secs(seconds: f64) -> Duration {
  Duration::from_secs_f64(seconds)
}

fn gap(run: &Run) -> Duration {
  run.measures.longest_gap_rtt.expect("no answer at all")
}

fn assert_gap_below(runs: &[Run], limit: f64) {
  for run in runs {
    assert!(gap(run) < secs(limit), "{}", run.summary());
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

fn exited_negative(code: &str) -> bool {
  code
    .strip_prefix("Exited(")
    .and_then(|rest| rest.strip_suffix(')'))
    .and_then(|code| code.parse::<i32>().ok())
    .is_some_and(|code| code < 0)
}

fn requests(run: &Run, conn: usize) -> Vec<RequestKind> {
  run.records.requests_on(conn)
}

fn logged(run: &Run, text: &str) -> bool {
  run.log.iter().any(|line| line.contains(text))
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

#[test]
#[ignore = "L4, 40 s"]
fn hip_check_beside_esp() {
  let runs = row("hip_check_beside_esp");
  assert_gap_below(&runs, 0.5);
  assert_stays_on_esp(&runs);
}

#[test]
#[ignore = "L4, 30 s"]
fn hip_check_beside_tls() {
  let runs = row("hip_check_beside_tls");
  assert_gap_below(&runs, 0.5);
  assert_running(&runs);
}

#[test]
#[ignore = "L4, 30 s"]
fn rekey_beside_tls() {
  let runs = row("rekey_beside_tls");
  assert_gap_below(&runs, 0.5);
  assert_running(&runs);
  assert!(runs[0].configs().len() >= 2, "{}", runs[0].summary());
}

#[test]
#[ignore = "L4, 15 s"]
fn rekey_beside_esp_with_a_slow_gateway() {
  let runs = row("rekey_beside_esp_with_a_slow_gateway");
  for run in &runs {
    assert!(run.measures.longest_gap_up.unwrap() < secs(1.0), "{}", run.summary());
    assert_eq!(requests(run, 0)[..2], [GETCONFIG, HIP_CHECK]);
    assert_eq!(requests(run, 1)[..3], [HIP_CHECK, GETCONFIG, HIP_CHECK]);
  }
}

#[test]
#[ignore = "L4, 30 s"]
fn total_silence() {
  for run in row("total_silence") {
    let to_tls = run.measures.time_to_tls.expect("no TLS");
    assert!((secs(5.0)..secs(9.0)).contains(&to_tls), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 40 s"]
fn outage_18_s() {
  let runs = row("outage_18_s");
  assert_running(&runs);
  for run in &runs {
    assert!((secs(18.0)..secs(25.0)).contains(&gap(run)), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 50 s"]
fn outage_right_after_a_rekey() {
  let runs = row("outage_right_after_a_rekey");
  assert_running(&runs);
  for run in &runs {
    assert!((secs(12.0)..secs(20.0)).contains(&gap(run)), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 3 x 45 s"]
fn loss_25_percent() {
  let runs = row("loss_25_percent");
  assert_stays_on_esp(&runs);
  assert_gap_below(&runs, 1.0);
}

#[test]
#[ignore = "L4, 3 x 32 s and 3 x 55 s"]
fn loss_60_percent() {
  let runs = row("loss_60_percent");
  assert_running(&runs);
  assert_lossy_verdicts_stay_on_tls(&runs);
  assert_gap_below(&runs, 1.5);
}

#[test]
#[ignore = "L4, 3 x 55 s"]
fn loss_90_percent() {
  let runs = row("loss_90_percent");
  assert_running(&runs);
  assert!(runs.iter().any(|run| run.measures.switches > 0), "no lossy verdict");
  assert_lossy_verdicts_stay_on_tls(&runs);
  assert_gap_below(&runs, 5.0);
}

#[test]
#[ignore = "L4, 3 x 38 s"]
fn loss_95_percent() {
  let runs = row("loss_95_percent");
  assert_running(&runs);
  assert_gap_below(&runs, 6.0);
}

#[test]
#[ignore = "L4, 3 x 30 s"]
fn loss_answered_with_an_unknown_spi() {
  let runs = row("loss_answered_with_an_unknown_spi");
  assert_running(&runs);
  for run in &runs {
    if run.measures.switches > 0 {
      assert!(
        logged(run, "with an unknown SPI (last 0x00000bad)"),
        "{}",
        run.summary()
      );
    }
  }
  assert_gap_below(&runs, 5.0);
}

#[test]
#[ignore = "L4, 40 s"]
fn one_way_traffic() {
  assert_stays_on_esp(&row("one_way_traffic"));
}

#[test]
#[ignore = "L4, 30 s"]
fn stray_packets_on_old_spis() {
  let runs = row("stray_packets_on_old_spis");
  assert_running(&runs);
  assert_gap_below(&runs, 0.5);
}

#[test]
#[ignore = "L4, 45 s"]
fn upload_with_few_answers() {
  let runs = row("upload_with_few_answers");
  assert_stays_on_esp(&runs);
  assert_gap_below(&runs, 1.0);
}

#[test]
#[ignore = "L4, 40 s"]
fn probes_answered_only_while_esp_comes_up() {
  for run in row("probes_answered_only_while_esp_comes_up") {
    assert_eq!(requests(&run, 0), [GETCONFIG, HIP_CHECK]);
    assert_eq!(requests(&run, 1), [HIP_CHECK, GETCONFIG, HIP_CHECK], "the first rekey");
    assert_eq!(requests(&run, 2), [TUNNEL_GET], "instead of ESP");
    assert_eq!(
      requests(&run, 3),
      [HIP_CHECK, GETCONFIG, HIP_CHECK, TUNNEL_GET],
      "the second rekey"
    );
    let carriers: Vec<Carrier> = run.records.data().map(|arrival| arrival.carrier).collect();
    let first_tls = carriers.iter().position(|carrier| *carrier == Carrier::Tls).unwrap();
    assert!(
      carriers[first_tls..].iter().all(|carrier| *carrier == Carrier::Tls),
      "ESP came back"
    );
  }
}

#[test]
#[ignore = "L4, 90 s, recorded"]
fn hip_check_dropped() {
  assert!(row("hip_check_dropped")[0].measures.answers > 0);
}

#[test]
#[ignore = "L4, 90 s, recorded"]
fn hip_check_redirected() {
  assert!(row("hip_check_redirected")[0].measures.answers > 0);
}

#[test]
#[ignore = "L4, 90 s, recorded"]
fn hip_check_refused() {
  assert!(row("hip_check_refused")[0].measures.answers > 0);
}

#[test]
#[ignore = "L4, 20 s"]
fn hip_report_needed() {
  let runs = row("hip_report_needed");
  assert_running(&runs);
  assert!(runs[0].records.count(RequestKind::HipReport) >= 1);
}

#[test]
#[ignore = "L4, 80 s"]
fn gateway_gone_after_the_first_connection() {
  assert!(row("gateway_gone_after_the_first_connection")[0].measures.answers > 0);
}

fn assert_given_up_after_30_s(runs: &[Run]) {
  for run in runs {
    let (code, at) = end(run);
    assert!(exited_negative(code), "{}", run.summary());
    assert!((secs(30.0)..secs(33.0)).contains(&at), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 35 s"]
fn silent_at_handshake() {
  assert_given_up_after_30_s(&row("silent_at_handshake"));
}

#[test]
#[ignore = "L4, 35 s"]
fn silent_at_getconfig() {
  assert_given_up_after_30_s(&row("silent_at_getconfig"));
}

#[test]
#[ignore = "L4, 35 s"]
fn silent_at_hip_check() {
  assert_given_up_after_30_s(&row("silent_at_hip_check"));
}

#[test]
#[ignore = "L4, 1 s"]
fn no_listener() {
  for run in row("no_listener") {
    let (code, at) = end(&run);
    assert!(exited_negative(code), "{}", run.summary());
    assert!(at < secs(2.0), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 12 s"]
fn full_backlog() {
  for run in row("full_backlog") {
    let (code, at) = end(&run);
    assert_eq!(code, format!("Exited({})", -libc::EIO), "{}", run.summary());
    assert!((secs(10.0)..secs(13.0)).contains(&at), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 40 s, recorded"]
fn udp_port_unreachable() {
  assert!(row("udp_port_unreachable")[0].measures.answers > 0);
}

#[test]
#[ignore = "L4, 17 s"]
fn unanswered_logout() {
  for run in row("unanswered_logout") {
    let (code, at) = end(&run);
    assert_eq!(code, "Cancelled", "{}", run.summary());
    assert!((secs(15.0)..secs(17.5)).contains(&at), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 8 x 10 to 15 s"]
fn pause_and_disconnect_at_each_stage() {
  let eio = format!("Exited({})", -libc::EIO);
  let eintr = format!("Exited({})", -libc::EINTR);
  for run in row("pause_and_disconnect_at_each_stage") {
    let expected = match run.scenario.as_str() {
      "pause_at_handshake" | "pause_at_hip_check" => Some(eio.as_str()),
      "pause_at_getconfig" => Some(eintr.as_str()),
      "pause_on_a_running_tunnel" => None,
      _ => Some("Cancelled"),
    };
    assert_eq!(
      run.measures.end.as_ref().map(|(code, _)| code.as_str()),
      expected,
      "{}",
      run.summary()
    );
    if run.scenario == "pause_on_a_running_tunnel" {
      assert!(!run.reconnects.is_empty(), "{}", run.summary());
    }
  }
}

#[test]
#[ignore = "L4, 2 x 35 s, recorded"]
fn pause_on_esp() {
  let runs = row("pause_on_esp");
  assert_running(&runs);
  for run in &runs {
    assert!(!run.reconnects.is_empty(), "{}", run.summary());
  }
}

#[test]
#[ignore = "L4, 20 s, recorded"]
fn getconfig_redirected_to_another_host() {
  // openconnect asks for the configuration without following redirects.
  for run in row("getconfig_redirected_to_another_host") {
    let (code, at) = end(&run);
    assert_eq!(code, format!("Exited({})", -libc::EINVAL), "{}", run.summary());
    assert!(at < secs(1.0), "{}", run.summary());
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

#[test]
#[ignore = "L4, 45 s, recorded"]
fn outage_on_tls() {
  assert!(row("outage_on_tls")[0].measures.answers > 0);
}

#[test]
#[ignore = "L4, 100 s, recorded"]
fn reconnect_budget_spent() {
  let runs = row("reconnect_budget_spent");
  assert!(exited_negative(end(&runs[0]).0), "{}", runs[0].summary());
}

#[test]
#[ignore = "L4, 30 s, recorded"]
fn refused_at_a_reconnect() {
  let runs = row("refused_at_a_reconnect");
  assert!(exited_negative(end(&runs[0]).0), "{}", runs[0].summary());
}

#[test]
#[ignore = "L4, 40 s, recorded"]
fn bad_credentials_at_a_reconnect() {
  assert!(row("bad_credentials_at_a_reconnect")[0].measures.answers > 0);
}

#[test]
#[ignore = "L4, 30 s, recorded"]
fn pause_during_the_reconnect_loop() {
  assert!(row("pause_during_the_reconnect_loop")[0].measures.answers > 0);
}

#[test]
#[ignore = "L4, 55 s, recorded"]
fn rekey_policy_openconnect() {
  for run in row("rekey_policy_openconnect") {
    let configs = run.configs();
    assert_eq!(configs.len(), 4, "three rekeys: {}", run.summary());
    let first_rekey = configs[1] - configs[0];
    assert!((secs(14.0)..secs(17.0)).contains(&first_rekey), "{first_rekey:?}");
  }
}
