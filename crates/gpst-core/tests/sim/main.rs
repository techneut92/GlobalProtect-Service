//! L2 of design §8.3: the core against the gateway model in virtual time.
//! Each row of the scenario matrix (§8.5) runs at 100 seeds with its exact
//! expectation. The seed gives the network's latency and jitter, the time of
//! the scripts, the HIP wrapper and the signer, and how reads are cut.

mod world;

use std::{cell::Cell, time::Duration};

use gp_testgw::{Answer, At, Conns, Fault, Location, RequestKind, Scenario, matrix, scenario::ClientAction};
use gpst_core::{Failure, core::ScriptReason};
use tunnel_types::{
  ConnectEnd,
  Transport::{self, Esp, Negotiating, Tls},
};
use world::{Greeting, Plan, Run, SECOND_PORT, Sabotage, millis, run, secs};

const SEEDS: u64 = 100;
const NANO: Duration = Duration::from_nanos(1);
/// The most a script or the HIP wrapper takes here, and the slowest
/// connection with a setup on it.
const SCRIPT: Duration = Duration::from_millis(150);
const SETUP: Duration = Duration::from_millis(800);

/// Runs `plan` at every seed and holds each run to what every row asks:
/// nothing openconnect would not send, no ping lost outside the fault window,
/// no packet the device did not ask for, and a clean end.
fn at_every_seed(plan: &Plan, check: impl Fn(&Run)) {
  for seed in 1..=SEEDS {
    let run = run(plan, seed);
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
    assert_eq!(run.measures.lost_outside_window, 0, "{run}");
    assert_eq!(run.device.other, 0, "{run}");
    match (&run.end, &run.end_after_run) {
      (Some(_), None) => {}
      (None, Some(end)) => {
        assert_eq!(end.connect_end(), ConnectEnd::Cancelled, "{run}");
        assert_eq!(run.measures.gateway_load.logouts, 1, "{run}");
        assert_eq!(run.logged("Logout successful.").len(), 1, "{run}");
        assert_eq!(run.ran().last(), Some(&ScriptReason::Disconnect), "{run}");
      }
      other => panic!("{other:?}: {run}"),
    }
    check(&run);
  }
}

fn row(name: &str, check: impl Fn(&Run)) {
  let scenarios = matrix::scenarios(name);
  assert!(!scenarios.is_empty());
  for scenario in scenarios {
    at_every_seed(&Plan::new(scenario), &check);
  }
}

fn only(name: &str) -> Scenario {
  let mut scenarios = matrix::scenarios(name);
  assert_eq!(scenarios.len(), 1);
  scenarios.remove(0)
}

/// The row's scenario with a client that uses no ESP.
fn only_tls(name: &str) -> Scenario {
  let mut scenario = only(name);
  scenario.client.no_esp = true;
  scenario
}

#[track_caller]
fn between(at: Duration, from: Duration, most: Duration, run: &Run) {
  assert!(
    (from..=from + most).contains(&at),
    "{at:?}, not {from:?} + {most:?}: {run}"
  );
}

/// The tunnel is up from the start to the end of the run, over each of
/// `transports` in turn, with `reconnects` in between.
#[track_caller]
fn running(run: &Run, transports: &[Transport], reconnects: usize) {
  running_after(run, transports, Duration::ZERO);
  assert_eq!(run.reconnects.len(), reconnects, "{run}");
}

/// The same without a reconnect, for a tunnel that took `wait` longer to come
/// up.
#[track_caller]
fn running_after(run: &Run, transports: &[Transport], wait: Duration) {
  assert_eq!(run.end, None, "{run}");
  assert_eq!(run.carriers(), transports, "{run}");
  assert_eq!(run.ups.len(), 1, "{run}");
  between(run.ups[0], wait, SETUP + SCRIPT * 2, run);
  assert!(run.measures.answers > 0, "{run}");
}

/// The attempt ended before gpservice heard of a tunnel.
#[track_caller]
fn never_up(run: &Run, end: ConnectEnd) {
  assert_eq!(run.connect_end(), Some(end), "{run}");
  assert!(run.end.as_ref().is_some_and(|(end, _)| end.never_up), "{run}");
  assert_eq!(
    (run.ups.len(), run.transports.len(), run.scripts.len()),
    (0, 0, 0),
    "{run}"
  );
  assert_eq!(run.measures.gateway_load.logouts, 0, "gpservice logs out: {run}");
}

const DEAD: &str = "GPST Dead Peer Detection detected dead peer!";
const BACK: &str = "Tunnel re-established";
const COOKIE_REFUSED: &str = "Cookie is no longer valid, ending session";
const RESUMED: &str = "Resuming after a pause; reconnecting";
const ESP_DEAD: &str = "ESP detected dead peer";
const LOSSY: &str = "ESP loses most packets";
const FALLBACK: &str = "Failed to connect ESP tunnel; using HTTPS instead.";
const SETUP_REQUESTS: [RequestKind; 3] = [RequestKind::Getconfig, RequestKind::HipCheck, RequestKind::TunnelGet];

#[test]
fn hip_report_needed() {
  row("hip_report_needed", |run| {
    running(run, &[Negotiating, Esp], 0);
    run.once("HIP report submitted successfully.");
    assert_eq!(
      run.measures.requests_per_connection[0],
      [RequestKind::Getconfig, RequestKind::HipCheck, RequestKind::HipReport],
      "{run}"
    );
    assert!(run.measures.longest_gap_rtt.unwrap() < millis(60), "{run}");
    assert_eq!(run.measures.lost, 0, "{run}");
  });
}

/// The row's end at 30 s after the request, and with a disconnect at 3 s an
/// end in that very step.
fn silent_at(name: &str, from: &str) {
  row(name, |run| {
    never_up(run, ConnectEnd::Exited(-5));
    assert_eq!(run.ended(), run.first(from) + secs(30), "{run}");
    assert!(run.first("The gateway did not answer") == run.ended(), "{run}");
  });
  let mut scenario = only(name);
  scenario.actions = vec![(secs(3), ClientAction::Disconnect)];
  at_every_seed(&Plan::new(scenario), |run| {
    never_up(run, ConnectEnd::Cancelled);
    assert_eq!(run.ended(), secs(3), "{run}");
  });
}

#[test]
fn silent_at_handshake() {
  silent_at(
    "silent_at_handshake",
    "POST https://127.0.0.1:4443/ssl-vpn/getconfig.esp",
  );
}

#[test]
fn silent_at_getconfig() {
  silent_at(
    "silent_at_getconfig",
    "POST https://127.0.0.1:4443/ssl-vpn/getconfig.esp",
  );
}

#[test]
fn silent_at_hip_check() {
  silent_at(
    "silent_at_hip_check",
    "POST https://127.0.0.1:4443/ssl-vpn/hipreportcheck.esp",
  );
}

#[test]
fn no_listener() {
  for addresses in 1..=3_u8 {
    let plan = Plan {
      addresses,
      ..Plan::new(only("no_listener"))
    };
    at_every_seed(&plan, |run| {
      never_up(run, ConnectEnd::Exited(-5));
      between(run.ended(), Duration::ZERO, millis(50), run);
      assert_eq!(run.connects.len(), usize::from(addresses), "{run}");
      for (at, addr) in &run.connects {
        let refused = run.once(&format!("Failed to connect to {addr}: Connection refused"));
        between(refused, *at, millis(10), run);
      }
      assert_eq!(run.last_error(), Some("Failed to open HTTPS connection to 127.0.0.1"));
    });
  }
}

#[test]
fn full_backlog() {
  for addresses in 1..=2_u8 {
    let plan = Plan {
      addresses,
      scenario: Scenario {
        duration: secs(30),
        ..only("full_backlog")
      },
      ..Plan::new(only("full_backlog"))
    };
    at_every_seed(&plan, |run| {
      never_up(run, ConnectEnd::Exited(-5));
      let first = run.connects[0].0;
      let starts: Vec<Duration> = run.connects.iter().map(|(at, _)| *at - first).collect();
      assert_eq!(starts, [secs(0), secs(10)][..usize::from(addresses)], "{run}");
      assert_eq!(run.ended(), first + secs(10) * addresses.into(), "{run}");
      assert!(run.records.connections.is_empty());
    });
  }
}

#[test]
fn unanswered_logout() {
  row("unanswered_logout", |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Cancelled), "{run}");
    assert_eq!(run.measures.gateway_load.logouts, 1, "{run}");
    assert_eq!(run.once("Logout failed."), secs(15), "{run}");
    let (from, until, reason) = *run.scripts.last().unwrap();
    assert_eq!((from, reason), (secs(15), ScriptReason::Disconnect), "{run}");
    assert_eq!(run.ended(), until, "{run}");
    let cause = run.last_error().unwrap();
    assert!(
      cause.starts_with("No MTU received"),
      "a logout's failure is no cause: {run}"
    );
  });
}

#[test]
fn pause_and_disconnect_at_each_stage() {
  let mut seen = 0;
  for scenario in matrix::scenarios("pause_and_disconnect_at_each_stage") {
    let name = scenario.name.clone();
    at_every_seed(&Plan::new(scenario), |run| match name.as_str() {
      "pause_on_a_running_tunnel" => {
        running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
        assert_eq!(run.once(RESUMED), secs(5), "{run}");
        assert_eq!(run.reconnects[0], secs(5), "before the gateway answers: {run}");
        between(run.transports[3].0, secs(5), millis(10), run);
      }
      "disconnect_on_a_running_tunnel" => {
        assert_eq!(run.connect_end(), Some(ConnectEnd::Cancelled), "{run}");
        assert_eq!(run.measures.gateway_load.logouts, 1, "{run}");
        between(run.ended(), secs(5), SETUP + SCRIPT, run);
      }
      stage => {
        let end = if stage.starts_with("pause_at_") {
          ConnectEnd::Exited(-4)
        } else {
          assert!(stage.starts_with("disconnect_at_"), "{stage}");
          ConnectEnd::Cancelled
        };
        never_up(run, end);
        assert_eq!(run.ended(), secs(2), "{run}");
      }
    });
    seen += 1;
  }
  assert_eq!(seen, 8);
}

#[test]
fn getconfig_redirected_to_another_host() {
  row("getconfig_redirected_to_another_host", |run| {
    never_up(run, ConnectEnd::Exited(-22));
    assert_eq!(
      run.measures.requests_per_connection,
      [[RequestKind::Getconfig]],
      "{run}"
    );
    assert!(run.records.connections.iter().all(|conn| conn.listener == 0), "{run}");
  });

  // On a reconnect the session has moved: the next try goes to the second host.
  let mut scenario = only_tls("getconfig_redirected_to_another_host");
  scenario.duration = secs(40);
  scenario.gateway.faults = vec![
    Fault::CloseTunnel { at: At::secs(10) },
    Fault::Answer {
      request: RequestKind::Getconfig,
      connections: Conns::Only(1),
      opening_only: false,
      times: Some(1),
      answer: Answer::Redirect(Location::SecondListener {
        path: "/ssl-vpn/getconfig.esp".into(),
      }),
    },
  ];
  at_every_seed(&Plan::new(scenario), |run| {
    running(run, &[Tls], 1);
    let slept = run.once("sleep 10s, remaining timeout 300s");
    between(slept, secs(10), SETUP + SCRIPT, run);
    between(run.once(BACK), slept + secs(10), SETUP + SCRIPT * 2, run);
    let requests = &run.measures.requests_per_connection;
    assert_eq!(requests[1], [RequestKind::Getconfig], "{run}");
    assert_eq!(requests[2], SETUP_REQUESTS, "{run}");
    let second = &run.records.connections[2];
    assert_eq!(second.listener, 1, "{run}");
    let host = second.requests[0].http.header("host");
    assert_eq!(host, Some(format!("127.0.0.1:{SECOND_PORT}").as_str()), "{run}");
  });
}

#[test]
fn outage_on_tls() {
  row("outage_on_tls", |run| {
    running(run, &[Tls], 1);
    let last_rx = run.device.answers.iter().map(|answer| answer.received);
    let last_rx = last_rx.filter(|at| *at < secs(15)).max().unwrap();
    between(last_rx, millis(9_900), millis(110), run);
    let dead = run.once(DEAD);
    assert_eq!(dead, last_rx + secs(6) + NANO, "{run}");
    // The first try meets the outage and gives up after 10 s; the next one
    // finds the gateway back.
    assert_eq!(run.connects.len(), 4, "a connection, two tries and the logout: {run}");
    between(run.connects[1].0, dead, SCRIPT, run);
    let slept = run.once("sleep 10s, remaining timeout 300s");
    assert_eq!(slept, run.connects[1].0 + secs(10), "{run}");
    between(run.connects[2].0, slept + secs(10), SCRIPT, run);
    assert!(
      run.connects[2].0 > secs(28) && run.connects[2].0 < millis(36_400),
      "{run}"
    );
    between(run.once(BACK), run.connects[2].0, SETUP + SCRIPT, run);
  });
}

#[test]
fn reconnect_budget_spent() {
  row("reconnect_budget_spent", |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Exited(-5)), "{run}");
    assert_eq!(run.connects.len(), 6, "a connection, four tries and the logout: {run}");
    // Each try starts with the script, after the wait of the one before.
    let mut from = secs(10);
    for (index, (interval, left)) in [(10, 60), (20, 50), (30, 30)].into_iter().enumerate() {
      between(run.connects[index + 1].0, from, SCRIPT + millis(20), run);
      let slept = run.once(&format!("sleep {interval}s, remaining timeout {left}s"));
      between(slept, run.connects[index + 1].0, millis(20), run);
      from = slept + secs(interval);
    }
    between(run.connects[4].0, from, SCRIPT, run);
    between(run.connects[4].0, secs(70), millis(700), run);
    let failed = run.once("Reconnect failed");
    between(failed, run.connects[4].0, millis(20), run);
    assert_eq!(run.last_error(), Some("Reconnect failed"), "{run}");
    between(run.once("Logout failed."), failed, millis(20), run);
    assert_eq!(run.ended(), run.scripts.last().unwrap().1, "{run}");
    assert_eq!(run.ran().last(), Some(&ScriptReason::Disconnect), "{run}");
    assert_eq!(run.reconnects, [], "{run}");
  });
}

#[test]
fn refused_at_a_reconnect() {
  row("refused_at_a_reconnect", |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Exited(-1)), "{run}");
    let (end, at) = run.end.as_ref().unwrap();
    assert_eq!(end.failure, Some(Failure::Refused));
    between(*at, secs(10), SETUP * 2 + SCRIPT * 2, run);
    run.once(COOKIE_REFUSED);
    assert_eq!(run.last_error(), Some("Reconnect failed"), "{run}");
    let load = run.measures.gateway_load;
    assert_eq!((load.connections, load.getconfigs, load.logouts), (3, 2, 1), "{run}");
  });
}

/// Up again at the second try, 10 s after the first.
fn tried_again(name: &str, line: &str) {
  row(name, |run| {
    running(run, &[Tls], 1);
    run.once(line);
    assert_eq!(run.logged(COOKIE_REFUSED), [], "{run}");
    let slept = run.once("sleep 10s, remaining timeout 300s");
    between(slept, secs(10), SETUP + SCRIPT, run);
    let mut requests = vec![RequestKind::Getconfig];
    requests.extend(SETUP_REQUESTS);
    assert_eq!(run.measures.requests_per_connection[1], requests, "{run}");
    let tries = &run.records.connections[1].requests;
    between(tries[1].at, slept + secs(10), SCRIPT + millis(10), run);
    assert_eq!(run.reconnects, [run.once(BACK)], "{run}");
    between(run.reconnects[0], slept + secs(10), SETUP + SCRIPT * 2, run);
  });
}

#[test]
fn bad_credentials_at_a_reconnect() {
  tried_again(
    "bad_credentials_at_a_reconnect",
    "Unexpected empty response body from server",
  );
}

#[test]
fn unauthorized_at_a_reconnect() {
  tried_again("unauthorized_at_a_reconnect", "Unexpected 401 result from server");
}

#[test]
fn pause_during_the_reconnect_loop() {
  row("pause_during_the_reconnect_loop", |run| {
    running(run, &[Tls], 2);
    let slept = run.once("sleep 10s, remaining timeout 300s");
    between(slept, secs(10), SCRIPT + millis(20), run);
    assert_eq!(run.once(RESUMED), secs(15), "{run}");
    assert_eq!(run.reconnects[0], secs(15), "{run}");
    assert_eq!(run.connects.len(), 4, "no try at 20 s: {run}");
    between(run.connects[2].0, secs(15), SCRIPT, run);
    assert_eq!(run.reconnects[1], run.once(BACK), "{run}");
    between(run.reconnects[1], secs(15), SETUP + SCRIPT * 2, run);
  });
}

/// The fallback starts at `at`, with the tunnel GET on a new connection in
/// that step.
#[track_caller]
fn falls_back(run: &Run, at: Duration) {
  assert_eq!(run.once(FALLBACK), at, "{run}");
  assert_eq!(run.connects[1].0, at, "{run}");
  assert_eq!(
    run.measures.requests_per_connection[1],
    [RequestKind::TunnelGet],
    "{run}"
  );
}

#[test]
fn total_silence() {
  row("total_silence", |run| {
    running(run, &[Negotiating, Esp, Tls], 0);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    falls_back(run, dead);
    let asked = run.logged("Send ESP probes for DPD");
    assert_eq!(
      asked[asked.len() - 4..],
      [3, 2, 1, 0].map(|left| dead - NANO - secs(left)),
      "{run}"
    );
  });

  // With a configuration over 60 s old the probes get 5 s more.
  let mut scenario = only("total_silence");
  let from = secs(70);
  scenario.duration = secs(100);
  scenario.window = Some((At::Config(1, from), None));
  scenario.gateway.faults = vec![Fault::EspLoss {
    from: At::Config(1, from),
    rate: 1.0,
    bad_spi: None,
  }];
  at_every_seed(&Plan::new(scenario), |run| {
    running(run, &[Negotiating, Esp, Negotiating, Tls], 0);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    falls_back(run, dead + secs(5));
    let again: Vec<Duration> = (0..=5).map(|second| dead + secs(second)).collect();
    assert_eq!(run.probes(dead), again, "a new attempt and its repeats: {run}");
    assert_eq!(run.sockets.len(), 2, "{run}");
  });
}

#[test]
fn outage_18_s() {
  row("outage_18_s", |run| {
    running(run, &[Negotiating, Esp, Tls, Negotiating, Esp], 1);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    assert_eq!(run.once(FALLBACK), dead, "{run}");
    assert_eq!(run.connects[1].0, dead, "{run}");
    // The tunnel GET meets the outage and gives up after 10 s, and so may the
    // first try; the next one finds the gateway back.
    between(run.connects[2].0, dead + secs(10), SCRIPT, run);
    let (at, next) = match run.logged("sleep 10s, remaining timeout 300s")[..] {
      [] => (dead + secs(10), 2),
      [slept] => (slept + secs(10), 3),
      _ => panic!("{run}"),
    };
    assert_eq!(run.connects.len(), next + 2, "{run}");
    between(run.connects[next].0, at, SCRIPT, run);
    // Its first SYN after the outage gets through.
    let (up, _) = run.transports[4];
    between(up, run.connects[next].0, secs(3) + SETUP, run);
    assert_eq!(run.measures.gateway_load.getconfigs, 2, "{run}");
  });
}

/// ESP carries the tunnel to the end, with all of the row's faults.
#[track_caller]
fn stays_on_esp(run: &Run) {
  running(run, &[Negotiating, Esp], 0);
  for line in [LOSSY, ESP_DEAD, FALLBACK] {
    assert_eq!(run.logged(line), [], "{run}");
  }
  let load = run.measures.gateway_load;
  assert_eq!((load.connections, load.getconfigs), (2, 1), "{run}");
  assert_eq!(run.sockets.len(), 1, "{run}");
}

#[test]
fn loss_25_percent() {
  row("loss_25_percent", |run| {
    stays_on_esp(run);
    assert!(run.measures.lost > 40, "{run}");
    assert!(run.measures.gateway_esp_drops.lost > 40, "{run}");
  });
}

#[test]
fn one_way_traffic() {
  row("one_way_traffic", |run| {
    stays_on_esp(run);
    run.once("Few ESP packets came in, but the gateway answered 5 of 5 probes");
    assert!(run.measures.longest_gap_rtt.unwrap() > secs(29), "{run}");
  });
}

#[test]
fn upload_with_few_answers() {
  row("upload_with_few_answers", |run| {
    stays_on_esp(run);
    let probes = run.probes(secs(5)).len();
    assert!(probes >= 7, "the health asked: {run}");
    assert!(run.measures.longest_gap_rtt.unwrap() < millis(450), "{run}");
  });
}

#[test]
fn lzo_from_the_gateway() {
  row("lzo_from_the_gateway", |run| {
    stays_on_esp(run);
    assert_eq!((run.measures.lost, run.esp.malformed), (0, 0), "{run}");
    let answers = run.measures.answers;
    let compressed = run.records.departures.iter().filter(|packet| packet.compressed);
    // The run may end with the last one on its way.
    assert!((answers..=answers + 1).contains(&compressed.count()), "{run}");
    assert!(answers > 180, "{run}");
  });
}

#[test]
fn udp_port_unreachable() {
  row("udp_port_unreachable", |run| {
    running(run, &[Negotiating, Esp, Tls], 0);
    let error = run.once("ESP receive error: Connection refused");
    between(error, run.records.esp_up.unwrap() + secs(10), millis(120), run);
    falls_back(run, error);
    let failed = run
      .lines
      .iter()
      .any(|(_, line)| line.text.starts_with("ESP carried the tunnel"));
    assert!(!failed, "the health counts no failure: {run}");
    assert_eq!(run.esp.receive_errors, 1, "{run}");
    assert_eq!(run.sockets.len(), 1, "{run}");
  });
}

/// Not a row: the gateway's UDP port opens a moment after the first probes.
/// Nothing else wakes the core before the device is up.
#[test]
fn a_udp_port_that_opens_late_still_gives_esp() {
  let closed_for = |millis_closed| Plan {
    udp_closed: millis(millis_closed),
    ..Plan::new(only("hip_report_needed"))
  };
  for (closed, errors) in [(500, 1), (2_500, 3)] {
    at_every_seed(&closed_for(closed), |run| {
      running_after(run, &[Negotiating, Esp], secs(errors));
      let failed = run.logged("ESP receive error: Connection refused");
      assert_eq!(failed.len() as u64, errors, "{run}");
      // The errors of the other probes of the burst may come in too, and end
      // the wait for the next step.
      let first = run.sockets[0];
      assert!(
        (first + secs(1)..=failed[0] + secs(1)).contains(&run.sockets[1]),
        "{run}"
      );
      let next: Vec<Duration> = failed[1..].iter().map(|at| *at + secs(1)).collect();
      assert_eq!(run.sockets[2..], next, "{run}");
      let probes = [&[first; 3], &run.sockets[1..]].concat();
      assert_eq!(run.probes(Duration::ZERO)[..probes.len()], probes, "{run}");
      assert_eq!(run.logged(FALLBACK), [], "{run}");
      assert_eq!(run.esp.receive_errors, errors, "{run}");
    });
  }
  // One that opens too late: four more probes, and TLS in time.
  at_every_seed(&closed_for(6_000), |run| {
    running_after(run, &[Negotiating, Tls], secs(5));
    assert_eq!(run.sockets.len(), 5, "{run}");
    let attempt = run.once("ESP magic selected from gw-address");
    assert_eq!(run.once(FALLBACK), attempt + secs(5), "{run}");
  });
}

#[test]
fn pause_on_esp() {
  let mut scenarios = matrix::scenarios("pause_on_esp");
  assert_eq!(scenarios.len(), 2);
  let quiet = Plan::new(scenarios.pop().unwrap());
  let busy = Plan::new(scenarios.pop().unwrap());
  let pause = secs(20);
  let paused = |run: &Run| {
    assert_eq!(run.reconnects, [pause], "before the gateway answers: {run}");
    assert_eq!(run.once(RESUMED), pause, "{run}");
    assert_eq!(run.measures.gateway_load.getconfigs, 1, "{run}");
    assert_eq!(run.sockets[1..], [pause], "{run}");
    let sent = run
      .esp_out
      .iter()
      .filter(|(at, len)| *at == pause && *len == world::PROBE);
    assert_eq!(sent.count(), 1, "{run}");
  };

  at_every_seed(&busy, |run| {
    running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
    paused(run);
    between(run.transports[3].0, pause, millis(10), run);
    assert_eq!(run.logged(FALLBACK), [], "{run}");
    assert_eq!(run.measures.gateway_load.connections, 2, "{run}");
    assert!(run.measures.longest_gap_rtt.unwrap() < millis(250), "{run}");
  });
  at_every_seed(&quiet, |run| {
    running(run, &[Negotiating, Esp, Negotiating, Tls], 1);
    paused(run);
    falls_back(run, pause);
    between(run.measures.time_to_tls.unwrap(), secs(3), SETUP, run);
  });
}

/// When an answer to a probe first showed that the gateway gives any on a
/// tunnel that is up.
fn answers_probes(run: &Run) -> Option<Duration> {
  let up = run.once("ESP session established with server");
  let answers = run.esp_in.iter().filter(|(_, len)| *len == world::PROBE);
  answers.map(|(at, _)| *at).find(|at| *at > up + secs(5))
}

/// The probes of the health check: all but those of dead peer detection.
fn health_probes(run: &Run) -> Vec<Duration> {
  let mut asked = run.probes(run.once("ESP session established with server"));
  for at in run.logged("Send ESP probes for DPD") {
    asked.remove(asked.iter().position(|probe| *probe == at).unwrap());
  }
  asked
}

/// When the rule of design §3.8 first calls for a verdict, from what the run
/// shows: a probe is due, six are lost since the first packet or the one that
/// ended a silence, the gateway was heard within 5 s, and it answers probes.
fn verdict_due(run: &Run) -> Option<Duration> {
  let answers_probes = answers_probes(run)?;
  let asked = health_probes(run);
  let episodes = asked.chunk_by(|probe, next| *next == *probe + secs(1));
  let due = episodes.filter_map(|episode| {
    let end = *episode.last().unwrap() + secs(1);
    let (mut heard, mut silence) = (false, false);
    let (mut probes, mut answers) = (0, 0);
    let mut last = run.last_heard(episode[0]);
    let mut packets = run.esp_in.iter().filter(|(at, _)| *at > episode[0]).peekable();
    for due in episode.iter().copied().chain([end]) {
      while let Some((at, len)) = packets.next_if(|(at, _)| *at < due) {
        let silent = *at >= last + secs(5);
        last = *at;
        if !heard || (silent && !silence) {
          silence |= silent;
          heard = true;
          (probes, answers) = (0, 0);
        } else if *len == world::PROBE {
          answers += 1;
        }
      }
      let lost = heard && due < last + secs(5) && probes >= answers + 6;
      if lost && answers < 5 && answers_probes < due {
        return Some(due);
      }
      probes += 1;
    }
    None
  });
  due.min().filter(|due| *due < run.device.until)
}

/// ESP makes way for TLS at a verdict, with exactly the probes of design §3.8
/// before it: one a second, until six of them are lost.
#[track_caller]
fn leaves_esp_at_a_verdict(run: &Run) {
  running(run, &[Negotiating, Esp, Tls], 0);
  let lossy = run.once(LOSSY);
  falls_back(run, lossy);
  assert_eq!(verdict_due(run), Some(lossy), "{run}");
  let mut lines = run.lines.iter().map(|(_, line)| &line.text);
  let counts = lines.find(|text| text.starts_with("Since few packets came in: "));
  let counts: Vec<u64> = counts
    .unwrap_or_else(|| panic!("{run}"))
    .split(' ')
    .filter_map(|word| word.parse().ok())
    .collect();
  let (answered, probes) = (counts[0], counts[1]);
  assert_eq!(probes - answered, 6, "{run}");

  let asked = health_probes(run);
  let before = asked.iter().rev().skip_while(|at| **at >= lossy).copied();
  let before: Vec<Duration> = before.take(probes.try_into().unwrap()).collect();
  let every_second: Vec<Duration> = (1..=probes).map(|back| lossy - secs(back)).collect();
  assert_eq!(before, every_second, "{run}");
}

#[test]
fn loss_95_percent() {
  let [verdicts, dead, stayed] = [const { Cell::new(0) }; 3];
  let count = |cell: &Cell<u32>| cell.set(cell.get() + 1);
  row("loss_95_percent", |run| {
    if !run.logged(LOSSY).is_empty() {
      count(&verdicts);
      leaves_esp_at_a_verdict(run);
    } else if let [at] = run.logged(ESP_DEAD)[..] {
      count(&dead);
      running(run, &[Negotiating, Esp, Tls], 0);
      assert_eq!(at, run.last_heard(at) + secs(6) + NANO, "{run}");
      falls_back(run, at);
      assert_eq!(verdict_due(run), None, "{run}");
    } else {
      count(&stayed);
      stays_on_esp(run);
      // The gateway answered no probe, or the run ended too soon after that.
      assert_eq!(verdict_due(run), None, "{run}");
    }
  });
  assert!(
    verdicts.get() > 50 && dead.get() > 0,
    "{verdicts:?} {dead:?} {stayed:?}"
  );
}

#[test]
fn loss_answered_with_an_unknown_spi() {
  let [stayed, left] = [const { Cell::new(0) }; 2];
  row("loss_answered_with_an_unknown_spi", |run| {
    if run.logged(LOSSY).is_empty() {
      stayed.set(stayed.get() + 1);
      stays_on_esp(run);
      assert_eq!(verdict_due(run), None, "{run}");
      let strays = run.records.departures.iter().filter(|packet| packet.spi == Some(0xbad));
      let strays = u64::try_from(strays.count()).unwrap();
      // The run may end with the last one on its way.
      assert!((strays - 1..=strays).contains(&run.esp.unknown_spi), "{run}");
      assert!(strays > 350, "{run}");
    } else {
      left.set(left.get() + 1);
      leaves_esp_at_a_verdict(run);
    }
    let keys = run.lines.iter().find(|(_, line)| line.text.starts_with("ESP keys "));
    let (_, keys) = keys.unwrap_or_else(|| panic!("{run}"));
    let shown = format!("dropped {} with an unknown SPI (last 0x00000bad)", run.esp.unknown_spi);
    assert!(keys.text.contains(&shown), "{run}");
  });
  assert!(stayed.get() > 0 && left.get() > 0, "{stayed:?} {left:?}");
}

/// Not a row: a gateway that sends before the device is up, as to a client
/// whose connections outlived its last tunnel. All of it reaches the device,
/// also what the core leaves in the socket.
#[test]
fn packets_from_before_the_device_is_up_reach_it() {
  let over_tls: (_, &[Transport]) = (only_tls("hip_report_needed"), &[Tls]);
  let over_esp: (_, &[Transport]) = (only("hip_report_needed"), &[Negotiating, Esp]);
  for (scenario, transports) in [over_tls, over_esp] {
    for (packets, over) in [(1, 0), (200, 0), (30, 300)] {
      let plan = Plan {
        greeting: Greeting {
          packets,
          over: millis(over),
        },
        ..Plan::new(scenario.clone())
      };
      at_every_seed(&plan, |run| {
        running(run, transports, 0);
        greeted(run, packets, 1);
        assert_eq!(run.left_in_the_socket > 0, packets == 200, "{run}");
      });
    }
  }
}

/// Not a row: the same, from a gateway that closes the tunnel around the time
/// the device is up.
#[test]
fn packets_from_before_a_tunnel_closed_reach_the_device() {
  let mut scenario = only_tls("hip_report_needed");
  // The tunnel starts within 320 ms, and the device is up after 0 to 300 ms.
  let at = At::Config(1, millis(350));
  scenario.gateway.faults.push(Fault::CloseTunnel { at });
  for packets in [1, 200] {
    let plan = Plan {
      greeting: Greeting {
        packets,
        ..Greeting::default()
      },
      ..Plan::new(scenario.clone())
    };
    let closed_before = Cell::new(0);
    at_every_seed(&plan, |run| {
      running(run, &[Tls], 1);
      greeted(run, packets, 2);
      let up = run.ups[0];
      let closed = run.records.configs[0].at + millis(350);
      closed_before.set(closed_before.get() + u64::from(closed < up));
    });
    assert!((1..SEEDS).contains(&closed_before.get()), "{closed_before:?}");
  }
}

/// The device got every packet of the greetings of `tunnels` tunnels, in
/// order, and none before it was up.
#[track_caller]
fn greeted(run: &Run, packets: u16, tunnels: usize) {
  let numbers: Vec<u16> = run.greeted.iter().map(|(_, number)| *number).collect();
  assert_eq!(numbers, (0..packets).collect::<Vec<_>>().repeat(tunnels), "{run}");
  assert!(run.greeted[0].0 >= run.ups[0], "{run}");
}

/// Not a row: a disconnect at any moment of a session with a dead peer, a
/// reconnect loop and a return ends within the logout's 5 s and the script
/// that runs.
#[test]
fn a_disconnect_at_any_moment_ends_the_session_in_time() {
  for name in ["outage_on_tls", "outage_18_s"] {
    disconnects_at_any_moment(&only(name));
  }
}

fn disconnects_at_any_moment(base: &Scenario) {
  let mut phases = [0; 3];
  for seed in 1..=400_u64 {
    let at = millis(1 + seed * 100);
    let mut scenario = base.clone();
    scenario.duration = secs(60);
    scenario.actions = vec![(at, ClientAction::Disconnect)];
    scenario.window = Some((At::Start(at.min(secs(10))), None));
    let run = run(&Plan::new(scenario), seed);
    assert_eq!(run.connect_end(), Some(ConnectEnd::Cancelled), "{run}");
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
    assert_eq!(run.measures.lost_outside_window, 0, "{run}");
    between(run.ended(), at, secs(5) + SCRIPT * 2, &run);
    let never_up = run.end.as_ref().unwrap().0.never_up;
    let up = run.ran().contains(&ScriptReason::Connect);
    assert_eq!(run.ran().last() == Some(&ScriptReason::Disconnect), up, "{run}");
    phases[usize::from(!never_up) + usize::from(!run.logged("Logout failed.").is_empty())] += 1;
  }
  assert!(phases.iter().all(|count| *count > 0), "{phases:?}");
}

/// Not a row: whatever the times of pauses and of the faults, the session
/// runs on and loses nothing but what the faults cost.
#[test]
fn pauses_at_any_moment_leave_the_session_running() {
  let on_esp = matrix::scenarios("pause_on_esp").remove(0);
  for base in [only("pause_during_the_reconnect_loop"), on_esp, only("outage_18_s")] {
    pauses_at_any_moment(&base);
  }
}

fn pauses_at_any_moment(base: &Scenario) {
  for seed in 1..=SEEDS {
    let mut scenario = base.clone();
    scenario.duration = secs(60);
    let pauses = [7_919, 104_729, 15_485_863].map(|prime| millis(3_000 + seed * prime % 30_000));
    scenario.actions = pauses.map(|at| (at, ClientAction::Pause)).to_vec();
    if base.name == "outage_18_s" {
      // A pause right after the tunnel's return cuts off what had waited.
      scenario.window = Some((At::secs(10), Some(At::secs(36))));
    }
    let run = run(&Plan::new(scenario), seed);
    assert_eq!(run.end, None, "{run}");
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
    assert_eq!(run.measures.lost_outside_window, 0, "{run}");
    for at in pauses {
      assert!(run.reconnects.contains(&at), "{run}");
    }
    let last = run.device.answers.last().unwrap();
    assert!(last.received > millis(59_900), "{run}");
  }
}

mod harness {
  //! The harness notices what it is there for.

  use super::*;

  #[test]
  fn a_run_repeats_itself_and_seeds_differ() {
    let plan = Plan::new(only("outage_on_tls"));
    let shown = |seed| run(&plan, seed).to_string();
    assert_eq!(shown(3), shown(3));
    assert_ne!(shown(3), shown(4));
  }

  #[test]
  fn a_lost_packet_shows() {
    for scenario in [only_tls("hip_report_needed"), only("hip_report_needed")] {
      let plan = Plan {
        sabotage: Sabotage::LosePackets(100),
        ..Plan::new(scenario)
      };
      let run = run(&plan, 1);
      assert!(run.measures.lost_outside_window > 0, "{run}");
      assert_eq!(run.records.violations, [] as [String; 0]);
    }
  }

  #[test]
  #[should_panic(expected = "a packet for a device that is not up")]
  fn a_packet_for_a_device_that_is_not_up_shows() {
    let plan = Plan {
      greeting: Greeting {
        packets: 1,
        ..Greeting::default()
      },
      sabotage: Sabotage::DeviceUpLate,
      ..Plan::new(only_tls("hip_report_needed"))
    };
    run(&plan, 1);
  }

  #[test]
  fn two_frames_in_one_record_show() {
    let plan = Plan {
      sabotage: Sabotage::JoinRecords,
      ..Plan::new(only_tls("hip_report_needed"))
    };
    let run = run(&plan, 1);
    assert!(
      run.records.violations.iter().any(|text| text.contains("with 2 frames")),
      "{run}"
    );
  }
}
