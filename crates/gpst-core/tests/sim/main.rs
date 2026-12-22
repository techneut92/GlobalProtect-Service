//! L2 of design §8.3: the core against the gateway model in virtual time.
//! Each row of the scenario matrix (§8.5) runs at 100 seeds with its exact
//! expectation. The seed gives the network's latency and jitter, the time of
//! the scripts, the HIP wrapper and the signer, and how reads are cut.

mod world;

use std::{cell::Cell, time::Duration};

use gp_testgw::{Answer, At, Conns, Fault, Location, RequestKind, Scenario, matrix, scenario::ClientAction};
use gpst_core::{Failure, core::ScriptReason};
use tunnel_types::{ConnectEnd, Transport};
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

#[track_caller]
fn between(at: Duration, from: Duration, most: Duration, run: &Run) {
  assert!(
    (from..=from + most).contains(&at),
    "{at:?}, not {from:?} + {most:?}: {run}"
  );
}

/// The tunnel is up over TLS from the start to the end of the run, with
/// `reconnects` in between.
#[track_caller]
fn running(run: &Run, reconnects: usize) {
  assert_eq!(run.end, None, "{run}");
  assert_eq!(
    run.transports.iter().map(|(_, on)| *on).collect::<Vec<_>>(),
    [Transport::Tls],
    "{run}"
  );
  assert_eq!(run.ups.len(), 1, "{run}");
  between(run.ups[0], Duration::ZERO, SETUP + SCRIPT * 2, run);
  assert_eq!(run.reconnects.len(), reconnects, "{run}");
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
const SETUP_REQUESTS: [RequestKind; 3] = [RequestKind::Getconfig, RequestKind::HipCheck, RequestKind::TunnelGet];

#[test]
fn hip_report_needed() {
  row("hip_report_needed", |run| {
    running(run, 0);
    run.once("HIP report submitted successfully.");
    assert_eq!(
      run.measures.requests_per_connection[0],
      [
        RequestKind::Getconfig,
        RequestKind::HipCheck,
        RequestKind::HipReport,
        RequestKind::TunnelGet
      ],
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
        running(run, 2);
        assert_eq!(run.once(RESUMED), secs(5), "{run}");
        assert_eq!(run.reconnects[0], secs(5), "before the gateway answers: {run}");
        assert_eq!(run.reconnects[1], run.once(BACK), "{run}");
        between(run.reconnects[1], secs(5), SETUP + SCRIPT * 2, run);
        assert_eq!(run.measures.requests_per_connection[1], SETUP_REQUESTS, "{run}");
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
  let mut scenario = only("getconfig_redirected_to_another_host");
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
    running(run, 1);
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
    running(run, 1);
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
    running(run, 1);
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
    running(run, 2);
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

/// Not a row: a gateway that sends before the device is up, as to a client
/// whose connections outlived its last tunnel. All of it reaches the device,
/// also what the core leaves in the socket.
#[test]
fn packets_from_before_the_device_is_up_reach_it() {
  for (packets, over) in [(1, 0), (200, 0), (30, 300)] {
    let plan = Plan {
      greeting: Greeting {
        packets,
        over: millis(over),
      },
      ..Plan::new(only("hip_report_needed"))
    };
    at_every_seed(&plan, |run| {
      running(run, 0);
      greeted(run, packets, 1);
      assert_eq!(run.left_in_the_socket > 0, packets == 200, "{run}");
    });
  }
}

/// Not a row: the same, from a gateway that closes the tunnel around the time
/// the device is up.
#[test]
fn packets_from_before_a_tunnel_closed_reach_the_device() {
  let mut scenario = only("hip_report_needed");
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
      running(run, 1);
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
  let base = only("outage_on_tls");
  let mut phases = [0; 3];
  for seed in 1..=400_u64 {
    let at = millis(1 + seed * 100);
    let mut scenario = base.clone();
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
  let base = only("pause_during_the_reconnect_loop");
  for seed in 1..=SEEDS {
    let mut scenario = base.clone();
    scenario.duration = secs(60);
    let pauses = [7_919, 104_729, 15_485_863].map(|prime| millis(3_000 + seed * prime % 30_000));
    scenario.actions = pauses.map(|at| (at, ClientAction::Pause)).to_vec();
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
    let plan = Plan {
      sabotage: Sabotage::LosePackets(100),
      ..Plan::new(only("hip_report_needed"))
    };
    let run = run(&plan, 1);
    assert!(run.measures.lost_outside_window > 0, "{run}");
    assert_eq!(run.records.violations, [] as [String; 0]);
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
      ..Plan::new(only("hip_report_needed"))
    };
    run(&plan, 1);
  }

  #[test]
  fn two_frames_in_one_record_show() {
    let plan = Plan {
      sabotage: Sabotage::JoinRecords,
      ..Plan::new(only("hip_report_needed"))
    };
    let run = run(&plan, 1);
    assert!(
      run.records.violations.iter().any(|text| text.contains("with 2 frames")),
      "{run}"
    );
  }
}
