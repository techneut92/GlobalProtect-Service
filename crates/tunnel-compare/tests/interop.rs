//! The engine against gp-testgw's own ESP, which is on OpenSSL, and its own
//! framing (design §8.7). In real time, so ignored by default:
//! `cargo test -p tunnel-compare --test interop -- --ignored`.

use std::{path::Path, time::Duration};

use gp_testgw::{Carrier, Scenario, Setup, Suite};
use tunnel_compare::{
  build_id::build_id,
  run::{self, Run, Tools},
  vectors::suite_name,
};

/// Runs `setup` with pings of every length up to a block and of most lengths up
/// to a packet.
fn run_with(name: &str, setup: Setup) -> Run {
  let tools = Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare/interop"),
  );
  let mut scenario = Scenario::new(name, Duration::from_secs(4), setup);
  scenario.device.growth = 23;
  let run = run::run(&scenario, 7, &tools);
  run.write_report(&tools.reports, &build_id());
  println!("{}", run.summary());
  run
}

/// Every ping came back over `carrier`, and the gateway complained of nothing.
#[track_caller]
fn works(run: &Run, carrier: Carrier) {
  let summary = run.summary();
  assert_eq!(run.measures.end, None, "{summary}");
  assert_eq!(run.measures.lost, 0, "{summary}");
  assert!(run.measures.answers > 60, "{summary}");
  assert_eq!(run.records.violations, [""; 0], "{summary}");
  let lengths: Vec<usize> = run.records.data().map(|arrival| arrival.len).collect();
  assert!(lengths.iter().max() > Some(&1000), "{lengths:?}");
  assert!(
    run.records.data().all(|arrival| arrival.carrier == carrier),
    "{summary}"
  );
}

/// ESP came up in time, and the gateway opened every datagram.
#[track_caller]
fn works_over_esp(run: &Run) {
  works(run, Carrier::Esp);
  let summary = run.summary();
  assert!(
    run.records.esp_up.is_some_and(|up| up < Duration::from_secs(2)),
    "{summary}"
  );
  let drops = &run.records.esp;
  assert_eq!((drops.forged, drops.malformed, drops.replayed), (0, 0, 0), "{summary}");
}

#[test]
#[ignore = "runs the engine for 4 s per suite"]
fn the_engine_works_with_an_independent_gateway() {
  for suite in Suite::ALL {
    let name = format!("independent-gateway-{}", suite_name(suite));
    let run = run_with(&name, Setup::esp(suite));
    works_over_esp(&run);
    let counters = &run.esp_counters;
    assert_eq!(run.measures.esp_drops, Default::default(), "{suite:?}");
    assert_eq!((counters.send_errors, counters.receive_errors), (0, 0), "{suite:?}");
  }
}

#[test]
#[ignore = "runs the engine for 4 s"]
fn the_engines_frames_work_with_an_independent_gateway() {
  works(&run_with("independent-gateway-tls", Setup::tls_only()), Carrier::Tls);
}
