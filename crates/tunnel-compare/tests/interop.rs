//! Interop both ways per suite (design §8.7): openconnect against a gateway
//! that seals, opens and frames with the engine's code, and the engine against
//! gp-testgw's own, which is on OpenSSL. In real time, so ignored by default:
//! `cargo test -p tunnel-compare --test interop -- --ignored`.

use std::{
  path::Path,
  sync::{Arc, Mutex},
  time::Duration,
};

use gp_testgw::{
  Carrier, Certificates, Gateway, Scenario, Setup, Suite,
  esp::{EspCodec, GCM_SALT, OpenError, Opened, OpensslEsp, Sa},
};
use gpst_core::{
  Packet,
  codec::gpst::{self, Frame, FrameDecoder},
  esp::{
    keys::DirectionKeys,
    sa::{Dropped, Inbound, Outbound},
    suite,
  },
  rng::{Rng, RngError},
};
use tunnel_compare::{
  build_id::build_id,
  run::{self, Client, Run, Tools},
  vectors::suite_name,
};

/// What openconnect says of a datagram it does not take (`oc/esp.c:314-394`,
/// `oc/gnutls-esp.c:299-345`).
const REFUSALS: [&str; 5] = [
  "invalid HMAC",
  "invalid ICV",
  "Invalid padding",
  "unrecognised payload type",
  "invalid SPI",
];

fn tools() -> Tools {
  Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare/interop"),
  )
}

/// Pings of every length up to a block and of most lengths up to a packet.
fn scenario(name: &str, setup: Setup) -> Scenario {
  let mut scenario = Scenario::new(name, Duration::from_secs(4), setup);
  scenario.device.growth = 23;
  scenario
}

fn engines_suite(suite: Suite) -> suite::Suite {
  suite::Suite::from_names(suite.enc_algo(), suite.hmac_algo()).unwrap()
}

fn engines_keys(sa: &Sa) -> DirectionKeys {
  let (enc, salt) = sa.enc_key.split_at(sa.suite.cipher_key_len());
  let mut keys = DirectionKeys {
    enc: enc.to_vec(),
    salt: [0; GCM_SALT],
    mac: sa.mac_key.clone(),
  };
  if sa.suite.is_gcm() {
    keys.salt.copy_from_slice(salt);
  }
  keys
}

/// The association draws an IV that no datagram here uses.
struct Zeros;

impl Rng for Zeros {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    out.fill(0);
    Ok(())
  }
}

fn seal(sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
  let association = Outbound::new(engines_suite(sa.suite), sa.spi, &engines_keys(sa), &mut Zeros).unwrap();
  let sealed = association.seal_with_iv(Packet::new(inner), next_header, seq, iv);
  sealed.unwrap().to_vec()
}

/// What the gateway does with the engine's code; the rest is its own.
#[derive(Default)]
struct Engine {
  seals: bool,
  /// Damage to each datagram that carries the device's data, as a control.
  damage: Option<Damage>,
  frames: bool,
  /// With it the engine opens, and says here what it could not open, or
  /// opened to something else than OpenSSL did.
  opened: Option<Arc<Mutex<Decoded>>>,
}

#[derive(Clone, Copy)]
enum Damage {
  /// A bit of the last byte, which the MAC or the tag ends with.
  Tag,
  NextHeader,
}

#[derive(Default)]
struct Decoded {
  packets: usize,
  failures: Vec<String>,
}

impl EspCodec for Engine {
  fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
    if !self.seals {
      return OpensslEsp.seal(sa, seq, iv, inner, next_header);
    }
    // The answer to a probe is the shortest packet; ESP is to come up.
    match self.damage.filter(|_| inner.len() > 80) {
      None => seal(sa, seq, iv, inner, next_header),
      Some(Damage::NextHeader) => seal(sa, seq, iv, inner, 0x63),
      Some(Damage::Tag) => {
        let mut datagram = seal(sa, seq, iv, inner, next_header);
        *datagram.last_mut().unwrap() ^= 1;
        datagram
      }
    }
  }

  fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError> {
    let theirs = OpensslEsp.open(sa, datagram);
    let Some(decoded) = &self.opened else {
      return theirs;
    };
    let mut decoded = decoded.lock().unwrap();
    // One association for each datagram: the gateway has the replay window.
    let mut association = Inbound::new(engines_suite(sa.suite), sa.spi, &engines_keys(sa)).unwrap();
    let ours = association.open(Packet::new(datagram));
    let ours = ours.map(|opened| Opened {
      spi: sa.spi,
      seq: opened.seq,
      next_header: opened.next_header,
      inner: opened.packet.to_vec(),
    });
    decoded.packets += 1;
    if ours.as_ref().ok() != theirs.as_ref().ok() {
      let failure = format!("{} bytes: {:?}", datagram.len(), ours.as_ref().err());
      decoded.failures.push(failure);
    }
    ours.map_err(|dropped| match dropped {
      Dropped::Short => OpenError::Short,
      Dropped::Forged => OpenError::Forged,
      _ => OpenError::Malformed,
    })
  }

  fn frame(&mut self, packet: &[u8]) -> Vec<u8> {
    match self.frames {
      true => gpst::encode(Packet::new(packet)).to_vec(),
      false => gp_testgw::frame::data(packet),
    }
  }
}

/// Runs `client` against a gateway with `codec`.
fn run_with(codec: Engine, scenario: &Scenario, client: Client) -> Run {
  let tools = tools();
  let setup = scenario.gateway_for(7).strict();
  let gateway = Gateway::with_codec(setup, Arc::new(Certificates::issue()), Box::new(codec));
  let run = match client {
    Client::Engine => run::run_engine_on(gateway, scenario, 7, &tools, |_, _| ()),
    _ => run::run_on(gateway, scenario, 7, client, &tools, |builder| builder),
  };
  run.write_report(&tools.reports, &build_id());
  println!("{} with {}", run.summary(), client.name());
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

fn refusals(run: &Run) -> Vec<&String> {
  let refused = |line: &&String| REFUSALS.iter().any(|refusal| line.contains(refusal));
  run.log.iter().filter(refused).collect()
}

fn over_esp(what: &str, suite: Suite) -> Scenario {
  scenario(&format!("{what}-{}", suite_name(suite)), Setup::esp(suite))
}

#[test]
#[ignore = "runs openconnect for 4 s per suite"]
fn openconnect_accepts_esp_built_by_the_engine() {
  for suite in Suite::ALL {
    let codec = Engine {
      seals: true,
      ..Engine::default()
    };
    let run = run_with(codec, &over_esp("sealed-by-the-engine", suite), Client::Openconnect);
    works_over_esp(&run);
    assert_eq!(refusals(&run), [""; 0], "{suite:?}");
  }
}

/// The control of the test above: openconnect says so when it refuses ESP.
#[test]
#[ignore = "runs openconnect for 4 s per kind of damage"]
fn openconnect_names_the_damage_to_esp() {
  for (suite, damage, line) in [
    (Suite::Aes128CbcSha1, Damage::Tag, "invalid HMAC"),
    (Suite::Aes256Gcm16, Damage::Tag, "invalid ICV"),
    (
      Suite::Aes256CbcSha256,
      Damage::NextHeader,
      "unrecognised payload type 63",
    ),
  ] {
    let codec = Engine {
      seals: true,
      damage: Some(damage),
      ..Engine::default()
    };
    let run = run_with(codec, &over_esp("damaged", suite), Client::Openconnect);
    let refused = refusals(&run);
    assert!(refused.iter().any(|refusal| refusal.contains(line)), "{refused:?}");
    assert_eq!(run.measures.answers, 0, "{}", run.summary());
    assert!(run.records.esp_up.is_some(), "{}", run.summary());
  }
}

#[test]
#[ignore = "runs openconnect for 4 s per suite"]
fn the_engine_decodes_esp_built_by_openconnect() {
  for suite in Suite::ALL {
    let decoded = Arc::new(Mutex::new(Decoded::default()));
    let codec = Engine {
      opened: Some(Arc::clone(&decoded)),
      ..Engine::default()
    };
    let run = run_with(codec, &over_esp("opened-by-the-engine", suite), Client::Openconnect);
    works_over_esp(&run);
    let decoded = decoded.lock().unwrap();
    assert_eq!(decoded.failures, [""; 0], "{suite:?}");
    assert!(decoded.packets > 60, "{suite:?}: {}", decoded.packets);
  }
}

#[test]
#[ignore = "runs the engine for 4 s per suite"]
fn the_engine_works_with_an_independent_gateway() {
  for suite in Suite::ALL {
    let run = run_with(
      Engine::default(),
      &over_esp("independent-gateway", suite),
      Client::Engine,
    );
    works_over_esp(&run);
    let counters = run.esp_counters.unwrap();
    assert_eq!(run.measures.esp_drops, Default::default(), "{suite:?}");
    assert_eq!((counters.send_errors, counters.receive_errors), (0, 0), "{suite:?}");
  }
}

/// The frames both ways: those the gateway sends to openconnect are the
/// engine's, and those openconnect sends, the engine reads back.
#[test]
#[ignore = "runs openconnect for 4 s"]
fn openconnect_and_the_engines_frames_work_both_ways() {
  let mut scenario = scenario("frames-of-the-engine", Setup::tls_only().capture_tunnel());
  scenario.client.dpd = 2;
  // Quiet for long enough that dead peer detection asks.
  scenario.duration = Duration::from_secs(8);
  scenario.device.quiet = vec![(Duration::from_secs(4), Duration::from_millis(7500))];
  let codec = Engine {
    frames: true,
    ..Engine::default()
  };
  let run = run_with(codec, &scenario, Client::Openconnect);
  works(&run, Carrier::Tls);
  assert!(!run.log.iter().any(|line| line.contains("Unknown packet")));
  // It says so when a header has another tail than the gateway's own.
  assert!(!run.log.iter().any(|line| line.contains("as last 8 bytes")));

  let tunnel = run
    .records
    .connections
    .iter()
    .find(|connection| connection.tunnel.is_some());
  let tunnel = tunnel.unwrap();
  assert!(tunnel.keepalives > 0, "{}", run.summary());
  let sent: Vec<usize> = run.records.data().map(|arrival| arrival.len).collect();
  for size in [1, 7, 1000, tunnel.tunnel_bytes.len()] {
    let mut decoder = FrameDecoder::new();
    let (mut lines, mut data, mut keepalives) = (Vec::new(), Vec::new(), 0);
    for part in tunnel.tunnel_bytes.chunks(size) {
      decoder.feed(part);
      while let Some(frame) = decoder.next_frame(&mut lines).unwrap() {
        match frame {
          Frame::Data(packet) => data.push(packet.len()),
          Frame::Keepalive => keepalives += 1,
        }
      }
    }
    assert_eq!((data, keepalives), (sent.clone(), tunnel.keepalives), "reads of {size}");
    assert_eq!(decoder.pending(), 0);
    let odd: Vec<_> = lines.iter().filter(|line| line.text.contains("but got")).collect();
    assert!(odd.is_empty(), "{odd:?}");
  }
}

#[test]
#[ignore = "runs the engine for 4 s"]
fn the_engines_frames_work_with_an_independent_gateway() {
  let run = run_with(
    Engine::default(),
    &scenario("independent-gateway-tls", Setup::tls_only()),
    Client::Engine,
  );
  works(&run, Carrier::Tls);
}
