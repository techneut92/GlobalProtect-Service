//! The lines of an attempt (design §6).

use std::time::Duration;

use gp_testgw::{
  Answer, At, ConfigTemplate, Conns, Fault, Gateway, Nlb, RequestKind, Setup, Suite,
  esp::{EspCodec as _, OpensslEsp, Sa},
};
use gpst::{ConnectEnd, Transport};
use log::Level;

use crate::{
  support::{Run, Script, limits, quick},
  udp::{ping_of, sealing},
};

/// The forms in which a line could carry a key.
fn forms(key: &[u8]) -> Vec<String> {
  if key.is_empty() {
    return Vec::new();
  }
  let hex = key.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
  let numbers = key[..4].iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
  vec![hex.to_uppercase(), hex, numbers, openssl::base64::encode_block(key)]
}

#[test]
fn secrets_never_reach_the_log() {
  for setup in [
    Setup::esp(Suite::Aes256CbcSha256),
    Setup::esp(Suite::Aes128Gcm16).nlb(Nlb::default()),
    Setup::tls_only(),
  ] {
    let gateway = Gateway::start(setup.strict().fault(Fault::HipReportNeeded));
    let wrapper = Script::new("echo '<hip-report>very private</hip-report>'");
    let run = Run::start(&gateway, |spec, hooks| {
      spec.hip = Some(wrapper.hip());
      spec.hip_interval = Duration::from_millis(100);
      hooks.limits = limits(quick);
    });
    run.up();
    let device = run.ping(&gateway, Duration::from_millis(5));
    run.wait_line("GlobalProtect HIP check done");
    run.tunnel.pause();
    run.wait("answers after the pause", || {
      let log = device.log();
      let last = log.answers.last()?;
      (run.logged("Resuming after a pause") && last.ping > 20).then_some(())
    });
    drop(device);
    let ended = run.disconnect();
    let keys = |sa: &Sa| [forms(&sa.enc_key), forms(&sa.mac_key)].concat();
    let records = gateway.stop();
    let mut secrets = vec![
      "0123456789abcdef0123456789abcdef".to_owned(),
      "fedcba9876543210fedcba9876543210".to_owned(),
      "very private".to_owned(),
    ];
    for config in &records.configs {
      secrets.extend(config.c2s.iter().chain(&config.s2c).flat_map(keys));
    }
    // Every level was kept.
    assert!(ended.lines.iter().any(|line| line.level >= Level::Debug));
    for line in &ended.lines {
      let found = secrets.iter().find(|secret| line.text.contains(secret.as_str()));
      assert_eq!(found, None, "{}", line.text);
      assert!(
        !line.text.contains(|c: char| c.is_control() && c != '\t'),
        "{:?}",
        line.text
      );
    }
  }
}

#[test]
fn the_retired_keys_line_names_every_drop_class() {
  let mut first = Vec::new();
  let gateway = sealing(Setup::esp(Suite::Aes128Gcm16), move |sa, seq, iv, inner| {
    let sealed = OpensslEsp.seal(sa, seq, iv, inner, 4);
    Some(match ping_of(inner)? {
      0 => {
        first.clone_from(&sealed);
        sealed
      }
      1 => [&0x0bad_cafe_u32.to_be_bytes(), &sealed[4..]].concat(),
      2 => {
        let mut forged = sealed;
        *forged.last_mut()? ^= 1;
        forged
      }
      3 => first.clone(),
      // No payload has this type.
      4 => OpensslEsp.seal(sa, seq, iv, inner, 99),
      _ => return None,
    })
  });
  let run = Run::start(&gateway, |_, _| ());
  run.carries(Transport::Esp);
  run.device.set_read_timeout(Some(crate::support::LONG)).unwrap();
  for ping in 0..6 {
    run.device.send(&gp_testgw::device::ping(ping).packet()).unwrap();
  }
  let mut packet = [0; 2048];
  let mut answers = Vec::new();
  while answers.last() != Some(&Some(5)) {
    let len = run.device.recv(&mut packet).unwrap();
    answers.push(ping_of(&packet[..len]));
  }
  assert_eq!(answers, [Some(0), Some(5)]);
  run.wait("the counters", || {
    let counters = run.tunnel.esp_counters();
    let dropped = (
      counters.unknown_spi,
      counters.forged,
      counters.stale,
      counters.malformed,
    );
    (dropped == (1, 1, 1, 1)).then_some(())
  });
  let ended = run.disconnect();
  let line = &ended.lines[ended.position("ESP keys 0x")];
  assert_eq!(line.level, Level::Info);
  let dropped = "answered; dropped 1 with an unknown SPI (last 0x0badcafe), 1 not authentic, 1 old or repeated, \
                 1 malformed; 0 send errors, 0 receive errors";
  assert!(line.text.ends_with(dropped), "{}", line.text);
  assert!(line.text.contains("(the end of the session)"), "{}", line.text);
}

/// Without one there is an error line, as openconnect's.
fn with_mtu(setup: Setup) -> Setup {
  setup.config(|config| ConfigTemplate {
    mtu: Some("1400".into()),
    ..config
  })
}

#[test]
fn the_lines_keep_openconnects_words_and_levels() {
  let gateway = Gateway::start(with_mtu(Setup::esp(Suite::Aes128CbcSha1)).strict());
  let wrapper = Script::new("echo report");
  let run = Run::start(&gateway, |spec, _| {
    spec.hip = Some(wrapper.hip());
    spec.hip_interval = Duration::from_millis(100);
  });
  run.carries(Transport::Esp);
  run.wait_line("GlobalProtect HIP check done");
  run.tunnel.pause();
  run.wait("the pause", || run.logged("Resuming after a pause").then_some(()));
  run.carries(Transport::Esp);
  let ended = run.disconnect();
  for line in [
    "ENGINE: native",
    "REKEY: openconnect",
    "ESP tunnel connected; exiting HTTPS mainloop.",
    "GlobalProtect HIP check due; doing it beside the tunnel",
    "GlobalProtect HIP check done",
    "Caller paused the connection",
    "Resuming after a pause; reconnecting",
    "Logout successful.",
  ] {
    assert!(ended.has(Level::Info, line), "{line}: {:#?}", ended.lines);
  }
  assert!(ended.lines.iter().all(|line| line.target != "gpst_core"));
  assert_eq!(ended.tunnel.last_error_line(), None);

  // No answer to any probe.
  let silent = Fault::EspIgnored { from: At::START };
  let gateway = Gateway::start(Setup::esp(Suite::Aes128CbcSha1).strict().fault(silent));
  let run = Run::start(&gateway, |_, hooks| {
    hooks.limits = limits(|limits| limits.esp_wait = Duration::from_millis(50));
  });
  run.carries(Transport::Tls);
  let ended = run.disconnect();
  let line = "Failed to connect ESP tunnel; using HTTPS instead.";
  assert!(ended.has(Level::Warn, line), "{:#?}", ended.lines);
  assert_eq!(ended.tunnel.last_error_line().as_deref(), Some(line));
}

#[test]
fn the_last_error_line_is_the_cause_not_the_logout() {
  // The tunnel ends, and nothing listens any more.
  let closed = At::Config(1, Duration::from_millis(100));
  let gone = Fault::ListenerRefuses {
    from: closed,
    until: None,
  };
  let setup = Setup::tls_only().fault(gone).fault(Fault::CloseTunnel { at: closed });
  let gateway = Gateway::start(setup);
  let run = Run::start(&gateway, |spec, hooks| {
    spec.reconnect_timeout = Duration::ZERO;
    hooks.limits = limits(quick);
  });
  let ended = run.ended();
  assert_eq!(ended.end, ConnectEnd::Exited(-libc::EIO));
  assert_eq!(ended.tunnel.last_error_line().as_deref(), Some("Reconnect failed"));
  assert!(ended.has(Level::Warn, "Logout failed."), "{:#?}", ended.lines);
  assert!(!ended.lines.iter().any(|line| line.text == "Tunnel re-established"));

  // A quit whose logout fails leaves no error of its own.
  let refused = Fault::Answer {
    request: RequestKind::Logout,
    connections: Conns::All,
    opening_only: false,
    times: None,
    answer: Answer::Status(500),
  };
  let gateway = Gateway::start(with_mtu(Setup::default()).fault(refused));
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  let ended = run.disconnect();
  assert!(ended.has(Level::Warn, "Logout failed."), "{:#?}", ended.lines);
  assert_eq!(ended.tunnel.last_error_line(), None);
}
