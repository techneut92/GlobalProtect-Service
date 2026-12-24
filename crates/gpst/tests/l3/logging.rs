//! The lines of an attempt (design §6).

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use gp_testgw::{
  Answer, At, ConfigTemplate, Conns, Fault, Gateway, Nlb, RequestKind, Setup, Suite,
  esp::{EspCodec as _, OpensslEsp},
  proxy::{Access, Proxy, ProxyKind, ProxySetup},
  records::Records,
};
use gpapi::utils::pkcs11::{TokenError, TokenErrorKind};
#[cfg(windows)]
use gpst::HipWrapper;
use gpst::{ClientCert, ConnectEnd, Transport};
use log::Level;
use rustls::{Error, OtherError};

#[cfg(unix)]
use crate::support::Script;
use crate::{
  logs::Line,
  proxy::{self, through},
  signer::{Token, demanding},
  support::{Run, idle_wrapper, limits, quick},
  udp::{ping_of, sealing},
};

/// A secret, and the forms in which a line could carry it.
struct Secret {
  name: &'static str,
  forms: Vec<String>,
}

fn encoded(bytes: &[u8]) -> Vec<String> {
  let hex = bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
  let numbers = bytes.iter().take(4).map(u8::to_string).collect::<Vec<_>>().join(", ");
  vec![hex.to_uppercase(), hex, numbers, openssl::base64::encode_block(bytes)]
}

fn key(name: &'static str, key: &[u8]) -> Secret {
  assert!(key.len() >= 16, "{name}");
  let forms = encoded(key);
  Secret { name, forms }
}

/// A text shows as it is, with its control characters made spaces or
/// escaped, and as it stood in the XML.
fn text(name: &'static str, text: &str) -> Secret {
  let shown = text.trim_matches(['\0', ' ', '\n']);
  assert!(shown.len() >= 8, "{name}");
  let xml = shown.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
  let mut forms = encoded(text.as_bytes());
  for shown in [shown, &xml] {
    let spaces = shown.replace(|c: char| c.is_control(), " ");
    forms.extend([shown.to_owned(), spaces, shown.escape_debug().to_string()]);
  }
  Secret { name, forms }
}

/// The name of the secret that `line` carries.
fn carried(line: &str, secrets: &[Secret]) -> Option<&'static str> {
  let found = |secret: &&Secret| secret.forms.iter().any(|form| line.contains(form.as_str()));
  secrets.iter().find(found).map(|secret| secret.name)
}

/// It goes out in the Base64 of Basic, and as it is.
fn proxy_password() -> Secret {
  let login = proxy::login();
  let mut secret = text("password of the proxy", &login.password);
  secret.forms.push(login.basic());
  secret
}

fn secrets_of(records: &Records) -> Vec<Secret> {
  let mut secrets = vec![
    text("cookie", "0123456789abcdef0123456789abcdef"),
    text("persistent cookie", "fedcba9876543210fedcba9876543210"),
    text("HIP report", "very private"),
    text("PIN", PIN),
    proxy_password(),
  ];
  for config in &records.configs {
    for sa in config.c2s.iter().chain(&config.s2c) {
      secrets.push(key("ESP key", &sa.enc_key));
      if !sa.mac_key.is_empty() {
        secrets.push(key("ESP MAC key", &sa.mac_key));
      }
    }
    if let Some(nlb) = &config.nlb {
      secrets.push(key("hs-key", &nlb.hs_key));
      secrets.push(text("enc-hs-key", &nlb.enc_hs_key));
      secrets.push(text("tunnel-opaque", &nlb.tunnel_opaque));
      let plaintexts = nlb.tunnel_info.iter();
      secrets.extend(plaintexts.map(|info| text("tunnel info", str::from_utf8(info).unwrap())));
    }
  }
  secrets
}

const PIN: &str = "48151623";

#[test]
fn secrets_never_reach_the_log() {
  const ALWAYS: [&str; 5] = [
    "cookie",
    "persistent cookie",
    "HIP report",
    "PIN",
    "password of the proxy",
  ];
  let uri = format!("pkcs11:token=t;object=o?pin-value={PIN}");
  for (setup, on_a_token, by_proxy, names) in [
    (
      Setup::esp(Suite::Aes256CbcSha256),
      false,
      None,
      &["ESP key", "ESP MAC key"][..],
    ),
    (
      Setup::esp(Suite::Aes128Gcm16).nlb(Nlb::default()),
      false,
      None,
      &["ESP key", "hs-key", "enc-hs-key", "tunnel-opaque", "tunnel info"],
    ),
    (Setup::tls_only(), false, None, &[]),
    (Setup::tls_only(), true, None, &[]),
    (Setup::tls_only(), false, Some(ProxyKind::Http), &[]),
    (Setup::tls_only(), false, Some(ProxyKind::Socks5), &[]),
  ] {
    let setup = setup.strict().fault(Fault::HipReportNeeded);
    let gateway = if on_a_token {
      demanding(setup)
    } else {
      Gateway::start(setup)
    };
    #[cfg(unix)]
    let wrapper = Script::new("echo '<hip-report>very private</hip-report>'");
    let proxy = by_proxy.map(|kind| {
      let setup = ProxySetup::new(kind).access(Access::Password(proxy::login()));
      Proxy::start(setup, &gateway)
    });
    let run = Run::start(&gateway, |spec, hooks| {
      if let Some(proxy) = &proxy {
        through(proxy, Some(&proxy::login()), spec, hooks);
      }
      #[cfg(unix)]
      let wrapper = wrapper.hip();
      #[cfg(windows)]
      let wrapper: HipWrapper = Arc::new(|_| Ok(b"<hip-report>very private</hip-report>".to_vec()));
      spec.hip = Some(wrapper);
      spec.hip_interval = Duration::from_millis(100);
      hooks.limits = limits(quick);
      if on_a_token {
        // The hook takes the place of the token, which no module is asked for.
        spec.client_cert = Some(ClientCert::Pkcs11 {
          uri: uri.clone(),
          key_uri: Some(uri.clone()),
          pin: Some(PIN.to_owned()),
          uid: 0,
        });
        // An error of each kind, beside the tunnel.
        let error = format!("nothing at {uri}");
        let (identity, _) = Token::identity(move |call| match call {
          1 => Err(Error::General(error.clone())),
          2 => {
            let error = TokenError::new(TokenErrorKind::TokenError, error.as_str());
            Err(Error::Other(OtherError(Arc::new(error))))
          }
          _ => Ok(()),
        });
        hooks.client_cert = Some(identity);
        hooks.token_present = Some(Arc::new(|| true));
      }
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
    let secrets = secrets_of(&gateway.stop());

    // Each is there to be found, in each form.
    let found = secrets.iter().map(|secret| secret.name).collect::<BTreeSet<_>>();
    assert_eq!(found, ALWAYS.iter().chain(names).copied().collect());
    for secret in &secrets {
      for form in &secret.forms {
        let line = format!("Got {form} there");
        assert!(carried(&line, &secrets).is_some(), "{}: {line}", secret.name);
      }
    }
    // Every level was kept, and the errors with the PIN.
    assert!(ended.lines.iter().any(|line| line.level >= Level::Debug));
    let redacted = |line: &&Line| line.text.contains("nothing at pkcs11:token=t;object=o?pin-value=[");
    let redacted = ended.lines.iter().filter(redacted).count();
    assert_eq!(redacted, if on_a_token { 2 } else { 0 }, "{:#?}", ended.lines);
    for line in &ended.lines {
      assert_eq!(carried(&line.text, &secrets), None, "{}", line.text);
      // rustls breaks its own lines.
      let ours = line.target.starts_with("gpst");
      let broken = line.text.contains(|c: char| c.is_control() && c != '\t');
      assert!(!ours || !broken, "{line:?}");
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

/// Without one there is an error line.
fn with_mtu(setup: Setup) -> Setup {
  setup.config(|config| ConfigTemplate {
    mtu: Some("1400".into()),
    ..config
  })
}

#[test]
fn the_lines_keep_their_words_and_levels() {
  let gateway = Gateway::start(with_mtu(Setup::esp(Suite::Aes128CbcSha1)).strict());
  let run = Run::start(&gateway, |spec, _| {
    spec.hip = Some(idle_wrapper());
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
    "REKEY: on-loss",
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
