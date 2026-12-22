//! The gateway's certificate against each policy, on both TLS libraries
//! (design §3.16).

use std::{
  collections::BTreeSet,
  fs,
  net::SocketAddr,
  path::Path,
  sync::{Arc, Mutex},
  time::Duration,
};

use gp_testgw::{
  Answer, CertKind, Conns, Fault, Gateway, Location, RequestKind, Setup,
  certs::{HOST, OTHER_HOST, pin},
};
use gpst::{ConnectEnd, PeerCertRejection, Spec};
use log::Level;

use crate::{
  signer::{Token, acceptor, gateway},
  support::{Run, Script, limits, quick},
};

/// Starts a client on the library of `on_a_token`.
fn start(gateway: &Gateway, on_a_token: bool, change: impl FnOnce(&mut Spec)) -> Run {
  Run::start(gateway, |spec, hooks| {
    hooks.client_cert = on_a_token.then(Token::working);
    change(spec);
  })
}

#[test]
fn each_defect_of_a_certificate_has_its_reason_and_its_exceptions() {
  for on_a_token in [false, true] {
    for (kind, reason) in [
      (CertKind::SelfSigned, "signer not found"),
      (CertKind::Expired, "certificate expired"),
      (CertKind::NotYetValid, "certificate not yet activated"),
      (CertKind::WrongHost, "certificate does not match hostname"),
    ] {
      let gateway = Gateway::start(Setup::tls_only().strict().certificate(kind));
      let shown = pin(&gateway.certificates().get(kind).cert);
      let failed = format!("Server certificate verify failed: {reason}");
      let other = pin(&gateway.certificates().valid.cert);
      for (expected, change) in [(None, None), (None, Some(other))] {
        let run = start(&gateway, on_a_token, |spec| spec.peer_cert_pin = change);
        let ended = run.ended();
        assert_eq!(ended.end, ConnectEnd::PeerCertRejected);
        assert_eq!(expected, None::<()>);
        let line = format!("Rejecting the server certificate {shown}: {reason}");
        assert!(
          ended.has(Level::Info, &failed) && ended.has(Level::Warn, &line),
          "{:#?}",
          ended.lines
        );
        assert_eq!(ended.tunnel.last_error_line(), Some(line));
        let rejection = PeerCertRejection {
          pin: shown.clone(),
          reason: reason.into(),
        };
        assert_eq!(ended.tunnel.peer_cert_rejection(), Some(rejection));
      }
      assert!(gateway.records().requests_per_connection().iter().all(Vec::is_empty));

      let run = start(&gateway, on_a_token, |spec| spec.peer_cert_pin = Some(shown.clone()));
      run.up();
      let ended = run.disconnect();
      let line =
        format!("Accepting the server certificate though {reason}: it is the one the gateway sign-in verified");
      assert!(
        ended.has(Level::Info, &failed) && ended.has(Level::Info, &line),
        "{:#?}",
        ended.lines
      );

      let run = start(&gateway, on_a_token, |spec| spec.ignore_tls_errors = true);
      run.up();
      let ended = run.disconnect();
      let line =
        format!("Accepting the server certificate though {reason} (TLS errors are ignored for this connection)");
      assert!(
        ended.has(Level::Info, &failed) && ended.has(Level::Warn, &line),
        "{:#?}",
        ended.lines
      );
      assert_eq!(ended.tunnel.peer_cert_rejection(), None);
    }

    let gateway = Gateway::start(Setup::tls_only().strict());
    let run = start(&gateway, on_a_token, |_| ());
    run.up();
    let ended = run.disconnect();
    assert!(!ended.lines.iter().any(|line| line.text.contains("server certificate")));
    assert!(!ended.lines.iter().any(|line| line.text.contains("Server certificate")));
  }
}

#[test]
fn the_background_connection_needs_the_sessions_key() {
  for on_a_token in [false, true] {
    let gateway = gateway(Setup::tls_only(), |certificates, conn| {
      acceptor(match conn {
        // Another key without an issuer, then another one with it.
        1 => &certificates.wrong_host,
        3 => &certificates.valid,
        _ => &certificates.self_signed,
      })
    });
    let wrapper = Script::new("echo report");
    let session = pin(&gateway.certificates().self_signed.cert);
    let run = Run::start(&gateway, |spec, hooks| {
      spec.hip = Some(wrapper.hip());
      spec.hip_interval = Duration::from_millis(50);
      spec.peer_cert_pin = Some(session);
      hooks.client_cert = on_a_token.then(Token::working);
      hooks.limits = limits(quick);
    });
    run.up();
    run.wait("three checks beside the tunnel", || {
      (gateway.records().count(RequestKind::HipCheck) >= 3).then_some(())
    });
    let ended = run.disconnect();
    let records = gateway.stop();
    assert_eq!(records.requests_on(1), []);
    for conn in [2, 3] {
      assert_eq!(records.requests_on(conn), [RequestKind::HipCheck], "connection {conn}");
    }
    let line = "Server certificate verify failed: certificate does not match hostname";
    assert!(ended.has(Level::Info, line), "{:#?}", ended.lines);
    assert!(!ended.lines.iter().any(|line| line.text.starts_with("Rejecting")));
    assert!(ended.position("GlobalProtect HIP check failed; trying again in") > ended.position(line));
  }
}

#[test]
fn a_redirected_session_verifies_the_new_host() {
  for on_a_token in [false, true] {
    let redirect = Fault::Answer {
      request: RequestKind::Getconfig,
      connections: Conns::Only(1),
      opening_only: false,
      times: None,
      answer: Answer::Redirect(Location::ThisPort {
        host: OTHER_HOST.into(),
        path: "/".into(),
      }),
    };
    let gateway = gateway(Setup::tls_only().fault(redirect), |certificates, conn| {
      acceptor(match conn {
        // Right for the first host, then for the new one.
        0..=2 => &certificates.valid,
        _ => &certificates.wrong_host,
      })
    });
    let shown = pin(&gateway.certificates().valid.cert);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let run = Run::start(&gateway, |_, hooks| {
      hooks.client_cert = on_a_token.then(Token::working);
      hooks.limits = limits(quick);
      let asked = Arc::clone(&asked);
      hooks.resolve = Some(Arc::new(move |host, port| {
        asked.lock().unwrap().push(host.to_owned());
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
      }));
    });
    run.up();
    run.tunnel.pause();
    run.wait_line("Tunnel re-established");
    let ended = run.disconnect();
    let line = format!("Rejecting the server certificate {shown}: certificate does not match hostname");
    assert!(ended.has(Level::Warn, &line), "{:#?}", ended.lines);
    let asked = asked.lock().unwrap().iter().cloned().collect::<BTreeSet<_>>();
    assert_eq!(asked, BTreeSet::from([HOST.to_owned(), OTHER_HOST.to_owned()]));
    let records = gateway.stop();
    assert_eq!(records.requests_on(2), []);
    let host = records.connections[3].requests[0].http.header("Host").unwrap();
    assert!(host.starts_with(OTHER_HOST), "{host}");
  }
}

/// The code of the crate without its tests.
fn code() -> String {
  fn collect(directory: &Path, code: &mut String) {
    for entry in fs::read_dir(directory).unwrap() {
      let path = entry.unwrap().path();
      if path.is_dir() {
        collect(&path, code);
      } else if path.file_name().unwrap() != "tests.rs" {
        let text = fs::read_to_string(&path).unwrap();
        code.push_str(text.split("\n#[cfg(test)]\n").next().unwrap());
      }
    }
  }
  let mut code = String::new();
  collect(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut code);
  code
}

/// So the distrust records of the system store apply, and no option or
/// variable adds a CA or turns a check off.
#[test]
fn the_tunnel_trusts_the_system_store_alone() {
  let code = code();
  assert_eq!(code.matches("load_native_certs()").count(), 1);
  // The hook of the tests, which `Tunnel::new` leaves unset.
  assert_eq!(code.matches("hooks.roots").count(), 1);
  assert!(code.contains("Tunnel::build(spec, hooks::TestHooks::default())"));
  for other in [
    "set_ca_file",
    "load_verify_locations",
    "set_default_verify_paths",
    "SslVerifyMode::NONE",
    "danger_accept",
    "SSL_CERT",
    "webpki_roots",
  ] {
    assert!(!code.contains(other), "{other}");
  }
}

#[test]
fn the_tunnel_never_opens_dev_net_tun_in_tests() {
  let code = code();
  assert_eq!(code.matches("\"/dev/net/tun\"").count(), 1);
  assert_eq!(code.matches("Tun::device(").count(), 1);
  let device = code.split("Target::Device { interface, .. } => {").nth(1).unwrap();
  let (guard, _) = device.split_once("Tun::device(").unwrap();
  assert!(guard.contains("assert!(!self.hooks.testing"));
}
