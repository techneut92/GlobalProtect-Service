//! Client keys that are slow, fail or refuse a PIN, as one on a token can
//! (design §2.3, §3.12, §4.7).

use std::{
  fmt,
  net::{Ipv4Addr, TcpListener},
  sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::{Duration, Instant},
};

use gp_testgw::{At, Certificates, Fault, Gateway, Parts, Setup, Suite, records::Carrier};
use gpapi::{
  testing::{Issued, issue, issue_for},
  utils::{
    cng::{Code, FakeCard, PinCache},
    pkcs11::{TokenError, TokenErrorKind},
  },
};
use gpst::{ConnectEnd, Limits, Transport};
use log::Level;
use openssl::{
  pkey::PKey,
  rsa::Rsa,
  ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion},
};
use rustls::{
  Error, OtherError, SignatureAlgorithm, SignatureScheme,
  client::ResolvesClientCert,
  pki_types::PrivatePkcs8KeyDer,
  sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
};
use tunnel_types::cannot_serve;

#[cfg(unix)]
use crate::support::Script;
use crate::support::{
  CODE_INVALID, CODE_IO, CODE_NOT_SUPPORTED, CODE_PIN_REFUSED, Run, Seen, idle_wrapper, limits, quick, wait,
};

/// What a token does before its signature number `n`, counted from 0.
type Before = Arc<dyn Fn(usize) -> Result<(), Error> + Send + Sync>;

/// A P-256 key as one on a token.
#[derive(Clone)]
pub struct Token {
  key: Arc<dyn SigningKey>,
  before: Before,
  pub calls: Arc<AtomicUsize>,
  signs: bool,
}

impl fmt::Debug for Token {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Token")
  }
}

impl Token {
  /// The identity, and the count of its signatures.
  pub fn identity(
    before: impl Fn(usize) -> Result<(), Error> + Send + Sync + 'static,
  ) -> (Arc<dyn ResolvesClientCert>, Arc<AtomicUsize>) {
    Token::with(true, before)
  }

  fn with(
    signs: bool,
    before: impl Fn(usize) -> Result<(), Error> + Send + Sync + 'static,
  ) -> (Arc<dyn ResolvesClientCert>, Arc<AtomicUsize>) {
    let client = issue("client", (-1, 90), None, false);
    let der = PrivatePkcs8KeyDer::from(client.key.private_key_to_pkcs8().unwrap());
    let calls = Arc::<AtomicUsize>::default();
    let token = Token {
      key: rustls::crypto::ring::sign::any_supported_type(&der.into()).unwrap(),
      before: Arc::new(before),
      calls: Arc::clone(&calls),
      signs,
    };
    let certified = CertifiedKey::new(vec![client.cert.to_der().unwrap().into()], Arc::new(token));
    (Arc::new(SingleCertAndKey::from(certified)), calls)
  }

  pub fn working() -> Arc<dyn ResolvesClientCert> {
    Token::identity(|_| Ok(())).0
  }
}

impl SigningKey for Token {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    let scheme = SignatureScheme::ECDSA_NISTP256_SHA256;
    (self.signs && offered.contains(&scheme)).then(|| Box::new(self.clone()) as Box<dyn Signer>)
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    SignatureAlgorithm::ECDSA
  }
}

impl Signer for Token {
  fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
    (self.before)(self.calls.fetch_add(1, Ordering::SeqCst))?;
    let signer = self.key.choose_scheme(&[self.scheme()]).unwrap();
    signer.sign(message)
  }

  fn scheme(&self) -> SignatureScheme {
    SignatureScheme::ECDSA_NISTP256_SHA256
  }
}

/// Holds whoever passes while it is closed.
#[derive(Default)]
pub struct Gate {
  /// Whether it is closed, and how many it holds.
  state: Mutex<(bool, usize)>,
  changed: Condvar,
}

impl Gate {
  pub fn set_closed(&self, closed: bool) {
    self.state.lock().unwrap().0 = closed;
    self.changed.notify_all();
  }

  pub fn pass(&self) {
    let mut state = self.state.lock().unwrap();
    state.1 += 1;
    while state.0 {
      state = self.changed.wait(state).unwrap();
    }
    state.1 -= 1;
  }

  pub fn holds(&self) -> usize {
    self.state.lock().unwrap().1
  }
}

pub fn acceptor(issued: &Issued) -> SslAcceptorBuilder {
  let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
  acceptor.set_private_key(&issued.key).unwrap();
  acceptor.set_certificate(&issued.cert).unwrap();
  acceptor
}

/// Makes it demand a client certificate, whoever issued it.
fn demand(acceptor: &mut SslAcceptorBuilder) {
  let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
  acceptor.set_verify_callback(mode, |_, _| true);
}

/// A gateway whose connection `n` has the TLS side `make(n)`.
pub fn gateway(
  setup: Setup,
  make: impl Fn(&Certificates, usize) -> SslAcceptorBuilder + Send + Sync + 'static,
) -> Gateway {
  let certificates = Arc::new(Certificates::issue());
  let parts = Parts {
    certificates: Some(Arc::clone(&certificates)),
    acceptor: Some(Arc::new(move |conn| make(&certificates, conn).build())),
    ..Parts::default()
  };
  Gateway::with_parts(setup, parts)
}

/// A gateway that demands a client certificate on every connection.
pub fn demanding(setup: Setup) -> Gateway {
  gateway(setup, |certificates, _| {
    let mut acceptor = acceptor(&certificates.valid);
    demand(&mut acceptor);
    acceptor
  })
}

fn failed() -> Error {
  Error::General("the token does not answer".into())
}

fn pin_refused() -> Error {
  let error = TokenError::new(TokenErrorKind::PinIncorrect, "C_Login failed");
  Error::Other(OtherError(Arc::new(error)))
}

/// One suite, for a certificate of another key, so that the gateway refuses
/// the hello.
fn nothing_in_common(certificates: &Certificates) -> SslAcceptorBuilder {
  let mut acceptor = acceptor(&certificates.valid);
  acceptor.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
  acceptor.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256").unwrap();
  acceptor
}

fn cbc_only(certificates: &Certificates) -> SslAcceptorBuilder {
  let mut acceptor = acceptor(&certificates.valid);
  acceptor.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
  acceptor.set_cipher_list("ECDHE-ECDSA-AES256-SHA").unwrap();
  acceptor
}

#[test]
fn a_gateway_the_library_cannot_serve_ends_the_first_setup_with_the_reason() {
  type Make = fn(&Certificates) -> SslAcceptorBuilder;
  for (make, on_a_token, served) in [
    (nothing_in_common as Make, false, false),
    (nothing_in_common, true, false),
    (cbc_only, false, true),
    (cbc_only, true, false),
  ] {
    let gateway = gateway(Setup::tls_only(), move |certificates, _| make(certificates));
    // The next address, which an unsupported handshake does not try.
    let next = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 3), 0)).unwrap();
    next.set_nonblocking(true).unwrap();
    let addresses = [([127, 0, 0, 1], gateway.port()).into(), next.local_addr().unwrap()];
    let run = Run::start(&gateway, |_, hooks| {
      hooks.client_cert = on_a_token.then(Token::working);
      hooks.resolve = Some(Arc::new(move |_, _| Ok(addresses.to_vec())));
    });
    if served {
      run.up();
      assert_eq!(run.disconnect().tunnel.unsupported(), None);
      continue;
    }
    let ended = run.ended();
    assert_eq!(ended.end, CODE_NOT_SUPPORTED);
    let reason = ended.tunnel.unsupported().unwrap();
    let line = cannot_serve("this gateway", &reason);
    assert!(ended.has(Level::Warn, &line), "{:#?}", ended.lines);
    assert_eq!(ended.tunnel.last_error_line(), Some(line));
    assert_eq!(gateway.records().connections.len(), 1);
    assert!(next.accept().is_err(), "the next address was tried");
  }
}

/// The line of the driver is the one of the core.
#[test]
fn an_unsupported_gateway_has_the_same_line_before_any_connection() {
  for before_any_connection in [false, true] {
    let gateway = gateway(Setup::tls_only(), |certificates, _| nothing_in_common(certificates));
    let run = Run::start(&gateway, |_, hooks| {
      hooks.client_cert = before_any_connection.then(|| Token::with(false, |_| Ok(())).0);
    });
    let ended = run.ended();
    let reason = ended.tunnel.unsupported().unwrap();
    let line = cannot_serve("this gateway", &reason);
    assert!(ended.has(Level::Warn, &line), "{:#?}", ended.lines);
    assert_eq!(ended.tunnel.last_error_line(), Some(line));
    assert_eq!(gateway.records().connections.is_empty(), before_any_connection);
  }
}

#[test]
fn a_gateway_that_worked_once_is_retried() {
  for on_a_token in [false, true] {
    let gateway = gateway(Setup::tls_only(), |certificates, conn| match conn {
      1 | 2 => nothing_in_common(certificates),
      _ => acceptor(&certificates.valid),
    });
    let run = Run::start(&gateway, |_, hooks| {
      hooks.client_cert = on_a_token.then(Token::working);
      hooks.limits = limits(quick);
    });
    run.up();
    run.tunnel.pause();
    run.wait_line("Tunnel re-established");
    assert_eq!(gateway.records().connections.len(), 4);
    assert_eq!(run.disconnect().tunnel.unsupported(), None);
  }
}

#[test]
fn a_refused_client_certificate_is_out_of_reach() {
  for on_a_token in [false, true] {
    let gateway = gateway(Setup::tls_only(), |certificates, _| {
      let mut acceptor = acceptor(&certificates.valid);
      acceptor.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
      let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
      acceptor.set_verify_callback(mode, |_, _| false);
      acceptor
    });
    let run = Run::start(&gateway, |_, hooks| hooks.client_cert = on_a_token.then(Token::working));
    let ended = run.ended();
    assert_eq!((ended.end, ended.tunnel.unsupported()), (CODE_IO, None));
  }
}

#[test]
fn a_client_key_without_a_scheme_says_so() {
  // None at all: told before any connection.
  let gateway = demanding(Setup::tls_only());
  let run = Run::start(&gateway, |_, hooks| {
    hooks.client_cert = Some(Token::with(false, |_| Ok(())).0);
  });
  let ended = run.ended();
  assert_eq!(ended.end, CODE_NOT_SUPPORTED);
  let reason = "client key: ECDSA is not supported";
  assert_eq!(ended.tunnel.unsupported().as_deref(), Some(reason));
  assert!(gateway.records().connections.is_empty());

  // None that this gateway takes.
  let gateway = self::gateway(Setup::tls_only(), |certificates, _| {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let rsa = issue_for(key, gp_testgw::certs::HOST, (-1, 30), Some(&certificates.ca), false);
    let mut acceptor = acceptor(&rsa);
    acceptor.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    acceptor.set_sigalgs_list("RSA+SHA256:RSA-PSS+SHA256").unwrap();
    demand(&mut acceptor);
    acceptor
  });
  let run = Run::start(&gateway, |_, hooks| hooks.client_cert = Some(Token::working()));
  let ended = run.ended();
  assert_eq!(ended.end, CODE_NOT_SUPPORTED);
  let reason = "client key: no signature scheme the gateway accepts";
  assert_eq!(ended.tunnel.unsupported().as_deref(), Some(reason));
}

#[test]
fn a_vanished_token_ends_the_attempt_at_once() {
  let gone = ConnectEnd::Exited(-libc::ENODEV);
  let is_gone = "SSL connection failure: the smart card is gone";
  let does_not_sign = "SSL connection failure: unexpected error: the token does not answer";
  let no_connection = "Failed to open HTTPS connection to gateway.gp-testgw.test";
  for (there, first, end, reason, last) in [
    (false, true, gone, is_gone, is_gone),
    (false, false, gone, is_gone, is_gone),
    (true, true, CODE_IO, does_not_sign, no_connection),
    // It keeps trying until the user ends it.
    (true, false, ConnectEnd::Cancelled, does_not_sign, no_connection),
  ] {
    let gateway = demanding(Setup::tls_only());
    let (identity, calls) = Token::identity(move |call| if call == 0 && !first { Ok(()) } else { Err(failed()) });
    let run = Run::start(&gateway, |_, hooks| {
      hooks.client_cert = Some(identity);
      hooks.token_present = Some(Arc::new(move || there));
      hooks.limits = limits(quick);
    });
    if !first {
      run.up();
      run.tunnel.pause();
    }
    let tries = there && !first;
    if tries {
      wait("the third signature", || {
        (calls.load(Ordering::SeqCst) >= 3).then_some(())
      });
      assert!(!run.logged("Reconnect failed"));
      run.tunnel.disconnect();
    }
    let ended = run.ended();
    assert_eq!(ended.end, end, "there: {there}, first setup: {first}");
    if !tries {
      // After a tunnel the logout tries as well.
      assert_eq!(calls.load(Ordering::SeqCst), if first { 1 } else { 3 });
    }
    assert!(ended.has(Level::Warn, reason), "{:#?}", ended.lines);
    assert_eq!(ended.tunnel.last_error_line().as_deref(), Some(last));
  }
}

/// A card locks after a few wrong PINs, and the login comes before any
/// signature.
#[test]
fn a_pin_refused_while_the_token_opens_is_never_tried_again() {
  type Failing = fn() -> TokenError;
  let refused: Failing = || TokenError::new(TokenErrorKind::PinIncorrect, "C_Login failed");
  let broken: Failing = || TokenError::new(TokenErrorKind::TokenError, "C_Login failed");
  let pin = Some(TokenErrorKind::PinIncorrect);
  for (error, end, pin, asks) in [
    (refused, CODE_PIN_REFUSED, pin, 1),
    // This one can work the next time.
    (broken, CODE_INVALID, None, 2),
  ] {
    let gateway = Gateway::start(Setup::tls_only());
    let asked = Arc::<AtomicUsize>::default();
    let run = Run::start(&gateway, |_, hooks| {
      let asked = Arc::clone(&asked);
      hooks.open_token = Some(Arc::new(move || {
        asked.fetch_add(1, Ordering::SeqCst);
        Err(error().into())
      }));
    });
    let device = run.device.try_clone().unwrap();
    let first = run.ended();
    assert_eq!(first.end, end);
    let line = format!("Loading certificate failed: {}", error());
    assert_eq!(first.tunnel.last_error_line(), Some(line.clone()));
    let second = Run::again(first.tunnel, device).ended();
    assert_eq!((second.end, second.tunnel.last_error_line()), (end, Some(line)));
    assert_eq!(second.tunnel.refused_pin(), pin);
    assert_eq!(asked.load(Ordering::SeqCst), asks);
    assert!(gateway.records().connections.is_empty());
  }
}

/// A card locks after a few wrong PINs.
#[test]
fn a_refused_pin_is_never_tried_again() {
  let refused = CODE_PIN_REFUSED;
  // At the first setup, also by another attempt of the same tunnel.
  let gateway = demanding(Setup::tls_only());
  let (identity, calls) = Token::identity(|_| Err(pin_refused()));
  let run = Run::start(&gateway, |_, hooks| hooks.client_cert = Some(identity));
  let device = run.device.try_clone().unwrap();
  let ended = run.ended();
  assert_eq!(ended.end, refused);
  let line = ended.tunnel.last_error_line().unwrap();
  assert!(line.contains("Incorrect PIN"), "{line}");
  assert_eq!(ended.tunnel.refused_pin(), Some(TokenErrorKind::PinIncorrect));
  assert_eq!(Run::again(ended.tunnel, device).ended().end, refused);
  assert_eq!(calls.load(Ordering::SeqCst), 1);
  assert_eq!(gateway.records().connections.len(), 1);

  // At a reconnect, and beside the tunnel, which goes on without the check.
  let gateway = demanding(Setup::tls_only());
  let (identity, calls) = Token::identity(|call| if call == 0 { Ok(()) } else { Err(pin_refused()) });
  let run = Run::start(&gateway, |spec, hooks| {
    spec.hip = Some(idle_wrapper());
    spec.hip_interval = Duration::from_millis(50);
    hooks.client_cert = Some(identity);
    hooks.limits = limits(quick);
  });
  run.up();
  assert_eq!(run.tunnel.refused_pin(), None);
  // The second check, whose handshake the token does not sign.
  wait("two checks", || {
    gateway.wait_for_connections(3, Duration::ZERO).then_some(())
  });
  run.carries(Transport::Tls);
  assert_eq!(run.tunnel.refused_pin(), Some(TokenErrorKind::PinIncorrect));
  run.tunnel.pause();
  assert_eq!(run.ended().end, refused);
  assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// The card gets the PIN for each signature. When its process ends with it, nobody
/// knows whether the PIN was wrong, and the identity signs nothing more. Trying on
/// would only keep the user waiting.
#[test]
fn a_card_whose_process_ends_with_the_pin_ends_the_reconnect_at_once() {
  let gateway = demanding(Setup::tls_only());
  let card = FakeCard::new();
  card.card().cache = Some(PinCache::None);
  let identity = card.identity("the-card-whose-process-ends-at-a-reconnect", FakeCard::PIN);
  let look = identity.clone();
  let run = Run::start(&gateway, |_, hooks| {
    hooks.client_cert = Some(identity.client_cert_resolver().unwrap());
    hooks.token_present = Some(Arc::new(move || look.present()));
    hooks.limits = limits(quick);
  });
  run.up();
  assert_eq!(card.card().pins_given, 1);
  card.card().pin_gives.push_back(Code::PROCESS_ENDED);
  run.tunnel.pause();
  let ended = run.ended();
  assert_eq!(ended.end, CODE_PIN_REFUSED, "{:#?}", ended.lines);
  assert_eq!(ended.tunnel.refused_pin(), Some(TokenErrorKind::TokenError));
  let line = ended.tunnel.last_error_line().unwrap();
  assert!(line.contains("its process ended"), "{line}");
  assert_eq!(card.card().pins_given, 2, "the logout gives it no more either");
}

/// The login that extends a session gives the PIN itself, beside the tunnel.
#[test]
fn a_pin_refused_beside_the_tunnel_ends_its_next_handshake_without_a_signature() {
  let error = |kind| TokenError::new(kind, "C_Login failed");
  for (kind, end, refused, signatures) in [
    (
      TokenErrorKind::PinLocked,
      CODE_PIN_REFUSED,
      Some(TokenErrorKind::PinLocked),
      1,
    ),
    // A token that failed can sign the next time: here for the reconnect and
    // for the logout.
    (TokenErrorKind::TokenError, ConnectEnd::Cancelled, None, 3),
  ] {
    let gateway = demanding(Setup::tls_only());
    let (identity, calls) = Token::identity(|_| Ok(()));
    let run = Run::start(&gateway, |_, hooks| {
      hooks.client_cert = Some(identity);
      hooks.limits = limits(quick);
    });
    run.up();
    run.tunnel.refuse_pin(&error(kind));
    // The first refusal counts.
    run.tunnel.refuse_pin(&error(TokenErrorKind::TokenRemoved));
    assert_eq!(run.tunnel.refused_pin(), refused);
    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("ten answers", || (device.log().answers.len() >= 10).then_some(()));
    run.tunnel.pause();
    if refused.is_none() {
      run.wait_line("Tunnel re-established");
      run.tunnel.disconnect();
    }
    let ended = run.ended();
    assert_eq!(ended.end, end, "{:#?}", ended.lines);
    assert_eq!(calls.load(Ordering::SeqCst), signatures);
  }
}

/// A HIP check whose handshake waits for the signer, beside the tunnel.
#[test]
fn a_handshake_that_blocks_in_the_signer_does_not_stop_the_tunnel() {
  for (setup, transport) in [
    (Setup::esp(Suite::Aes128Gcm16), Transport::Esp),
    (Setup::tls_only(), Transport::Tls),
  ] {
    let gateway = demanding(setup.strict());
    let gate = Arc::new(Gate::default());
    let (identity, _) = Token::identity({
      let gate = Arc::clone(&gate);
      move |_| {
        gate.pass();
        Ok(())
      }
    });
    let run = Run::start(&gateway, |spec, hooks| {
      spec.hip = Some(idle_wrapper());
      spec.hip_interval = Duration::from_millis(200);
      hooks.client_cert = Some(identity);
    });
    run.carries(transport);
    gate.set_closed(true);
    run.wait("the signature begins", || (gate.holds() > 0).then_some(()));
    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("200 answers", || (device.log().answers.len() >= 200).then_some(()));
    assert_eq!(gate.holds(), 1, "the signature is not done");
    assert_eq!(run.tunnel.refused_pin(), None, "told without waiting for the token");
    let connections = gateway.records().connections.len();
    assert_eq!(gateway.records().requests_on(connections - 1), []);

    gate.set_closed(false);
    run.wait_line("GlobalProtect HIP check done");
    let log = device.stop();
    assert_eq!(log.other, 0);
    let carrier = if transport == Transport::Esp {
      Carrier::Esp
    } else {
      Carrier::Tls
    };
    assert!(gateway.records().data().all(|packet| packet.carrier == carrier));
    run.disconnect();
  }
}

#[test]
fn a_cancel_during_a_blocking_signature_ends_within_1_s() {
  let gateway = demanding(Setup::tls_only());
  let gate = Arc::new(Gate::default());
  gate.set_closed(true);
  let (identity, _) = Token::identity({
    let gate = Arc::clone(&gate);
    move |_| {
      gate.pass();
      Ok(())
    }
  });
  let run = Run::start(&gateway, |_, hooks| hooks.client_cert = Some(identity));
  run.wait("the signature begins", || (gate.holds() == 1).then_some(()));
  let start = Instant::now();
  run.disconnect();
  let took = start.elapsed();
  assert!(took < Duration::from_secs(1), "{took:?}");
  gate.set_closed(false);
}

/// A tunnel over TLS that ends with `line`, while the signer waits.
fn a_reconnect_waits_for_the_signer(fault: Fault, line: &str, change: impl FnOnce(&mut Limits)) {
  let gateway = demanding(Setup::tls_only().fault(fault));
  let gate = Arc::new(Gate::default());
  let (identity, _) = Token::identity({
    let gate = Arc::clone(&gate);
    move |call| {
      gate.set_closed(call == 1);
      gate.pass();
      Ok(())
    }
  });
  let run = Run::start(&gateway, |_, hooks| {
    hooks.client_cert = Some(identity);
    hooks.limits = limits(|limits| {
      quick(limits);
      change(limits);
    });
  });
  run.wait_line(line);
  run.wait("the signature begins", || (gate.holds() == 1).then_some(()));
  assert!(run.tunnel.statistics().is_some());
  assert_eq!(run.count(&Seen::Reconnected), 0);
  let signed = Instant::now();
  gate.set_closed(false);
  run.wait_line("Tunnel re-established");
  // The first try did it.
  assert!(!run.logged("sleep "), "{:#?}", run.lines());
  let took = signed.elapsed();
  assert!(took < Duration::from_secs(1), "{took:?}");
  assert_eq!(run.count(&Seen::Reconnected), 1);
  run.disconnect();
}

const SOON: At = At::Config(1, Duration::from_millis(100));

#[test]
fn a_slow_signer_delays_only_the_reconnect() {
  let line = "Read error on SSL session: the gateway closed the connection";
  a_reconnect_waits_for_the_signer(Fault::CloseTunnel { at: SOON }, line, |_| {});
}

#[test]
fn a_slow_signer_during_a_dead_peer_delays_only_the_reconnect() {
  // The peer counts as dead two intervals after its last packet. An outage
  // that ends before that would show a living one, and one that begins after
  // the reconnect would cut that off.
  let until = At::Config(1, Duration::from_millis(2000));
  let line = "GPST Dead Peer Detection detected dead peer!";
  a_reconnect_waits_for_the_signer(Fault::Outage { from: SOON, until }, line, |limits| {
    limits.dpd = Duration::from_millis(500);
  });
}

/// The same as with the gate above, on a clock. Its wrapper writes a report,
/// which Windows does not have yet.
#[cfg(unix)]
#[test]
#[ignore = "real time: a signer and a HIP wrapper of 3 s each"]
fn a_slow_signer_and_a_slow_wrapper_leave_no_gap() {
  const SLOW: Duration = Duration::from_secs(3);
  for (setup, transport) in [
    (Setup::esp(Suite::Aes128CbcSha1), Transport::Esp),
    (Setup::tls_only(), Transport::Tls),
  ] {
    let gateway = demanding(setup.fault(Fault::HipReportNeeded));
    let wrapper = Script::new("[ ! -e \"$DIR/slow\" ] || sleep 3; echo report");
    let (identity, _) = Token::identity(|call| {
      if call > 0 {
        std::thread::sleep(SLOW);
      }
      Ok(())
    });
    let run = Run::start(&gateway, |spec, hooks| {
      spec.hip = Some(wrapper.hip());
      spec.hip_interval = Duration::from_millis(500);
      hooks.client_cert = Some(identity);
    });
    run.carries(transport);
    wrapper.touch("slow");
    let device = run.ping(&gateway, Duration::from_millis(5));
    let start = Instant::now();
    run.wait_line("GlobalProtect HIP check done");
    assert!(start.elapsed() > 2 * SLOW, "{:?}", start.elapsed());
    let log = device.stop();
    let received = log.answers.iter().map(|answer| answer.received).collect::<Vec<_>>();
    let gap = gp_testgw::measures::longest_gap(&received).unwrap();
    println!("{transport:?}: {} answers, the longest gap {gap:?}", received.len());
    assert!(gap < Duration::from_millis(100), "{gap:?}");
    assert!(log.sent.len() - log.answers.len() <= 1, "a ping was lost");
    run.disconnect();
  }
}
