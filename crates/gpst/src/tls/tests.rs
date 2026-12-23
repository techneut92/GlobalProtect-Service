use gpapi::{
  testing::{Issued, issue, issue_for},
  utils::request::openssl_identity,
};
use gpst_core::verify::pin;
use openssl::{
  bn::{BigNum, BigNumContext, BigNumRef},
  ec::{EcGroup, EcKey},
  nid::Nid,
  pkcs12::Pkcs12,
  pkey::{PKey, Private},
  rsa::Rsa,
  ssl::{Ssl, SslAcceptor, SslAcceptorBuilder, SslOptions, SslVerifyMode},
  stack::Stack,
};
use rustls::{
  ServerConfig, ServerConnection,
  client::ResolvesClientCert,
  pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
  sign::{CertifiedKey, SingleCertAndKey},
};

use super::*;
use crate::identity::Refused;

const HOST: &str = "gateway.example.com";
const VERSIONS: [SslVersion; 2] = [SslVersion::TLS1_2, SslVersion::TLS1_3];

/// The gateway's side, in memory.
struct Gateway {
  stream: SslStream<Pipe>,
  /// How its handshake ended.
  done: Option<Result<(), String>>,
  plain: Vec<u8>,
}

impl Gateway {
  fn new(acceptor: &SslAcceptor) -> Gateway {
    let session = Ssl::new(acceptor.context()).unwrap();
    Gateway {
      stream: SslStream::new(session, Pipe::default()).unwrap(),
      done: None,
      plain: Vec::new(),
    }
  }

  /// Takes bytes of the client, and gives what goes back.
  fn step(&mut self, bytes: &[u8]) -> Vec<u8> {
    self.stream.get_mut().feed(bytes);
    if self.done.is_none() {
      self.done = match self.stream.accept() {
        Ok(()) => Some(Ok(())),
        Err(error) if error.code() == ErrorCode::WANT_READ => None,
        Err(error) => Some(Err(openssl_text(&error))),
      };
    }
    if self.done == Some(Ok(())) {
      let mut buffer = [0; 4096];
      while let Ok(read) = self.stream.ssl_read(&mut buffer) {
        self.plain.extend_from_slice(&buffer[..read]);
      }
    }
    std::mem::take(&mut self.stream.get_mut().outgoing)
  }

  fn send(&mut self, plain: &[u8]) -> Vec<u8> {
    let mut sent = 0;
    while sent < plain.len() {
      sent += self.stream.ssl_write(&plain[sent..]).unwrap();
    }
    std::mem::take(&mut self.stream.get_mut().outgoing)
  }
}

fn acceptor(issued: &Issued, version: Option<SslVersion>) -> SslAcceptorBuilder {
  let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
  acceptor.set_private_key(&issued.key).unwrap();
  acceptor.set_certificate(&issued.cert).unwrap();
  acceptor.set_min_proto_version(version).unwrap();
  acceptor.set_max_proto_version(version).unwrap();
  acceptor
}

/// Makes it demand a client certificate below `root`.
fn demand(acceptor: &mut SslAcceptorBuilder, root: &X509) {
  acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
  acceptor.cert_store_mut().add_cert(root.clone()).unwrap();
}

/// Runs a handshake against a gateway that `step` stands for. What the
/// gateway sent behind it is taken in.
fn shake_with(tls: &Tls, policy: VerifyPolicy, mut step: impl FnMut(&[u8]) -> Vec<u8>) -> Result<Done, ConnError> {
  let mut handshake = tls.handshake(HOST, policy)?;
  let (mut received, mut plain) = (Vec::new(), Vec::new());
  loop {
    let mut out = Vec::new();
    let result = handshake.step(&received, &mut out, &mut plain);
    received = step(&out);
    if result? {
      let mut done = handshake.finish();
      done.session.receive(&received, &mut plain).unwrap();
      assert!(plain.is_empty());
      return Ok(done);
    }
    if received.is_empty() {
      return Err(handshake.lost("closed".into()));
    }
  }
}

fn shake(tls: &Tls, policy: VerifyPolicy, gateway: &mut Gateway) -> Result<Done, ConnError> {
  shake_with(tls, policy, |bytes| gateway.step(bytes))
}

fn main_policy() -> VerifyPolicy {
  VerifyPolicy::Main {
    ignore_errors: false,
    pin: None,
  }
}

fn roots(ca: &Issued) -> [CertificateDer<'static>; 1] {
  [ca.cert.to_der().unwrap().into()]
}

fn rustls_key(key: &PKey<Private>) -> Arc<dyn rustls::sign::SigningKey> {
  let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.private_key_to_pkcs8().unwrap()));
  rustls::crypto::ring::sign::any_supported_type(&der).unwrap()
}

/// An identity as one on a token.
fn token(client: &Issued) -> Identity {
  let certified = CertifiedKey::new(vec![client.cert.to_der().unwrap().into()], rustls_key(&client.key));
  let resolver: Arc<dyn ResolvesClientCert> = Arc::new(SingleCertAndKey::from(certified));
  Identity::Token(Token {
    resolver,
    versions: rustls::DEFAULT_VERSIONS,
    present: Arc::new(|| true),
    refused: Refused::default(),
  })
}

/// Both libraries, for a gateway below `ca`.
fn both(ca: &Issued) -> [Tls; 2] {
  let client = issue("client", (-1, 30), Some(ca), false);
  [None, Some(token(&client))].map(|identity| Tls::new(identity, &roots(ca)).unwrap())
}

/// An RSA key of 8676 bits, from two known primes, since finding new ones
/// takes long.
fn large_rsa() -> PKey<Private> {
  let mersenne = |bits: i32| {
    let mut prime = BigNum::new().unwrap();
    prime.set_bit(bits).unwrap();
    prime.sub_word(1).unwrap();
    prime
  };
  let mut context = BigNumContext::new().unwrap();
  let (p, q, e) = (mersenne(4423), mersenne(4253), BigNum::from_u32(65537).unwrap());
  let less_one = |prime: &BigNumRef| {
    let mut less = prime.to_owned().unwrap();
    less.sub_word(1).unwrap();
    less
  };
  let (p1, q1) = (less_one(&p), less_one(&q));
  let number = || BigNum::new().unwrap();
  let (mut n, mut phi, mut d, mut dp, mut dq, mut qi) = (number(), number(), number(), number(), number(), number());
  n.checked_mul(&p, &q, &mut context).unwrap();
  phi.checked_mul(&p1, &q1, &mut context).unwrap();
  d.mod_inverse(&e, &phi, &mut context).unwrap();
  dp.checked_rem(&d, &p1, &mut context).unwrap();
  dq.checked_rem(&d, &q1, &mut context).unwrap();
  qi.mod_inverse(&q, &p, &mut context).unwrap();
  PKey::from_rsa(Rsa::from_private_components(n, e, d, p, q, dp, dq, qi).unwrap()).unwrap()
}

fn ec(curve: Nid) -> PKey<Private> {
  let group = EcGroup::from_curve_name(curve).unwrap();
  PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

#[test]
fn every_file_identity_signs_in_both_versions() {
  let ca = issue("CA", (-1, 30), None, true);
  let gateway = issue(HOST, (-1, 30), Some(&ca), false);
  let issuing = issue("issuing CA", (-1, 30), Some(&ca), true);
  for (name, key) in [
    ("RSA 2048", PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()),
    ("RSA 8676", large_rsa()),
    ("P-256", ec(Nid::X9_62_PRIME256V1)),
    ("P-384", ec(Nid::SECP384R1)),
    ("P-521", ec(Nid::SECP521R1)),
    ("Ed25519", PKey::generate_ed25519().unwrap()),
  ] {
    let client = issue_for(key, "client", (-1, 30), Some(&issuing), false);
    let mut pem = client.cert.to_pem().unwrap();
    pem.extend(issuing.cert.to_pem().unwrap());
    pem.extend(client.key.private_key_to_pem_pkcs8().unwrap());
    let mut chain = Stack::new().unwrap();
    chain.push(issuing.cert.clone()).unwrap();
    let mut pkcs12 = Pkcs12::builder();
    pkcs12.pkey(&client.key).cert(&client.cert).ca(chain);
    let pkcs12 = pkcs12.build2("secret").unwrap().to_der().unwrap();

    for (kind, bytes, password) in [("PEM", &pem, None), ("PKCS#12", &pkcs12, Some("secret"))] {
      let identity = openssl_identity(bytes, None, password).unwrap();
      let tls = Tls::new(Some(Identity::File(identity)), &roots(&ca)).unwrap();
      for version in VERSIONS {
        // The root alone, so the client has to send its issuer.
        let mut acceptor = acceptor(&gateway, Some(version));
        demand(&mut acceptor, &ca.cert);
        let mut gateway = Gateway::new(&acceptor.build());
        if let Err(error) = shake(&tls, main_policy(), &mut gateway) {
          panic!("{name} from {kind} in {version:?}: {error}");
        }
        assert_eq!(gateway.done, Some(Ok(())), "{name} from {kind} in {version:?}");
        let shown = gateway.stream.ssl().peer_certificate().unwrap();
        assert_eq!(shown.to_der().unwrap(), client.cert.to_der().unwrap());
      }
    }
  }
}

#[test]
fn a_gateway_with_cbc_suites_or_rsa_key_exchange_only_works_without_a_token() {
  let ca = issue("CA", (-1, 30), None, true);
  let ecdsa = issue(HOST, (-1, 30), Some(&ca), false);
  let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
  let rsa = issue_for(rsa, HOST, (-1, 30), Some(&ca), false);
  let [openssl, rustls] = both(&ca);
  for (suite, issued) in [
    ("ECDHE-ECDSA-AES256-SHA", &ecdsa),
    ("ECDHE-RSA-AES128-SHA", &rsa),
    ("AES256-GCM-SHA384", &rsa),
  ] {
    let mut acceptor = acceptor(issued, Some(SslVersion::TLS1_2));
    acceptor.set_cipher_list(suite).unwrap();
    let acceptor = acceptor.build();

    let mut gateway = Gateway::new(&acceptor);
    shake(&openssl, main_policy(), &mut gateway).unwrap_or_else(|error| panic!("{suite}: {error}"));
    assert_eq!(gateway.stream.ssl().current_cipher().unwrap().name(), suite);

    let refused = shake(&rustls, main_policy(), &mut Gateway::new(&acceptor));
    assert!(matches!(refused, Err(ConnError::Unsupported(_))), "{suite}");
  }
}

/// A gateway without OpenSSL, since that takes no key of another
/// certificate.
#[test]
fn a_pin_never_overrides_a_bad_handshake_signature() {
  let ca = issue("CA", (-1, 30), None, true);
  let shown = issue(HOST, (-1, 30), None, false);
  let another = issue(HOST, (-1, 30), None, false);
  let hash = spki_sha256(&shown.cert).unwrap();
  let policies = [
    VerifyPolicy::Main {
      ignore_errors: false,
      pin: Some(pin(&hash)),
    },
    VerifyPolicy::Main {
      ignore_errors: true,
      pin: None,
    },
    VerifyPolicy::KnownKey(hash),
  ];
  let gateway = |key: &Issued, version| {
    let certified = CertifiedKey::new(vec![shown.cert.to_der().unwrap().into()], rustls_key(&key.key));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
      .with_protocol_versions(&[version])
      .unwrap()
      .with_no_client_auth()
      .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    ServerConnection::new(Arc::new(config)).unwrap()
  };
  for tls in both(&ca) {
    for version in rustls::ALL_VERSIONS {
      for policy in &policies {
        let connect = |key| {
          let mut gateway = gateway(key, version);
          shake_with(&tls, policy.clone(), |mut bytes| {
            let mut out = Vec::new();
            while !bytes.is_empty() {
              gateway.read_tls(&mut bytes).unwrap();
              let _ = gateway.process_new_packets();
            }
            while gateway.wants_write() {
              gateway.write_tls(&mut out).unwrap();
            }
            out
          })
        };
        assert!(connect(&shown).is_ok());
        // The gateway is where it was, and nothing says to give up on it.
        assert!(matches!(connect(&another), Err(ConnError::Tls(_))));
      }
    }
  }
}

#[test]
fn a_session_is_not_resumed() {
  let ca = issue("CA", (-1, 30), None, true);
  let gateway = issue(HOST, (-1, 30), Some(&ca), false);
  for tls in both(&ca) {
    for version in VERSIONS {
      let mut acceptor = acceptor(&gateway, Some(version));
      acceptor.set_session_id_context(b"test").unwrap();
      let acceptor = acceptor.build();
      for _ in 0..2 {
        let mut gateway = Gateway::new(&acceptor);
        shake(&tls, main_policy(), &mut gateway).unwrap();
        assert!(!gateway.stream.ssl().session_reused());
      }
    }
  }
}

unsafe extern "C" {
  fn SSL_renegotiate(ssl: *mut std::ffi::c_void) -> std::ffi::c_int;
}

/// Has the gateway ask for another handshake, and runs it. `meanwhile` runs
/// after each step of the client.
fn renegotiate(
  session: &mut TlsSession,
  gateway: &mut Gateway,
  mut meanwhile: impl FnMut(&mut TlsSession),
) -> Result<(), Over> {
  // SAFETY: an `SslRef` is the session itself, and nothing else uses it.
  let asked = unsafe { SSL_renegotiate(std::ptr::from_ref(gateway.stream.ssl()).cast_mut().cast()) };
  assert_eq!(asked, 1);
  gateway.done = None;
  let mut to_client = gateway.step(&[]);
  let mut plain = Vec::new();
  let mut end = Ok(());
  while !to_client.is_empty() && end.is_ok() {
    end = session.receive(&to_client, &mut plain);
    meanwhile(session);
    let mut out = Vec::new();
    session.take_output(&mut out);
    to_client = gateway.step(&out);
  }
  assert!(plain.is_empty());
  end
}

/// The gateway's last message of its latest handshake.
fn finished(gateway: &Gateway) -> Vec<u8> {
  let mut message = [0; 64];
  let len = gateway.stream.ssl().finished(&mut message);
  message[..len].to_vec()
}

#[test]
fn a_renegotiation_is_answered_on_openssl_and_refused_on_rustls() {
  let ca = issue("CA", (-1, 30), None, true);
  let gateway = issue(HOST, (-1, 30), Some(&ca), false);
  for (answered, tls) in [true, false].into_iter().zip(both(&ca)) {
    let mut gateway = Gateway::new(&acceptor(&gateway, Some(SslVersion::TLS1_2)).build());
    let mut session = shake(&tls, main_policy(), &mut gateway).unwrap().session;
    let first = finished(&gateway);
    let mut sent = Vec::new();
    let end = renegotiate(&mut session, &mut gateway, |session| {
      // A packet sent meanwhile waits for the end of it, and is not lost.
      if sent.last() != Some(&6) {
        sent.push(session.send(b"packet").unwrap());
      }
    });
    assert_eq!(finished(&gateway) != first, answered);
    if answered {
      assert_eq!(end, Ok(()));
      assert!(sent.starts_with(&[0]) && sent.ends_with(&[6]), "{sent:?}");
      assert_eq!(gateway.plain, b"packet");
      let mut plain = Vec::new();
      session.receive(&gateway.send(b"answer"), &mut plain).unwrap();
      assert_eq!(plain, b"answer");
    } else {
      // What OpenSSL makes of the refusal.
      let refused = "received fatal alert: HandshakeFailure".to_owned();
      assert_eq!((end, &sent[..]), (Err(Over::Failed(refused)), &[6][..]));
    }
  }
}

/// A gateway that shows `first`, and `then` from its second handshake on,
/// each with the issuer that comes with it.
fn switching(first: (&Issued, Option<&Issued>), then: (&Issued, Option<&Issued>)) -> SslAcceptor {
  let of = |(leaf, issuer): (&Issued, Option<&Issued>)| {
    let mut acceptor = acceptor(leaf, Some(SslVersion::TLS1_2));
    if let Some(issuer) = issuer {
      acceptor.add_extra_chain_cert(issuer.cert.clone()).unwrap();
    }
    acceptor
  };
  let then = of(then).build();
  let handshakes = std::sync::atomic::AtomicUsize::new(0);
  let mut first = of(first);
  // A resumed session would show no certificate at all.
  first.set_options(SslOptions::NO_SESSION_RESUMPTION_ON_RENEGOTIATION);
  first.set_servername_callback(move |session, _| {
    if handshakes.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 0 {
      session.set_ssl_context(then.context()).unwrap();
    }
    Ok(())
  });
  first.build()
}

#[test]
fn a_renegotiation_with_another_certificate_ends_the_session_whatever_the_policy() {
  let ca = issue("CA", (-1, 30), None, true);
  let issuing = issue("issuing CA", (-1, 30), Some(&ca), true);
  let valid = issue(HOST, (-1, 30), Some(&issuing), false);
  let renewed = issue_for(valid.key.clone(), HOST, (-1, 60), Some(&ca), false);
  let unknown = issue(HOST, (-1, 30), None, false);
  let another = issue(HOST, (-1, 30), None, false);
  let hash = spki_sha256(&unknown.cert).unwrap();
  let pinned = VerifyPolicy::Main {
    ignore_errors: false,
    pin: Some(pin(&hash)),
  };
  let ignoring = VerifyPolicy::Main {
    ignore_errors: true,
    pin: None,
  };
  let with_issuer = (&valid, Some(&issuing));
  let known = VerifyPolicy::KnownKey(hash);
  let tls = Tls::new(None, &roots(&ca)).unwrap();
  for (case, policy, first, then, goes_on) in [
    ("pinned, the same", &pinned, (&unknown, None), (&unknown, None), true),
    ("pinned, another", &pinned, (&unknown, None), (&another, None), false),
    ("pinned, a valid one", &pinned, (&unknown, None), with_issuer, false),
    ("known, the same", &known, (&unknown, None), (&unknown, None), true),
    ("known, another", &known, (&unknown, None), (&another, None), false),
    (
      "ignoring, the same",
      &ignoring,
      (&unknown, None),
      (&unknown, None),
      true,
    ),
    (
      "ignoring, another",
      &ignoring,
      (&unknown, None),
      (&another, None),
      false,
    ),
    ("valid, the same", &main_policy(), with_issuer, with_issuer, true),
    // The same certificate is not judged again.
    ("valid, no issuer", &main_policy(), with_issuer, (&valid, None), true),
    ("valid, renewed", &main_policy(), with_issuer, (&renewed, None), false),
    ("valid, another", &main_policy(), with_issuer, (&another, None), false),
  ] {
    let mut gateway = Gateway::new(&switching(first, then));
    let done = shake(&tls, policy.clone(), &mut gateway).unwrap_or_else(|error| panic!("{case}: {error}"));
    assert_eq!(done.accepted == Acceptance::WebPki, case.starts_with("valid"), "{case}");
    let mut session = done.session;
    let end = renegotiate(&mut session, &mut gateway, |_| ());
    // The gateway did switch, and showed it.
    assert!(!gateway.stream.ssl().session_reused(), "{case}");
    let now = gateway.stream.ssl().certificate().unwrap().to_der().unwrap();
    assert_eq!(now, then.0.cert.to_der().unwrap(), "{case}");
    if !goes_on {
      let refused = "certificate verify failed".to_owned();
      assert_eq!(end, Err(Over::Failed(refused)), "{case}");
      assert!(session.send(b"packet").is_err(), "{case}");
      continue;
    }
    assert_eq!((end, gateway.done.clone()), (Ok(()), Some(Ok(()))), "{case}");
    assert_eq!(session.send(b"packet"), Ok(6), "{case}");
    let mut out = Vec::new();
    session.take_output(&mut out);
    gateway.step(&out);
    assert_eq!(gateway.plain, b"packet", "{case}");
  }
}

#[test]
fn a_refused_hello_is_told_apart_from_a_refused_certificate() {
  let ca = issue("CA", (-1, 30), None, true);
  let gateway = issue(HOST, (-1, 30), Some(&ca), false);
  let other_ca = issue("another CA", (-1, 30), None, true);
  for tls in both(&ca) {
    // With no suite in common the gateway refuses the hello.
    let mut without = acceptor(&gateway, Some(SslVersion::TLS1_2));
    without.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256").unwrap();
    let refused = shake(&tls, main_policy(), &mut Gateway::new(&without.build()));
    assert!(matches!(refused, Err(ConnError::Unsupported(_))), "{:?}", refused.err());

    let mut demanding = acceptor(&gateway, Some(SslVersion::TLS1_2));
    demand(&mut demanding, &other_ca.cert);
    let refused = shake(&tls, main_policy(), &mut Gateway::new(&demanding.build()));
    assert!(matches!(refused, Err(ConnError::Tls(_))), "{:?}", refused.err());
  }
}

#[test]
fn bytes_come_through_in_any_pieces() {
  let ca = issue("CA", (-1, 30), None, true);
  let gateway = issue(HOST, (-1, 30), Some(&ca), false);
  for tls in both(&ca) {
    for version in VERSIONS {
      let mut gateway = Gateway::new(&acceptor(&gateway, Some(version)).build());
      let mut session = shake(&tls, main_policy(), &mut gateway).unwrap().session;
      let data = (0..20_000_u32).map(|n| n as u8).collect::<Vec<_>>();
      for size in [1, 1000, usize::MAX] {
        let mut plain = b"before".to_vec();
        for piece in gateway.send(&data).chunks(size) {
          session.receive(piece, &mut plain).unwrap();
        }
        assert!(plain.strip_prefix(b"before") == Some(&data));
      }
    }
  }
}
