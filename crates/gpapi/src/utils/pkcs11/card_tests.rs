//! The signer, the search for its key and the login, on a token in memory.

use std::{thread, time::Duration};

use cryptoki::{
  error::{Error as Pkcs11Error, RvError},
  mechanism::{Mechanism, MechanismType},
  object::{Attribute, AttributeType, ObjectClass},
  session::UserType,
  slot::Slot,
};
use openssl::{
  hash::MessageDigest,
  nid::Nid,
  pkey::{Id, PKey, Private},
  sign::Verifier,
  ssl::SslVersion,
};
use rustls::{ClientConfig, sign::SigningKey};

use super::{
  fake::{self, DIGESTS, FakeReader, FakeSession, HASHING, Object, PIN, ec, rsa},
  token::{OpenToken, Reader, SHOWS_WITHIN, TokenSession},
  *,
};
use crate::{
  test_support::{logged, only, sign_in_with, sign_in_without_groups},
  testing::{Issued, issue, issue_for},
};

const URI: &str = "pkcs11:token=PIV;object=client";
const LEAF: &[u8] = &[1];
const DISABLING: &str = "INFO Private key appears not to support RSA-PSS. Disabling TLSv1.3";

/// A client certificate under a CA, on a card with its key.
struct Client {
  ca: Issued,
  leaf: Issued,
  reader: FakeReader,
}

fn client(key: PKey<Private>) -> Client {
  let ca = issue("ca", (-1, 1), None, true);
  let leaf = issue_for(key, "client", (-1, 1), Some(&ca), false);
  let reader = FakeReader::new(vec![
    Object::certificate(&leaf.cert, LEAF, "client"),
    Object::key(&leaf.key, LEAF, "client"),
  ]);
  Client { ca, leaf, reader }
}

fn p256() -> PKey<Private> {
  ec(Nid::X9_62_PRIME256V1)
}

fn every_kind() -> [(&'static str, PKey<Private>); 5] {
  [
    ("RSA", rsa()),
    ("P-256", p256()),
    ("P-384", ec(Nid::SECP384R1)),
    ("P-521", ec(Nid::SECP521R1)),
    ("Ed25519", PKey::generate_ed25519().unwrap()),
  ]
}

impl Client {
  fn open(&self, uri: &str) -> Result<Arc<CertifiedKey>> {
    self.open_with(uri, None, Some(PIN))
  }

  fn open_with(&self, uri: &str, key_uri: Option<&str>, pin: Option<&str>) -> Result<Arc<CertifiedKey>> {
    certified_key(
      self.reader.clone(),
      Vec::new,
      uri,
      key_uri,
      pin,
      1000,
      &GivenUp::default(),
    )
  }

  fn config(&self) -> ClientConfig {
    build_client_config(self.open(URI).unwrap(), true).unwrap()
  }

  /// A session on its card, without a login.
  fn session(&self) -> FakeSession {
    let (slot, _) = self.reader.tokens().unwrap()[0];
    self.reader.open(slot).unwrap().session
  }

  fn der(&self) -> Vec<u8> {
    self.leaf.cert.to_der().unwrap()
  }
}

/// The key signs with SHA-256, and the client's public key verifies it.
fn sign(key: &dyn SigningKey, client: &Client) -> Result<(), TokenError> {
  let offered = [
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP256_SHA256,
  ];
  let signer = key.choose_scheme(&offered).unwrap();
  let signature = signer.sign(b"handshake").map_err(|error| match error {
    rustls::Error::Other(other) => other.0.downcast_ref::<TokenError>().unwrap().clone(),
    other => panic!("{other}"),
  })?;
  let mut verifier = Verifier::new(MessageDigest::sha256(), &client.leaf.key).unwrap();
  assert!(verifier.verify_oneshot(&signature, b"handshake").unwrap());
  Ok(())
}

fn token_error(error: &anyhow::Error) -> &TokenError {
  error
    .downcast_ref()
    .unwrap_or_else(|| panic!("no token error: {error:?}"))
}

#[test]
fn every_kind_of_key_signs_in_with_both_versions_whoever_hashes() {
  for (name, key) in every_kind() {
    let client = client(key);
    for mechanisms in [&HASHING[..], &DIGESTS[..]] {
      client.reader.card().mechanisms = mechanisms.to_vec();
      for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
        if name == "P-521" && version == SslVersion::TLS1_2 {
          continue;
        }
        let seen = sign_in_with(client.config(), &client.ca, only(version))
          .unwrap_or_else(|error| panic!("{name}, {version:?}, {mechanisms:?}: {error}"));
        assert_eq!(seen.version, version, "{name}");
        assert_eq!(seen.certificates, [client.der()], "{name}");
        let signed_with = std::mem::take(&mut client.reader.card().signed_with);
        assert_eq!(signed_with.len(), 1, "{name}");
        assert!(mechanisms.contains(&signed_with[0]), "{name}: {signed_with:?}");
      }
    }
  }
}

#[test]
fn a_p521_key_signs_in_with_tls_1_2_where_the_offered_groups_do_not_count() {
  let client = client(ec(Nid::SECP521R1));
  // rustls offers no P-521 group, for want of a key exchange on it, and
  // OpenSSL holds that against the certificate.
  let refused = sign_in_with(client.config(), &client.ca, only(SslVersion::TLS1_2)).unwrap_err();
  assert!(refused.to_string().contains("wrong curve"), "{refused}");
  sign_in_without_groups(client.config()).unwrap();
}

#[test]
fn an_rsa_key_signs_with_each_hash_the_server_asks_for() {
  use MechanismType as M;
  let client = client(rsa());
  for (version, algorithm, hashing, digest) in [
    (
      SslVersion::TLS1_3,
      "rsa_pss_rsae_sha256",
      M::SHA256_RSA_PKCS_PSS,
      M::RSA_PKCS_PSS,
    ),
    (
      SslVersion::TLS1_3,
      "rsa_pss_rsae_sha384",
      M::SHA384_RSA_PKCS_PSS,
      M::RSA_PKCS_PSS,
    ),
    (
      SslVersion::TLS1_3,
      "rsa_pss_rsae_sha512",
      M::SHA512_RSA_PKCS_PSS,
      M::RSA_PKCS_PSS,
    ),
    (SslVersion::TLS1_2, "rsa_pkcs1_sha256", M::SHA256_RSA_PKCS, M::RSA_PKCS),
    (SslVersion::TLS1_2, "rsa_pkcs1_sha384", M::SHA384_RSA_PKCS, M::RSA_PKCS),
    (SslVersion::TLS1_2, "rsa_pkcs1_sha512", M::SHA512_RSA_PKCS, M::RSA_PKCS),
  ] {
    for (mechanisms, expected) in [(&HASHING[..], hashing), (&DIGESTS[..], digest)] {
      client.reader.card().mechanisms = mechanisms.to_vec();
      sign_in_with(client.config(), &client.ca, |acceptor| {
        only(version)(acceptor);
        // The first one is for the server's own key.
        let algorithms = format!("ecdsa_secp256r1_sha256:{algorithm}");
        acceptor.set_sigalgs_list(&algorithms).unwrap();
      })
      .unwrap_or_else(|error| panic!("{algorithm}, {expected:?}: {error}"));
      let signed_with = std::mem::take(&mut client.reader.card().signed_with);
      assert_eq!(signed_with, [expected], "{algorithm}");
    }
  }
}

#[test]
fn a_server_that_takes_what_was_signed_before_still_gets_it() {
  use SignatureScheme as S;
  let rsa = client(rsa()).open(URI).unwrap();
  let chosen = |offered: &[S]| rsa.key.choose_scheme(offered).map(|signer| signer.scheme());
  let everything = [
    S::ED25519,
    S::RSA_PKCS1_SHA512,
    S::RSA_PSS_SHA512,
    S::RSA_PKCS1_SHA384,
    S::RSA_PSS_SHA384,
    S::RSA_PKCS1_SHA256,
    S::RSA_PSS_SHA256,
    S::ECDSA_NISTP256_SHA256,
  ];
  assert_eq!(chosen(&everything), Some(S::RSA_PSS_SHA256));
  assert_eq!(chosen(&everything[..6]), Some(S::RSA_PKCS1_SHA256));
  assert_eq!(chosen(&everything[..5]), Some(S::RSA_PSS_SHA384));
  assert_eq!(chosen(&[S::ED25519, S::ECDSA_NISTP256_SHA256]), None);

  let ecdsa = client(p256()).open(URI).unwrap();
  let signer = ecdsa.key.choose_scheme(&everything).unwrap();
  assert_eq!(signer.scheme(), S::ECDSA_NISTP256_SHA256);
}

#[test]
fn an_rsa_key_on_a_token_without_pss_signs_in_with_tls_1_2_alone() {
  let client = client(rsa());
  let (_, lines) = logged(|| client.config());
  assert!(!lines.iter().any(|line| line == DISABLING), "{lines:?}");

  client.reader.card().mechanisms = vec![MechanismType::RSA_PKCS, MechanismType::SHA256_RSA_PKCS];
  let (config, lines) = logged(|| client.config());
  assert!(lines.iter().any(|line| line == DISABLING), "{lines:?}");
  let seen = sign_in_with(config, &client.ca, |_| ()).unwrap();
  assert_eq!(seen.version, SslVersion::TLS1_2);

  let resolver = StaticClientCertResolver {
    certified: client.open(URI).unwrap(),
  };
  let versions = protocol_versions(&resolver);
  assert!(matches!(versions, [version] if version.version == rustls::ProtocolVersion::TLSv1_2));
  sign_in_with(client.config(), &client.ca, only(SslVersion::TLS1_3)).unwrap_err();
}

#[test]
fn a_token_that_does_not_say_what_it_signs_with_is_tried_for_pss() {
  use MechanismType as M;
  let (client, ecdsa) = (client(rsa()), client(p256()));
  client.reader.card().says = Some(Vec::new());
  let sign_in = |version| {
    let (config, lines) = logged(|| client.config());
    let tried = std::mem::take(&mut client.reader.card().signed_with);
    let seen = sign_in_with(config, &client.ca, |_| ()).unwrap();
    assert_eq!(seen.version, version);
    let disabled = lines.iter().any(|line| line == DISABLING);
    assert_eq!(disabled, version == SslVersion::TLS1_2, "{lines:?}");
    client.reader.card().signed_with.clear();
    tried
  };
  assert_eq!(sign_in(SslVersion::TLS1_3), [M::SHA256_RSA_PKCS_PSS]);
  client.reader.card().mechanisms = vec![M::RSA_PKCS, M::SHA256_RSA_PKCS];
  assert_eq!(sign_in(SslVersion::TLS1_2), []);

  // A token that says it signs, and a key that needs no PSS, are not tried.
  client.reader.card().says = None;
  client.reader.card().mechanisms = HASHING.to_vec();
  assert_eq!(sign_in(SslVersion::TLS1_3), []);
  ecdsa.reader.card().says = Some(Vec::new());
  ecdsa.config();
  assert_eq!(ecdsa.reader.card().signed_with, []);
}

#[test]
fn a_try_for_pss_that_fails_on_the_card_or_the_pin_ends_the_sign_in() {
  let client = client(rsa());
  client.reader.card().says = Some(Vec::new());
  client.reader.card().sign_gives = Some(RvError::DeviceRemoved);
  let pulled = client.open(URI).unwrap_err();
  assert_eq!(token_error(&pulled).kind, TokenErrorKind::TokenRemoved);
  // Another failure says no more than that PSS does not work.
  client.reader.card().sign_gives = Some(RvError::FunctionFailed);
  let resolver = StaticClientCertResolver {
    certified: client.open(URI).unwrap(),
  };
  assert_eq!(protocol_versions(&resolver).len(), 1);

  client.reader.card().sign_gives = None;
  let key = Object::key(&client.leaf.key, LEAF, "client").with(Attribute::AlwaysAuthenticate(true));
  client.reader.card().objects[1] = key;
  client.reader.card().context_login_gives = Some(RvError::PinIncorrect);
  let refused = client.open(URI).unwrap_err();
  assert_eq!(token_error(&refused).kind, TokenErrorKind::PinIncorrect);
}

#[test]
fn a_token_that_names_pss_and_refuses_it_signs_in_only_where_the_server_asks_for_none() {
  use MechanismType as M;
  let client = client(rsa());
  client.reader.card().says = Some(HASHING.to_vec());
  client.reader.card().mechanisms = vec![M::SHA256_RSA_PKCS];
  let refused = sign_in_with(client.config(), &client.ca, |_| ()).unwrap_err();
  assert!(refused.to_string().contains("MechanismInvalid"), "{refused}");
  sign_in_with(client.config(), &client.ca, |acceptor| {
    only(SslVersion::TLS1_2)(acceptor);
    let algorithms = "ecdsa_secp256r1_sha256:rsa_pkcs1_sha256";
    acceptor.set_sigalgs_list(algorithms).unwrap();
  })
  .unwrap();
}

#[test]
fn an_ecdsa_key_signs_the_hash_a_tls_1_2_server_wants() {
  let client = client(ec(Nid::SECP384R1));
  for mechanisms in [&HASHING[..], &DIGESTS[..]] {
    for algorithm in [
      "ecdsa_secp256r1_sha256",
      "ecdsa_secp256r1_sha256:ecdsa_secp521r1_sha512",
    ] {
      client.reader.card().mechanisms = mechanisms.to_vec();
      let offers = |version| {
        move |acceptor: &mut openssl::ssl::SslAcceptorBuilder| {
          only(version)(acceptor);
          let algorithms = format!("{algorithm}:rsa_pkcs1_sha256");
          acceptor.set_sigalgs_list(&algorithms).unwrap();
        }
      };
      sign_in_with(client.config(), &client.ca, offers(SslVersion::TLS1_2)).unwrap();
      // TLS 1.3 ties the hash to the curve, so there the key has no scheme.
      sign_in_with(client.config(), &client.ca, offers(SslVersion::TLS1_3)).unwrap_err();
    }
  }
  // A digest that is longer than the curve's order is cut to its length.
  client.reader.card().mechanisms = DIGESTS.to_vec();
  let certified = client.open(URI).unwrap();
  let signer = certified
    .key
    .choose_scheme(&[
      SignatureScheme::RSA_PKCS1_SHA256,
      SignatureScheme::ECDSA_NISTP521_SHA512,
    ])
    .unwrap();
  let signature = signer.sign(b"handshake").unwrap();
  let mut verifier = Verifier::new(MessageDigest::sha512(), &client.leaf.key).unwrap();
  assert!(verifier.verify_oneshot(&signature, b"handshake").unwrap());
}

#[test]
fn a_key_with_another_label_is_found_by_the_id_of_the_certificate() {
  let client = client(p256());
  let other = p256();
  let certificate = || Object::certificate(&client.leaf.cert, LEAF, "client");
  client.reader.card().objects = vec![
    certificate(),
    Object::key(&other, &[2], "other"),
    Object::key(&client.leaf.key, LEAF, "PIV AUTH key"),
  ];
  sign(&*client.open(URI).unwrap().key, &client).unwrap();

  // A URI for the key itself is taken at its word.
  let missing = client
    .open_with(URI, Some("pkcs11:token=PIV;object=absent"), Some(PIN))
    .unwrap_err();
  assert!(token_error(&missing).detail.contains("no private key"), "{missing:?}");
  sign(
    &*client
      .open_with(URI, Some("pkcs11:token=PIV;object=PIV%20AUTH%20key"), Some(PIN))
      .unwrap()
      .key,
    &client,
  )
  .unwrap();

  // Without the certificate's ID no other key is taken in its place.
  client.reader.card().objects = vec![
    Object::certificate(&client.leaf.cert, &[], "client"),
    Object::key(&client.leaf.key, &[], "PIV AUTH key"),
  ];
  let missing = client.open(URI).unwrap_err();
  assert!(token_error(&missing).detail.contains("no private key"), "{missing:?}");
}

#[test]
fn of_several_keys_the_one_of_the_certificate_signs() {
  let token = "pkcs11:token=PIV";
  let client_rsa = client(rsa());
  let other = rsa();
  let objects = |cert_id: &[u8], other_id: &[u8], own_id: &[u8]| {
    vec![
      Object::certificate(&client_rsa.leaf.cert, cert_id, "client"),
      Object::key(&other, other_id, "a key"),
      Object::key(&client_rsa.leaf.key, own_id, "a key"),
    ]
  };
  // By its ID, by its modulus without one, and by its modulus against an ID.
  for (cert_id, other_id, own_id) in [(LEAF, &[2][..], LEAF), (&[], &[], &[]), (LEAF, LEAF, &[2])] {
    client_rsa.reader.card().objects = objects(cert_id, other_id, own_id);
    sign(&*client_rsa.open(token).unwrap().key, &client_rsa).unwrap();
  }

  let client_ec = client(p256());
  let other = p256();
  for (own_id, found) in [(LEAF, true), (&[3][..], false)] {
    client_ec.reader.card().objects = vec![
      Object::certificate(&client_ec.leaf.cert, LEAF, "client"),
      Object::key(&other, &[2], "a key"),
      Object::key(&client_ec.leaf.key, own_id, "a key"),
    ];
    match client_ec.open(token) {
      Ok(certified) if found => sign(&*certified.key, &client_ec).unwrap(),
      Err(error) if !found => assert!(token_error(&error).detail.contains("id="), "{error:?}"),
      other => panic!("{own_id:?}: {other:?}"),
    }
  }

  // The only key there is needs neither, as before.
  client_ec.reader.card().objects.remove(1);
  sign(&*client_ec.open(token).unwrap().key, &client_ec).unwrap();
}

#[test]
fn the_issuing_cas_are_sent_without_the_root() {
  let root = issue("root", (-1, 1), None, true);
  let upper = issue("upper", (-1, 1), Some(&root), true);
  let lower = issue("lower", (-1, 1), Some(&upper), true);
  let leaf = issue("client", (-1, 1), Some(&lower), false);
  let own = || {
    vec![
      Object::certificate(&leaf.cert, LEAF, "client"),
      Object::key(&leaf.key, LEAF, "client"),
    ]
  };
  let reader = FakeReader::new(own());
  let sign_in = |system: Vec<X509>| {
    let certified = certified_key(
      reader.clone(),
      || system,
      URI,
      None,
      Some(PIN),
      1000,
      &GivenUp::default(),
    )
    .unwrap();
    sign_in_with(build_client_config(certified, true).unwrap(), &root, |_| ()).map(|seen| seen.certificates)
  };
  let whole = [&leaf, &lower, &upper].map(|issued| issued.cert.to_der().unwrap());

  sign_in(Vec::new()).expect_err("the server does not know the CAs between");
  // One from the token, one from the system, and the root in both.
  reader.card().objects.extend([
    Object::certificate(&lower.cert, &[7], "lower"),
    Object::certificate(&root.cert, &[8], "root"),
  ]);
  assert_eq!(sign_in(vec![root.cert.clone(), upper.cert.clone()]).unwrap(), whole);
  // All from the system, and all from the token.
  reader.card().objects = own();
  let system = vec![lower.cert.clone(), upper.cert.clone(), root.cert.clone()];
  assert_eq!(sign_in(system).unwrap(), whole);
  reader.card().objects.extend([
    Object::certificate(&upper.cert, &[9], "upper"),
    Object::certificate(&lower.cert, &[7], "lower"),
  ]);
  assert_eq!(sign_in(Vec::new()).unwrap(), whole);
}

#[test]
fn cas_that_issued_each_other_are_sent_once() {
  let (key_a, key_b) = (p256(), p256());
  let first_b = issue_for(key_b.clone(), "b", (-1, 1), None, true);
  let a = issue_for(key_a, "a", (-1, 1), Some(&first_b), true);
  let b = issue_for(key_b, "b", (-1, 1), Some(&a), true);
  let leaf = issue("client", (-1, 1), Some(&a), false);
  let reader = FakeReader::new(vec![
    Object::certificate(&leaf.cert, LEAF, "client"),
    Object::key(&leaf.key, LEAF, "client"),
    Object::certificate(&a.cert, &[7], "a"),
    Object::certificate(&b.cert, &[8], "b"),
  ]);
  let certified = certified_key(reader, Vec::new, URI, None, Some(PIN), 1000, &GivenUp::default()).unwrap();
  let expected = [&leaf, &a, &b].map(|issued| CertificateDer::from(issued.cert.to_der().unwrap()));
  assert_eq!(certified.cert, expected);

  let alone = issue("client", (-1, 1), None, false);
  let reader = FakeReader::new(vec![
    Object::certificate(&alone.cert, LEAF, "client"),
    Object::key(&alone.key, LEAF, "client"),
  ]);
  let certified = certified_key(reader, Vec::new, URI, None, Some(PIN), 1000, &GivenUp::default()).unwrap();
  assert_eq!(certified.cert.len(), 1, "a self-signed certificate is not sent twice");
}

/// `client` with a key that wants the PIN for each signature.
fn always_authenticating() -> Client {
  let client = client(p256());
  let key = Object::key(&client.leaf.key, LEAF, "client").with(Attribute::AlwaysAuthenticate(true));
  client.reader.card().objects[1] = key;
  client
}

fn pins(tried: &[bool]) -> Vec<(String, bool)> {
  tried.iter().map(|for_one| (PIN.to_string(), *for_one)).collect()
}

#[test]
fn a_key_that_always_authenticates_gets_the_pin_for_each_signature() {
  let client = always_authenticating();
  let certified = client.open(URI).unwrap();
  // The card does insist: a plain signature is refused.
  let plain = client.session();
  let key = plain
    .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
    .unwrap()[0];
  let refused = plain.sign(&Mechanism::EcdsaSha256, key, b"handshake");
  assert!(matches!(refused, Err(Pkcs11Error::Pkcs11(RvError::UserNotLoggedIn, _))));

  sign(&*certified.key, &client).unwrap();
  sign(&*certified.key, &client).unwrap();
  assert_eq!(client.reader.card().pins_tried, pins(&[false, true, true]));
  for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
    sign_in_with(client.config(), &client.ca, only(version)).unwrap();
  }
}

/// Another program that resets a card ends its login, and the card stays where it is.
#[test]
fn a_card_that_lost_its_login_gets_the_pin_once_more() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  sign(&*certified.key, &client).unwrap();
  client.reader.card().logged_in = false;
  sign(&*certified.key, &client).unwrap();
  assert_eq!(client.reader.card().pins_tried, pins(&[false, false]));
}

#[test]
fn a_pin_refused_for_a_signature_is_not_tried_again() {
  let client = always_authenticating();
  let certified = client.open(URI).unwrap();
  client.reader.card().pin = Some("changed".to_string());
  for _ in 0..3 {
    let refused = sign(&*certified.key, &client).unwrap_err();
    assert_eq!(refused.kind, TokenErrorKind::PinIncorrect);
  }
  assert_eq!(client.reader.card().pins_tried, pins(&[false, true]));
}

#[test]
fn a_token_that_does_not_know_the_login_for_one_signature_signs() {
  let client = always_authenticating();
  client.reader.card().context_login_gives = Some(RvError::UserTypeInvalid);
  let certified = client.open(URI).unwrap();
  sign(&*certified.key, &client).unwrap();
  sign(&*certified.key, &client).unwrap();
}

#[test]
fn a_token_that_signs_in_one_part_alone_refuses_a_key_that_always_authenticates() {
  let client = always_authenticating();
  client.reader.card().multi_part = false;
  let certified = client.open(URI).unwrap();
  let refused = sign(&*certified.key, &client).unwrap_err();
  assert!(refused.detail.contains("C_SignUpdate"), "{refused}");
  // What the token left unfinished does not stand in the way of the next one.
  client.reader.card().multi_part = true;
  sign(&*certified.key, &client).unwrap();

  client.reader.card().multi_part = false;
  client.reader.card().objects[1].without(AttributeType::AlwaysAuthenticate);
  sign(&*client.open(URI).unwrap().key, &client).unwrap();
}

/// Two cards with a certificate and a key each, both labelled "PIV", and the
/// readers with the first one in front.
fn two_cards() -> (Client, Client, FakeReader) {
  let (first, second) = (client(p256()), client(p256()));
  let ids = [
    (&first, ["Maker A", "Model A", "0A"]),
    (&second, ["Maker B", "Model B", "0B"]),
  ];
  for (client, names) in ids {
    let mut card = client.reader.card();
    for (field, name) in card.id.0.iter_mut().zip(names) {
      *field = name.to_string();
    }
  }
  let readers = first.reader.beside(&second.reader);
  (first, second, readers)
}

fn open_in(readers: &FakeReader, uri: &str, key_uri: Option<&str>) -> Result<Arc<CertifiedKey>> {
  certified_key(
    readers.clone(),
    Vec::new,
    uri,
    key_uri,
    Some(PIN),
    1000,
    &GivenUp::default(),
  )
}

/// The PINs that the cards got since the last look.
fn pins_tried(cards: [&Client; 2]) -> [usize; 2] {
  cards.map(|client| {
    let mut card = client.reader.card();
    std::mem::take(&mut card.pins_tried).len()
  })
}

#[test]
fn the_pin_goes_only_to_the_card_that_the_uri_names() {
  let (first, second, readers) = two_cards();
  for names in [
    "manufacturer=Maker%20B",
    "model=Model%20B",
    "serial=0B",
    "manufacturer=Maker%20B;model=Model%20B;serial=0B;token=PIV",
    " serial = 0B ",
    "serial=0A;serial=0B",
  ] {
    // The login of the round before is gone with the card.
    second.reader.pull();
    second.reader.put_back();
    let certified = open_in(&readers, &format!("pkcs11:{names};object=client"), None).unwrap();
    sign(&*certified.key, &second).unwrap();
    assert_eq!(pins_tried([&first, &second]), [0, 1], "{names}");
  }

  for names in [
    "serial=0C",
    "serial=",
    "manufacturer=Maker%20A;serial=0B",
    "model=Model%20C;token=PIV",
    "token=PIV%202",
  ] {
    let absent = open_in(&readers, &format!("pkcs11:{names};object=client"), None).unwrap_err();
    assert_eq!(token_error(&absent).kind, TokenErrorKind::TokenNotFound, "{names}");
    assert_eq!(pins_tried([&first, &second]), [0, 0], "{names}");
  }
  let absent = open_in(&readers, "pkcs11:serial=0C;token=PIV", Some("pkcs11:token=PIV;id=%01")).unwrap_err();
  assert!(
    absent.to_string().ends_with(r#"matching serial="0C", token="PIV""#),
    "{absent}"
  );
  // Never the card service: that would end what the others do with these two.
  assert_eq!(readers.view().renewals, 0);
}

/// A module sees nothing of a card service that started again, not even when the card goes out and in.
#[test]
fn a_card_is_found_again_after_its_service_went_away() {
  let client = client(p256());
  sign(&*client.open(URI).unwrap().key, &client).unwrap();
  for (renewals, touched) in [(1, false), (2, false), (3, true)] {
    client
      .reader
      .service_ends(Duration::from_millis(500), RvError::GeneralError);
    if touched {
      client.reader.pull();
      client.reader.put_back();
    }
    client.reader.view().waited = Duration::ZERO;
    sign(&*client.open(URI).unwrap().key, &client).unwrap();
    assert_eq!(client.reader.view().waited, Duration::from_millis(600));
    assert_eq!(client.reader.view().renewals, renewals);
  }
  assert_eq!(client.reader.card().pins_tried, pins(&[false; 4]));
}

#[test]
fn a_card_whose_reader_settles_is_waited_for_and_no_longer_than_that() {
  let client = client(p256());
  for (settles, found, waited) in [
    (Duration::ZERO, true, Duration::ZERO),
    (Duration::from_millis(100), true, Duration::from_millis(200)),
    (SHOWS_WITHIN, true, SHOWS_WITHIN),
    (SHOWS_WITHIN + Duration::from_millis(1), false, SHOWS_WITHIN),
    (Duration::MAX / 2, false, SHOWS_WITHIN),
  ] {
    client.reader.view().waited = Duration::ZERO;
    client.reader.shows_after(settles);
    let opened = client.open(URI);
    assert_eq!(opened.is_ok(), found, "{settles:?}");
    if let Err(error) = opened {
      assert_eq!(token_error(&error).kind, TokenErrorKind::TokenNotFound);
    }
    assert_eq!(client.reader.view().waited, waited, "{settles:?}");
    assert!(client.reader.view().renewals <= 4, "one in a look at most");
  }
}

/// As with a card service that hangs until it is ended, or that is slow to start.
#[test]
fn a_call_that_takes_long_does_not_cost_the_card_its_time_to_show_itself() {
  let long = SHOWS_WITHIN * 3;
  for (lists_take, starts_in) in [
    (vec![SHOWS_WITHIN], Duration::from_millis(500)),
    (vec![long], Duration::from_millis(500)),
    (vec![Duration::ZERO, long], long + Duration::from_millis(500)),
    (vec![long, long], long + SHOWS_WITHIN),
  ] {
    let what = format!("{lists_take:?}, {starts_in:?}");
    let client = client(p256());
    let certified = client.open(URI).unwrap();
    for open_anew in [true, false] {
      client.reader.service_ends(starts_in, RvError::GeneralError);
      client.reader.view().lists_take = lists_take.clone().into();
      let key = if open_anew {
        client.open(URI).unwrap()
      } else {
        // The look at whether the card is in sight comes before the one that waits for it.
        client.reader.view().lists_take.push_front(Duration::ZERO);
        Arc::clone(&certified)
      };
      sign(&*key.key, &client).unwrap_or_else(|error| panic!("{what}: {error}"));
    }
    assert_eq!(client.reader.view().renewals, 2, "{what}");
  }

  // Without a card it ends all the same.
  let client = client(p256());
  client.reader.pull();
  client.reader.view().lists_take = [long, long].into();
  client.open(URI).unwrap_err();
  let view = client.reader.view();
  assert_eq!((view.waited, view.renewals), (2 * long + SHOWS_WITHIN, 1));
}

#[test]
fn an_open_key_signs_again_after_its_card_service_went_away() {
  for gives in [
    RvError::GeneralError,
    RvError::DeviceError,
    RvError::DeviceRemoved,
    RvError::TokenNotPresent,
    RvError::SessionHandleInvalid,
    RvError::KeyHandleInvalid,
    RvError::UserNotLoggedIn,
  ] {
    let client = client(p256());
    // Two users of the service, or a sign-in and its tunnel.
    let keys = [client.open(URI).unwrap(), client.open(URI).unwrap()];
    client.reader.service_ends(Duration::from_millis(500), gives);
    for key in &keys {
      sign(&*key.key, &client).unwrap();
    }
    assert_eq!(client.reader.view().renewals, 1, "{gives:?}");
    assert_eq!(client.reader.card().pins_tried, pins(&[false; 2]), "{gives:?}");
  }
}

#[test]
fn a_failure_of_a_card_in_sight_opens_nothing_anew() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  client.reader.card().sign_gives = Some(RvError::GeneralError);
  let failed = sign(&*certified.key, &client).unwrap_err();
  assert_eq!(failed.kind, TokenErrorKind::TokenError);
  client.reader.card().sign_gives = None;
  sign(&*certified.key, &client).unwrap();
  assert_eq!(client.reader.card().pins_tried, pins(&[false]));
  assert_eq!(client.reader.view().waited, Duration::ZERO);
}

/// As the logout does behind a reconnect that missed the card.
#[test]
fn a_signature_right_after_one_that_missed_the_card_does_not_wait_for_it_again() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  let signs = || {
    let before = client.reader.view().waited;
    let signed = sign(&*certified.key, &client).is_ok();
    (signed, client.reader.view().waited - before)
  };
  client.reader.pull();
  assert_eq!(signs(), (false, SHOWS_WITHIN));
  assert_eq!(signs(), (false, Duration::ZERO));
  client.reader.put_back();
  assert_eq!(signs(), (true, Duration::ZERO));

  // Hours later the card service can have gone away again.
  client.reader.pull();
  client.reader.view().waited += SHOWS_WITHIN;
  assert_eq!(signs(), (false, SHOWS_WITHIN));
  client.reader.view().waited += SHOWS_WITHIN;
  client.reader.put_back();
  client
    .reader
    .service_ends(Duration::from_millis(500), RvError::GeneralError);
  assert_eq!(signs(), (true, Duration::from_millis(600)));
}

#[test]
fn a_look_that_nobody_waits_for_ends() {
  let client = client(p256());
  let view = Arc::clone(&client.reader.view);
  let until = |time| {
    let view = Arc::clone(&view);
    GivenUp::when(move || view.lock().unwrap().waited >= time)
  };
  let open = |given_up: GivenUp| certified_key(client.reader.clone(), Vec::new, URI, None, Some(PIN), 1000, &given_up);
  let cancelled_at = Duration::from_millis(600);
  // A card that is there is found all the same.
  open(until(Duration::ZERO)).unwrap();
  let certified = open(until(cancelled_at)).unwrap();
  client.reader.pull();
  let missed = sign(&*certified.key, &client).unwrap_err();
  assert_eq!(missed.kind, TokenErrorKind::TokenNotFound);
  assert_eq!(client.reader.view().waited, cancelled_at);
  let missed = open(until(cancelled_at)).unwrap_err();
  assert_eq!(token_error(&missed).kind, TokenErrorKind::TokenNotFound);
  assert_eq!(client.reader.view().waited, cancelled_at);
}

#[test]
fn a_module_that_cannot_be_read_does_not_say_that_the_card_is_gone() {
  let card = TestCard::insert();
  let uri = card.uri();
  let reader = fake::reader_of(&uri).unwrap();
  let present = || token_present(&uri, &GivenUp::default());
  for is_in in [true, false] {
    if !is_in {
      card.pull();
    }
    for gives in [RvError::GeneralError, RvError::DeviceError] {
      reader.view().lists_give = Some(gives);
      assert!(present(), "{gives:?}");
      let failed = client_cert_resolver(&uri, None, Some(PIN), 1000, &GivenUp::default()).unwrap_err();
      assert_eq!(token_error(&failed).kind, TokenErrorKind::TokenError);
    }
    reader.view().lists_give = None;
    assert_eq!(present(), is_in);
  }
  assert_eq!(card.pins_given(), 0);
}

#[test]
fn a_pin_that_is_refused_after_the_card_service_went_away_is_not_given_again() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  client.reader.card().pin = Some("changed".to_string());
  for _ in 0..3 {
    client.reader.service_ends(Duration::ZERO, RvError::GeneralError);
    let refused = sign(&*certified.key, &client).unwrap_err();
    assert_eq!(refused.kind, TokenErrorKind::PinIncorrect);
  }
  assert_eq!(client.reader.card().pins_tried, pins(&[false; 2]));
}

#[test]
fn of_several_cards_the_one_that_shows_the_certificate_gets_the_pin() {
  let (first, second, readers) = two_cards();
  second.reader.card().objects = vec![
    Object::certificate(&second.leaf.cert, &[3], "mine"),
    Object::key(&second.leaf.key, &[3], "mine"),
  ];
  for uri in ["pkcs11:id=%03;type=cert", "pkcs11:token=PIV;object=mine"] {
    second.reader.pull();
    second.reader.put_back();
    let certified = open_in(&readers, uri, None).unwrap();
    sign(&*certified.key, &second).unwrap();
    assert_eq!(pins_tried([&first, &second]), [0, 1], "{uri}");
  }
  // One that no card has, and one that both have.
  let absent = open_in(&readers, "pkcs11:object=absent", None).unwrap_err();
  assert!(token_error(&absent).detail.contains("no certificate"), "{absent:?}");
  assert_eq!(pins_tried([&first, &second]), [1, 0]);
  sign(&*open_in(&readers, "pkcs11:type=cert", None).unwrap().key, &first).unwrap();
}

#[test]
fn a_certificate_that_no_card_shows_without_a_login_is_looked_for_on_the_first() {
  let (first, second, readers) = two_cards();
  for (client, id) in [(&first, LEAF), (&second, &[3])] {
    let certificate = Object::certificate(&client.leaf.cert, id, "client");
    client.reader.card().objects = vec![
      certificate.with(Attribute::Private(true)),
      Object::key(&client.leaf.key, id, "client"),
    ];
  }
  let missed = open_in(&readers, "pkcs11:id=%03", None).unwrap_err();
  assert!(token_error(&missed).detail.contains("no certificate"), "{missed:?}");
  assert_eq!(pins_tried([&first, &second]), [1, 0]);

  let certified = open_in(&readers, "pkcs11:serial=0B;id=%03", None).unwrap();
  sign(&*certified.key, &second).unwrap();
  assert_eq!(pins_tried([&first, &second]), [0, 1]);

  // One that does not open, as a token that was never initialized, is not it.
  first.reader.card().open_gives = Some(RvError::TokenNotRecognized);
  let certified = open_in(&readers, "pkcs11:id=%03", None).unwrap();
  sign(&*certified.key, &second).unwrap();
  let refused = open_in(&readers, "pkcs11:serial=0A;id=%03", None).unwrap_err();
  assert!(token_error(&refused).detail.contains("C_OpenSession"), "{refused:?}");
}

#[test]
fn a_key_on_another_card_than_its_certificate_is_refused_before_any_login() {
  let (first, second, readers) = two_cards();
  let (on_first, on_second) = ("pkcs11:serial=0A;object=client", "pkcs11:serial=0B;object=client");
  let refused = open_in(&readers, on_first, Some(on_second)).unwrap_err();
  assert_eq!(token_error(&refused).kind, TokenErrorKind::TokenNotFound);
  assert_eq!(pins_tried([&first, &second]), [0, 0]);
  open_in(&readers, on_second, Some(on_second)).unwrap();
  assert_eq!(pins_tried([&first, &second]), [0, 1]);
}

#[test]
fn a_card_that_is_pulled_is_not_missed_by_another_with_its_label() {
  let (first, second, readers) = two_cards();
  let certified = open_in(&readers, "pkcs11:serial=0A;object=client", None).unwrap();
  first.reader.pull();
  let pulled = sign(&*certified.key, &first).unwrap_err();
  assert_eq!(pulled.kind, TokenErrorKind::TokenNotFound);
  first.reader.put_back();
  sign(&*certified.key, &first).unwrap();
  assert_eq!(pins_tried([&first, &second]), [2, 0]);
}

/// A reader whose card is changed for another after a look at it.
struct Swapped(FakeReader);

impl Reader for Swapped {
  type Session = FakeSession;

  fn tokens(&self) -> Result<Vec<(Slot, TokenId)>, TokenError> {
    let tokens = self.0.tokens();
    self.0.card().id.0[2] = "swapped".to_string();
    tokens
  }

  fn renew(&self) -> Result<bool, TokenError> {
    self.0.renew()
  }

  fn open(&self, slot: Slot) -> Result<OpenToken<FakeSession>, TokenError> {
    self.0.open(slot)
  }
}

#[test]
fn a_card_that_is_swapped_after_it_was_chosen_does_not_get_the_pin() {
  let client = client(p256());
  let swapped = Swapped(client.reader.clone());
  let refused = certified_key(swapped, Vec::new, URI, None, Some(PIN), 1000, &GivenUp::default()).unwrap_err();
  assert_eq!(token_error(&refused).kind, TokenErrorKind::TokenRemoved);
  assert!(client.reader.card().pins_tried.is_empty());
}

#[test]
fn a_pin_is_needed_only_by_a_token_that_requires_a_login() {
  let client = client(p256());
  let refused = client.open_with(URI, None, None).unwrap_err();
  assert!(
    refused
      .to_string()
      .starts_with("a PIN is required for the PKCS#11 token: "),
    "{refused:?}"
  );
  assert!(refused.downcast_ref::<TokenError>().is_none());
  assert!(client.reader.card().pins_tried.is_empty());

  // The PIN in the certificate's URI, and in the key's.
  let with_pin = format!("{URI}?pin-value={PIN}");
  client.open_with(&with_pin, None, None).unwrap();
  client.open_with(URI, Some(&with_pin), None).unwrap();

  // Its login ends with it, and the token after it needs none.
  client.reader.pull();
  client.reader.put_back();
  client.reader.card().pin = None;
  client.reader.card().pins_tried.clear();
  let certified = client.open_with(URI, None, None).unwrap();
  sign(&*certified.key, &client).unwrap();
  assert!(client.reader.card().pins_tried.is_empty());

  // It would refuse any PIN, so it gets none.
  let refused = client.session().login(UserType::User, &PIN.into());
  assert!(matches!(refused, Err(Pkcs11Error::Pkcs11(RvError::PinIncorrect, _))));
  client.reader.card().pins_tried.clear();
  for (uri, pin) in [
    (URI, Some(PIN)),
    (URI, Some("")),
    (&with_pin, None),
    (&format!("{URI}?pin-value="), None),
  ] {
    let certified = client.open_with(uri, None, pin).unwrap();
    sign(&*certified.key, &client).unwrap();
    // A new session has no use for it either.
    client.reader.pull();
    client.reader.put_back();
    sign(&*certified.key, &client).unwrap();
    assert!(client.reader.card().pins_tried.is_empty(), "{uri}, {pin:?}");
  }
}

#[test]
fn a_key_that_cannot_sign_is_named_before_any_connection() {
  let curve = |nid| (ec(nid), HASHING.to_vec());
  for ((key, mechanisms), algorithm) in [
    (curve(Nid::SECP256K1), "ECDSA secp256k1"),
    ((PKey::generate_ed448().unwrap(), HASHING.to_vec()), "Ed448"),
    ((rsa(), vec![MechanismType::ECDSA]), "RSA"),
    ((p256(), vec![MechanismType::RSA_PKCS]), "ECDSA P-256"),
    (
      (PKey::generate_ed25519().unwrap(), vec![MechanismType::ECDSA]),
      "Ed25519",
    ),
  ] {
    let client = client(key);
    client.reader.card().mechanisms = mechanisms;
    let error = client.open(URI).unwrap_err();
    let error = token_error(&error);
    assert_eq!(error.unsupported_algorithm(), Some(algorithm));
    assert!(
      error
        .to_string()
        .ends_with(&format!("client key: {algorithm} is not supported")),
      "{error}"
    );
  }

  let client = client(p256());
  let refused = client.open_with(URI, None, Some("0000")).unwrap_err();
  assert_eq!(token_error(&refused).unsupported_algorithm(), None);
}

#[test]
fn a_card_that_is_put_back_signs_again_and_a_pulled_one_is_missed() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  sign(&*certified.key, &client).unwrap();

  client.reader.pull();
  for _ in 0..2 {
    let pulled = sign(&*certified.key, &client).unwrap_err();
    assert_eq!(pulled.kind, TokenErrorKind::TokenNotFound);
  }
  client.reader.put_back();
  sign(&*certified.key, &client).unwrap();
  // Pulled and put back between two signatures.
  client.reader.pull();
  client.reader.put_back();
  sign(&*certified.key, &client).unwrap();
  assert_eq!(client.reader.card().pins_tried, pins(&[false; 3]));
}

#[test]
fn a_key_that_always_authenticates_signs_after_its_card_is_put_back() {
  let client = always_authenticating();
  let certified = client.open(URI).unwrap();
  sign(&*certified.key, &client).unwrap();
  client.reader.pull();
  sign(&*certified.key, &client).unwrap_err();
  client.reader.put_back();
  sign(&*certified.key, &client).unwrap();
  assert_eq!(client.reader.card().pins_tried, pins(&[false, true, false, true]));
}

#[test]
fn another_card_in_the_reader_never_gets_the_pin() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  client.reader.pull();
  let own = {
    let mut card = client.reader.card();
    let own = card.id.clone();
    card.id.0[2] = "another serial".to_string();
    own
  };
  client.reader.put_back();
  let missed = sign(&*certified.key, &client).unwrap_err();
  assert_eq!(missed.kind, TokenErrorKind::TokenNotFound);
  assert_eq!(client.reader.card().pins_tried, pins(&[false]));

  client.reader.card().id = own;
  sign(&*certified.key, &client).unwrap();
}

#[test]
fn a_pin_that_was_changed_meanwhile_is_tried_once() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  client.reader.pull();
  client.reader.card().pin = Some("changed".to_string());
  client.reader.put_back();
  for _ in 0..3 {
    let refused = sign(&*certified.key, &client).unwrap_err();
    assert_eq!(refused.kind, TokenErrorKind::PinIncorrect);
  }
  assert_eq!(client.reader.card().pins_tried, pins(&[false, false]));
}

/// The card counts no guess while it is unlocked, so the login does.
#[test]
fn a_card_that_is_unlocked_does_not_help_to_guess_its_pin() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  let refused = |pin| token_error(&client.open_with(URI, None, Some(pin)).unwrap_err()).clone();
  let answers = ["1", "2", "3", "4", PIN, "5"].map(refused);
  assert!(answers.iter().all(|answer| *answer == answers[0]), "{answers:?}");
  assert!(!answers[0].kind.is_pin());
  sign(&*certified.key, &client).unwrap();
  assert_eq!(client.reader.card().pins_tried, pins(&[false]));

  // The next login goes to the card, which counts by itself.
  client.reader.pull();
  client.reader.put_back();
  assert_eq!(refused("6").kind, TokenErrorKind::PinIncorrect);
  sign(&*client.open(URI).unwrap().key, &client).unwrap();
}

#[test]
fn signatures_are_made_one_at_a_time() {
  let client = client(p256());
  let certified = client.open(URI).unwrap();
  thread::scope(|scope| {
    for _ in 0..4 {
      scope.spawn(|| {
        for _ in 0..25 {
          sign(&*certified.key, &client).unwrap();
        }
      });
    }
  });
  let card = client.reader.card();
  assert_eq!((card.signed_with.len(), card.most_at_once), (100, 1));
}

#[test]
fn the_certificate_does_not_wait_for_a_ca_the_server_names() {
  let client = client(p256());
  let resolver = StaticClientCertResolver {
    certified: client.open(URI).unwrap(),
  };
  let unknown = issue("unknown", (-1, 1), None, true);
  let hint = unknown.cert.subject_name().to_der().unwrap();
  assert!(resolver.resolve(&[&hint], &[SignatureScheme::ED25519]).is_some());
  sign_in_with(client.config(), &client.ca, |acceptor| {
    acceptor.add_client_ca(&unknown.cert).unwrap();
  })
  .unwrap();
}

#[test]
fn no_pin_is_shown_by_an_error_a_log_line_or_debug() {
  let client = always_authenticating();
  let uri = format!("{URI}?pin-value={PIN}");
  let shown = |error: &dyn std::fmt::Debug| format!("{error:?} {error:#?}");
  let (mut texts, lines) = logged(|| {
    let certified = client.open_with(&uri, Some(&uri), None).unwrap();
    let signer = certified
      .key
      .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
      .unwrap();
    let config = client.config();
    let mut texts = vec![
      shown(&certified.key),
      shown(&signer),
      shown(&config),
      shown(&parse_pkcs11_uri(&uri).unwrap()),
    ];
    let mut failed = |error: anyhow::Error| texts.push(format!("{error} {error:#} {error:?}"));
    sign(&*certified.key, &client).unwrap();
    for absent in ["pkcs11:token=absent", "pkcs11:token=PIV;object=absent"] {
      let uri = format!("{absent}?pin-value={PIN}");
      failed(client.open_with(&uri, None, None).unwrap_err());
    }
    client.reader.pull();
    failed(sign(&*certified.key, &client).unwrap_err().into());
    client.reader.card().pin = Some("changed".to_string());
    client.reader.put_back();
    failed(sign(&*certified.key, &client).unwrap_err().into());
    failed(client.open_with(&uri, None, None).unwrap_err());
    texts
  });
  assert!(lines.iter().any(|line| line.contains("C_Login failed")), "{lines:?}");
  texts.extend(lines);
  for text in texts {
    assert!(!text.contains(PIN), "{text}");
  }
}

#[test]
fn the_card_of_these_tests_is_not_more_lenient_than_a_module() {
  let client = client(rsa());
  let session = client.session();
  let find = |class| session.find_objects(&[Attribute::Class(class)]).unwrap();
  assert!(
    find(ObjectClass::PRIVATE_KEY).is_empty(),
    "a key is seen without a login"
  );
  session.login(UserType::User, &PIN.into()).unwrap();
  let key = find(ObjectClass::PRIVATE_KEY)[0];
  assert_eq!(client.leaf.key.id(), Id::RSA);
  assert!(session.sign(&Mechanism::Ecdsa, key, &[0; 32]).is_err());
  client.reader.card().mechanisms = DIGESTS.to_vec();
  let refused = session.sign(&Mechanism::Sha256RsaPkcs, key, b"x");
  assert!(matches!(
    refused,
    Err(Pkcs11Error::Pkcs11(RvError::MechanismInvalid, _))
  ));
  client.reader.pull();
  client.reader.put_back();
  let gone = session.get_attributes(key, &[AttributeType::Id]);
  assert!(matches!(
    gone,
    Err(Pkcs11Error::Pkcs11(RvError::SessionHandleInvalid, _))
  ));
  client.session();
}

#[test]
fn the_card_of_a_test_goes_before_the_module_also_once_it_is_dropped() {
  let (card, other) = (TestCard::insert(), TestCard::insert());
  let uri = card.uri();
  let open = |pin| client_cert_resolver(&uri, None, Some(pin), 1000, &GivenUp::default());
  open(TestCard::PIN).unwrap();
  create_pkcs11_client_config(
    &format!("{uri}?pin-value={PIN}"),
    None,
    None,
    1000,
    true,
    &GivenUp::default(),
  )
  .unwrap();
  assert_eq!((card.logins(), card.pins_given()), (2, 1), "one login is shared");
  assert!(token_present(&uri, &GivenUp::default()));

  card.change_pin();
  let refused = open(TestCard::PIN).unwrap_err();
  assert_eq!(token_error(&refused).kind, TokenErrorKind::PinIncorrect);
  assert_eq!((card.logins(), card.pins_given()), (3, 2));
  assert_eq!(other.logins(), 0);

  assert!(
    fake::reader_of("pkcs11:token=PIV;id=%01").is_none(),
    "without its serial"
  );
  drop(card);
  assert!(fake::reader_of(&uri).is_some());
  assert!(!token_present(&uri, &GivenUp::default()));
  assert!(open(TestCard::PIN).is_err());
}
