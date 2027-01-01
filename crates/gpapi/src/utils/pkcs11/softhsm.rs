//! The signer on a real PKCS#11 module, SoftHSM.

use std::{
  env, fs,
  path::Path,
  process::Command,
  sync::{
    Weak,
    atomic::{AtomicUsize, Ordering},
  },
  thread,
  time::Duration,
};

use cryptoki::{
  context::{CInitializeArgs, CInitializeFlags, Pkcs11},
  mechanism::{
    Mechanism, MechanismType,
    rsa::{PkcsMgfType, PkcsPssParams},
  },
  object::{Attribute, CertificateType, KeyType, ObjectClass},
  session::{Session, UserType},
  slot::Slot,
};
use openssl::{
  hash::MessageDigest,
  nid::Nid,
  pkey::{Id, PKey, Private},
  rsa::Padding,
  sign::{RsaPssSaltlen, Verifier},
  ssl::SslVersion,
};

use super::{
  fake::{ec, rsa},
  module::{View, ViewSession, module},
  *,
};
use crate::{
  test_support::{logged, only, sign_in_with, sign_in_without_groups},
  testing::{Issued, issue, issue_for},
};

/// The SoftHSM tests share the module and its free slot; one runs at a time.
static SOFTHSM: Mutex<()> = Mutex::new(());

fn softhsm() -> MutexGuard<'static, ()> {
  only_softhsm();
  lock(&SOFTHSM)
}

/// These tests initialize a token and try wrong PINs, which no other module may
/// get: without the variables, the first one on the system is loaded.
fn only_softhsm() {
  let [module, config] = ["GP_PKCS11_MODULE", "SOFTHSM2_CONF"].map(|name| env::var(name).unwrap_or_default());
  assert!(
    is_softhsm(&module, &config),
    "GP_PKCS11_MODULE must name libsofthsm2.so, and SOFTHSM2_CONF its config"
  );
}

fn is_softhsm(module: &str, config: &str) -> bool {
  Path::new(module)
    .file_name()
    .is_some_and(|name| name == "libsofthsm2.so")
    && !config.is_empty()
}

#[test]
fn the_tests_with_softhsm_take_no_other_module() {
  let config = "/tokens/softhsm2.conf";
  assert!(is_softhsm("/usr/lib64/pkcs11/libsofthsm2.so", config));
  assert!(is_softhsm("libsofthsm2.so", config));
  assert!(!is_softhsm("/usr/lib64/pkcs11/libsofthsm2.so", ""));
  for other in [
    "",
    "/usr/lib64/pkcs11/opensc-pkcs11.so",
    "p11-kit-proxy.so",
    "/libsofthsm2.so/opensc-pkcs11.so",
  ] {
    assert!(!is_softhsm(other, config), "{other}");
  }
}

pub(super) static PINS_GIVEN: AtomicUsize = AtomicUsize::new(0);

/// How often the program gave a PIN to the module, whoever asked for it and whatever came of it.
fn pins_given() -> usize {
  PINS_GIVEN.load(Ordering::Relaxed)
}

/// The slot of the token `label`.
fn slot(label: &str) -> Slot {
  let tokens = Module.tokens().unwrap();
  let found = tokens.iter().find(|(_, token)| token.0[3] == label);
  found.unwrap_or_else(|| panic!("no token {label}")).0
}

/// A context of its own on the SoftHSM module, as another library would have.
fn other_context() -> Pkcs11 {
  let module = env::var("GP_PKCS11_MODULE").expect("GP_PKCS11_MODULE names the SoftHSM module");
  Pkcs11::new(module).unwrap()
}

/// A new token, made through the shared module.
struct Token {
  label: String,
  session: ViewSession,
}

impl Token {
  fn new(pin: &str) -> Self {
    let mut serial = [0; 4];
    openssl::rand::rand_bytes(&mut serial).unwrap();
    let label = format!("gpapi-{:08x}", u32::from_be_bytes(serial));
    let view = module().unwrap();
    let pkcs11 = &view.pkcs11;
    let free = pkcs11
      .get_all_slots()
      .unwrap()
      .into_iter()
      .find(|slot| !pkcs11.get_token_info(*slot).unwrap().token_initialized())
      .unwrap();
    let so_pin = AuthPin::from("so-pin");
    let pin = AuthPin::from(pin);
    pkcs11.init_token(free, &so_pin, &label).unwrap();
    let session = view.session(|pkcs11| pkcs11.open_rw_session(slot(&label))).unwrap();
    let fill = session.call(|session| {
      session.login(UserType::So, Some(&so_pin))?;
      session.init_pin(&pin)?;
      session.logout()?;
      session.login(UserType::User, Some(&pin))
    });
    fill.unwrap();
    Self { label, session }
  }

  fn uri(&self) -> String {
    format!("pkcs11:token={};object=client", self.label)
  }

  fn add(&self, id: u8, label: &str, attributes: Vec<Attribute>) {
    let named = [
      Attribute::Token(true),
      Attribute::Id(vec![id]),
      Attribute::Label(label.into()),
    ];
    let object = [&named[..], &attributes].concat();
    self.session.call(|session| session.create_object(&object)).unwrap();
  }

  /// End the login that filled the token: the sign-in counts only its own.
  fn filled(self) -> Self {
    self.session.call(Session::logout).unwrap();
    self
  }

  /// A signature without the signer, under the login it made.
  fn sign(&self, mechanism: &Mechanism) -> cryptoki::error::Result<Vec<u8>> {
    let keys = [Attribute::Class(ObjectClass::PRIVATE_KEY)];
    self.session.call(|session| {
      let key = session.find_objects(&keys)?[0];
      session.sign(mechanism, key, b"x")
    })
  }

  fn add_certificate(&self, id: u8, label: &str, issued: &Issued) {
    let attributes = vec![
      Attribute::Class(ObjectClass::CERTIFICATE),
      Attribute::CertificateType(CertificateType::X_509),
      Attribute::Subject(issued.cert.subject_name().to_der().unwrap()),
      Attribute::Issuer(issued.cert.issuer_name().to_der().unwrap()),
      Attribute::SerialNumber(vec![2, 1, id]),
      Attribute::Value(issued.cert.to_der().unwrap()),
    ];
    self.add(id, label, attributes);
  }

  fn add_key(&self, id: u8, label: &str, key: &PKey<Private>, always_authenticate: bool) {
    let mut attributes = vec![
      Attribute::Class(ObjectClass::PRIVATE_KEY),
      Attribute::Private(true),
      Attribute::Sign(true),
      Attribute::AlwaysAuthenticate(always_authenticate),
    ];
    attributes.extend(match key.id() {
      Id::RSA => {
        let rsa = key.rsa().unwrap();
        vec![
          Attribute::KeyType(KeyType::RSA),
          Attribute::Modulus(rsa.n().to_vec()),
          Attribute::PublicExponent(rsa.e().to_vec()),
          Attribute::PrivateExponent(rsa.d().to_vec()),
          Attribute::Prime1(rsa.p().unwrap().to_vec()),
          Attribute::Prime2(rsa.q().unwrap().to_vec()),
          Attribute::Exponent1(rsa.dmp1().unwrap().to_vec()),
          Attribute::Exponent2(rsa.dmq1().unwrap().to_vec()),
          Attribute::Coefficient(rsa.iqmp().unwrap().to_vec()),
        ]
      }
      Id::EC => {
        let ec = key.ec_key().unwrap();
        // The DER of the curve's OID.
        let curve: &[u8] = match ec.group().curve_name().unwrap() {
          Nid::X9_62_PRIME256V1 => &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
          Nid::SECP384R1 => &[6, 5, 0x2b, 0x81, 4, 0, 34],
          _ => &[6, 5, 0x2b, 0x81, 4, 0, 35],
        };
        vec![
          Attribute::KeyType(KeyType::EC),
          Attribute::EcParams(curve.to_vec()),
          Attribute::Value(ec.private_key().to_vec()),
        ]
      }
      _ => vec![
        Attribute::KeyType(KeyType::EC_EDWARDS),
        Attribute::EcParams(vec![6, 3, 0x2b, 0x65, 0x70]),
        Attribute::Value(key.raw_private_key().unwrap()),
      ],
    });
    self.add(id, label, attributes);
  }
}

/// A new token with `pin` that holds an RSA key and its certificate as
/// "client"; its label and the key.
fn softhsm_token(pin: &str) -> (String, PKey<Private>) {
  let token = Token::new(pin);
  let client = issue_for(rsa(), "client", (-1, 1), None, false);
  token.add_certificate(1, "client", &client);
  token.add_key(1, "client", &client.key, false);
  (token.filled().label, client.key)
}

/// A token with PIN 1234 and `key`, and the CA of its certificate.
fn client_token(key: PKey<Private>, always_authenticate: bool) -> (Token, Issued) {
  let ca = issue("ca", (-1, 1), None, true);
  let client = issue_for(key, "client", (-1, 1), Some(&ca), false);
  let token = Token::new("1234");
  token.add_certificate(1, "client", &client);
  token.add_key(1, "client", &client.key, always_authenticate);
  (token.filled(), ca)
}

/// The kinds of key SoftHSM has.
fn every_kind() -> [PKey<Private>; 5] {
  [
    rsa(),
    ec(Nid::X9_62_PRIME256V1),
    ec(Nid::SECP384R1),
    ec(Nid::SECP521R1),
    PKey::generate_ed25519().unwrap(),
  ]
}

fn sign_in(label: &str, pin: &str) -> Result<ClientConfig> {
  create_pkcs11_client_config(
    &format!("pkcs11:token={label};object=client"),
    None,
    Some(pin),
    1000,
    true,
    &GivenUp::default(),
  )
}

fn token_present(uri: &str) -> bool {
  super::token_present(uri, &GivenUp::default())
}

fn token_error(error: &anyhow::Error) -> Option<TokenErrorKind> {
  error.downcast_ref::<TokenError>().map(|error| error.kind)
}

/// `config`'s key signs `message` with RSA-PSS, verified with `key`.
fn signs(config: &ClientConfig, key: &PKey<Private>, message: &[u8]) -> bool {
  let certified = config.client_auth_cert_resolver.resolve(&[], &[]).unwrap();
  let signer = certified.key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256]).unwrap();
  let Ok(signature) = signer.sign(message) else {
    return false;
  };
  let mut verifier = Verifier::new(MessageDigest::sha256(), key).unwrap();
  verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
  verifier.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
  verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).unwrap();
  verifier.verify_oneshot(&signature, message).unwrap()
}

/// Both handshakes with the key on `token`.
fn both_versions(token: &Token, ca: &Issued) {
  let config = || sign_in(&token.label, "1234").unwrap();
  let seen = sign_in_with(config(), ca, only(SslVersion::TLS1_3)).unwrap();
  assert_eq!(seen.version, SslVersion::TLS1_3);
  match sign_in_with(config(), ca, only(SslVersion::TLS1_2)) {
    Ok(seen) => assert_eq!(seen.version, SslVersion::TLS1_2),
    // OpenSSL misses the P-521 group, see the test on the token in memory.
    Err(error) => {
      assert!(error.to_string().contains("wrong curve"), "{error}");
      sign_in_without_groups(config()).unwrap();
    }
  }
}

/// Whether to run the body of `test`: only in a process of its own, where
/// SoftHSM lacks the mechanisms in `without`. A module reads its
/// configuration once, so this one starts that process and waits for it.
fn in_a_process_without(without: &str, test: &str) -> bool {
  only_softhsm();
  const CHILD: &str = "GPAPI_TEST_SOFTHSM_CHILD";
  if env::var_os(CHILD).is_some() {
    return true;
  }
  let _softhsm = softhsm();
  let config = fs::read_to_string(env::var("SOFTHSM2_CONF").unwrap()).unwrap();
  let directory = tempfile::tempdir().unwrap();
  let path = directory.path().join("softhsm2.conf");
  fs::write(&path, format!("{config}\nslots.mechanisms = {without}\n")).unwrap();
  let output = Command::new(env::current_exe().unwrap())
    .args(["--exact", &format!("utils::pkcs11::softhsm::{test}"), "--ignored"])
    .env("SOFTHSM2_CONF", &path)
    .env(CHILD, "1")
    .output()
    .unwrap();
  let text = String::from_utf8_lossy(&output.stdout);
  assert!(
    output.status.success() && text.contains("1 passed"),
    "{text}\n{}",
    String::from_utf8_lossy(&output.stderr)
  );
  false
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn every_kind_of_key_signs_in_with_tls_1_2_and_1_3() {
  let _softhsm = softhsm();
  for key in every_kind() {
    let (token, ca) = client_token(key, false);
    both_versions(&token, &ca);
  }
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_token_that_signs_digests_alone_signs_in_with_every_kind_of_key() {
  let without = "-CKM_SHA256_RSA_PKCS_PSS,CKM_SHA384_RSA_PKCS_PSS,CKM_SHA512_RSA_PKCS_PSS,\
    CKM_SHA256_RSA_PKCS,CKM_SHA384_RSA_PKCS,CKM_SHA512_RSA_PKCS,\
    CKM_ECDSA_SHA256,CKM_ECDSA_SHA384,CKM_ECDSA_SHA512";
  if !in_a_process_without(
    without,
    "a_token_that_signs_digests_alone_signs_in_with_every_kind_of_key",
  ) {
    return;
  }
  for key in every_kind() {
    let rsa = key.id() == Id::RSA;
    let (token, ca) = client_token(key, false);
    both_versions(&token, &ca);
    if rsa {
      let refused = token.sign(&Mechanism::Sha256RsaPkcs);
      assert!(is(&refused, RvError::MechanismInvalid), "{refused:?}");
    }
  }
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn an_rsa_key_on_a_token_without_pss_signs_in_with_tls_1_2() {
  let without = "-CKM_RSA_PKCS_PSS,CKM_SHA1_RSA_PKCS_PSS,CKM_SHA224_RSA_PKCS_PSS,\
    CKM_SHA256_RSA_PKCS_PSS,CKM_SHA384_RSA_PKCS_PSS,CKM_SHA512_RSA_PKCS_PSS";
  if !in_a_process_without(without, "an_rsa_key_on_a_token_without_pss_signs_in_with_tls_1_2") {
    return;
  }
  let (token, ca) = client_token(rsa(), false);
  let (config, lines) = logged(|| sign_in(&token.label, "1234").unwrap());
  assert!(lines.iter().any(|line| line.contains("Disabling TLSv1.3")), "{lines:?}");
  let seen = sign_in_with(config, &ca, |_| ()).unwrap();
  assert_eq!(seen.version, SslVersion::TLS1_2);
  let refused = token.sign(&Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
    hash_alg: MechanismType::SHA256,
    mgf: PkcsMgfType::MGF1_SHA256,
    s_len: 32.into(),
  }));
  assert!(is(&refused, RvError::MechanismInvalid), "{refused:?}");
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_key_that_always_authenticates_signs_again_and_again() {
  let _softhsm = softhsm();
  let (token, ca) = client_token(rsa(), true);
  let config = sign_in(&token.label, "1234").unwrap();
  // SoftHSM does insist on the PIN.
  let refused = token.sign(&Mechanism::Sha256RsaPkcs);
  assert!(is(&refused, RvError::UserNotLoggedIn), "{refused:?}");
  for version in [SslVersion::TLS1_2, SslVersion::TLS1_3, SslVersion::TLS1_3] {
    sign_in_with(config.clone(), &ca, only(version)).unwrap();
  }
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn signatures_of_two_identities_on_one_token_do_not_disturb_each_other() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let configs = [sign_in(&label, "1234").unwrap(), sign_in(&label, "1234").unwrap()];
  let (configs, key) = (&configs, &key);
  thread::scope(|scope| {
    for thread in 0..8_u8 {
      scope.spawn(move || {
        for round in 0..20_u8 {
          assert!(signs(&configs[usize::from(thread % 2)], key, &[thread, round]));
        }
      });
    }
  });
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn the_id_of_the_certificate_leads_to_the_key_and_the_token_to_the_issuer() {
  let _softhsm = softhsm();
  let root = issue("root", (-1, 1), None, true);
  let between = issue("between", (-1, 1), Some(&root), true);
  let client = issue("client", (-1, 1), Some(&between), false);
  let token = Token::new("1234");
  token.add_key(2, "another key", &ec(Nid::X9_62_PRIME256V1), false);
  token.add_key(1, "PIV AUTH key", &client.key, false);
  token.add_certificate(1, "client", &client);
  token.add_certificate(3, "between", &between);
  let token = token.filled();

  let resolver = client_cert_resolver(&token.uri(), None, Some("1234"), 1000, &GivenUp::default()).unwrap();
  let certified = resolver.resolve(&[], &[]).unwrap();
  assert_eq!(certified.cert.len(), 2);
  let seen = sign_in_with(sign_in(&token.label, "1234").unwrap(), &root, |_| ()).unwrap();
  let sent = [&client, &between].map(|issued| issued.cert.to_der().unwrap());
  assert_eq!(seen.certificates, sent);
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_session_that_ended_is_opened_again() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let config = sign_in(&label, "1234").unwrap();
  assert!(signs(&config, &key, b"handshake"));
  // Another user of the module ends every session in the process.
  other_context().finalize().unwrap();
  assert!(signs(&config, &key, b"handshake"));
}

fn is<T>(result: &cryptoki::error::Result<T>, expected: RvError) -> bool {
  matches!(result, Err(Pkcs11Error::Pkcs11(rv, _)) if *rv == expected)
}

/// The module as it is now: gone once it is initialized again.
fn view() -> Weak<View> {
  Arc::downgrade(&module().unwrap())
}

fn is_kept(view: &Weak<View>) -> bool {
  view.upgrade().is_some()
}

/// The module shows no token any more, as opensc does when pcscd went away.
fn blind() -> Weak<View> {
  let view = module().unwrap();
  view.blind.store(true, Ordering::Relaxed);
  Arc::downgrade(&view)
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_module_that_shows_no_token_is_initialized_again() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let (other_label, other_key) = softhsm_token("5678");
  let open = [
    sign_in(&label, "1234").unwrap(),
    sign_in(&label, "1234").unwrap(),
    sign_in(&other_label, "5678").unwrap(),
  ];
  let open = [(&open[0], &key), (&open[1], &key), (&open[2], &other_key)];

  let before = pins_given();
  let old = blind();
  // A look, a sign-in and the open keys of two users: all find it by the same way.
  assert!(token_present(&format!("pkcs11:token={label}")));
  assert!(!is_kept(&old));
  let new = view();
  drop(sign_in(&label, "1234").unwrap());
  assert_eq!(pins_given() - before, 1);
  for (config, key) in open {
    assert!(signs(config, key, b"handshake"));
    assert!(signs(config, key, b"handshake"));
  }
  assert_eq!(pins_given() - before, 4, "one more for each open key");
  assert!(is_kept(&new));

  // A key finds it as well.
  let old = blind();
  assert!(
    signs(open[0].0, &key, b"handshake"),
    "the module still knows the session"
  );
  assert!(is_kept(&old));
  other_context().finalize().unwrap();
  assert!(signs(open[0].0, &key, b"handshake"));
  assert!(!is_kept(&old));
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_refused_pin_is_not_given_again_to_a_module_that_was_initialized_again() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let config = sign_in(&label, "1234").unwrap();

  let before = pins_given();
  let old = blind();
  let refused = sign_in(&label, "0000").unwrap_err();
  assert!(!is_kept(&old));
  assert_eq!(token_error(&refused), Some(TokenErrorKind::PinIncorrect), "{refused:?}");
  assert_eq!(pins_given() - before, 1);
  // The right one goes to it once more for the key that was open.
  assert!(signs(&config, &key, b"handshake"));
  assert_eq!(pins_given() - before, 2);
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_module_in_use_is_not_finalized() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let config = sign_in(&label, "1234").unwrap();
  let old = blind();
  // As a signature that takes its time.
  let call = module().unwrap();
  assert!(!module::renew().unwrap());
  thread::scope(|scope| {
    let look = scope.spawn(|| token_present(&format!("pkcs11:token={label}")));
    assert!(signs(&config, &key, b"handshake"), "nobody waits for the look");
    assert!(is_kept(&old));
    drop(call);
    assert!(look.join().unwrap(), "it goes on when the call is over");
  });
  assert!(!is_kept(&old));
  assert!(!module::renew().unwrap(), "there are tokens in sight");
  assert!(signs(&config, &key, b"handshake"));
}

/// Its sessions have the handles that those of before had.
#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn what_is_left_of_a_session_does_not_touch_one_of_the_module_after_it() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let left = sign_in(&label, "1234").unwrap();
  blind();
  let config = sign_in(&label, "1234").unwrap();
  let before = pins_given();
  drop(left);
  assert!(signs(&config, &key, b"handshake"));
  assert_eq!(pins_given(), before, "its session is still open");
}

/// Two users, whose tunnels, sign-ins and looks all meet a module that shows nothing, again and again.
#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_module_that_is_initialized_again_and_again_serves_everybody() {
  let _softhsm = softhsm();
  let tokens = [softhsm_token("1234"), softhsm_token("1234")];
  thread::scope(|scope| {
    for (label, key) in &tokens {
      let uri = format!("pkcs11:token={label}");
      let config = sign_in(label, "1234").unwrap();
      scope.spawn(move || {
        for round in 0..100_u8 {
          assert!(signs(&config, key, &[round]));
        }
      });
      scope.spawn(move || {
        for round in 0..40_u8 {
          assert!(signs(&sign_in(label, "1234").unwrap(), key, &[round]));
        }
      });
      scope.spawn(move || {
        for _ in 0..40 {
          assert!(token_present(&uri));
        }
      });
    }
    scope.spawn(|| {
      for _ in 0..40 {
        blind();
        thread::sleep(Duration::from_millis(5));
      }
    });
  });
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_token_key_signs_and_a_refused_pin_or_a_lost_token_keeps_the_module() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let kept = view();

  let refused = sign_in(&label, "0000").unwrap_err();
  assert_eq!(token_error(&refused), Some(TokenErrorKind::PinIncorrect), "{refused:?}");
  assert!(is_kept(&kept), "a reset keeps the module");

  let config = sign_in(&label, "1234").unwrap();
  assert!(signs(&config, &key, b"handshake"));
  assert!(token_present(&format!("pkcs11:token={label}")));
  assert!(!token_present("pkcs11:token=absent"));
  let (_, id) = Module
    .tokens()
    .unwrap()
    .into_iter()
    .find(|(_, id)| id.0[3] == label)
    .unwrap();
  let serial = &id.0[2];
  let named = format!("pkcs11:manufacturer=SoftHSM%20project;serial={serial}");
  assert!(token_present(&named));
  assert!(!token_present(&format!("{named};model=other")));
  assert!(!token_present(&format!("pkcs11:token={label};serial=other")));
  assert!(is_kept(&kept));
  assert!(signs(&config, &key, b"handshake"));
  drop(config);
  let config = create_pkcs11_client_config(
    &format!("{named};object=client"),
    None,
    Some("1234"),
    1000,
    true,
    &GivenUp::default(),
  )
  .unwrap();
  assert!(signs(&config, &key, b"handshake"), "without a label");
  drop(config);
  let config = sign_in(&label, "1234").unwrap();
  assert!(signs(&config, &key, b"handshake"), "logged in again");
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn guesses_at_a_token_in_use_count_until_its_last_session_ends() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let config = sign_in(&label, "1234").unwrap();
  let refused = |pin| token_error(&sign_in(&label, pin).unwrap_err()).unwrap();
  for pin in ["0000", "1111", "2222", "1234"] {
    assert_eq!(refused(pin), TokenErrorKind::TokenError, "{pin}");
  }
  assert!(signs(&config, &key, b"handshake"));
  drop(config);
  assert_eq!(refused("0000"), TokenErrorKind::PinIncorrect, "the token looks at it");
  assert!(signs(&sign_in(&label, "1234").unwrap(), &key, b"handshake"));
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_reset_leaves_another_user_of_the_module_working() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");
  let (other_label, _) = softhsm_token("5678");
  drop(sign_in(&label, "1234").unwrap());

  // Another library in this process: a context, a session and a login of its
  // own.
  let other = other_context();
  assert!(
    matches!(
      other.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)),
      Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _))
    ),
    "the module is not initialized"
  );
  let session = other.open_ro_session(slot(&label)).unwrap();
  session.login(UserType::User, Some(&AuthPin::from("1234"))).unwrap();
  let private_key = session
    .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
    .unwrap()[0];
  let other_signs = || {
    let Ok(signature) = session.sign(&Mechanism::Sha256RsaPkcs, private_key, b"other") else {
      return false;
    };
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key).unwrap();
    verifier.set_rsa_padding(Padding::PKCS1).unwrap();
    verifier.verify_oneshot(&signature, b"other").unwrap()
  };
  assert!(other_signs());

  let refused = sign_in(&other_label, "0000").unwrap_err();
  assert_eq!(token_error(&refused), Some(TokenErrorKind::PinIncorrect), "{refused:?}");
  assert!(!token_present("pkcs11:token=absent"));
  let missing = sign_in("absent", "1234").unwrap_err();
  assert_eq!(
    token_error(&missing),
    Some(TokenErrorKind::TokenNotFound),
    "{missing:?}"
  );

  assert!(other_signs(), "the resets ended the other user's session or login");
  let config = sign_in(&label, "1234").unwrap();
  assert!(signs(&config, &key, b"handshake"), "the login this user made is kept");
  let other_pin = sign_in(&label, "9999").unwrap_err();
  assert_eq!(
    token_error(&other_pin),
    Some(TokenErrorKind::TokenError),
    "{other_pin:?}"
  );
  drop(config);
  assert!(other_signs());
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_module_another_user_finalized_is_initialized_again() {
  let _softhsm = softhsm();
  let (label, key) = softhsm_token("1234");

  let old = view();
  other_context().finalize().unwrap();
  let config = sign_in(&label, "1234").unwrap();
  assert!(signs(&config, &key, b"handshake"));
  assert!(!is_kept(&old), "the finalized context is let go");
}

#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_sign_in_logs_no_error() {
  let _softhsm = softhsm();
  let errors = |lines: Vec<String>| lines.into_iter().filter(|line| line.starts_with("ERROR")).count();
  let (token, ca) = client_token(rsa(), false);
  let (seen, lines) = logged(|| sign_in_with(sign_in(&token.label, "1234").unwrap(), &ca, |_| ()));
  seen.unwrap();
  assert!(lines.iter().any(|line| line.starts_with("DEBUG")), "{lines:?}");
  assert_eq!(errors(lines), 0);
  // SoftHSM has mechanisms that cryptoki does not know, and says so at error.
  let (_, lines) = logged(|| module().unwrap().pkcs11.get_mechanism_list(slot(&token.label)));
  assert_ne!(errors(lines), 0);
}
