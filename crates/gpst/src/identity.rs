//! The client certificate: from a PKCS#11 token, or from a file.

use std::{
  fmt,
  sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use gpapi::utils::{
  pkcs11::{TokenError, TokenErrorKind, protocol_versions},
  redact::redact_pkcs11_pin,
  request::{OpenSslIdentity, openssl_identity},
};
use gpst_core::Line;
use openssl::{
  asn1::{Asn1Time, Asn1TimeRef},
  nid::Nid,
  pkey::Id,
  x509::{X509, X509NameEntryRef, X509Ref},
};
use rustls::{
  Error, SignatureAlgorithm, SignatureScheme, SupportedProtocolVersion,
  client::ResolvesClientCert,
  sign::{CertifiedKey, Signer, SigningKey},
};
use zeroize::Zeroizing;

/// How long before its end a client certificate gets a line.
const EXPIRES_SOON: i64 = 60 * 86_400;

/// Where the client certificate comes from. The secrets in it are cleared on
/// drop.
pub enum Source {
  Token {
    open: OpenToken,
    present: Present,
  },
  File {
    cert: Zeroizing<Vec<u8>>,
    key: Option<Zeroizing<Vec<u8>>>,
    password: Option<Zeroizing<String>>,
  },
}

/// Logs in to the token and finds the identity on it. An error of the token
/// carries a [`TokenError`].
pub type OpenToken = Arc<dyn Fn() -> anyhow::Result<Arc<dyn ResolvesClientCert>> + Send + Sync>;
/// Whether the token is there. It can block.
pub type Present = Arc<dyn Fn() -> bool + Send + Sync>;

/// What all that ask one token share. They take turns, so of two at once only
/// one gives a wrong PIN, and nothing asks the token again that refused it.
#[derive(Debug, Default)]
pub struct Turns {
  /// Held for as long as the token takes.
  turn: Mutex<()>,
  refused: Mutex<Option<RefusedPin>>,
}

/// How the token refused the PIN, and its words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedPin {
  pub kind: TokenErrorKind,
  pub text: String,
}

impl Turns {
  /// Never waits for the token.
  pub fn refused(&self) -> Option<RefusedPin> {
    lock(&self.refused).clone()
  }

  fn refuse(&self, pin: &RefusedPin) {
    *lock(&self.refused) = Some(pin.clone());
  }

  /// Keeps `error` when it is a refusal of the PIN and the first one.
  pub fn refuse_from(&self, error: &TokenError) {
    if error.kind.is_pin() {
      lock(&self.refused).get_or_insert_with(|| RefusedPin {
        kind: error.kind,
        text: redact_pkcs11_pin(&error.to_string()),
      });
    }
  }
}

pub type Refused = Arc<Turns>;

pub enum Identity {
  File(OpenSslIdentity),
  Token(Token),
}

/// The identity on a token, which every connection of an attempt shares.
pub struct Token {
  pub resolver: Arc<dyn ResolvesClientCert>,
  pub versions: &'static [&'static SupportedProtocolVersion],
  pub present: Present,
  pub refused: Refused,
}

/// Why there is no identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoIdentity {
  /// The token is absent.
  Gone(String),
  PinRefused(RefusedPin),
  /// Nothing here signs with such a key (design §4.7).
  Unsupported(String),
  Failed(String),
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Source {
  /// Opens the identity, with the lines to log. It can block for as long as
  /// a token takes, and asks no token again that refused the PIN.
  pub fn open(&self, refused: &Refused) -> Result<(Identity, Vec<Line>), NoIdentity> {
    let _turn = lock(&refused.turn);
    if let Some(pin) = refused.refused() {
      return Err(NoIdentity::PinRefused(pin));
    }
    let opened = self.open_once(refused);
    if let Err(NoIdentity::PinRefused(pin)) = &opened {
      refused.refuse(pin);
    }
    opened
  }

  fn open_once(&self, refused: &Refused) -> Result<(Identity, Vec<Line>), NoIdentity> {
    let identity = match self {
      Source::Token { open, present } => {
        let resolver = open().map_err(|error| no_token(&error, present))?;
        Identity::Token(Token::new(resolver, present, refused)?)
      }
      Source::File { cert, key, password } => {
        let key = key.as_ref().map(|key| key.as_slice());
        let password = password.as_ref().map(|password| password.as_str());
        let identity = openssl_identity(cert, key, password).map_err(|error| NoIdentity::Failed(chain(&error)))?;
        file_key_signs(identity.key.id())?;
        Identity::File(identity)
      }
    };
    let lines = identity.certificate().map(|cert| lines(&cert)).unwrap_or_default();
    Ok((identity, lines))
  }
}

impl Identity {
  fn certificate(&self) -> Option<X509> {
    match self {
      Identity::File(identity) => Some(identity.certificate.clone()),
      Identity::Token(token) => X509::from_der(token.resolver.resolve(&[], &SCHEMES)?.cert.first()?).ok(),
    }
  }
}

impl Token {
  fn new(resolver: Arc<dyn ResolvesClientCert>, present: &Present, refused: &Refused) -> Result<Token, NoIdentity> {
    if let Some(certified) = resolver.resolve(&[], &SCHEMES)
      && certified.key.choose_scheme(&SCHEMES).is_none()
    {
      return Err(cannot_sign(&format!("{:?}", certified.key.algorithm())));
    }
    Ok(Token {
      versions: protocol_versions(resolver.as_ref()),
      resolver,
      present: Arc::clone(present),
      refused: Arc::clone(refused),
    })
  }
}

/// Every scheme a client key can sign with.
const SCHEMES: [SignatureScheme; 11] = [
  SignatureScheme::RSA_PSS_SHA256,
  SignatureScheme::RSA_PSS_SHA384,
  SignatureScheme::RSA_PSS_SHA512,
  SignatureScheme::ECDSA_NISTP256_SHA256,
  SignatureScheme::ECDSA_NISTP384_SHA384,
  SignatureScheme::ECDSA_NISTP521_SHA512,
  SignatureScheme::ED25519,
  SignatureScheme::ED448,
  SignatureScheme::RSA_PKCS1_SHA256,
  SignatureScheme::RSA_PKCS1_SHA384,
  SignatureScheme::RSA_PKCS1_SHA512,
];

fn cannot_sign(algorithm: &str) -> NoIdentity {
  NoIdentity::Unsupported(format!("client key: {algorithm} is not supported"))
}

fn no_token(error: &anyhow::Error, present: &Present) -> NoIdentity {
  let text = chain(error);
  let Some(token) = TokenError::from_error(error) else {
    return NoIdentity::Failed(text);
  };
  match token.unsupported_algorithm() {
    Some(algorithm) => cannot_sign(algorithm),
    None if token.kind.is_pin() => NoIdentity::PinRefused(RefusedPin { kind: token.kind, text }),
    None if token.kind == TokenErrorKind::TokenNotFound || !present() => NoIdentity::Gone(text),
    None => NoIdentity::Failed(text),
  }
}

/// An error with its causes, without a PIN.
fn chain(error: &anyhow::Error) -> String {
  redact_pkcs11_pin(&format!("{error:#}"))
}

fn file_key_signs(id: Id) -> Result<(), NoIdentity> {
  match id {
    Id::RSA | Id::RSA_PSS | Id::EC | Id::ED25519 | Id::ED448 => Ok(()),
    Id::DSA => Err(cannot_sign("DSA")),
    id => Err(cannot_sign(&format!("key type {}", id.as_raw()))),
  }
}

/// The lines for the certificate in use.
fn lines(certificate: &X509Ref) -> Vec<Line> {
  let mut lines = Vec::new();
  if let Some((left, date)) = expiry(certificate.not_after()) {
    if left < 0 {
      lines.push(Line::error(format!("Client certificate has expired at: {date}")));
    } else if left < EXPIRES_SOON {
      lines.push(Line::error(format!("Client certificate expires soon at: {date}")));
    }
  }
  // It is often the name of a person, and the log of the service on Windows has
  // numbers for users.
  lines.push(Line::info(match cfg!(windows) {
    true => "Using a client certificate".to_owned(),
    false => format!("Using client certificate '{}'", name(certificate)),
  }));
  lines
}

/// The common name, or the whole subject without one.
fn name(certificate: &X509Ref) -> String {
  let subject = certificate.subject_name();
  let text = |entry: &X509NameEntryRef| entry.data().to_string().unwrap_or_default();
  if let Some(name) = subject.entries_by_nid(Nid::COMMONNAME).next() {
    return text(name);
  }
  let parts = subject.entries().map(|entry| {
    let kind = entry.object().nid().short_name().unwrap_or("?");
    format!("{kind}={}", text(entry))
  });
  parts.collect::<Vec<_>>().join(",")
}

/// The seconds until `time`, and its date for the log.
fn expiry(time: &Asn1TimeRef) -> Option<(i64, String)> {
  const DAY: i64 = 86_400;
  /// The first day of 1970 was a Thursday.
  const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
  let since = |from: &Asn1TimeRef| {
    let diff = from.diff(time).ok()?;
    Some(i64::from(diff.days) * DAY + i64::from(diff.secs))
  };
  let left = since(&*Asn1Time::days_from_now(0).ok()?)?;
  let unix = since(&*Asn1Time::from_unix(0).ok()?)?;
  let (days, second) = (unix.div_euclid(DAY), unix.rem_euclid(DAY));
  let weekday = DAYS.get(usize::try_from(days.rem_euclid(7)).ok()?)?;
  let (year, month, day) = date(days);
  let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
  Some((
    left,
    format!("{weekday}, {day:02} {month} {year} {hour:02}:{minute:02}:{second:02} GMT"),
  ))
}

/// The year, month and day of the month, `days` after the first of 1970.
fn date(mut days: i64) -> (i64, &'static str, i64) {
  const MONTHS: [(&str, i64); 12] = [
    ("Jan", 31),
    ("Feb", 28),
    ("Mar", 31),
    ("Apr", 30),
    ("May", 31),
    ("Jun", 30),
    ("Jul", 31),
    ("Aug", 31),
    ("Sep", 30),
    ("Oct", 31),
    ("Nov", 30),
    ("Dec", 31),
  ];
  // After 400 years the calendar repeats itself.
  const CYCLE: i64 = 146_097;
  let mut year = 1970 + 400 * days.div_euclid(CYCLE);
  days = days.rem_euclid(CYCLE);
  loop {
    let leap = i64::from(year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
    for (month, length) in MONTHS {
      let length = length + if month == "Feb" { leap } else { 0 };
      if days < length {
        return (year, month, days + 1);
      }
      days -= length;
    }
    year += 1;
  }
}
/// What the signer of one handshake did. The engine learns from it why the
/// handshake failed, and never asks a token twice that refused the PIN.
#[derive(Debug)]
pub struct Watch {
  outcome: Mutex<Outcome>,
  refused: Refused,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Outcome {
  #[default]
  Nothing,
  /// The key signs with none of the schemes the gateway accepts.
  NoScheme,
  /// A look for the token waited for it in vain.
  Gone,
  Failed(String),
  PinRefused(RefusedPin),
}

impl Watch {
  pub fn new(refused: Refused) -> Arc<Watch> {
    Arc::new(Watch {
      outcome: Mutex::default(),
      refused,
    })
  }

  pub fn outcome(&self) -> Outcome {
    lock(&self.outcome).clone()
  }

  fn set(&self, outcome: Outcome) {
    *lock(&self.outcome) = outcome;
  }

  /// Signs with `sign`, unless the token refused the PIN before.
  fn sign(&self, sign: impl FnOnce() -> Result<Vec<u8>, Error>) -> Result<Vec<u8>, Error> {
    let _turn = lock(&self.refused.turn);
    if let Some(pin) = self.refused.refused() {
      let error = Error::General(pin.text.clone());
      self.set(Outcome::PinRefused(pin));
      return Err(error);
    }
    sign().inspect_err(|error| {
      let token = match error {
        Error::Other(other) => other.0.downcast_ref::<TokenError>(),
        _ => None,
      };
      let text = redact_pkcs11_pin(&token.map_or_else(|| error.to_string(), TokenError::to_string));
      self.set(match token {
        Some(token) if token.kind.is_pin() => {
          let pin = RefusedPin { kind: token.kind, text };
          self.refused.refuse(&pin);
          Outcome::PinRefused(pin)
        }
        Some(token) if token.kind == TokenErrorKind::TokenNotFound => Outcome::Gone,
        _ => Outcome::Failed(text),
      });
    })
  }
}

/// The identity of the token, watched for one connection.
pub struct Watched {
  pub inner: Arc<dyn ResolvesClientCert>,
  pub watch: Arc<Watch>,
}

impl fmt::Debug for Watched {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Watched")
  }
}

impl ResolvesClientCert for Watched {
  fn resolve(&self, hints: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
    let certified = self.inner.resolve(hints, schemes)?;
    let key = WatchedKey {
      inner: Arc::clone(&certified.key),
      watch: Arc::clone(&self.watch),
    };
    Some(Arc::new(CertifiedKey {
      cert: certified.cert.clone(),
      key: Arc::new(key),
      ocsp: certified.ocsp.clone(),
    }))
  }

  fn has_certs(&self) -> bool {
    self.inner.has_certs()
  }
}

#[derive(Debug)]
struct WatchedKey {
  inner: Arc<dyn SigningKey>,
  watch: Arc<Watch>,
}

impl SigningKey for WatchedKey {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    let Some(inner) = self.inner.choose_scheme(offered) else {
      self.watch.set(Outcome::NoScheme);
      return None;
    };
    Some(Box::new(WatchedSigner {
      inner,
      watch: Arc::clone(&self.watch),
    }))
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    self.inner.algorithm()
  }
}

#[derive(Debug)]
struct WatchedSigner {
  inner: Box<dyn Signer>,
  watch: Arc<Watch>,
}

impl Signer for WatchedSigner {
  fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
    self.watch.sign(|| self.inner.sign(message))
  }

  fn scheme(&self) -> SignatureScheme {
    self.inner.scheme()
  }
}

#[cfg(test)]
mod tests {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use gpapi::{
    testing::{Issued, issue, issue_for},
    utils::cng::FakeCard,
  };
  use gpst_core::Level;
  use openssl::{dsa::Dsa, pkey::PKey};

  use super::*;

  fn texts(certificate: &X509Ref) -> Vec<(Level, String)> {
    lines(certificate)
      .into_iter()
      .map(|line| (line.level, line.text))
      .collect()
  }

  #[test]
  fn the_certificate_and_its_end_get_their_lines() {
    let text = match cfg!(windows) {
      true => "Using a client certificate",
      false => "Using client certificate 'client'",
    };
    let using = (Level::Info, text.to_owned());
    let valid = issue("client", (-1, 61), None, false);
    assert_eq!(texts(&valid.cert), std::slice::from_ref(&using));

    let shown = |days| {
      let issued = issue("client", (-30, days), None, false);
      let lines = texts(&issued.cert);
      assert_eq!((lines.len(), &lines[1]), (2, &using));
      assert_eq!(lines[0].0, Level::Error);
      lines[0].1.clone()
    };
    assert!(shown(59).starts_with("Client certificate expires soon at: "));
    assert!(shown(-1).starts_with("Client certificate has expired at: "));
  }

  #[test]
  fn a_date_is_written_in_gmt() {
    let time = Asn1Time::from_unix(1_792_938_605).unwrap();
    assert_eq!(expiry(&time).unwrap().1, "Sun, 25 Oct 2026 14:30:05 GMT");
    let time = Asn1Time::from_unix(1_791_210_605).unwrap();
    assert_eq!(expiry(&time).unwrap().1, "Mon, 05 Oct 2026 14:30:05 GMT");
    let time = Asn1Time::from_unix(951_782_400).unwrap();
    let (left, date) = expiry(&time).unwrap();
    assert_eq!(date, "Tue, 29 Feb 2000 00:00:00 GMT");
    assert!(left < 0);
    for (text, shown) in [
      ("19691231235959Z", "Wed, 31 Dec 1969 23:59:59 GMT"),
      ("20991231235959Z", "Thu, 31 Dec 2099 23:59:59 GMT"),
      ("21000301000000Z", "Mon, 01 Mar 2100 00:00:00 GMT"),
      ("99991231235959Z", "Fri, 31 Dec 9999 23:59:59 GMT"),
    ] {
      assert_eq!(expiry(&Asn1Time::from_str(text).unwrap()).unwrap().1, shown);
    }
  }

  #[test]
  fn a_certificate_without_a_common_name_is_named_by_its_subject() {
    let mut name_of = openssl::x509::X509NameBuilder::new().unwrap();
    name_of.append_entry_by_text("O", "Example").unwrap();
    name_of.append_entry_by_text("OU", "Clients").unwrap();
    let mut builder = X509::builder().unwrap();
    builder.set_subject_name(&name_of.build()).unwrap();
    assert_eq!(name(&builder.build()), "O=Example,OU=Clients");
  }

  fn file(issued: &Issued) -> Source {
    Source::File {
      cert: Zeroizing::new(issued.cert.to_pem().unwrap()),
      key: Some(Zeroizing::new(issued.key.private_key_to_pem_pkcs8().unwrap())),
      password: None,
    }
  }

  #[test]
  fn a_key_no_library_signs_with_is_told_before_any_connection() {
    let ca = issue("CA", (-1, 30), None, true);
    let dsa = PKey::from_dsa(Dsa::generate(2048).unwrap()).unwrap();
    let client = issue_for(dsa, "client", (-1, 30), Some(&ca), false);
    let Err(error) = file(&client).open(&Refused::default()) else {
      panic!("a DSA key was taken");
    };
    let reason = "client key: DSA is not supported";
    assert_eq!(error, NoIdentity::Unsupported(reason.into()));

    let client = issue("client", (-1, 90), Some(&ca), false);
    let (identity, lines) = file(&client)
      .open(&Refused::default())
      .unwrap_or_else(|error| panic!("{error:?}"));
    assert!(matches!(identity, Identity::File(_)) && lines.len() == 1);
  }

  #[test]
  fn a_file_that_does_not_load_says_why_without_its_bytes() {
    let source = Source::File {
      cert: Zeroizing::new(b"-----BEGIN CERTIFICATE-----\nsecret\n-----END CERTIFICATE-----\n".to_vec()),
      key: None,
      password: Some(Zeroizing::new("hunter2".into())),
    };
    let Err(NoIdentity::Failed(text)) = source.open(&Refused::default()) else {
      panic!("a broken file was taken");
    };
    assert!(
      !text.is_empty() && !text.contains("secret") && !text.contains("hunter2"),
      "{text}"
    );
  }

  #[test]
  fn a_token_that_refused_the_pin_is_not_asked_again() {
    let refused = Refused::default();
    let token_error = |kind| Error::Other(rustls::OtherError(Arc::new(TokenError::new(kind, "C_Login failed"))));

    let watch = Watch::new(Arc::clone(&refused));
    watch
      .sign(|| {
        assert_eq!(refused.refused(), None, "told while the token signs");
        Err(token_error(TokenErrorKind::TokenRemoved))
      })
      .unwrap_err();
    assert!(matches!(watch.outcome(), Outcome::Failed(_)));
    watch
      .sign(|| Err(token_error(TokenErrorKind::TokenNotFound)))
      .unwrap_err();
    assert_eq!(watch.outcome(), Outcome::Gone);
    watch.sign(|| Ok(vec![1])).unwrap();
    watch
      .sign(|| Err(token_error(TokenErrorKind::PinIncorrect)))
      .unwrap_err();
    let told = RefusedPin {
      kind: TokenErrorKind::PinIncorrect,
      text: "Incorrect PIN: C_Login failed".into(),
    };
    assert_eq!(refused.refused().as_ref(), Some(&told));
    let told = Outcome::PinRefused(told);
    assert_eq!(watch.outcome(), told);

    let next = Watch::new(refused);
    next.sign(|| panic!("the token was asked again")).unwrap_err();
    assert_eq!(next.outcome(), told);
  }

  /// The rule about a refused PIN on a card in the calls of Windows, whether it
  /// looks at the PIN when it gets it or at the signature.
  #[test]
  fn a_pin_that_a_card_of_windows_refused_is_given_to_it_by_nobody_again() {
    for late in [false, true] {
      let card = FakeCard::new();
      card.card().pin = "another".into();
      card.card().late = late;
      let there = card.clone();
      // A new one each time, which knows nothing of the refusal.
      let identity = move || there.identity("the-card-that-refuses-the-engine", FakeCard::PIN);
      let look = identity.clone();
      let source = Source::Token {
        open: Arc::new(move || Ok(identity().client_cert_resolver()?)),
        present: Arc::new(move || look().present()),
      };
      let refused = Refused::default();
      let sign = || {
        let (Identity::Token(token), _) = source.open(&refused).map_err(|error| format!("{error:?}"))? else {
          panic!("not of a token");
        };
        let watched = Watched {
          inner: token.resolver,
          watch: Watch::new(Arc::clone(&refused)),
        };
        let signer = watched
          .resolve(&[], &SCHEMES)
          .unwrap()
          .key
          .choose_scheme(&SCHEMES)
          .unwrap();
        signer.sign(b"handshake").map_err(|error| error.to_string())
      };
      for _ in 0..4 {
        sign().unwrap_err();
        assert_eq!(
          refused.refused().unwrap().kind,
          TokenErrorKind::PinIncorrect,
          "late: {late}"
        );
      }
      let card = card.card();
      assert_eq!((card.pins_given, card.wrong_tries), (1, 1), "late: {late}");
    }
  }

  /// A token that never opens, and how often it was asked.
  fn closed(error: impl Fn() -> anyhow::Error + Send + Sync + 'static, there: bool) -> (Source, Arc<AtomicUsize>) {
    let asked = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&asked);
    let source = Source::Token {
      open: Arc::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
        Err(error())
      }),
      present: Arc::new(move || there),
    };
    (source, asked)
  }

  #[test]
  fn a_pin_refused_while_the_token_opens_is_not_given_again() {
    let not_opened = |source: &Source, refused: &Refused| match source.open(refused) {
      Ok(_) => panic!("it opened"),
      Err(error) => error,
    };
    for kind in [
      TokenErrorKind::PinIncorrect,
      TokenErrorKind::PinLocked,
      TokenErrorKind::PinRejected,
    ] {
      // The kind counts below other errors too, and without the token.
      let error = move || anyhow::Error::new(TokenError::new(kind, "C_Login failed")).context("Opening it failed");
      let (source, asked) = closed(error, false);
      let refused = Refused::default();
      let told = NoIdentity::PinRefused(RefusedPin {
        kind,
        text: format!("{:#}", error()),
      });
      assert_eq!(not_opened(&source, &refused), told);
      assert_eq!(not_opened(&source, &refused), told);
      assert_eq!(asked.load(Ordering::Relaxed), 1, "{kind:?}");
      // Nor for a signature.
      let watch = Watch::new(Arc::clone(&refused));
      watch.sign(|| panic!("the token was asked again")).unwrap_err();
      assert!(matches!(watch.outcome(), Outcome::PinRefused(_)));
    }

    // Any other failure can be over by the next attempt.
    type Failing = fn() -> anyhow::Error;
    let removed: Failing = || TokenError::new(TokenErrorKind::TokenRemoved, "C_Login failed").into();
    let absent: Failing = || TokenError::new(TokenErrorKind::TokenNotFound, "there is none").into();
    let broken: Failing = || TokenError::new(TokenErrorKind::TokenError, "C_Login failed").into();
    let other: Failing = || anyhow::anyhow!("no certificate at pkcs11:token=t?pin-value=1234");
    let gone = |text: &str| NoIdentity::Gone(text.to_owned());
    let failed = |text: &str| NoIdentity::Failed(text.to_owned());
    for (error, there, told) in [
      (removed, false, gone("The smart card was removed: C_Login failed")),
      (removed, true, failed("The smart card was removed: C_Login failed")),
      // The look that missed it waited for it, so nobody looks once more.
      (absent, true, gone("The smart card was removed: there is none")),
      (broken, true, failed("The smart card could not be read: C_Login failed")),
      (
        other,
        true,
        failed("no certificate at pkcs11:token=t?pin-value=[**********]"),
      ),
    ] {
      let (source, asked) = closed(error, there);
      let refused = Refused::default();
      assert_eq!(not_opened(&source, &refused), told);
      assert_eq!(not_opened(&source, &refused), told);
      assert_eq!(asked.load(Ordering::Relaxed), 2);
    }
  }
}
