//! What each of the two, the user and the service, does with the key.

use std::{
  fmt::Display,
  sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
    mpsc,
  },
  thread,
  time::{Duration, Instant},
};

use gpapi::{
  testing::{certify, issue, verifies},
  utils::{
    cng::{Algorithm, Call, Calls, CardKey, Code, Failure, PinCache, PinPolicy, SoftwareKey},
    pkcs11::{TokenError, TokenErrorKind},
  },
};
use openssl::{error::ErrorStack, nid::Nid, pkey::Id, x509::X509};
use rustls::SignatureScheme;
use secrecy::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::{RemoteDesktop::ProcessIdToSessionId, Threading::GetCurrentProcessId};

/// One call, with what it gave.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
  pub what: String,
  pub ok: bool,
  /// The code, or what else there is to say.
  pub result: String,
  pub ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Part {
  pub steps: Vec<Step>,
  /// How often the card got the PIN.
  pub pins: u32,
  /// How many signatures fit the certificate.
  pub signatures: u32,
  /// What Windows runs it in: 0 is that of the services.
  pub session: u32,
  /// What the card gave the last time that a call failed since a signature.
  pub code: Option<i32>,
  /// Why it ended before its end.
  pub stopped: Option<String>,
  /// A call did not come back in time.
  pub hung: bool,
  /// How often the PIN was still in the memory of a dry run.
  pub left: Option<usize>,
}

impl Part {
  pub fn worked(&self) -> bool {
    self.stopped.is_none() && self.signatures > 0
  }

  /// The card got the PIN, and nobody knows whether it is right.
  pub fn unproven(&self) -> bool {
    self.pins > 0 && self.signatures == 0
  }

  pub fn failed(why: impl Into<String>) -> Self {
    Self {
      stopped: Some(why.into()),
      ..Self::default()
    }
  }
}

/// Before the last signature. Windows lets go of a card after 1.5 s, and resets
/// one that a program keeps for itself for 5 s. The next connection of a tunnel
/// comes long after that.
pub const PAUSE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 7 });

/// The signatures of each part. RSA begins with PKCS#1, which every card does:
/// once that worked the PIN is right, and a card without PSS can say so. The
/// last one comes after [`PAUSE`], and shows whether Windows still has the PIN.
pub fn schemes(certificate: &X509) -> Vec<SignatureScheme> {
  use SignatureScheme as S;
  let key = certificate.public_key().ok();
  if key.as_ref().is_some_and(|key| key.id() == Id::RSA) {
    return vec![S::RSA_PKCS1_SHA256, S::RSA_PSS_SHA256, S::RSA_PKCS1_SHA256];
  }
  let curve = key
    .and_then(|key| key.ec_key().ok())
    .and_then(|key| key.group().curve_name());
  match curve {
    Some(Nid::X9_62_PRIME256V1) => vec![S::ECDSA_NISTP256_SHA256; 2],
    Some(Nid::SECP384R1) => vec![S::ECDSA_NISTP384_SHA384; 2],
    Some(Nid::SECP521R1) => vec![S::ECDSA_NISTP521_SHA512; 2],
    _ => Vec::new(),
  }
}

/// How often the PIN can go to the card in one part. When Windows keeps it that
/// is once, and once more if Windows lost it.
pub fn most_pins(cache: PinPolicy, schemes: &[SignatureScheme]) -> u32 {
  match cache {
    Ok(PinCache::Normal) => 2,
    Ok(PinCache::AlwaysPrompt) => 0,
    _ => schemes.len() as u32,
  }
}

/// What one part has to do.
pub struct Work {
  pub leaf: Vec<u8>,
  pub pin: Zeroizing<String>,
  pub most_pins: u32,
}

/// Opens the key of the certificate, gives it the PIN and signs what is made
/// here, for `limit` at most. Everything ends at the first failure, but for a
/// card without PSS.
pub fn sign_all(calls: impl Calls, work: Work, limit: Duration, shown: bool) -> Part {
  let log = Log::new(shown);
  let own = log.clone();
  let ended = within(limit, move || {
    let recorded = Recorded {
      calls,
      log: own.clone(),
      most_pins: work.most_pins,
    };
    if let Err(error) = signatures(recorded, &work, &own) {
      // The words of the trial itself come before those of the library.
      let stopped = &mut own.lock().part.stopped;
      stopped.get_or_insert_with(|| error.to_string());
    }
  });
  log.part(ended.is_some())
}

fn signatures(calls: impl Calls, work: &Work, log: &Log) -> Result<(), TokenError> {
  let other = |error: ErrorStack| TokenError::new(TokenErrorKind::TokenError, error.to_string());
  let certificate = X509::from_der(&work.leaf).map_err(other)?;
  let key = CardKey::new(calls, &work.leaf, &work.pin)?;
  let schemes = schemes(&certificate);
  for (index, scheme) in schemes.iter().copied().enumerate() {
    if index + 1 == schemes.len() {
      log.pause();
    }
    let message = message().map_err(other)?;
    let signature = match key.sign(scheme, &message) {
      Ok(signature) => signature,
      Err(error) if scheme == SignatureScheme::RSA_PSS_SHA256 && error.kind == TokenErrorKind::TokenError => {
        log.note("go on without PSS", true, "the card would need TLS 1.2");
        continue;
      }
      Err(error) => return Err(error),
    };
    if !verifies(&certificate, scheme, &message, &signature) {
      log.note("check the signature", false, "WRONG");
      let wrong = "a signature does not fit the certificate";
      return Err(TokenError::new(TokenErrorKind::TokenError, wrong));
    }
    log.note("check the signature", true, "right");
    let part = &mut log.lock().part;
    part.signatures += 1;
    part.code = None;
  }
  Ok(())
}

fn message() -> Result<Vec<u8>, ErrorStack> {
  let mut random = [0; 32];
  openssl::rand::rand_bytes(&mut random)?;
  Ok([b"GP Client, trial of a smart card: ".as_slice(), &random].concat())
}

/// Opens the key and signs without a PIN, at once and after [`PAUSE`], for `limit`
/// at most. `calls` are those of a process that got no PIN, while another one of the
/// same user has it. No call here can cost a try of the PIN.
pub fn sign_without_a_pin(calls: impl Calls, leaf: &[u8], limit: Duration, shown: bool) -> Part {
  let log = Log::new(shown);
  let recorded = Recorded {
    calls,
    log: log.clone(),
    most_pins: 0,
  };
  let certificate = X509::from_der(leaf).ok();
  let scheme = certificate.as_ref().and_then(|leaf| schemes(leaf).first().copied());
  let own = log.clone();
  let ended = within(limit, move || {
    let Ok(key) = recorded.open() else {
      return;
    };
    for pause in [false, true] {
      if pause {
        own.pause();
      }
      let (Some(scheme), Ok(message)) = (scheme, message()) else {
        return;
      };
      // The kinds of key in `schemes` have one hash for each of their schemes.
      let digest = match scheme {
        SignatureScheme::ECDSA_NISTP384_SHA384 => openssl::sha::sha384(&message).to_vec(),
        SignatureScheme::ECDSA_NISTP521_SHA512 => openssl::sha::sha512(&message).to_vec(),
        _ => openssl::sha::sha256(&message).to_vec(),
      };
      if recorded.sign(&key, scheme, &digest).is_ok() {
        own.lock().part.signatures += 1;
      }
    }
  });
  log.part(ended.is_some())
}

#[expect(unsafe_code, reason = "asks for the session of the process")]
fn session() -> u32 {
  let mut session = u32::MAX;
  // SAFETY: a number for the call to fill.
  unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut session) };
  session
}

/// What was done, in its order.
#[derive(Clone)]
pub struct Log {
  entries: Arc<Mutex<Entries>>,
  shown: bool,
}

struct Entries {
  part: Part,
  /// The call that has not come back yet.
  pending: Option<(String, Instant)>,
}

impl Log {
  pub fn new(shown: bool) -> Self {
    let part = Part {
      session: session(),
      ..Part::default()
    };
    Self {
      entries: Arc::new(Mutex::new(Entries { part, pending: None })),
      shown,
    }
  }

  fn lock(&self) -> MutexGuard<'_, Entries> {
    self.entries.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// All of it. When the work has not `ended`, its last call is in it too.
  pub fn part(&self, ended: bool) -> Part {
    let mut entries = self.lock();
    if !ended {
      if let Some((what, start)) = entries.pending.take() {
        self.add(&mut entries, what, false, "NO ANSWER", start);
      }
      entries.part.hung = true;
      entries.part.code = None;
      entries.part.stopped = Some("Windows or the card did not answer in time".into());
    }
    entries.part.clone()
  }

  fn add(&self, entries: &mut Entries, what: String, ok: bool, result: &str, start: Instant) {
    let step = Step {
      what,
      ok,
      result: result.into(),
      ms: start.elapsed().as_millis() as u64,
    };
    if self.shown {
      println!("  {}", crate::report::line(&step));
    }
    entries.part.steps.push(step);
  }

  fn pause(&self) {
    let start = Instant::now();
    thread::sleep(PAUSE);
    self.add(
      &mut self.lock(),
      "wait".into(),
      true,
      "so that Windows lets go of the card",
      start,
    );
  }

  fn note(&self, what: &str, ok: bool, result: &str) {
    self.add(&mut self.lock(), what.into(), ok, result, Instant::now());
  }

  fn call<T, E: Copy + Display + Into<Code>>(&self, what: &str, call: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let start = Instant::now();
    self.lock().pending = Some((what.into(), start));
    let result = call();
    let entries = &mut *self.lock();
    // Without it nobody waits for the call any more.
    if entries.pending.take().is_some() {
      let text = result.as_ref().err().map_or("ok".into(), E::to_string);
      if let Err(failure) = &result {
        let code: Code = (*failure).into();
        entries.part.code = Some(code.0);
      }
      self.add(entries, what.into(), result.is_ok(), &text, start);
    }
    result
  }
}

/// The calls of `calls`, each written down, and never more PINs than promised.
pub struct Recorded<C> {
  pub calls: C,
  pub log: Log,
  pub most_pins: u32,
}

impl<C> Recorded<C> {
  /// Nothing more goes to the card once the time is over. The key signs nothing
  /// more after this code.
  fn goes_on(&self) -> Result<(), Code> {
    let hung = self.log.lock().part.hung;
    if hung { Err(Code::CANCELLED_BY_USER) } else { Ok(()) }
  }
}

impl<C: Calls> Calls for Recorded<C> {
  type Key = C::Key;

  fn open(&self) -> Result<C::Key, Failure> {
    self.goes_on().map_err(|code| Call::Open.failed(code))?;
    self.log.call("open the key", || self.calls.open())
  }

  fn pin_cache(&self, key: &C::Key) -> PinPolicy {
    self.calls.pin_cache(key)
  }

  fn give_pin(&self, key: &C::Key, pin: &str) -> Result<(), Code> {
    self.goes_on()?;
    // A wrong PIN costs one try, whatever the driver says of it.
    let proven = self.log.lock().part.signatures > 0;
    let most = if proven { self.most_pins } else { self.most_pins.min(1) };
    if self.log.lock().part.pins >= most {
      self.log.note("give the PIN", false, "NOT given");
      let why = "the card would get the PIN more often than promised, so the trial ended itself";
      self.log.lock().part.stopped = Some(why.into());
      return Err(Code::CANCELLED_BY_USER);
    }
    self.log.lock().part.pins += 1;
    self.log.call("give the PIN", || self.calls.give_pin(key, pin))
  }

  fn sign(&self, key: &C::Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    self.goes_on()?;
    let what = format!("sign, {}", crate::report::scheme(scheme));
    self.log.call(&what, || self.calls.sign(key, scheme, digest))
  }
}

/// What `work` gives, or nothing when it takes longer than `limit`. Then it goes
/// on by itself, so the process has to end soon.
pub fn within<T: Send + 'static>(limit: Duration, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
  let (sender, result) = mpsc::channel();
  thread::spawn(move || {
    let _ = sender.send(work());
  });
  result.recv_timeout(limit).ok()
}

/// How long a call hangs in a dry run.
const HANGS: Duration = Duration::from_secs(3600);

/// What goes wrong in a dry run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
  Refuse,
  Hang,
}

/// The card of a dry run: a key in software that is not stored.
#[derive(Clone)]
pub struct DryCard {
  key: SoftwareKey,
  pub fault: Option<Fault>,
  /// It signs only then, as a card does.
  given: Arc<AtomicBool>,
}

impl DryCard {
  /// With its certificate.
  pub fn new(algorithm: Algorithm, fault: Option<Fault>) -> Result<(Self, Vec<u8>), String> {
    let key = SoftwareKey::new(algorithm).map_err(|code| code.to_string())?;
    let authority = issue("dry run", (-1, 1), None, true);
    let certificate = certify(&key.public_key(), "dry run", (-1, 1), &authority);
    let der = certificate.to_der().map_err(|error| error.to_string())?;
    let given = Arc::default();
    Ok((Self { key, fault, given }, der))
  }
}

impl Calls for DryCard {
  type Key = <SoftwareKey as Calls>::Key;

  fn open(&self) -> Result<Self::Key, Failure> {
    self.key.open()
  }

  fn pin_cache(&self, _: &Self::Key) -> PinPolicy {
    Ok(PinCache::Normal)
  }

  /// The PIN stays here. For a key in software Windows sends it on to another
  /// process, and the message with it stays in memory.
  fn give_pin(&self, _: &Self::Key, _: &str) -> Result<(), Code> {
    match self.fault {
      Some(Fault::Refuse) => Err(Code::WRONG_CHV),
      Some(Fault::Hang) => {
        thread::sleep(HANGS);
        Ok(())
      }
      None => {
        self.given.store(true, Ordering::Relaxed);
        Ok(())
      }
    }
  }

  fn sign(&self, key: &Self::Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    if !self.given.load(Ordering::Relaxed) {
      return Err(Code::SILENT_CONTEXT);
    }
    self.key.sign(key, scheme, digest)
  }
}

#[cfg(test)]
mod tests {
  use std::collections::VecDeque;

  use gpapi::utils::cng::FakeCard;

  use super::*;
  use crate::report::Report;

  const PIN: &str = "dry-run";

  fn run(algorithm: Algorithm, fault: Option<Fault>, most_pins: u32) -> Part {
    let (card, leaf) = DryCard::new(algorithm, fault).unwrap();
    let work = Work {
      leaf,
      pin: Zeroizing::new(PIN.into()),
      most_pins,
    };
    let limit = match fault {
      Some(Fault::Hang) => Duration::from_millis(500),
      _ => Duration::from_secs(60),
    };
    sign_all(card, work, limit, false)
  }

  #[test]
  fn every_kind_of_key_signs_with_one_pin() {
    for (algorithm, signatures) in [(Algorithm::Rsa, 3), (Algorithm::P256, 2), (Algorithm::P384, 2)] {
      let part = run(algorithm, None, 2);
      assert!(part.worked(), "{algorithm:?}: {part:?}");
      assert_eq!((part.pins, part.signatures), (1, signatures), "{algorithm:?}");
      // To open the key, the PIN, the pause, and each signature with its check.
      assert_eq!(part.steps.len() as u32, 3 + 2 * signatures);
      assert!(part.steps.iter().all(|step| step.ok));
      let wait = &part.steps[part.steps.len() - 3];
      assert_eq!(wait.what, "wait", "before the last signature");
      assert!(wait.ms >= PAUSE.as_millis() as u64, "{wait:?}");
    }
  }

  #[test]
  fn a_refusal_ends_everything() {
    let part = run(Algorithm::Rsa, Some(Fault::Refuse), 2);
    assert!(!part.worked());
    assert_eq!((part.pins, part.signatures, part.steps.len()), (1, 0, 2), "{part:?}");
    assert!(part.unproven() && part.stopped.unwrap().contains("SCARD_W_WRONG_CHV"));
  }

  #[test]
  fn the_card_gets_no_more_pins_than_promised() {
    let part = run(Algorithm::Rsa, None, 0);
    assert_eq!((part.pins, part.signatures), (0, 0), "{part:?}");
    assert!(part.stopped.is_some());
    let schemes = [SignatureScheme::RSA_PKCS1_SHA256; 3];
    for (cache, most) in [
      (Ok(PinCache::Normal), 2),
      (Ok(PinCache::None), 3),
      (Ok(PinCache::Timed(10)), 3),
      (Err(Code::BAD_FLAGS), 3),
      (Ok(PinCache::AlwaysPrompt), 0),
    ] {
      assert_eq!(most_pins(cache, &schemes), most, "{cache:?}");
    }
  }

  #[test]
  fn the_pin_is_given_once_until_a_signature_came_of_it() {
    let card = FakeCard::new();
    let recorded = Recorded {
      calls: card.clone(),
      log: Log::new(false),
      most_pins: 2,
    };
    let key = recorded.open().unwrap();
    let give = || recorded.give_pin(&key, FakeCard::PIN);
    give().unwrap();
    assert_eq!(give(), Err(Code::CANCELLED_BY_USER));
    recorded.log.lock().part.signatures = 1;
    give().unwrap();
    assert_eq!(give(), Err(Code::CANCELLED_BY_USER));
    assert_eq!(card.card().pins_given, 2);

    // A card that says at the first signature that it had no PIN.
    let card = FakeCard::new();
    card.card().sign_gives.push_back(Code::NOT_AUTHENTICATED);
    let part = sign_all(card.clone(), work(&card), Duration::from_secs(60), false);
    assert_eq!((part.pins, part.worked()), (1, false), "{part:?}");
    assert_eq!(card.card().pins_given, 1);
  }

  /// Whoever runs it again with a wrong PIN is on the way to a locked card.
  fn warned(part: Part) -> bool {
    let report = Report {
      user: Some(part),
      ..Report::default()
    };
    report.text().contains("the PIN can be wrong")
  }

  #[test]
  fn a_pin_that_no_signature_came_of_gets_a_warning_whatever_the_reason() {
    for says in [
      Code::WRONG_CHV,
      Code::NOT_AUTHENTICATED,
      Code::PIN_CACHE_EXPIRED,
      Code::NO_PIN_CACHE,
      Code::RESET_CARD,
      Code::REMOVED_CARD,
      Code::NO_SERVICE,
      Code::SILENT_CONTEXT,
    ] {
      let card = FakeCard::new();
      card.card().pin = "another".into();
      card.card().late = true;
      card.card().says = says;
      let part = sign_all(card.clone(), work(&card), Duration::from_secs(60), false);
      assert_eq!((part.pins, card.card().wrong_tries), (1, 1), "{says}");
      assert!(warned(part), "{says}");
    }
    assert!(!warned(run(Algorithm::P256, None, 2)));
    assert!(!warned(run(Algorithm::P256, None, 0)), "the card got no PIN");
  }

  /// What the trial says when the user signs, the card is still there at the
  /// end, and that of the service gives `codes` for its first signatures.
  fn verdict(codes: &[Option<Code>]) -> String {
    let card = FakeCard::new();
    let calls = Failing(card.clone(), Mutex::new(codes.to_vec().into()));
    let service = sign_all(calls, work(&card), Duration::from_secs(60), false);
    let report = Report {
      user: Some(Part {
        signatures: 2,
        ..Part::default()
      }),
      service: Some(service),
      still_there: true,
      ..Report::default()
    };
    report.conclusion()
  }

  /// The card of `0`, whose signatures give these codes first.
  struct Failing(FakeCard, Mutex<VecDeque<Option<Code>>>);

  impl Calls for Failing {
    type Key = <FakeCard as Calls>::Key;

    fn open(&self) -> Result<Self::Key, Failure> {
      self.0.open()
    }

    fn pin_cache(&self, key: &Self::Key) -> PinPolicy {
      self.0.pin_cache(key)
    }

    fn give_pin(&self, key: &Self::Key, pin: &str) -> Result<(), Code> {
      self.0.give_pin(key, pin)
    }

    fn sign(&self, key: &Self::Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
      match self.1.lock().unwrap().pop_front().flatten() {
        Some(code) => Err(code),
        None => self.0.sign(key, scheme, digest),
      }
    }
  }

  #[test]
  fn a_passing_failure_of_the_service_does_not_speak_for_design_b() {
    for code in [
      Code::RESET_CARD,
      Code::REMOVED_CARD,
      Code::NOT_AUTHENTICATED,
      Code::PIN_CACHE_EXPIRED,
      Code::NO_PIN_CACHE,
      Code::SHARING_VIOLATION,
      Code::COMM_ERROR,
      Code::WRONG_CHV,
      Code(0x1234),
    ] {
      let verdict = verdict(&[Some(code)]);
      assert!(verdict.starts_with("NOT KNOWN"), "{code}: {verdict}");
      assert!(verdict.contains(&code.to_string()), "{code}: {verdict}");
    }
  }

  #[test]
  fn a_service_that_signed_once_speaks_for_design_a() {
    let failed = verdict(&[None, Some(Code::COMM_ERROR)]);
    assert!(failed.starts_with("DESIGN A WORKS IN PART"), "{failed}");
    let worked = verdict(&[]);
    assert!(worked.starts_with("DESIGN A WORKS."), "{worked}");
    assert!(worked.contains("Windows kept its PIN"), "{worked}");
    let lost = verdict(&[None, Some(Code::NOT_AUTHENTICATED)]);
    assert!(lost.starts_with("DESIGN A WORKS."), "{lost}");
    assert!(lost.contains("Windows lost its PIN"), "{lost}");
  }

  #[test]
  fn what_only_a_service_runs_into_speaks_for_design_b() {
    for code in [Code::SILENT_CONTEXT, Code::PERM, Code::SECURITY_VIOLATION] {
      let verdict = verdict(&[Some(code)]);
      assert!(verdict.starts_with("DESIGN B"), "{code}: {verdict}");
      assert!(verdict.contains(&code.to_string()), "{code}: {verdict}");
    }
  }

  /// The second process of the user, for which `calls` stand.
  fn other(calls: impl Calls, leaf: &[u8]) -> (Part, String) {
    let part = sign_without_a_pin(calls, leaf, Duration::from_secs(60), false);
    assert_eq!(part.pins, 0, "{part:?}");
    let report = Report {
      other: Some(part.clone()),
      ..Report::default()
    };
    (part, report.pin_of_a_process())
  }

  #[test]
  fn a_process_without_a_pin_shows_whose_the_pin_is() {
    let card = FakeCard::new();
    let leaf = card.chain()[0].to_vec();
    assert!(sign_all(card.clone(), work(&card), Duration::from_secs(60), false).worked());
    let (part, says) = other(card.in_another_process(), &leaf);
    assert_eq!(part.signatures, 0, "{part:?}");
    // To open the key, a signature, the pause and one more.
    assert_eq!(part.steps.len(), 4, "{part:?}");
    assert!(says.starts_with("THE PIN IS OF ONE PROCESS"), "{says}");
    // As if Windows kept it for all of them.
    let (part, says) = other(card.clone(), &leaf);
    assert_eq!(part.signatures, 2, "{part:?}");
    assert!(says.starts_with("THE PIN IS NOT OF ONE PROCESS"), "{says}");
    assert_eq!(card.card().pins_given, 1);
    assert_eq!(card.card().wrong_tries, 0);

    let (dry, leaf) = DryCard::new(Algorithm::Rsa, None).unwrap();
    let (_, says) = other(dry, &leaf);
    assert!(says.starts_with("THE PIN IS OF ONE PROCESS"), "{says}");

    card.pull();
    let (_, says) = other(card.in_another_process(), &card.chain()[0]);
    assert!(says.starts_with("NOT KNOWN"), "{says}");
    assert!(says.contains("SCARD_E_NO_SMARTCARD"), "{says}");
  }

  #[test]
  fn the_trial_says_in_its_own_words_that_it_stopped_by_itself() {
    let stopped = run(Algorithm::P256, None, 0).stopped.unwrap();
    assert!(stopped.contains("more often than promised"), "{stopped}");
  }

  /// `card` with its right PIN.
  fn work(card: &FakeCard) -> Work {
    Work {
      leaf: card.chain()[0].to_vec(),
      pin: Zeroizing::new(FakeCard::PIN.into()),
      most_pins: 2,
    }
  }

  /// A tunnel connects again long after the login. What Windows forgot by then
  /// the trial has to see.
  #[test]
  fn a_pin_that_windows_loses_after_a_moment_is_seen() {
    for (loses_after, pins) in [(Some(Duration::from_millis(500)), 2), (None, 1)] {
      let card = FakeCard::new();
      card.card().loses_after = loses_after;
      let part = sign_all(card.clone(), work(&card), Duration::from_secs(60), false);
      assert!(part.worked(), "{part:?}");
      assert_eq!((part.pins, part.signatures), (pins, 2), "{part:?}");
    }
  }

  #[test]
  fn what_hangs_ends_at_its_limit_and_its_pin_is_counted() {
    let part = run(Algorithm::Rsa, Some(Fault::Hang), 2);
    assert!(part.hung && !part.worked(), "{part:?}");
    assert_eq!((part.pins, part.steps.len()), (1, 2), "{part:?}");
    let last = part.steps.last().unwrap();
    assert_eq!(
      (&*last.what, last.ok, &*last.result),
      ("give the PIN", false, "NO ANSWER")
    );
    assert!(warned(part));
    assert_eq!(within(Duration::from_secs(60), || 1), Some(1));
  }

  #[test]
  fn nothing_in_a_part_shows_the_pin() {
    for fault in [None, Some(Fault::Refuse)] {
      let part = run(Algorithm::P256, fault, 2);
      assert!(!serde_json::to_string(&part).unwrap().contains(PIN));
    }
  }
}
