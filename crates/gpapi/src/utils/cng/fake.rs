//! A smart card in memory that does what Windows does with one, for tests of
//! the rule about a refused PIN. It counts what reaches the card.

use std::{
  collections::{HashMap, HashSet, VecDeque},
  mem,
  sync::{
    Arc, LazyLock, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicU32, Ordering},
  },
  thread::{self, ThreadId},
  time::{Duration, Instant},
};

use openssl::{
  ecdsa::EcdsaSig,
  md::Md,
  pkey::{Id, PKey, Private},
  pkey_ctx::PkeyCtx,
  rsa::{Padding, Rsa},
  sign::RsaPssSaltlen,
};
use rustls::{SignatureScheme, pki_types::CertificateDer};

use super::{Calls, CardPin, Code, PinCache};
use crate::{
  testing::{Issued, issue, issue_for},
  utils::pkcs11::signer::Hash,
};

/// The cards that a [`super::CardIdentity`] finds, by the name of their key.
static INSERTED: LazyLock<Mutex<HashMap<String, FakeCard>>> = LazyLock::new(Mutex::default);

/// Its clones are the same card.
#[derive(Clone)]
pub struct FakeCard {
  pub client: Arc<Issued>,
  pub ca: Arc<Issued>,
  card: Arc<Mutex<Card>>,
}

/// What a test sets and reads.
pub struct Card {
  pub pin: String,
  pub cache: Option<PinCache>,
  /// What the card says of its PIN: another one for each card.
  pub names: Option<CardPin>,
  /// The PIN goes to the card with the first signature, not when it is given.
  pub late: bool,
  /// The words for a wrong PIN at a signature.
  pub says: Code,
  /// How long after its last use Windows loses the PIN, whatever `cache` says.
  pub loses_after: Option<Duration>,
  pub present: bool,
  /// What the next calls give, in the place of what they would do.
  pub open_gives: VecDeque<Code>,
  pub pin_gives: VecDeque<Code>,
  pub sign_gives: VecDeque<Code>,
  /// What each signature with PSS gives.
  pub pss_gives: Option<Code>,
  /// How often the key was opened, and closed again.
  pub opened: usize,
  pub closed: usize,
  /// How often the program gave a PIN.
  pub pins_given: usize,
  /// How often a wrong PIN came to the card. It locks after a few.
  pub wrong_tries: usize,
  /// How often a signature was asked for.
  pub asked: usize,
  pub signed_for: Vec<SignatureScheme>,
  pub threads: HashSet<ThreadId>,
  pub most_at_once: usize,
  at_once: usize,
  /// What Windows keeps for this process.
  kept: Option<String>,
  used: Instant,
  /// The PIN holds for one signature.
  for_one: bool,
}

impl FakeCard {
  pub const PIN: &str = "a-test-pin";

  /// A card with a key on P-256.
  pub fn new() -> Self {
    let ca = issue("ca", (-1, 1), None, true);
    let client = issue("client", (-1, 1), Some(&ca), false);
    Self::of(client, ca)
  }

  pub fn with_rsa() -> Self {
    let ca = issue("ca", (-1, 1), None, true);
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    Self::of(issue_for(key, "client", (-1, 1), Some(&ca), false), ca)
  }

  /// The same card with a certificate for another of its keys.
  pub fn with_another_key(&self) -> Self {
    Self {
      client: Arc::new(issue("another client", (-1, 1), Some(&self.ca), false)),
      ..self.clone()
    }
  }

  fn of(client: Issued, ca: Issued) -> Self {
    static CARDS: AtomicU32 = AtomicU32::new(0);
    let card = CARDS.fetch_add(1, Ordering::Relaxed).to_le_bytes().to_vec();
    Self {
      client: Arc::new(client),
      ca: Arc::new(ca),
      card: Arc::new(Mutex::new(Card {
        pin: Self::PIN.into(),
        cache: Some(PinCache::Normal),
        names: Some(CardPin { card, id: 1 }),
        late: false,
        says: Code::WRONG_CHV,
        loses_after: None,
        present: true,
        open_gives: VecDeque::new(),
        pin_gives: VecDeque::new(),
        sign_gives: VecDeque::new(),
        pss_gives: None,
        opened: 0,
        closed: 0,
        pins_given: 0,
        wrong_tries: 0,
        asked: 0,
        signed_for: Vec::new(),
        threads: HashSet::new(),
        most_at_once: 0,
        at_once: 0,
        kept: None,
        used: Instant::now(),
        for_one: false,
      })),
    }
  }

  pub fn card(&self) -> MutexGuard<'_, Card> {
    self.card.lock().unwrap()
  }

  /// Lets a [`super::CardIdentity`] with this `container` find the card. The
  /// tests of a program share the names.
  pub fn insert(&self, container: &str) {
    let mut inserted = INSERTED.lock().unwrap_or_else(PoisonError::into_inner);
    inserted.insert(container.into(), self.clone());
  }

  pub(super) fn inserted(container: &str) -> Option<Self> {
    let inserted = INSERTED.lock().unwrap_or_else(PoisonError::into_inner);
    inserted.get(container).cloned()
  }

  /// The certificate of the client, for a chain.
  pub fn chain(&self) -> Vec<CertificateDer<'static>> {
    vec![self.client.cert.to_der().unwrap().into()]
  }

  /// Takes the card out, and Windows forgets its PIN.
  pub fn pull(&self) {
    let mut card = self.card();
    card.present = false;
    card.kept = None;
  }
}

impl Default for FakeCard {
  fn default() -> Self {
    Self::new()
  }
}

impl Card {
  fn there(&mut self) -> Result<(), Code> {
    self.threads.insert(thread::current().id());
    if self.present { Ok(()) } else { Err(Code::NO_SMARTCARD) }
  }

  fn try_pin(&mut self, pin: &str) -> Result<(), Code> {
    if pin == self.pin {
      return Ok(());
    }
    self.wrong_tries += 1;
    Err(Code::WRONG_CHV)
  }
}

/// The key while it is open.
pub struct FakeKey(FakeCard);

impl Drop for FakeKey {
  fn drop(&mut self) {
    if let Ok(mut card) = self.0.card.lock() {
      card.threads.insert(thread::current().id());
      card.closed += 1;
    }
  }
}

impl Calls for FakeCard {
  type Key = FakeKey;

  fn open(&self) -> Result<FakeKey, Code> {
    let mut card = self.card();
    card.there()?;
    card.opened += 1;
    match card.open_gives.pop_front() {
      Some(code) => Err(code),
      None => Ok(FakeKey(self.clone())),
    }
  }

  fn pin_cache(&self, _: &FakeKey) -> Option<PinCache> {
    self.card().cache
  }

  fn card_pin(&self, _: &FakeKey) -> Option<CardPin> {
    self.card().names.clone()
  }

  fn give_pin(&self, _: &FakeKey, pin: &str) -> Result<(), Code> {
    let mut card = self.card();
    card.there()?;
    card.pins_given += 1;
    if let Some(code) = card.pin_gives.pop_front() {
      return Err(code);
    }
    if card.cache == Some(PinCache::None) {
      card.try_pin(pin)?;
      card.for_one = true;
      return Ok(());
    }
    // Windows keeps it also when it is wrong.
    card.kept = Some(pin.into());
    card.used = Instant::now();
    if card.late { Ok(()) } else { card.try_pin(pin) }
  }

  fn sign(&self, _: &FakeKey, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    {
      let mut card = self.card();
      card.there()?;
      card.asked += 1;
      if let Some(code) = card.sign_gives.pop_front() {
        return Err(code);
      }
      let used = mem::replace(&mut card.used, Instant::now());
      if card.loses_after.is_some_and(|time| used.elapsed() > time) {
        card.kept = None;
      }
      match card.kept.clone() {
        Some(pin) => card.try_pin(&pin).map_err(|_| card.says)?,
        None if mem::take(&mut card.for_one) => {}
        None => return Err(Code::NOT_AUTHENTICATED),
      }
      let pss = !matches!(
        scheme,
        SignatureScheme::RSA_PKCS1_SHA256 | SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::RSA_PKCS1_SHA512
      );
      if let Some(code) = card.pss_gives.filter(|_| pss && self.client.key.id() == Id::RSA) {
        return Err(code);
      }
      card.at_once += 1;
      card.most_at_once = card.most_at_once.max(card.at_once);
    }
    thread::yield_now();
    let mut card = self.card();
    card.at_once -= 1;
    card.signed_for.push(scheme);
    Ok(signature(&self.client.key, scheme, digest))
  }
}

/// What CNG gives for `digest`.
fn signature(key: &PKey<Private>, scheme: SignatureScheme, digest: &[u8]) -> Vec<u8> {
  use SignatureScheme as S;
  if let Ok(key) = key.ec_key() {
    let length = key.group().degree().div_ceil(8) as i32;
    let signature = EcdsaSig::sign(digest, &key).unwrap();
    let numbers = [signature.r(), signature.s()].map(|number| number.to_vec_padded(length).unwrap());
    return numbers.concat();
  }
  let hash = match Hash::of(scheme).unwrap() {
    Hash::Sha256 => Md::sha256(),
    Hash::Sha384 => Md::sha384(),
    Hash::Sha512 => Md::sha512(),
  };
  let mut signer = PkeyCtx::new(key).unwrap();
  signer.sign_init().unwrap();
  if matches!(scheme, S::RSA_PSS_SHA256 | S::RSA_PSS_SHA384 | S::RSA_PSS_SHA512) {
    signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    signer.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).unwrap();
  } else {
    signer.set_rsa_padding(Padding::PKCS1).unwrap();
  }
  signer.set_signature_md(hash).unwrap();
  let mut signature = Vec::new();
  signer.sign_to_vec(digest, &mut signature).unwrap();
  signature
}
