//! A smart card in memory that does what Windows does with one, for tests of
//! the rule about a refused PIN. It counts what reaches the card.

use std::{
  collections::{HashMap, HashSet, VecDeque},
  io::{self, PipeReader, PipeWriter},
  panic,
  sync::{
    Arc, LazyLock, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicUsize, Ordering},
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

use super::{
  Call, Calls, CardIdentity, Code, Failure, PinCache, PinPolicy, process::Started, remote::Remote, serve::serve_over,
};
use crate::{
  testing::{Issued, issue, issue_for},
  utils::pkcs11::signer::Hash,
};

/// The cards that a [`super::CardIdentity`] finds, by the name of their key.
static INSERTED: LazyLock<Mutex<HashMap<String, FakeCard>>> = LazyLock::new(Mutex::default);
/// The number of the next process.
static PROCESSES: AtomicUsize = AtomicUsize::new(0);

/// Its clones are the same card, as one process has it.
#[derive(Clone)]
pub struct FakeCard {
  pub client: Arc<Issued>,
  pub ca: Arc<Issued>,
  card: Arc<Mutex<Card>>,
  process: Arc<FakeProcess>,
}

/// It counts itself among those of the card.
struct FakeProcess {
  number: usize,
  card: Arc<Mutex<Card>>,
}

/// What Windows keeps for one process.
struct Kept {
  pin: String,
  used: Instant,
  /// The PIN holds for one signature.
  for_one: bool,
}

/// What a test sets and reads.
pub struct Card {
  pub pin: String,
  /// What Windows does with the PIN.
  pub cache: PinCache,
  /// What the question for `cache` gives, in the place of the answer.
  pub cache_gives: Option<Code>,
  /// The PIN goes to the card with the first signature, not when it is given.
  pub late: bool,
  /// The words for a wrong PIN at a signature.
  pub says: Code,
  /// How long after its last use Windows loses the PIN, whatever `cache` says.
  pub loses_after: Option<Duration>,
  pub present: bool,
  /// What the next calls give, in the place of what they would do. The process of
  /// one that gives [`Code::PROCESS_ENDED`] ends, also when a thread plays it.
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
  /// How many processes had the card, and how many of them have it now.
  pub processes: usize,
  pub running: usize,
  at_once: usize,
  kept: HashMap<usize, Kept>,
  /// The processes before this one used the smart card service of Windows before it
  /// ended, and hear that ever since.
  first_with_service: usize,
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

  /// A card with the key of `client`.
  pub fn of(client: Issued, ca: Issued) -> Self {
    let card = Arc::new(Mutex::new(Card {
      pin: Self::PIN.into(),
      cache: PinCache::Normal,
      cache_gives: None,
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
      processes: 0,
      running: 0,
      at_once: 0,
      kept: HashMap::new(),
      first_with_service: 0,
    }));
    Self {
      client: Arc::new(client),
      ca: Arc::new(ca),
      process: FakeProcess::new(&card),
      card,
    }
  }

  /// The same card as another process has it.
  pub fn in_another_process(&self) -> Self {
    Self {
      process: FakeProcess::new(&self.card),
      ..self.clone()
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

  /// [`Self::insert`], and the certificate as a request names it.
  pub fn identity(&self, container: &str, pin: &str) -> CardIdentity {
    self.insert(container);
    let chain = self.chain().iter().map(|certificate| certificate.to_vec()).collect();
    CardIdentity::new(container, chain, pin)
  }

  /// The calls for the card that is inserted by then, each time as a process of its
  /// own. A thread plays that at the end of the same pipes.
  pub(super) fn remote(container: &str, leaf: &[u8]) -> Remote {
    let start = || {
      played(|from, to| {
        let _ = serve_over(from, to, |container, _| {
          let inserted = INSERTED.lock().unwrap_or_else(PoisonError::into_inner);
          inserted.get(container).map(Self::in_another_process)
        });
      })
    };
    Remote::new(start, Duration::from_secs(120), container, leaf)
  }

  /// The certificate of the client, for a chain.
  pub fn chain(&self) -> Vec<CertificateDer<'static>> {
    vec![self.client.cert.to_der().unwrap().into()]
  }

  /// Takes the card out, and Windows forgets its PIN.
  pub fn pull(&self) {
    let mut card = self.card();
    card.present = false;
    card.kept.clear();
  }

  /// Windows ends its smart card service, as with the last reader, and starts it for
  /// the next process that needs it.
  pub fn restart_service(&self) {
    let mut card = self.card();
    card.first_with_service = PROCESSES.load(Ordering::Relaxed);
    card.kept.clear();
  }

  /// The card, when a call of this process comes to it.
  fn reach(&self) -> Result<MutexGuard<'_, Card>, Code> {
    let mut card = self.card();
    card.threads.insert(thread::current().id());
    if self.process.number < card.first_with_service {
      Err(Code::SERVICE_STOPPED)
    } else if card.present {
      Ok(card)
    } else {
      Err(Code::NO_SMARTCARD)
    }
  }
}

/// `process` on a thread, in the place of a real one.
pub(super) fn played(process: impl FnOnce(PipeReader, PipeWriter) + Send + 'static) -> io::Result<Started> {
  let (input, to) = io::pipe()?;
  let (from, output) = io::pipe()?;
  thread::Builder::new().spawn(move || process(input, output))?;
  Ok(Started {
    to,
    from,
    process: None,
  })
}

impl FakeProcess {
  fn new(card: &Arc<Mutex<Card>>) -> Arc<Self> {
    let process = Self {
      number: PROCESSES.fetch_add(1, Ordering::Relaxed),
      card: Arc::clone(card),
    };
    let mut card = card.lock().unwrap();
    card.processes += 1;
    card.running += 1;
    Arc::new(process)
  }
}

impl Drop for FakeProcess {
  fn drop(&mut self) {
    if let Ok(mut card) = self.card.lock() {
      card.kept.remove(&self.number);
      card.running -= 1;
    }
  }
}

impl Default for FakeCard {
  fn default() -> Self {
    Self::new()
  }
}

impl Card {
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

  fn open(&self) -> Result<FakeKey, Failure> {
    let mut card = self.reach().map_err(|code| Call::OpenKey.failed(code))?;
    card.opened += 1;
    match card.open_gives.pop_front() {
      Some(code) => Err(Call::OpenKey.failed(code)),
      None => Ok(FakeKey(self.clone())),
    }
  }

  fn pin_cache(&self, _: &FakeKey) -> PinPolicy {
    let card = self.reach()?;
    card.cache_gives.map_or(Ok(card.cache), Err)
  }

  fn give_pin(&self, _: &FakeKey, pin: &str) -> Result<(), Code> {
    let mut card = self.reach()?;
    card.pins_given += 1;
    if let Some(code) = card.pin_gives.pop_front() {
      return Err(given(code, card));
    }
    if card.cache == PinCache::AlwaysPrompt {
      // Windows takes it, and does nothing with it.
      return Ok(());
    }
    let for_one = card.cache == PinCache::None;
    if for_one {
      card.try_pin(pin)?;
    }
    // Windows keeps it also when it is wrong.
    let kept = Kept {
      pin: pin.into(),
      used: Instant::now(),
      for_one,
    };
    card.kept.insert(self.process.number, kept);
    if card.late || for_one {
      Ok(())
    } else {
      card.try_pin(pin)
    }
  }

  fn sign(&self, _: &FakeKey, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    {
      let mut card = self.reach()?;
      card.asked += 1;
      if let Some(code) = card.sign_gives.pop_front() {
        return Err(given(code, card));
      }
      let loses_after = card.loses_after;
      let kept = card.kept.remove(&self.process.number);
      let kept = kept.filter(|kept| loses_after.is_none_or(|time| kept.used.elapsed() <= time));
      if card.cache == PinCache::AlwaysPrompt {
        return Err(Code::SILENT_CONTEXT);
      }
      let mut kept = kept.ok_or(Code::NOT_AUTHENTICATED)?;
      if !kept.for_one {
        kept.used = Instant::now();
        let pin = kept.pin.clone();
        card.kept.insert(self.process.number, kept);
        card.try_pin(&pin).map_err(|_| card.says)?;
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

fn given(code: Code, card: MutexGuard<'_, Card>) -> Code {
  drop(card);
  if code == Code::PROCESS_ENDED {
    // Without the message of a panic.
    panic::resume_unwind(Box::new(code));
  }
  code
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
