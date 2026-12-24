//! The client certificate whose key is on a smart card, through the calls of
//! Windows for keys (CNG). It does there what `pkcs11` does with a module, and
//! its failures are the same [`TokenError`]s.
//!
//! No call can show a window, so the PIN comes from the caller. A card locks
//! after a few wrong PINs. Therefore a PIN that it refused is not given again,
//! and the key signs nothing more: Windows keeps the PIN of a process by itself,
//! and could offer the wrong one once more. Nobody knows whether a PIN is right
//! until a signature came of it. Before that the card does not get it again, and
//! a failure that does not explain itself counts as a refusal.
//!
//! After a signature its PIN stays known here until the process ends, as it does
//! to Windows, and another one is refused without a PIN for the card. Each user can
//! give three others, and then no PIN of that user is taken any more: this process
//! must not be a way to guess the PIN that the card would lock after. All of this
//! goes by the PIN as the card names it, or by the key on the card, and never by
//! the certificate, which can be any that the caller sends.

use std::{
  collections::HashMap,
  fmt, mem,
  sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, mpsc},
  thread,
};

use cryptoki::object::KeyType;
use log::{debug, info, warn};
use openssl::{pkey::Id, x509::X509};
use public::PublicKey;
use rustls::{
  SignatureAlgorithm, SignatureScheme,
  client::ResolvesClientCert,
  pki_types::CertificateDer,
  sign::{CertifiedKey, Signer, SigningKey},
};
use secrecy::{ExposeSecret, SecretString};

use super::{
  guesses::Guesses,
  pkcs11::{
    StaticClientCertResolver, TokenError, TokenErrorKind, identity,
    signer::{Hash, KeyKind, KeySession, only_in_tls12},
  },
};

#[cfg(windows)]
mod calls;
mod card;
mod code;
#[cfg(any(test, feature = "test-support"))]
mod fake;
mod public;
#[cfg(all(windows, any(test, feature = "test-support")))]
mod software;
#[cfg(windows)]
pub mod store;
#[cfg(test)]
mod tests;

#[cfg(windows)]
pub use calls::SmartCard;
pub use card::CardIdentity;
pub use code::Code;
#[cfg(any(test, feature = "test-support"))]
pub use fake::FakeCard;
#[cfg(all(windows, any(test, feature = "test-support")))]
pub use software::{Algorithm, SoftwareKey};

/// How long Windows keeps the PIN of a key, as the driver of the card says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinCache {
  /// As long as the process runs.
  Normal,
  /// For so many seconds.
  Timed(u32),
  /// Not at all: the card gets the PIN for each signature.
  None,
  /// Not at all, and only a window of Windows can ask for it.
  AlwaysPrompt,
}

/// A PIN of a card, which can be that of several keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CardPin {
  /// What the card calls itself.
  pub card: Vec<u8>,
  /// Which of its PINs.
  pub id: u32,
}

/// The calls for one key. None may show a window. They are made one at a time,
/// all on one thread.
pub trait Calls: Send + Sync + 'static {
  type Key: Send + 'static;

  /// It takes no PIN, and gives only a key with the public key of the certificate.
  fn open(&self) -> Result<Self::Key, Code>;

  fn pin_cache(&self, key: &Self::Key) -> Option<PinCache>;

  /// The PIN of `key`, when the card says which one that is.
  fn card_pin(&self, key: &Self::Key) -> Option<CardPin>;

  fn give_pin(&self, key: &Self::Key, pin: &str) -> Result<(), Code>;

  /// Signs `digest`, made with the hash of `scheme`. An ECDSA signature is its
  /// two numbers, one after the other.
  fn sign(&self, key: &Self::Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code>;
}

/// The call that failed, for the text of an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
  Open,
  PinCache,
  GivePin,
  Sign,
}

impl fmt::Display for Call {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Open => "NCryptOpenKey",
      Self::PinCache => "the PIN policy of the card",
      Self::GivePin => "NCryptSetProperty",
      Self::Sign => "NCryptSignHash",
    })
  }
}

/// What this process knows of the cards, whoever opened a key. Only a card that has
/// the key adds to it.
#[derive(Default)]
struct Known {
  keys: HashMap<PublicKey, KnownKey>,
  pins: HashMap<PinOf, KnownPin>,
  /// How often a card refused a PIN, whichever.
  refusals: u64,
}

#[derive(Default)]
struct KnownKey {
  /// Whether it signs with RSA-PSS. Each trial can take a touch on the card.
  pss: Option<bool>,
  pin: Option<PinOf>,
}

/// Which PIN it is.
#[derive(Clone, PartialEq, Eq, Hash)]
enum PinOf {
  Card(CardPin),
  /// That of this key, for a card that does not say more.
  Key(PublicKey),
}

#[derive(Default)]
struct KnownPin {
  /// The last refusal: how many there were by then, and what the card said.
  refused: Option<(u64, TokenError)>,
  /// The PIN that a key signed with last. Windows keeps that one for the process,
  /// and nobody knows whether it would look at another.
  signed_with: Option<SecretString>,
  guesses: Guesses,
}

/// The same for every PIN that [`KnownPin::allow`] refuses, also for the right one
/// after too many others.
const OTHER_PIN: &str = "this is not the PIN that it took before, or there were too many others. If the PIN \
                         was changed, or this one is right, restart the computer";

impl Known {
  /// Which PIN `key` has. When the card says it only now and then, the key keeps
  /// the one that it had, as another one would come without its guesses.
  fn pin_of(&mut self, key: &PublicKey, card: Option<CardPin>) -> PinOf {
    let last = &mut self.keys.entry(key.clone()).or_default().pin;
    let pin = match (last.take(), card) {
      (Some(last @ PinOf::Key(_)), _) | (Some(last), None) => last,
      (_, Some(card)) => PinOf::Card(card),
      (None, None) => PinOf::Key(key.clone()),
    };
    last.insert(pin).clone()
  }
}

impl KnownPin {
  /// Refuses another PIN than the one that signed. The card has no part in it, so
  /// this is no refusal of the PIN by the card.
  fn allow(&mut self, user: u32, pin: &SecretString) -> Result<(), TokenError> {
    let first = self.signed_with.as_ref().unwrap_or(pin);
    if self.guesses.allow(user, first.expose_secret() == pin.expose_secret()) {
      Ok(())
    } else {
      Err(unusable(OTHER_PIN))
    }
  }
}

static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Mutex::default);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Job = Box<dyn FnOnce() + Send>;

/// Has `job` done by the thread that makes every call to a card, after the ones
/// before it: drivers keep things for each thread. It does not wait for it.
fn queue(job: Job) -> Result<(), TokenError> {
  static JOBS: LazyLock<mpsc::Sender<Job>> = LazyLock::new(|| {
    let (sender, jobs) = mpsc::channel::<Job>();
    let run = move || jobs.into_iter().for_each(|job| job());
    if let Err(error) = thread::Builder::new().name("smart-card".into()).spawn(run) {
      warn!("No thread for the smart card: {error}");
    }
    sender
  });
  JOBS.send(job).map_err(|_| ended())
}

fn ended() -> TokenError {
  unusable("the thread for the smart card has ended")
}

/// [`queue`], and waits for what `job` gives.
fn on_card_thread<T: Send + 'static>(
  job: impl FnOnce() -> Result<T, TokenError> + Send + 'static,
) -> Result<T, TokenError> {
  let (sender, result) = mpsc::sync_channel(1);
  let job = move || {
    let _ = sender.send(job());
  };
  queue(Box::new(job))?;
  result.recv().map_err(|_| ended())?
}

/// Opens the key and closes it again, without a PIN, and tells how long Windows
/// keeps its PIN. It waits for a signature that is being made.
pub fn look_at(calls: impl Calls) -> Result<Option<PinCache>, Code> {
  let look = move || Ok(calls.open().map(|key| calls.pin_cache(&key)));
  on_card_thread(look).unwrap_or(Err(Code::FAIL))
}

/// Whether the card with the key is there.
pub fn card_present(calls: impl Calls) -> bool {
  look_at(calls).is_ok()
}

/// The client certificate `chain`, the leaf first and without the root, whose
/// key `calls` reaches. It opens the key, and finds out whether an RSA key signs
/// with PSS, once for each process. The card gets `pin` with the first signature,
/// so that can be the one of a handshake. `user` is who gave it: a number that no
/// other user of this process has.
///
/// As with `pkcs11::client_cert_resolver`, a signature blocks its thread for as
/// long as the card or a touch on it takes, and only one is made at a time. When
/// it fails, its `rustls::Error` carries a [`TokenError`].
pub fn client_cert_resolver(
  calls: impl Calls,
  chain: Vec<CertificateDer<'static>>,
  pin: &str,
  user: u32,
) -> Result<Arc<dyn ResolvesClientCert>, TokenError> {
  let leaf = chain.first().ok_or_else(|| unusable("no client certificate"))?;
  let key = CardKey::open(calls, leaf, pin, user)?;
  let pss = key.signs_pss()?;
  let certified = Arc::new(CertifiedKey::new(chain, Arc::new(CngKey { key, pss })));
  Ok(Arc::new(StaticClientCertResolver { certified }))
}

fn unusable(detail: impl Into<String>) -> TokenError {
  TokenError::new(TokenErrorKind::TokenError, detail)
}

/// A key on a card, with its PIN.
pub struct CardKey<C: Calls>(Arc<Inner<C>>);

impl<C: Calls> Clone for CardKey<C> {
  fn clone(&self) -> Self {
    Self(Arc::clone(&self.0))
  }
}

struct Inner<C: Calls> {
  calls: C,
  pin: SecretString,
  /// Who gave it. It goes into no log and no error.
  user: u32,
  kind: KeyKind,
  public: PublicKey,
  /// How many refusals there were when this PIN came, see [`Known::refusals`].
  refusals: u64,
  state: Mutex<State<C::Key>>,
}

struct State<K> {
  session: KeySession<Open<K>>,
  /// The card got the PIN, and no signature came of it since.
  unproven: bool,
}

/// Why there is no signature.
enum Failed {
  At(Call, Code),
  /// The card would get the PIN again while it is unproven.
  Unproven,
  /// Before the card got the PIN: another one signed, see [`KnownPin::allow`], or
  /// the card refused one since this one came.
  Refused(TokenError),
}

struct Open<K> {
  key: K,
  pin: PinOf,
  /// Windows has the PIN for the next signature.
  given: bool,
  /// The card gets the PIN for each signature.
  each_time: bool,
}

impl<C: Calls> CardKey<C> {
  /// Opens the key of the certificate `leaf`, in DER, for `user`, see
  /// [`client_cert_resolver`]. The card gets `pin` with the first signature:
  /// Windows holds on to the card for a moment only.
  pub fn open(calls: C, leaf: &[u8], pin: &str, user: u32) -> Result<Self, TokenError> {
    if pin.is_empty() || pin.contains('\0') {
      return Err(unusable("a PIN is required for the smart card"));
    }
    let parsed = X509::from_der(leaf).map_err(|_| unusable("the client certificate cannot be read"))?;
    let key = Self(Arc::new(Inner {
      calls,
      pin: pin.into(),
      user,
      kind: kind(&parsed)?,
      public: PublicKey::of(&parsed).ok_or_else(|| unusable("the client certificate has no key to sign with"))?,
      refusals: lock(&KNOWN).refusals,
      state: Mutex::new(State {
        session: KeySession::Lost,
        unproven: false,
      }),
    }));
    let inner = Arc::clone(&key.0);
    on_card_thread(move || inner.run(None))?;
    Ok(key)
  }

  /// Signs `message` for `scheme`, as TLS wants it.
  pub fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, TokenError> {
    let kind = self.0.kind;
    let hash = Hash::of(scheme).ok_or_else(|| TokenError::unsupported_key(kind.to_string()))?;
    let mut digest = hash.digest(message)?;
    if let KeyKind::Ecdsa(curve) = kind {
      digest.truncate(curve.bytes());
    }
    let inner = Arc::clone(&self.0);
    kind.signature(on_card_thread(move || inner.run(Some((scheme, &digest))))?)
  }

  /// Whether the key signs in TLS 1.3, which takes only PSS from an RSA key. A
  /// trial signature finds out, once for each process.
  pub fn signs_pss(&self) -> Result<bool, TokenError> {
    let known = || lock(&KNOWN).keys.get(&self.0.public).and_then(|key| key.pss);
    if !matches!(self.0.kind, KeyKind::Rsa(_)) {
      return Ok(true);
    }
    if let Some(pss) = known() {
      return Ok(pss);
    }
    let pss = match self.sign(SignatureScheme::RSA_PSS_SHA256, b"trial") {
      Ok(_) => true,
      Err(error) if error.unsupported_algorithm().is_some() => false,
      Err(error) => return Err(error),
    };
    if !pss {
      debug!("The smart card does not sign with RSA-PSS");
    }
    lock(&KNOWN).keys.entry(self.0.public.clone()).or_default().pss = Some(pss);
    Ok(pss)
  }
}

impl<C: Calls> Drop for Inner<C> {
  /// To close the key is a call to the card as well, and nobody waits for it.
  fn drop(&mut self) {
    let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
    if let KeySession::Open(open) = mem::replace(&mut state.session, KeySession::Lost) {
      let _ = queue(Box::new(move || drop(open)));
    }
  }
}

/// The kind of the key of `certificate`, when CNG signs with it.
fn kind(certificate: &X509) -> Result<KeyKind, TokenError> {
  let key_type = match certificate.public_key().map(|key| key.id()) {
    Ok(Id::RSA) => KeyType::RSA,
    Ok(Id::EC) => KeyType::EC,
    Ok(Id::ED25519) => return Err(TokenError::unsupported_key(KeyKind::Ed25519.to_string())),
    _ => return Err(TokenError::unsupported_key("the key of the certificate".into())),
  };
  identity::kind(key_type, Some(certificate)).map_err(TokenError::unsupported_key)
}

impl<C: Calls> Inner<C> {
  /// Opens the key, where that has to be, and gives the PIN and signs `what`.
  /// The card never gets the PIN after a refusal, nor twice without a signature
  /// in between.
  fn run(&self, what: Option<(SignatureScheme, &[u8])>) -> Result<Vec<u8>, TokenError> {
    let state = &mut *lock(&self.state);
    let mut open = match mem::replace(&mut state.session, KeySession::Lost) {
      KeySession::Open(open) => Some(open),
      KeySession::Lost => None,
      KeySession::Refused(error) => {
        state.session = KeySession::Refused(error.clone());
        return Err(error);
      }
    };
    let mut first_try = true;
    let mut removed = None;
    loop {
      let (call, code) = match self.attempt(&mut open, &mut state.unproven, what) {
        Ok(signature) => {
          state.session = open.map_or(KeySession::Lost, KeySession::Open);
          return Ok(signature);
        }
        Err(Failed::At(call, code)) => (call, code),
        Err(Failed::Unproven) => {
          let why = "no signature came of it, so the card does not get it again";
          return Err(self.refuse(state, open, TokenError::new(TokenErrorKind::PinRejected, why)));
        }
        Err(Failed::Refused(error)) => {
          state.session = KeySession::Refused(error.clone());
          return Err(error);
        }
      };
      warn!("{call} failed: {code}");
      let error = |kind| TokenError::new(kind, detail(call, code));
      if let Some(kind) = refusal(call, code, state.unproven) {
        return Err(self.refuse(state, open, error(kind)));
      }
      let once_more = mem::take(&mut first_try);
      match code {
        // The card can be back, or another program reset it.
        Code::REMOVED_CARD if once_more => {
          removed = Some(error(TokenErrorKind::TokenRemoved));
          open = None;
        }
        Code::RESET_CARD if once_more => open = None,
        // Windows has the PIN no more.
        Code::NOT_AUTHENTICATED | Code::PIN_CACHE_EXPIRED | Code::NO_PIN_CACHE | Code::SILENT_CONTEXT
          if once_more && call == Call::Sign =>
        {
          if let Some(open) = &mut open {
            open.given = false;
            open.each_time |= code == Code::NO_PIN_CACHE;
          }
        }
        code if code.is_removed() => return Err(error(TokenErrorKind::TokenRemoved)),
        Code::CANCELLED_BY_USER => {
          let error = error(TokenErrorKind::TokenError);
          state.session = KeySession::Refused(error.clone());
          return Err(error);
        }
        Code::UNSUPPORTED_FEATURE | Code::NOT_SUPPORTED if call == Call::Sign => {
          // A card that gets the PIN each time has looked at it, and refused no
          // more than this way to sign.
          state.unproven &= open.as_ref().is_some_and(|open| open.given);
          state.session = open.map_or(KeySession::Lost, KeySession::Open);
          let what = what.map_or("signing".to_string(), |(scheme, _)| {
            format!("{} with {scheme:?}", self.kind)
          });
          return Err(TokenError::unsupported_key(what));
        }
        _ => return Err(removed.unwrap_or_else(|| error(TokenErrorKind::TokenError))),
      }
      info!("Trying the smart card once more");
    }
  }

  /// Every PIN goes to the card here.
  fn attempt(
    &self,
    slot: &mut Option<Open<C::Key>>,
    unproven: &mut bool,
    what: Option<(SignatureScheme, &[u8])>,
  ) -> Result<Vec<u8>, Failed> {
    let open = slot.take().map_or_else(|| self.open_key(), Ok)?;
    let open = slot.insert(open);
    {
      let mut known = lock(&KNOWN);
      let known = known.pins.entry(open.pin.clone()).or_default();
      // Windows can have a wrong one now in the place of this.
      if let Some((_, error)) = known.refused.as_ref().filter(|(number, _)| *number > self.refusals) {
        return Err(Failed::Refused(error.clone()));
      }
      // Without a signature of its own, Windows may sign with the PIN of another key.
      if !open.given || *unproven {
        known.allow(self.user, &self.pin).map_err(Failed::Refused)?;
      }
    }
    let Some((scheme, digest)) = what else {
      return Ok(Vec::new());
    };
    if !open.given {
      if mem::replace(unproven, true) {
        return Err(Failed::Unproven);
      }
      match self.calls.give_pin(&open.key, self.pin.expose_secret()) {
        Ok(()) => {}
        Err(Code::NO_PIN_CACHE) => open.each_time = true,
        Err(code) => return Err(Failed::At(Call::GivePin, code)),
      }
    }
    open.given = !open.each_time;
    let signature = self
      .calls
      .sign(&open.key, scheme, digest)
      .map_err(|code| Failed::At(Call::Sign, code))?;
    *unproven = false;
    let mut known = lock(&KNOWN);
    let known = known.pins.entry(open.pin.clone()).or_default();
    known.signed_with = Some(self.pin.clone());
    known.guesses.proved(self.user);
    Ok(signature)
  }

  fn open_key(&self) -> Result<Open<C::Key>, Failed> {
    let key = self.calls.open().map_err(|code| Failed::At(Call::Open, code))?;
    let (cache, pin) = (self.calls.pin_cache(&key), self.calls.card_pin(&key));
    let says = if pin.is_some() { "it says" } else { "it does not say" };
    debug!("The PIN policy of the smart card: {cache:?}, and {says} which PIN the key has");
    if cache == Some(PinCache::AlwaysPrompt) {
      // Windows would take the PIN, ask nobody whether it is right, and fail.
      return Err(Failed::At(Call::PinCache, Code::SILENT_CONTEXT));
    }
    let pin = lock(&KNOWN).pin_of(&self.public, pin);
    Ok(Open {
      key,
      pin,
      given: false,
      each_time: cache == Some(PinCache::None),
    })
  }

  /// Nothing more goes to the card, from this key or another one with its PIN.
  fn refuse(&self, state: &mut State<C::Key>, open: Option<Open<C::Key>>, error: TokenError) -> TokenError {
    if let Some(open) = open {
      let known = &mut *lock(&KNOWN);
      known.refusals += 1;
      let pin = known.pins.entry(open.pin).or_default();
      pin.refused = Some((known.refusals, error.clone()));
      pin.signed_with = None;
    }
    state.session = KeySession::Refused(error.clone());
    error
  }
}

/// How the card refused the PIN, when it did or may have done so.
fn refusal(call: Call, code: Code, unproven: bool) -> Option<TokenErrorKind> {
  match code {
    Code::WRONG_CHV | Code::INVALID_CHV => return Some(TokenErrorKind::PinIncorrect),
    Code::CHV_BLOCKED => return Some(TokenErrorKind::PinLocked),
    // Nothing came to the card, or it says something else than a refusal.
    Code::CANCELLED_BY_USER => return None,
    code if code.is_removed() => return None,
    _ => {}
  }
  let open_question = match call {
    Call::Open | Call::PinCache => false,
    Call::GivePin => true,
    Call::Sign => unproven && !matches!(code, Code::UNSUPPORTED_FEATURE | Code::NOT_SUPPORTED),
  };
  open_question.then_some(TokenErrorKind::PinRejected)
}

/// The text of an error, which never has the PIN in it.
fn detail(call: Call, code: Code) -> String {
  let why = match code {
    Code::SILENT_CONTEXT => ": Windows wants to ask for the PIN in a window of its own",
    Code::NO_SERVICE => ": the smart card service of Windows does not run, as when there is no reader",
    Code::BAD_KEYSET => ": the key of the chosen certificate is not on the card that is in",
    Code::BAD_PUBLIC_KEY => ": the card has another key by that name than the one of the certificate",
    _ => "",
  };
  format!("{call} returned {code}{why}")
}

/// The key as rustls uses it.
struct CngKey<C: Calls> {
  key: CardKey<C>,
  /// Else it is offered in TLS 1.2 only, see `pkcs11::protocol_versions`.
  pss: bool,
}

impl<C: Calls> fmt::Debug for CngKey<C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "CngKey({})", self.key.0.kind)
  }
}

struct CngSigner<C: Calls> {
  key: CardKey<C>,
  scheme: SignatureScheme,
}

impl<C: Calls> fmt::Debug for CngSigner<C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "CngSigner({:?})", self.scheme)
  }
}

impl<C: Calls> SigningKey for CngKey<C> {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    let schemes = self.key.0.kind.schemes(offered).into_iter();
    let scheme = schemes
      .filter(|scheme| self.pss || only_in_tls12(*scheme))
      .find(|scheme| offered.contains(scheme))?;
    Some(Box::new(CngSigner {
      key: self.key.clone(),
      scheme,
    }))
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    match self.key.0.kind {
      KeyKind::Rsa(_) => SignatureAlgorithm::RSA,
      KeyKind::Ecdsa(_) => SignatureAlgorithm::ECDSA,
      KeyKind::Ed25519 => SignatureAlgorithm::ED25519,
    }
  }
}

impl<C: Calls> Signer for CngSigner<C> {
  fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    let signed = self.key.sign(self.scheme, message);
    signed.map_err(|error| rustls::Error::Other(rustls::OtherError(Arc::new(error))))
  }

  fn scheme(&self) -> SignatureScheme {
    self.scheme
  }
}
