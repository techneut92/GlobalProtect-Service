//! The client certificate whose key is on a smart card, through the calls of
//! Windows for keys (CNG). It does there what `pkcs11` does with a module, and
//! its failures are the same [`TokenError`]s.
//!
//! Windows keeps the PIN of a card for a process, and has no call to forget it.
//! So each [`CardIdentity`] has its calls made by a process of its own
//! ([`serve`](mod@serve)), which ends with it. The next connection gives the card
//! its PIN again, also when it is another one by then.
//!
//! No window can open, so the PIN comes from the caller: each call that could need
//! one is silent, see [`Calls`]. A card locks after a few wrong PINs. Therefore a
//! PIN that it refused is not given again by the same identity, whose key signs
//! nothing more. Nobody knows whether a PIN is right until a signature came of it.
//! Before that the card does not get it again, and a failure that does not explain
//! itself counts as a refusal, such as the end of the process.

use std::{
  collections::HashMap,
  fmt, mem,
  sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
  time::{Duration, Instant},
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

use super::pkcs11::{
  StaticClientCertResolver, TokenError, TokenErrorKind, identity,
  signer::{Hash, KeyKind, KeySession, only_in_tls12},
};

#[cfg(windows)]
mod calls;
mod card;
mod code;
#[cfg(any(test, feature = "test-support"))]
mod fake;
mod process;
mod public;
mod remote;
mod serve;
#[cfg(all(windows, any(test, feature = "test-support")))]
mod software;
#[cfg(windows)]
pub mod store;
#[cfg(test)]
mod tests;
mod wire;

#[cfg(windows)]
pub use calls::SmartCard;
pub use card::{COMMAND, CardIdentity};
pub use code::{Call, Code, Failure};
#[cfg(any(test, feature = "test-support"))]
pub use fake::FakeCard;
pub use remote::Remote;
pub use serve::serve;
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

/// What the driver of a card says of its PIN, or why that is not known.
pub type PinPolicy = Result<PinCache, Code>;

/// The calls for one key. [`CardKey`] makes them one at a time. None shows a window:
/// giving the PIN and signing are silent, so where Windows needs one they fail. What
/// only reads of an open key never needs one, and can refuse to be silent.
pub trait Calls: Send + Sync + 'static {
  type Key: Send + 'static;

  /// It takes no PIN, and gives only a key with the public key of the certificate.
  fn open(&self) -> Result<Self::Key, Failure>;

  /// It takes no PIN either.
  fn pin_cache(&self, key: &Self::Key) -> PinPolicy;

  fn give_pin(&self, key: &Self::Key, pin: &str) -> Result<(), Code>;

  /// Signs `digest`, made with the hash of `scheme`. An ECDSA signature is its
  /// two numbers, one after the other.
  fn sign(&self, key: &Self::Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code>;
}

/// The key as the first of `kinds` that `open` finds. When it is none, the failure is
/// that of the kind that came furthest, and the first of those.
#[cfg(any(windows, test))]
fn open_as_one_of<K>(kinds: &[u32], open: impl Fn(u32) -> Result<K, Failure>) -> Result<K, Failure> {
  let mut furthest = Call::Open.failed(Code::NO_KEY);
  for kind in kinds {
    match open(*kind) {
      Err(failure) if failure.code.is_removed() => return Err(failure),
      Err(failure) if failure.call > furthest.call => furthest = failure,
      Err(_) => {}
      Ok(key) => return Ok(key),
    }
  }
  Err(furthest)
}

/// How long after the computer woke up a card that is not there can still come back.
/// Its reader and the smart card service of Windows need a moment then. The tunnel
/// tries at once, after about 10 s and after about 30 s.
const WAKES: Duration = Duration::from_secs(25);

/// The sleep of the computer, in which a card seems to be gone.
#[derive(Clone, Copy)]
enum Sleep {
  /// It goes to sleep, or its wake-up is not known yet.
  Now,
  Until(Instant),
}

impl Sleep {
  fn hides_a_card(self) -> bool {
    match self {
      Self::Now => true,
      Self::Until(woke) => woke.elapsed() < WAKES,
    }
  }
}

/// Whether a key signs with RSA-PSS. Each trial can take a touch on the card, so this
/// is known for as long as this process runs. Only a card that has the key says it.
static SIGNS_PSS: LazyLock<Mutex<HashMap<PublicKey, bool>>> = LazyLock::new(Mutex::default);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Opens the key and closes it again, without a PIN.
pub fn look_at(calls: &impl Calls) -> Result<PinPolicy, Failure> {
  Ok(calls.pin_cache(&calls.open()?))
}

fn unusable(detail: impl Into<String>) -> TokenError {
  TokenError::new(TokenErrorKind::TokenError, detail)
}

/// A key on a card, with its PIN. Its clones are the same key: when the card refuses
/// the PIN to one, none gives it again.
pub struct CardKey<C: Calls>(Arc<Inner<C>>);

impl<C: Calls> Clone for CardKey<C> {
  fn clone(&self) -> Self {
    Self(Arc::clone(&self.0))
  }
}

struct Inner<C: Calls> {
  calls: C,
  pin: SecretString,
  kind: KeyKind,
  public: PublicKey,
  state: Mutex<State<C::Key>>,
  /// The last one.
  sleep: Mutex<Option<Sleep>>,
}

struct State<K> {
  session: KeySession<Open<K>>,
  /// The card got the PIN, and no signature came of it since.
  unproven: bool,
}

/// Why there is no signature.
enum Failed {
  At(Failure),
  /// The card would get the PIN again while it is unproven.
  Unproven,
}

impl From<Failure> for Failed {
  fn from(failure: Failure) -> Self {
    Self::At(failure)
  }
}

struct Open<K> {
  key: K,
  /// Windows has the PIN for the next signature.
  given: bool,
  /// The card gets the PIN for each signature.
  each_time: bool,
}

impl<C: Calls> CardKey<C> {
  /// The key of the certificate `leaf`, in DER. It makes no call: the key opens when
  /// it is needed, and the card gets `pin` with the first signature, since Windows
  /// holds on to the card for a moment only.
  pub fn new(calls: C, leaf: &[u8], pin: &str) -> Result<Self, TokenError> {
    if pin.is_empty() || pin.contains('\0') {
      return Err(unusable("a PIN is required for the smart card"));
    }
    let parsed = X509::from_der(leaf).map_err(|_| unusable("the client certificate cannot be read"))?;
    Ok(Self(Arc::new(Inner {
      calls,
      pin: pin.into(),
      kind: kind(&parsed)?,
      public: PublicKey::of(&parsed).ok_or_else(|| unusable("the client certificate has no key to sign with"))?,
      state: Mutex::new(State {
        session: KeySession::Lost,
        unproven: false,
      }),
      sleep: Mutex::default(),
    })))
  }

  /// The client certificate `chain`, the leaf first and without the root, with this
  /// key. It opens the key, and finds out whether an RSA key signs with PSS, once for
  /// each process. Without that the first signature is the one of a handshake.
  ///
  /// As with `pkcs11::client_cert_resolver`, a signature blocks its thread for as
  /// long as the card or a touch on it takes, and only one is made at a time. When
  /// it fails, its `rustls::Error` carries a [`TokenError`].
  pub fn resolver(&self, chain: Vec<CertificateDer<'static>>) -> Result<Arc<dyn ResolvesClientCert>, TokenError> {
    self.0.run(None)?;
    let (key, pss) = (self.clone(), self.signs_pss()?);
    let certified = Arc::new(CertifiedKey::new(chain, Arc::new(CngKey { key, pss })));
    Ok(Arc::new(StaticClientCertResolver { certified }))
  }

  /// Whether the card with the key is there. It gets no PIN for this, and a signature
  /// that is being made goes first. Only a failure that says that this card is not in
  /// counts, and when it is still so at a second look: it can be back, or another
  /// program reset it.
  pub fn present(&self) -> bool {
    let _state = lock(&self.0.state);
    let look = || look_at(&self.0.calls).err();
    let doubtful = |failure: &Failure| failure.is_without_card() || failure.code == Code::RESET_CARD;
    let gone = look().filter(doubtful).and_then(|_| look());
    let Some(gone) = gone.filter(|failure| failure.is_without_card()) else {
      return true;
    };
    let hidden = lock(&self.0.sleep).is_some_and(Sleep::hides_a_card);
    let but = if hidden { ", but the computer just woke up" } else { "" };
    warn!("The smart card is not there: {gone}{but}");
    hidden
  }

  /// The computer goes to sleep. This waits for nothing, and nor does [`Self::woke`].
  pub fn sleeps(&self) {
    *lock(&self.0.sleep) = Some(Sleep::Now);
  }

  pub fn woke(&self) {
    *lock(&self.0.sleep) = Some(Sleep::Until(Instant::now()));
  }

  /// Signs `message` for `scheme`, as TLS wants it.
  pub fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, TokenError> {
    let kind = self.0.kind;
    let hash = Hash::of(scheme).ok_or_else(|| TokenError::unsupported_key(kind.to_string()))?;
    let mut digest = hash.digest(message)?;
    if let KeyKind::Ecdsa(curve) = kind {
      digest.truncate(curve.bytes());
    }
    kind.signature(self.0.run(Some((scheme, &digest)))?)
  }

  /// Whether the key signs in TLS 1.3, which takes only PSS from an RSA key. A
  /// trial signature finds out, once for each process.
  pub fn signs_pss(&self) -> Result<bool, TokenError> {
    if !matches!(self.0.kind, KeyKind::Rsa(_)) {
      return Ok(true);
    }
    if let Some(pss) = lock(&SIGNS_PSS).get(&self.0.public) {
      return Ok(*pss);
    }
    let pss = match self.sign(SignatureScheme::RSA_PSS_SHA256, b"trial") {
      Ok(_) => true,
      Err(error) if error.unsupported_algorithm().is_some() => false,
      Err(error) => return Err(error),
    };
    if !pss {
      debug!("The smart card does not sign with RSA-PSS");
    }
    lock(&SIGNS_PSS).insert(self.0.public.clone(), pss);
    Ok(pss)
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
  /// in between, or the word of its driver that it does not sign that way.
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
      let failure = match self.attempt(&mut open, &mut state.unproven, what) {
        Ok(signature) => {
          state.session = open.map_or(KeySession::Lost, KeySession::Open);
          return Ok(signature);
        }
        Err(Failed::At(failure)) => failure,
        Err(Failed::Unproven) => {
          let why = "no signature came of it, so the card does not get it again";
          return Err(state.refuse(TokenError::new(TokenErrorKind::PinRejected, why)));
        }
      };
      warn!("The smart card failed: {failure}");
      let Failure { call, code } = failure;
      let error = |kind| TokenError::new(kind, detail(failure, kind));
      if let Some(kind) = refusal(failure, state.unproven) {
        return Err(state.refuse(error(kind)));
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
        code if code.is_unsupported() && call == Call::Sign => {
          // A card that gets the PIN each time has looked at it, and refused no more
          // than this way to sign.
          if code.is_unsupported_by_card() {
            state.unproven &= open.as_ref().is_some_and(|open| open.given);
          }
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
        Err(code) => return Err(Call::GivePin.failed(code).into()),
      }
    }
    open.given = !open.each_time;
    let signature = self.calls.sign(&open.key, scheme, digest);
    let signature = signature.map_err(|code| Call::Sign.failed(code))?;
    *unproven = false;
    Ok(signature)
  }

  fn open_key(&self) -> Result<Open<C::Key>, Failure> {
    let key = self.calls.open()?;
    let cache = self.calls.pin_cache(&key);
    match cache {
      // Windows would take the PIN, ask nobody whether it is right, and fail.
      Ok(PinCache::AlwaysPrompt) => return Err(Call::PinCache.failed(Code::ONLY_IN_A_WINDOW)),
      Ok(cache) => debug!("The PIN policy of the smart card: {cache:?}"),
      // Then it goes as if Windows keeps the PIN. When it does not, a signature fails
      // without it, and the rule in `attempt` decides whether the card gets it again.
      Err(code) => warn!(
        "The PIN policy of the smart card is not known: {}",
        Call::PinCache.failed(code)
      ),
    }
    Ok(Open {
      key,
      given: false,
      each_time: cache == Ok(PinCache::None),
    })
  }
}

impl<K> State<K> {
  /// Nothing more goes to the card with this PIN.
  fn refuse(&mut self, error: TokenError) -> TokenError {
    self.session = KeySession::Refused(error.clone());
    error
  }
}

/// How the card refused the PIN, when it did or may have done so.
fn refusal(Failure { call, code }: Failure, unproven: bool) -> Option<TokenErrorKind> {
  match code {
    Code::WRONG_CHV | Code::INVALID_CHV => return Some(TokenErrorKind::PinIncorrect),
    Code::CHV_BLOCKED => return Some(TokenErrorKind::PinLocked),
    // Nothing came to the card.
    code if code.is_removed() => return None,
    _ => {}
  }
  let open_question = match call {
    Call::GivePin => true,
    Call::Sign => code == Code::CANCELLED_BY_USER || unproven && !code.is_unsupported(),
    _ => false,
  };
  open_question.then_some(TokenErrorKind::PinRejected)
}

/// The text of an error, which never has the PIN in it.
fn detail(failure: Failure, kind: TokenErrorKind) -> String {
  let unknown = kind == TokenErrorKind::PinRejected && failure.code.own().is_some();
  let more = if unknown {
    ". Whether the PIN is right is not known"
  } else {
    ""
  };
  format!("{failure}{more}")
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
