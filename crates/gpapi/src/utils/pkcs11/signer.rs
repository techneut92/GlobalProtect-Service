//! The rustls signing key whose private half stays on a token.

use std::{
  borrow::Cow,
  ffi::c_ulong,
  fmt,
  sync::{Arc, Mutex, PoisonError},
  time::{Duration, Instant},
};

use cryptoki::{
  mechanism::{
    Mechanism, MechanismType,
    eddsa::{EddsaParams, EddsaSignatureScheme},
    rsa::{PkcsMgfType, PkcsPssParams},
  },
  object::{Attribute, AttributeType, ObjectHandle},
  session::UserType,
  slot::Slot,
  types::AuthPin,
};
use log::{debug, info};
use openssl::{bn::BigNum, ecdsa::EcdsaSig, hash::MessageDigest};
use rustls::{
  SignatureAlgorithm, SignatureScheme,
  sign::{Signer, SigningKey},
};

use super::{
  TokenError, TokenErrorKind, TokenId,
  identity::KeySearch,
  lock,
  module::reset_after,
  token::{GivenUp, Login, Reader, SHOWS_WITHIN, TokenSession, Which},
};

/// The schemes of an RSA key. The first two are the ones this signer had
/// before the others, so a server that took one of them still gets it.
const RSA_SCHEMES: [SignatureScheme; 6] = [
  SignatureScheme::RSA_PSS_SHA256,
  SignatureScheme::RSA_PKCS1_SHA256,
  SignatureScheme::RSA_PSS_SHA384,
  SignatureScheme::RSA_PSS_SHA512,
  SignatureScheme::RSA_PKCS1_SHA384,
  SignatureScheme::RSA_PKCS1_SHA512,
];
const ECDSA_SCHEMES: [SignatureScheme; 3] = [
  SignatureScheme::ECDSA_NISTP256_SHA256,
  SignatureScheme::ECDSA_NISTP384_SHA384,
  SignatureScheme::ECDSA_NISTP521_SHA512,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::utils) enum Curve {
  P256,
  P384,
  P521,
}

impl Curve {
  /// The length of a number modulo the curve's order.
  pub(in crate::utils) fn bytes(self) -> usize {
    match self {
      Self::P256 => 32,
      Self::P384 => 48,
      Self::P521 => 66,
    }
  }

  fn scheme(self) -> SignatureScheme {
    match self {
      Self::P256 => SignatureScheme::ECDSA_NISTP256_SHA256,
      Self::P384 => SignatureScheme::ECDSA_NISTP384_SHA384,
      Self::P521 => SignatureScheme::ECDSA_NISTP521_SHA512,
    }
  }
}

/// A key this signer can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::utils) enum KeyKind {
  /// With the length of its modulus in bytes, when that is known.
  Rsa(Option<usize>),
  Ecdsa(Curve),
  Ed25519,
}

impl fmt::Display for KeyKind {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Rsa(_) => "RSA",
      Self::Ecdsa(Curve::P256) => "ECDSA P-256",
      Self::Ecdsa(Curve::P384) => "ECDSA P-384",
      Self::Ecdsa(Curve::P521) => "ECDSA P-521",
      Self::Ed25519 => "Ed25519",
    })
  }
}

impl KeyKind {
  /// The schemes the key can be used with, the preferred one first, for a
  /// server that offers `offered`.
  pub(in crate::utils) fn schemes(self, offered: &[SignatureScheme]) -> Vec<SignatureScheme> {
    match self {
      Self::Rsa(modulus) => RSA_SCHEMES
        .into_iter()
        .filter(|scheme| modulus.is_none_or(|bytes| fits(*scheme, bytes)))
        .collect(),
      Self::Ed25519 => vec![SignatureScheme::ED25519],
      Self::Ecdsa(curve) => {
        let mut schemes = vec![curve.scheme()];
        // In TLS 1.2 a scheme names the hash alone; TLS 1.3 ties it to a curve.
        if offered.iter().any(|scheme| only_in_tls12(*scheme)) {
          schemes.extend(ECDSA_SCHEMES.into_iter().filter(|scheme| *scheme != curve.scheme()));
        }
        schemes
      }
    }
  }

  /// What TLS sends for the token's signature `raw`. PKCS#11 gives the two
  /// numbers of an ECDSA signature one after the other, TLS wants them in DER.
  pub(in crate::utils) fn signature(self, raw: Vec<u8>) -> Result<Vec<u8>, TokenError> {
    let Self::Ecdsa(_) = self else {
      return Ok(raw);
    };
    let malformed = || {
      TokenError::new(
        TokenErrorKind::TokenError,
        format!("the token gave an ECDSA signature of {} bytes", raw.len()),
      )
    };
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
      return Err(malformed());
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    BigNum::from_slice(r)
      .and_then(|r| EcdsaSig::from_private_components(r, BigNum::from_slice(s)?))
      .and_then(|signature| signature.to_der())
      .map_err(|_| malformed())
  }
}

/// Whether a modulus of `bytes` has room for a PSS signature of `scheme`,
/// whose salt is as long as its hash.
fn fits(scheme: SignatureScheme, bytes: usize) -> bool {
  use SignatureScheme as S;
  match (scheme, Hash::of(scheme)) {
    (S::RSA_PSS_SHA256 | S::RSA_PSS_SHA384 | S::RSA_PSS_SHA512, Some(hash)) => bytes >= 2 * hash.bytes() + 2,
    _ => true,
  }
}

/// Schemes that rustls passes on from a TLS 1.2 server only.
pub(in crate::utils) fn only_in_tls12(scheme: SignatureScheme) -> bool {
  use SignatureScheme as S;
  matches!(
    scheme,
    S::RSA_PKCS1_SHA1 | S::RSA_PKCS1_SHA256 | S::RSA_PKCS1_SHA384 | S::RSA_PKCS1_SHA512 | S::ECDSA_SHA1_Legacy
  )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::utils) enum Hash {
  Sha256,
  Sha384,
  Sha512,
}

impl Hash {
  pub(in crate::utils) fn of(scheme: SignatureScheme) -> Option<Self> {
    use SignatureScheme as S;
    match scheme {
      S::RSA_PSS_SHA256 | S::RSA_PKCS1_SHA256 | S::ECDSA_NISTP256_SHA256 => Some(Self::Sha256),
      S::RSA_PSS_SHA384 | S::RSA_PKCS1_SHA384 | S::ECDSA_NISTP384_SHA384 => Some(Self::Sha384),
      S::RSA_PSS_SHA512 | S::RSA_PKCS1_SHA512 | S::ECDSA_NISTP521_SHA512 => Some(Self::Sha512),
      _ => None,
    }
  }

  pub(in crate::utils) fn bytes(self) -> usize {
    match self {
      Self::Sha256 => 32,
      Self::Sha384 => 48,
      Self::Sha512 => 64,
    }
  }

  pub(in crate::utils) fn digest(self, message: &[u8]) -> Result<Vec<u8>, TokenError> {
    let digest = match self {
      Self::Sha256 => MessageDigest::sha256(),
      Self::Sha384 => MessageDigest::sha384(),
      Self::Sha512 => MessageDigest::sha512(),
    };
    openssl::hash::hash(digest, message)
      .map(|digest| digest.to_vec())
      .map_err(|_| TokenError::new(TokenErrorKind::TokenError, "the handshake could not be hashed"))
  }

  /// The DigestInfo of RFC 8017 around `digest`, which RSA PKCS#1 signs.
  fn digest_info(self, digest: &[u8]) -> Vec<u8> {
    let length = self.bytes() as u8;
    let oid = match self {
      Self::Sha256 => 1,
      Self::Sha384 => 2,
      Self::Sha512 => 3,
    };
    let head = [
      0x30,
      0x11 + length,
      0x30,
      0x0d,
      0x06,
      0x09,
      0x60,
      0x86,
      0x48,
      0x01,
      0x65,
      0x03,
      0x04,
      0x02,
      oid,
      0x05,
      0x00,
      0x04,
      length,
    ];
    [&head, digest].concat()
  }

  fn pss(self) -> PkcsPssParams {
    let (hash_alg, mgf) = match self {
      Self::Sha256 => (MechanismType::SHA256, PkcsMgfType::MGF1_SHA256),
      Self::Sha384 => (MechanismType::SHA384, PkcsMgfType::MGF1_SHA384),
      Self::Sha512 => (MechanismType::SHA512, PkcsMgfType::MGF1_SHA512),
    };
    PkcsPssParams {
      hash_alg,
      mgf,
      s_len: (self.bytes() as c_ulong).into(),
    }
  }
}

/// How the token signs for a scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Plan {
  scheme: SignatureScheme,
  /// The hash that is computed here, for a token that signs only digests.
  hash_here: Option<Hash>,
}

impl Plan {
  /// The ways to sign for `scheme`, the one where the token hashes first.
  fn all(scheme: SignatureScheme) -> impl Iterator<Item = Self> {
    let hashing = Self {
      scheme,
      hash_here: None,
    };
    let digest = Hash::of(scheme).map(|hash| Self {
      scheme,
      hash_here: Some(hash),
    });
    [Some(hashing), digest].into_iter().flatten()
  }

  fn mechanism(self) -> Option<Mechanism<'static>> {
    use SignatureScheme as S;
    Some(match (self.scheme, self.hash_here) {
      (S::RSA_PSS_SHA256, None) => Mechanism::Sha256RsaPkcsPss(Hash::Sha256.pss()),
      (S::RSA_PSS_SHA384, None) => Mechanism::Sha384RsaPkcsPss(Hash::Sha384.pss()),
      (S::RSA_PSS_SHA512, None) => Mechanism::Sha512RsaPkcsPss(Hash::Sha512.pss()),
      (S::RSA_PSS_SHA256 | S::RSA_PSS_SHA384 | S::RSA_PSS_SHA512, Some(hash)) => Mechanism::RsaPkcsPss(hash.pss()),
      (S::RSA_PKCS1_SHA256, None) => Mechanism::Sha256RsaPkcs,
      (S::RSA_PKCS1_SHA384, None) => Mechanism::Sha384RsaPkcs,
      (S::RSA_PKCS1_SHA512, None) => Mechanism::Sha512RsaPkcs,
      (S::RSA_PKCS1_SHA256 | S::RSA_PKCS1_SHA384 | S::RSA_PKCS1_SHA512, Some(_)) => Mechanism::RsaPkcs,
      (S::ECDSA_NISTP256_SHA256, None) => Mechanism::EcdsaSha256,
      (S::ECDSA_NISTP384_SHA384, None) => Mechanism::EcdsaSha384,
      (S::ECDSA_NISTP521_SHA512, None) => Mechanism::EcdsaSha512,
      (S::ECDSA_NISTP256_SHA256 | S::ECDSA_NISTP384_SHA384 | S::ECDSA_NISTP521_SHA512, Some(_)) => Mechanism::Ecdsa,
      (S::ED25519, None) => Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
      _ => return None,
    })
  }

  /// What the token gets for `message`.
  fn input(self, kind: KeyKind, message: &[u8]) -> Result<Cow<'_, [u8]>, TokenError> {
    let Some(hash) = self.hash_here else {
      return Ok(message.into());
    };
    let mut digest = hash.digest(message)?;
    Ok(match (self.scheme, kind) {
      (
        SignatureScheme::RSA_PKCS1_SHA256 | SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::RSA_PKCS1_SHA512,
        _,
      ) => hash.digest_info(&digest).into(),
      (_, KeyKind::Ecdsa(curve)) => {
        // ECDSA uses no more of a digest than the curve's order is long.
        digest.truncate(curve.bytes());
        digest.into()
      }
      _ => digest.into(),
    })
  }
}

const PSS_MECHANISMS: [MechanismType; 4] = [
  MechanismType::RSA_PKCS_PSS,
  MechanismType::SHA256_RSA_PKCS_PSS,
  MechanismType::SHA384_RSA_PKCS_PSS,
  MechanismType::SHA512_RSA_PKCS_PSS,
];

/// The mechanisms a token signs with.
#[derive(Debug, Clone)]
pub(super) struct Mechanisms {
  usable: Vec<MechanismType>,
  /// The token says that it signs with these.
  sure: bool,
}

impl Mechanisms {
  /// What this signer took for granted before it asked the token.
  const ASSUMED: [MechanismType; 4] = [
    MechanismType::SHA256_RSA_PKCS_PSS,
    MechanismType::SHA256_RSA_PKCS,
    MechanismType::ECDSA_SHA256,
    MechanismType::EDDSA,
  ];

  /// By what `signs` says of each mechanism this signer can use: whether the
  /// token signs with it, or nothing when the token does not have it. A token
  /// that has none, or signs with none, is not taken at its word.
  pub(super) fn ask(signs: impl Fn(MechanismType) -> Option<bool>) -> Self {
    let mut asked = Vec::new();
    let (mut usable, mut others) = (Vec::new(), Vec::new());
    let schemes = RSA_SCHEMES
      .into_iter()
      .chain(ECDSA_SCHEMES)
      .chain([SignatureScheme::ED25519]);
    for mechanism in schemes.flat_map(Plan::all).filter_map(Plan::mechanism) {
      let mechanism = mechanism.mechanism_type();
      if asked.contains(&mechanism) {
        continue;
      }
      asked.push(mechanism);
      match signs(mechanism) {
        Some(true) => usable.push(mechanism),
        Some(false) => others.push(mechanism),
        None => {}
      }
    }
    let sure = !usable.is_empty();
    if !sure {
      info!("The PKCS#11 token does not say which mechanisms it signs with; assuming the usual ones");
      usable = if others.is_empty() {
        Self::ASSUMED.to_vec()
      } else {
        others
      };
    }
    Self { usable, sure }
  }

  fn plan(&self, scheme: SignatureScheme) -> Option<Plan> {
    Plan::all(scheme).find(|plan| {
      plan
        .mechanism()
        .is_some_and(|mechanism| self.usable.contains(&mechanism.mechanism_type()))
    })
  }

  /// The schemes a key of `kind` signs for, with a server that ties each
  /// ECDSA scheme to its curve.
  pub(super) fn schemes(&self, kind: KeyKind) -> Vec<SignatureScheme> {
    kind
      .schemes(&[])
      .into_iter()
      .filter(|scheme| self.plan(*scheme).is_some())
      .collect()
  }
}

/// A private key in a session of its own.
pub(super) struct OpenKey<S> {
  pub(super) session: S,
  pub(super) key: ObjectHandle,
  /// The token wants the PIN again for each signature (PIV slot 9c).
  always_authenticate: bool,
}

impl<S: TokenSession> OpenKey<S> {
  pub(super) fn find(session: S, search: &KeySearch) -> Result<Self, TokenError> {
    let key = search.find(&session)?;
    let always_authenticate = session
      .get_attributes(key, &[AttributeType::AlwaysAuthenticate])
      .is_ok_and(|attributes| attributes.contains(&Attribute::AlwaysAuthenticate(true)));
    Ok(Self {
      session,
      key,
      always_authenticate,
    })
  }

  fn sign(&self, mechanism: &Mechanism, input: &[u8], pin: Option<&AuthPin>) -> Result<Vec<u8>, TokenError> {
    let Some(pin) = pin.filter(|_| self.always_authenticate) else {
      return Ok(self.session.sign(mechanism, self.key, input)?);
    };
    self.session.sign_init(mechanism, self.key)?;
    if let Err(error) = self
      .session
      .login(UserType::ContextSpecific, pin)
      .map_err(TokenError::from)
    {
      if error.kind.is_pin() {
        return Err(error);
      }
      // Some tokens name the attribute without asking for the login.
      debug!("The login for one signature failed; signing without it");
    }
    self.session.sign_update(input)?;
    Ok(self.session.sign_final()?)
  }
}

/// What there is of a key on a card: a `K` while it is open.
pub(in crate::utils) enum KeySession<K> {
  Open(K),
  /// The session ended; the next signature opens another.
  Lost,
  /// The token refused the PIN. It is not tried again: cards lock after a few
  /// wrong ones.
  Refused(TokenError),
}

/// A private key on a token, with what it takes to open it again.
pub(super) struct TokenKey<R: Reader> {
  reader: R,
  token: TokenId,
  login: Login,
  search: KeySearch,
  kind: KeyKind,
  mechanisms: Mechanisms,
  /// One signature at a time: a session has room for one operation.
  session: Mutex<KeySession<OpenKey<R::Session>>>,
  given_up: GivenUp,
  /// When a look last waited for the token in vain.
  missed: Mutex<Option<Instant>>,
}

impl<R: Reader> TokenKey<R> {
  pub(super) fn new(
    reader: R,
    token: TokenId,
    login: Login,
    search: KeySearch,
    (kind, mechanisms): (KeyKind, Mechanisms),
    open: OpenKey<R::Session>,
    given_up: GivenUp,
  ) -> Self {
    Self {
      reader,
      token,
      login,
      search,
      kind,
      mechanisms,
      session: Mutex::new(KeySession::Open(open)),
      given_up,
      missed: Mutex::default(),
    }
  }

  /// Leave PSS, which TLS 1.3 needs, out for an RSA key that does not sign
  /// with it. A trial signature finds out, only where the token does not say:
  /// each can take a touch on it.
  pub(super) fn try_pss(&mut self) -> Result<(), TokenError> {
    if self.mechanisms.sure {
      return Ok(());
    }
    let pss: Vec<_> = RSA_SCHEMES
      .into_iter()
      .filter(|scheme| !only_in_tls12(*scheme))
      .collect();
    let Some(plan) = self.choose(&pss) else {
      return Ok(());
    };
    let tried = {
      let mut state = self.session.lock().unwrap_or_else(PoisonError::into_inner);
      self.sign_in(&mut state, plan, b"trial")
    };
    let Err(error) = tried else {
      return Ok(());
    };
    if error.kind != TokenErrorKind::TokenError || error.session_ended {
      return Err(error);
    }
    debug!("The token does not sign with RSA-PSS: {error}");
    let usable = &mut self.mechanisms.usable;
    usable.retain(|mechanism| !PSS_MECHANISMS.contains(mechanism));
    if self.mechanisms.schemes(self.kind).is_empty() {
      return Err(TokenError::unsupported_key(self.kind.to_string()));
    }
    Ok(())
  }

  fn choose(&self, offered: &[SignatureScheme]) -> Option<Plan> {
    self
      .kind
      .schemes(offered)
      .into_iter()
      .filter(|scheme| offered.contains(scheme))
      .find_map(|scheme| self.mechanisms.plan(scheme))
  }

  /// Opens the token again. A signature right after one that waited for the token in vain does not
  /// wait for it once more, such as that of the logout when a reconnect missed the token.
  fn open(&self) -> Result<OpenKey<R::Session>, TokenError> {
    let mut missed = lock(&self.missed);
    let patience = match *missed {
      Some(at) if self.reader.now().saturating_duration_since(at) < SHOWS_WITHIN => Duration::ZERO,
      _ => SHOWS_WITHIN,
    };
    let token = Which::Again(&self.token)
      .open(&self.reader, patience, &self.given_up)
      .inspect_err(|error| {
        if error.kind == TokenErrorKind::TokenNotFound && !patience.is_zero() {
          *missed = Some(self.reader.now());
        }
      })?;
    self.login.log_in(&token)?;
    OpenKey::find(token.session, &self.search)
  }

  /// Whether the open session is of no use any more after `error`. A module that lost its readers
  /// has an error of its own choice for that, so the token has to be in sight.
  fn is_over(&self, error: &TokenError) -> bool {
    let is_the_token = |(_, token): &(Slot, TokenId)| *token == self.token;
    let in_sight = || self.reader.tokens().is_ok_and(|tokens| tokens.iter().any(is_the_token));
    error.session_ended || !error.kind.is_pin() && !in_sight()
  }

  /// Sign `message` in the open session. When that has ended, as it does when
  /// the card is pulled, sign in a new one if the same card is back.
  fn sign(&self, plan: Plan, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    let mut state = self
      .session
      .lock()
      .map_err(|_| rustls::Error::General("pkcs11 session lock poisoned".into()))?;
    self.sign_in(&mut state, plan, message).map_err(|error| {
      reset_after(&error);
      rustls::Error::Other(rustls::OtherError(Arc::new(error)))
    })
  }

  fn sign_in(
    &self,
    state: &mut KeySession<OpenKey<R::Session>>,
    plan: Plan,
    message: &[u8],
  ) -> Result<Vec<u8>, TokenError> {
    let mechanism = plan
      .mechanism()
      .ok_or_else(|| TokenError::unsupported_key(self.kind.to_string()))?;
    let input = plan.input(self.kind, message)?;
    let sign = |open: &OpenKey<R::Session>| open.sign(&mechanism, &input, self.login.pin.as_ref());

    let signed = match &*state {
      KeySession::Refused(error) => return Err(error.clone()),
      KeySession::Lost => None,
      KeySession::Open(open) => match sign(open) {
        Err(error) if self.is_over(&error) => {
          reset_after(&error);
          None
        }
        signed => Some(signed),
      },
    };
    let signed = signed.unwrap_or_else(|| {
      info!("The session on the smart card ended; opening another");
      // Closed first: a module can give the new session the old one's handle.
      *state = KeySession::Lost;
      let open = self.open()?;
      let signed = sign(&open);
      *state = KeySession::Open(open);
      signed
    });
    if let Err(error) = &signed {
      if error.kind.is_pin() {
        *state = KeySession::Refused(error.clone());
      } else if matches!(&*state, KeySession::Open(open) if open.always_authenticate) {
        // A signature that was begun and not finished blocks its session.
        *state = KeySession::Lost;
      }
    }
    self.kind.signature(signed?)
  }
}

struct Pkcs11Key<R: Reader>(Arc<TokenKey<R>>);

/// The rustls key for `key`.
pub(super) fn signing_key<R: Reader>(key: TokenKey<R>) -> Arc<dyn SigningKey> {
  Arc::new(Pkcs11Key(Arc::new(key)))
}

impl<R: Reader> fmt::Debug for Pkcs11Key<R> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Pkcs11Key({})", self.0.kind)
  }
}

struct Pkcs11Signer<R: Reader> {
  key: Arc<TokenKey<R>>,
  plan: Plan,
}

impl<R: Reader> fmt::Debug for Pkcs11Signer<R> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Pkcs11Signer({:?})", self.plan.scheme)
  }
}

impl<R: Reader> SigningKey for Pkcs11Key<R> {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    let plan = self.0.choose(offered)?;
    Some(Box::new(Pkcs11Signer {
      key: Arc::clone(&self.0),
      plan,
    }))
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    match self.0.kind {
      KeyKind::Rsa(_) => SignatureAlgorithm::RSA,
      KeyKind::Ecdsa(_) => SignatureAlgorithm::ECDSA,
      KeyKind::Ed25519 => SignatureAlgorithm::ED25519,
    }
  }
}

impl<R: Reader> Signer for Pkcs11Signer<R> {
  fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    self.key.sign(self.plan, message)
  }

  fn scheme(&self) -> SignatureScheme {
    self.plan.scheme
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pss_is_offered_only_where_the_modulus_has_room_for_it() {
    use SignatureScheme as S;
    let schemes = |bits: usize| KeyKind::Rsa(Some(bits / 8)).schemes(&[]);
    assert_eq!(schemes(2048), RSA_SCHEMES);
    assert!(schemes(1040).contains(&S::RSA_PSS_SHA512));
    assert!(!schemes(1024).contains(&S::RSA_PSS_SHA512));
    assert!(schemes(1024).contains(&S::RSA_PSS_SHA384));
    assert!(schemes(1024).contains(&S::RSA_PKCS1_SHA512));
    assert_eq!(KeyKind::Rsa(None).schemes(&[]), RSA_SCHEMES);
  }

  #[test]
  fn only_mechanisms_that_sign_count_and_a_token_without_any_is_assumed_to_have_the_usual_ones() {
    use SignatureScheme as S;
    let has = [
      MechanismType::SHA256_RSA_PKCS_PSS,
      MechanismType::RSA_PKCS,
      MechanismType::ECDSA,
    ];
    let asked = |signs: fn(MechanismType) -> bool| Mechanisms::ask(|own| has.contains(&own).then(|| signs(own)));
    let mechanisms = asked(|mechanism| mechanism != MechanismType::ECDSA);
    assert!(mechanisms.sure);
    assert_eq!(
      mechanisms.schemes(KeyKind::Rsa(Some(256))),
      [
        S::RSA_PSS_SHA256,
        S::RSA_PKCS1_SHA256,
        S::RSA_PKCS1_SHA384,
        S::RSA_PKCS1_SHA512
      ]
    );
    assert!(mechanisms.schemes(KeyKind::Ecdsa(Curve::P256)).is_empty());
    let none_signs = asked(|_| false);
    assert_eq!((&none_signs.usable[..], none_signs.sure), (&has[..], false));

    let assumed = Mechanisms::ask(|_| None);
    assert!(!assumed.sure);
    assert_eq!(
      assumed.schemes(KeyKind::Rsa(None)),
      [S::RSA_PSS_SHA256, S::RSA_PKCS1_SHA256]
    );
    assert_eq!(assumed.schemes(KeyKind::Ecdsa(Curve::P256)), [S::ECDSA_NISTP256_SHA256]);
  }

  #[test]
  fn a_token_is_asked_once_for_each_mechanism() {
    let asked = std::cell::RefCell::new(Vec::new());
    let mechanisms = Mechanisms::ask(|mechanism| {
      asked.borrow_mut().push(mechanism);
      Some(true)
    });
    assert_eq!(*asked.borrow(), mechanisms.usable);
    assert_eq!(asked.borrow().len(), 13);
  }

  #[test]
  fn the_token_hashes_where_it_can() {
    let both = [MechanismType::RSA_PKCS, MechanismType::SHA384_RSA_PKCS];
    let mechanisms = Mechanisms::ask(|mechanism| both.contains(&mechanism).then_some(true));
    let hashes_here = |scheme| mechanisms.plan(scheme).unwrap().hash_here;
    assert_eq!(hashes_here(SignatureScheme::RSA_PKCS1_SHA384), None);
    assert_eq!(hashes_here(SignatureScheme::RSA_PKCS1_SHA256), Some(Hash::Sha256));
  }

  #[test]
  fn an_ecdsa_signature_of_an_impossible_length_is_an_error() {
    let ecdsa = KeyKind::Ecdsa(Curve::P256);
    for raw in [vec![], vec![1; 63]] {
      let error = ecdsa.signature(raw).unwrap_err();
      assert_eq!(error.kind, TokenErrorKind::TokenError);
    }
    // 1 and 1, with the zeros in front that DER leaves out.
    let raw = [vec![0; 31], vec![1], vec![0; 31], vec![1]].concat();
    assert_eq!(ecdsa.signature(raw).unwrap(), [0x30, 6, 2, 1, 1, 2, 1, 1]);
  }
}
