//! PKCS#11 (smart-card / YubiKey PIV) client-certificate support for the
//! portal/gateway prelogin mTLS, and for the TLS of a tunnel.
//!
//! reqwest's native-tls `Identity` can't carry a PKCS#11 key (the private key is
//! non-extractable). So for `pkcs11:` client certs we build a rustls
//! `ClientConfig` whose client-cert resolver signs on the token via `cryptoki`,
//! and feed it to reqwest via `ClientBuilder::tls_backend_preconfigured`. A
//! caller with a `ClientConfig` of its own takes [`client_cert_resolver`] and
//! [`protocol_versions`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use anyhow::{Context, Result, anyhow};
use cryptoki::{
  context::{CInitializeArgs, CInitializeFlags, Pkcs11},
  error::{Error as Pkcs11Error, RvError},
  slot::{Slot, TokenInfo},
  types::AuthPin,
};
use log::{debug, info, warn};
use openssl::x509::X509;

use super::{guesses::Guesses, redact::redact_pkcs11_pin};
use rustls::{
  ClientConfig, DEFAULT_VERSIONS, DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedProtocolVersion,
  client::{
    ResolvesClientCert,
    danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
  },
  pki_types::{CertificateDer, ServerName, UnixTime},
  sign::CertifiedKey,
  version::TLS12,
};

pub(super) mod identity;
pub(super) mod signer;
mod token;

use identity::Wanted;
pub(crate) use identity::issued;
use token::{Login, Reader, Which};

#[cfg(test)]
mod card_tests;
#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(not(test), allow(dead_code, reason = "the tests of other crates use a part of it"))]
mod fake;
#[cfg(test)]
mod softhsm;

#[cfg(any(test, feature = "test-support"))]
pub use fake::TestCard;

/// Library directories searched for a PKCS#11 module, across common distros
/// (Fedora/openSUSE multilib, Debian/Ubuntu/Arch multiarch, Alpine, /usr/local).
#[cfg(not(windows))]
const MODULE_DIRS: &[&str] = &[
  "/usr/lib64/pkcs11",
  "/usr/lib/pkcs11",
  "/usr/lib/x86_64-linux-gnu/pkcs11",
  "/usr/lib/aarch64-linux-gnu/pkcs11",
  "/usr/lib64",
  "/usr/lib",
  "/usr/lib/x86_64-linux-gnu",
  "/usr/lib/aarch64-linux-gnu",
  "/usr/local/lib",
];

/// Module filenames in preference order. Concrete token modules come first —
/// each exposes exactly one real, loginable token. p11-kit-proxy is the last
/// resort: it aggregates *every* registered token including the system trust
/// store, whose tokens can't satisfy a client-cert login and would derail slot
/// selection when the URI names no token. Overridable via `GP_PKCS11_MODULE`.
#[cfg(not(windows))]
const MODULE_NAMES: &[&str] = &[
  "opensc-pkcs11.so", // PIV smart cards incl. YubiKey
  "libykcs11.so.2",   // YubiKey native PIV
  "libykcs11.so",
  "libsofthsm2.so",   // SoftHSM test tokens
  "p11-kit-proxy.so", // aggregate, last resort
];

pub fn is_pkcs11_uri(s: &str) -> bool {
  s.trim_start().starts_with("pkcs11:")
}

/// Why a smart-card operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenErrorKind {
  PinIncorrect,
  PinLocked,
  PinRejected,
  TokenRemoved,
  TokenError,
}

impl TokenErrorKind {
  /// The token refused the PIN, so trying it again could lock the token.
  pub fn is_pin(self) -> bool {
    matches!(self, Self::PinIncorrect | Self::PinLocked | Self::PinRejected)
  }

  fn of(rv: RvError) -> Self {
    match rv {
      RvError::PinIncorrect => Self::PinIncorrect,
      RvError::PinLocked => Self::PinLocked,
      RvError::PinExpired | RvError::PinLenRange | RvError::PinInvalid => Self::PinRejected,
      RvError::DeviceRemoved | RvError::TokenNotPresent => Self::TokenRemoved,
      _ => Self::TokenError,
    }
  }
}

/// A smart-card operation that failed. The detail names the PKCS#11
/// function and its return value, never a PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenError {
  pub kind: TokenErrorKind,
  detail: String,
  /// The module's state is checked again (see [`reset_after`]).
  reset: bool,
  /// The session is gone, as after its card was pulled; a new one can work.
  session_ended: bool,
  unsupported_key: Option<String>,
  is_final: bool,
}

impl TokenError {
  pub fn new(kind: TokenErrorKind, detail: impl Into<String>) -> Self {
    Self {
      kind,
      detail: detail.into(),
      reset: false,
      session_ended: false,
      unsupported_key: None,
      is_final: false,
    }
  }

  /// This failure, after which the token does not get the PIN again: nobody knows
  /// whether it refused it.
  pub fn into_final(self) -> Self {
    Self { is_final: true, ..self }
  }

  /// Whether nothing may give the token this PIN again. Then every other try with it
  /// ends the same way.
  pub fn is_final(&self) -> bool {
    self.is_final || self.kind.is_pin()
  }

  /// A key of the kind `algorithm` names, which the token or this signer
  /// cannot sign with.
  pub(super) fn unsupported_key(algorithm: String) -> Self {
    Self {
      unsupported_key: Some(algorithm.clone()),
      ..Self::new(
        TokenErrorKind::TokenError,
        format!("client key: {algorithm} is not supported"),
      )
    }
  }

  /// The algorithm of the client key, when the failure is that nothing here
  /// can sign with such a key: another try ends the same way.
  pub fn unsupported_algorithm(&self) -> Option<&str> {
    self.unsupported_key.as_deref()
  }

  fn resetting(self) -> Self {
    Self { reset: true, ..self }
  }
}

impl fmt::Display for TokenError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let message = match self.kind {
      TokenErrorKind::PinIncorrect => "Incorrect PIN",
      TokenErrorKind::PinLocked => "The smart card PIN is locked; unblock it with the PUK",
      TokenErrorKind::PinRejected => "The smart card rejected the PIN",
      TokenErrorKind::TokenRemoved => "The smart card was removed",
      TokenErrorKind::TokenError => "The smart card could not be read",
    };
    write!(f, "{message}: {}", self.detail)
  }
}

impl std::error::Error for TokenError {}

impl From<Pkcs11Error> for TokenError {
  fn from(error: Pkcs11Error) -> Self {
    let Pkcs11Error::Pkcs11(rv, function) = error else {
      return Self::new(TokenErrorKind::TokenError, error.to_string());
    };
    warn!("PKCS#11 C_{function:?} failed: {rv:?}");
    let error = Self::new(TokenErrorKind::of(rv), format!("C_{function:?} returned {rv:?}"));
    let session_ended = matches!(
      rv,
      RvError::DeviceRemoved
        | RvError::TokenNotPresent
        | RvError::SessionHandleInvalid
        | RvError::SessionClosed
        | RvError::CryptokiNotInitialized
    );
    Self {
      reset: session_ended || rv == RvError::DeviceError,
      session_ended,
      ..error
    }
  }
}

/// What a URI says of its token, in the order of [`TokenId`].
#[derive(Default, Debug)]
struct TokenNames([Option<String>; 4]);

impl TokenNames {
  /// Whether nothing in the URI speaks against `token`.
  fn fit(&self, token: &TokenId) -> bool {
    let fits = |(wanted, own): (&Option<String>, &String)| wanted.as_ref().is_none_or(|wanted| wanted.trim() == own);
    self.0.iter().zip(&token.0).all(fits)
  }

  /// The attributes the URI has, each with its name.
  fn given(&self) -> impl Iterator<Item = (&'static str, &str)> {
    let names = ["manufacturer", "model", "serial", "token"].into_iter();
    names
      .zip(&self.0)
      .filter_map(|(name, value)| Some((name, value.as_deref()?)))
  }
}

#[derive(Default, Debug)]
struct Pkcs11Uri {
  token: TokenNames,
  object: Option<String>,
  id: Option<Vec<u8>>,
  pin: Option<AuthPin>,
}

fn pct_decode_str(s: &str) -> String {
  String::from_utf8_lossy(&pct_decode_bytes(s)).into_owned()
}

fn pct_decode_bytes(s: &str) -> Vec<u8> {
  let hex = |b: u8| (b as char).to_digit(16);
  let bytes = s.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%'
      && i + 2 < bytes.len()
      && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
    {
      out.push((hi * 16 + lo) as u8);
      i += 3;
      continue;
    }
    out.push(bytes[i]);
    i += 1;
  }
  out
}

/// Where an attribute sits in a `pkcs11:` URI: before the first `?` or after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkcs11Component {
  Path,
  Query,
}

/// The name of every attribute in a `pkcs11:` URI with the component it is
/// in, percent-decoded, lower-cased and without whitespace. Splits as p11-kit
/// and [`parse_pkcs11_uri`] do: the path, up to the first `?`, on `;` only,
/// and the query on `&` only, so a `;` or `?` in a query value (a PIN) and an
/// `&` in a path value are data.
pub fn pkcs11_attribute_names(uri: &str) -> Vec<(Pkcs11Component, String)> {
  let body = uri.trim_start().strip_prefix("pkcs11:").unwrap_or_default();
  let (path, query) = body.split_once('?').unwrap_or((body, ""));
  let names = |part: &str, separator, component| {
    part
      .split(separator)
      .map(|attr| attr.split_once('=').map_or(attr, |(name, _)| name))
      .map(|name| {
        pct_decode_str(name)
          .chars()
          .filter(|c| !c.is_whitespace())
          .collect::<String>()
          .to_ascii_lowercase()
      })
      .filter(|name| !name.is_empty())
      .map(move |name| (component, name))
      .collect::<Vec<_>>()
  };
  [
    names(path, ';', Pkcs11Component::Path),
    names(query, '&', Pkcs11Component::Query),
  ]
  .concat()
}

fn parse_pkcs11_uri(uri: &str) -> Result<Pkcs11Uri> {
  let body = uri
    .trim_start()
    .strip_prefix("pkcs11:")
    .ok_or_else(|| anyhow!("not a pkcs11 URI: {}", redact_pkcs11_pin(uri)))?;
  let (path_part, query_part) = match body.split_once('?') {
    Some((p, q)) => (p, Some(q)),
    None => (body, None),
  };
  let mut out = Pkcs11Uri::default();
  for kv in path_part.split(';') {
    if let Some((k, v)) = kv.split_once('=') {
      let [manufacturer, model, serial, label] = &mut out.token.0;
      // p11-kit takes whitespace out of a name as well.
      match k.split_whitespace().collect::<String>().as_str() {
        "manufacturer" => *manufacturer = Some(pct_decode_str(v)),
        "model" => *model = Some(pct_decode_str(v)),
        "serial" => *serial = Some(pct_decode_str(v)),
        "token" => *label = Some(pct_decode_str(v)),
        "object" => out.object = Some(pct_decode_str(v)),
        "id" => out.id = Some(pct_decode_bytes(v)),
        _ => {}
      }
    }
  }
  if let Some(q) = query_part {
    for kv in q.split('&') {
      if let Some((k, v)) = kv.split_once('=')
        && k == "pin-value"
      {
        out.pin = Some(pct_decode_str(v).into());
      }
    }
  }
  Ok(out)
}

/// Locate a `name` (or any of `names`) under the known module directories.
#[cfg(not(windows))]
fn find_module_file(names: &[&str]) -> Option<String> {
  for name in names {
    for dir in MODULE_DIRS {
      let p = std::path::Path::new(dir).join(name);
      if p.exists() {
        return Some(p.to_string_lossy().into_owned());
      }
    }
  }
  None
}

/// Resolve the PKCS#11 module: explicit `GP_PKCS11_MODULE` wins (an absolute
/// path is used as-is, a bare filename is resolved against the search dirs),
/// otherwise auto-detect a known module.
#[cfg(not(windows))]
fn module_path() -> Result<String> {
  if let Ok(m) = std::env::var("GP_PKCS11_MODULE") {
    if m.is_empty() {
      // fall through to auto-detection
    } else if m.contains('/') {
      return Ok(m);
    } else if let Some(p) = find_module_file(&[m.as_str()]) {
      return Ok(p);
    } else {
      // Not found under the search dirs; hand the bare name to the loader so a
      // library on the linker search path still works.
      return Ok(m);
    }
  }
  find_module_file(MODULE_NAMES).ok_or_else(|| {
    anyhow!(
      "no PKCS#11 module found; install opensc (provides opensc-pkcs11.so) or set \
       GP_PKCS11_MODULE to your module path (e.g. libsofthsm2.so)"
    )
  })
}

/// The module that `GP_PKCS11_MODULE` names by its full path. A module is code
/// that we run, and Windows looks for any other name in folders that every user
/// can write: `/usr/lib` is one on the current drive.
#[cfg(windows)]
fn module_path() -> Result<String> {
  full_path(std::env::var("GP_PKCS11_MODULE").unwrap_or_default())
}

#[cfg(windows)]
fn full_path(module: String) -> Result<String> {
  if std::path::Path::new(&module).is_absolute() {
    Ok(module)
  } else {
    Err(anyhow!(
      "no PKCS#11 module: GP_PKCS11_MODULE has to name one by its full path, with the drive"
    ))
  }
}

/// Is the token addressed by `cert_uri` currently present in a reader?
///
/// Used to classify an abnormal disconnect: if a smart-card connection dropped
/// and the token is no longer there, the card was pulled (GPS-2). Best-effort —
/// any failure to load the module or read slots is reported as "not present",
/// since a token we can't see can't sustain the tunnel anyway. Never logs the
/// URI (it may carry a `pin-value=`).
pub fn token_present(cert_uri: &str) -> bool {
  if !is_pkcs11_uri(cert_uri) {
    return false;
  }
  let Ok(parsed) = parse_pkcs11_uri(cert_uri) else {
    return false;
  };
  let which = Which::Named {
    by: &[&parsed.token],
    certificate: &[],
  };
  #[cfg(any(test, feature = "test-support"))]
  if let Some(reader) = fake::reader_of(cert_uri) {
    return reader.has_card();
  }
  Module
    .tokens()
    .and_then(|tokens| {
      let present = tokens.iter().any(|(_, token)| which.is(token));
      present.then_some(()).ok_or_else(|| which.missing())
    })
    .inspect_err(reset_after)
    .is_ok()
}

/// The tokens in the readers, each with its slot.
fn tokens(pkcs11: &Pkcs11) -> cryptoki::error::Result<Vec<(Slot, TokenId)>> {
  let slots = pkcs11.get_slots_with_token()?.into_iter();
  Ok(
    slots
      .filter_map(|slot| Some((slot, TokenId::of(&pkcs11.get_token_info(slot).ok()?))))
      .collect(),
  )
}

#[derive(Debug)]
pub(super) struct StaticClientCertResolver {
  pub(super) certified: Arc<CertifiedKey>,
}

impl ResolvesClientCert for StaticClientCertResolver {
  fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
    Some(Arc::clone(&self.certified))
  }

  fn has_certs(&self) -> bool {
    true
  }
}

#[cfg(any(test, windows))]
#[derive(Debug)]
struct NoClientCert;

#[cfg(any(test, windows))]
impl ResolvesClientCert for NoClientCert {
  fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
    None
  }

  fn has_certs(&self) -> bool {
    false
  }
}

/// Server cert verifier that accepts everything (used when `ignore_tls_errors`).
#[derive(Debug)]
struct NoVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerifier {
  fn verify_server_cert(
    &self,
    _end_entity: &CertificateDer<'_>,
    _intermediates: &[CertificateDer<'_>],
    _server_name: &ServerName<'_>,
    _ocsp_response: &[u8],
    _now: UnixTime,
  ) -> Result<ServerCertVerified, rustls::Error> {
    Ok(ServerCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.0.signature_verification_algorithms.supported_schemes()
  }
}

/// The module, loaded on first use and then kept for the whole process. The
/// sign-in and the tunnel share it, and `C_Finalize` is process-wide: it would
/// end the tunnel's sessions and its login too, so the context is never
/// finalized or dropped. Every use reads the slot list afresh
/// and opens a session of its own, which finds a card that was put back.
static MODULE: Mutex<Option<&'static Pkcs11>> = Mutex::new(None);

/// The tokens of the module.
struct Module;

/// The module, loaded on first use. A failure to load it is not kept, so a
/// module installed later is found.
fn module() -> Result<&'static Pkcs11, TokenError> {
  let mut module = MODULE.lock().unwrap_or_else(PoisonError::into_inner);
  if let Some(pkcs11) = *module {
    return Ok(pkcs11);
  }
  let pkcs11: &'static Pkcs11 = Box::leak(Box::new(load_module()?));
  *module = Some(pkcs11);
  Ok(pkcs11)
}

/// After a device error, a token that is gone or a failed login, bring this
/// process's view of the module up to date without finalizing it: forget the
/// logins on tokens that are no longer present, as pulling a card ends its
/// login, and when another user in this process finalized the module,
/// initialize it again on its next use through a new context.
fn reset_after(error: &TokenError) {
  if !error.reset {
    return;
  }
  let mut module = MODULE.lock().unwrap_or_else(PoisonError::into_inner);
  let Some(pkcs11) = *module else {
    return;
  };
  let present = tokens(pkcs11).map(|tokens| tokens.into_iter().map(|(_, token)| token).collect::<HashSet<_>>());
  let mut logins = LOGINS.lock().unwrap_or_else(PoisonError::into_inner);
  logins.forget_absent(present.as_ref().ok());
  if let Err(Pkcs11Error::Pkcs11(RvError::CryptokiNotInitialized, _)) = present {
    info!("The PKCS#11 module was finalized; it is initialized again on its next use");
    *module = None;
  }
}

/// Load the module, and initialize it again once if it comes up seeing no
/// token.
///
/// opensc and most other modules scan the readers at `C_Initialize` and keep
/// that list. If a reader is busy at that moment (GNOME's gsd-smartcard,
/// another pcscd client, or a card still settling), the module comes up with
/// no slot, and every prelogin fails with "no PKCS#11 token matching" while
/// the card is there (GPS-15). Scanning the readers again takes `C_Finalize`
/// and `C_Initialize`. That is done only when this call initialized the
/// module and before the context is used: then no other library in this
/// process had it initialized.
fn load_module() -> Result<Pkcs11, TokenError> {
  let (pkcs11, we_initialized) = build_pkcs11_context()?;
  if !we_initialized || pkcs11.get_slots_with_token().is_ok_and(|slots| !slots.is_empty()) {
    return Ok(pkcs11);
  }
  warn!("The PKCS#11 module saw no token when it was initialized; initializing it again to scan the readers");
  if let Err(e) = pkcs11.finalize() {
    warn!("Failed to finalize the PKCS#11 module: {e}");
  }
  Ok(build_pkcs11_context()?.0)
}

/// Load and initialize the module. Returns whether this call performed the
/// `C_Initialize` (`true`), or found the module initialized already, by
/// another library or an earlier context (`false`).
fn build_pkcs11_context() -> Result<(Pkcs11, bool), TokenError> {
  let module = module_path().map_err(|e| TokenError::new(TokenErrorKind::TokenError, e.to_string()))?;
  info!("Loading PKCS#11 module: {module}");
  let pkcs11 = Pkcs11::new(&module).map_err(|e| {
    TokenError::new(
      TokenErrorKind::TokenError,
      format!("failed to load PKCS#11 module: {e}"),
    )
  })?;
  match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
    Ok(()) => Ok((pkcs11, true)),
    Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {
      info!("PKCS#11 module already initialized in this process; reusing it");
      Ok((pkcs11, false))
    }
    Err(e) => Err(e.into()),
  }
}

/// A token as its info names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TokenId([String; 4]);

impl TokenId {
  fn of(info: &TokenInfo) -> Self {
    Self(
      [info.manufacturer_id(), info.model(), info.serial_number(), info.label()].map(|field| field.trim().to_string()),
    )
  }
}

/// The token logins this process made. A token keeps one login for the whole
/// process, which every session shares, those of the tunnel included, so a login
/// counts again only for the user and PIN that made it.
struct Logins {
  key: [u8; 32],
  made: HashMap<TokenId, Made>,
}

/// A login, until the token gets its next one.
struct Made {
  /// Of the user it was made for and its PIN, under the key of this process.
  digest: [u8; 32],
  /// The token looks at no PIN as long as it has the login.
  guesses: Guesses,
}

static LOGINS: LazyLock<Mutex<Logins>> = LazyLock::new(|| Mutex::new(Logins::new()));

impl Logins {
  fn new() -> Self {
    let mut key = [0; 32];
    openssl::rand::rand_bytes(&mut key).expect("OpenSSL's random generator failed");
    Self {
      key,
      made: HashMap::new(),
    }
  }

  fn digest(&self, user: u32, pin: &str) -> [u8; 32] {
    let mut sha = openssl::sha::Sha256::new();
    sha.update(&self.key);
    sha.update(&user.to_be_bytes());
    sha.update(pin.as_bytes());
    sha.finish()
  }

  /// Forget the logins on tokens that are not `present`, or on every token
  /// when that is not known.
  fn forget_absent(&mut self, present: Option<&HashSet<TokenId>>) {
    self
      .made
      .retain(|token, _| present.is_some_and(|present| present.contains(token)));
  }
}

/// Log in to `token` for `user` with `pin` through `c_login`. A login the
/// token already has (CKR_USER_ALREADY_LOGGED_IN, e.g. the portal config
/// fetch after the prelogin) counts only if this process made it for the
/// same user with the same PIN, and after three other PINs of that user for no
/// PIN any more: this process must not tell which one is right. Logins are made
/// one at a time, so the one that made a login records it before another can find
/// it. A refused login is never tried again here: cards lock after a few wrong PINs.
fn login(
  logins: &Mutex<Logins>,
  token: &TokenId,
  user: u32,
  pin: &str,
  c_login: impl FnOnce() -> cryptoki::error::Result<()>,
) -> Result<(), TokenError> {
  let mut logins = logins.lock().unwrap_or_else(PoisonError::into_inner);
  let digest = logins.digest(user, pin);
  match c_login() {
    Ok(()) => {
      let guesses = Guesses::default();
      logins.made.insert(token.clone(), Made { digest, guesses });
      Ok(())
    }
    Err(Pkcs11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {
      let ours = logins.made.get_mut(token).is_some_and(|made| {
        let same = openssl::memcmp::eq(&made.digest, &digest);
        made.guesses.allow(user, same)
      });
      if !ours {
        return Err(TokenError::new(
          TokenErrorKind::TokenError,
          "the PKCS#11 token is already unlocked for another user or with another PIN, or too \
           many others came since; try again once that connection or sign-in has ended",
        ));
      }
      debug!("PKCS#11 token already logged in for this user and PIN; reusing that login");
      Ok(())
    }
    Err(e) => Err(TokenError::from(e).resetting()),
  }
}

/// Build a rustls `ClientConfig` that authenticates with a PKCS#11 client cert.
/// The arguments are those of [`client_cert_resolver`].
pub fn create_pkcs11_client_config(
  cert_uri: &str,
  key_uri: Option<&str>,
  pin: Option<&str>,
  user: u32,
  ignore_tls_errors: bool,
) -> Result<ClientConfig> {
  let certified = open_identity(cert_uri, key_uri, pin, user)?;
  build_client_config(certified, ignore_tls_errors)
}

/// The client certificate on a PKCS#11 token for a `ClientConfig` of the
/// caller's own, which takes its TLS versions from [`protocol_versions`].
///
/// `cert_uri` / `key_uri` are `pkcs11:` URIs; `pin` overrides any `pin-value`,
/// and is needed only when the token requires a login. The login is made for
/// `user` (see [`login`]). The certificate is sent whatever CAs the server
/// names. A signature blocks its thread, for as long as the token or a touch
/// on it takes; only one is made at a time. When it fails, its `rustls::Error`
/// carries a [`TokenError`].
pub fn client_cert_resolver(
  cert_uri: &str,
  key_uri: Option<&str>,
  pin: Option<&str>,
  user: u32,
) -> Result<Arc<dyn ResolvesClientCert>> {
  let certified = open_identity(cert_uri, key_uri, pin, user)?;
  Ok(Arc::new(StaticClientCertResolver { certified }))
}

fn open_identity(cert_uri: &str, key_uri: Option<&str>, pin: Option<&str>, user: u32) -> Result<Arc<CertifiedKey>> {
  #[cfg(any(test, feature = "test-support"))]
  if let Some(reader) = fake::reader_of(cert_uri) {
    return certified_key(reader, Vec::new, cert_uri, key_uri, pin, user);
  }
  certified_key(Module, system_authorities, cert_uri, key_uri, pin, user)
}

fn certified_key<R: Reader>(
  reader: R,
  authorities: impl FnOnce() -> Vec<X509>,
  cert_uri: &str,
  key_uri: Option<&str>,
  pin: Option<&str>,
  user: u32,
) -> Result<Arc<CertifiedKey>> {
  let cert = parse_pkcs11_uri(cert_uri)?;
  let key = key_uri.map(parse_pkcs11_uri).transpose()?;
  let pin = pin
    .map(AuthPin::from)
    .or_else(|| cert.pin.clone())
    .or_else(|| key.as_ref().and_then(|key| key.pin.clone()));
  let wanted = Wanted {
    cert_uri,
    cert,
    key,
    login: Login { user, pin },
  };
  identity::certified_key(reader, wanted, authorities).inspect_err(|error| {
    if let Some(error) = error.downcast_ref() {
      reset_after(error);
    }
  })
}

/// The CA certificates the system trusts.
fn system_authorities() -> Vec<X509> {
  rustls_native_certs::load_native_certs()
    .certs
    .iter()
    .filter_map(|der| X509::from_der(der).ok())
    .collect()
}

/// The TLS versions to offer with `identity`: 1.2 alone for a key that cannot
/// sign in 1.3, an RSA key on a token without PSS.
pub fn protocol_versions(identity: &dyn ResolvesClientCert) -> &'static [&'static SupportedProtocolVersion] {
  const TLS13_SCHEMES: [SignatureScheme; 7] = [
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ED25519,
  ];
  let signs = identity
    .resolve(&[], &TLS13_SCHEMES)
    .is_none_or(|certified| certified.key.choose_scheme(&TLS13_SCHEMES).is_some());
  if signs {
    return DEFAULT_VERSIONS;
  }
  static TLS12_ALONE: &[&SupportedProtocolVersion] = &[&TLS12];
  info!("Private key appears not to support RSA-PSS. Disabling TLSv1.3");
  TLS12_ALONE
}

/// Build a rustls `ClientConfig` presenting `certified` as the client cert.
/// Shared by the PKCS#11 and the Windows-exec signers.
pub(crate) fn build_client_config(certified: Arc<CertifiedKey>, ignore_tls_errors: bool) -> Result<ClientConfig> {
  client_config(Arc::new(StaticClientCertResolver { certified }), ignore_tls_errors)
}

/// The same for a sign-in without a client certificate.
#[cfg(any(test, windows))]
pub(crate) fn build_client_config_without_certificate(ignore_tls_errors: bool) -> Result<ClientConfig> {
  client_config(Arc::new(NoClientCert), ignore_tls_errors)
}

pub(crate) fn client_config(resolver: Arc<dyn ResolvesClientCert>, ignore_tls_errors: bool) -> Result<ClientConfig> {
  // ring has no post-quantum key exchange, but keeps aws-lc-sys out of the build
  #[allow(deprecated)]
  let provider = Arc::new(rustls::crypto::ring::default_provider());
  let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
    .with_protocol_versions(protocol_versions(resolver.as_ref()))
    .context("rustls protocol versions")?;

  let config = if ignore_tls_errors {
    warn!("Ignoring TLS errors for the connection of the sign-in");
    builder
      .dangerous()
      .with_custom_certificate_verifier(Arc::new(NoVerifier(provider)))
      .with_client_cert_resolver(resolver)
  } else {
    let mut roots = RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
      let _ = roots.add(c);
    }
    builder
      .with_root_certificates(roots)
      .with_client_cert_resolver(resolver)
  };

  Ok(config)
}

#[cfg(test)]
mod tests {
  use cryptoki::context::Function;
  use secrecy::ExposeSecret;

  use super::*;

  #[cfg(windows)]
  #[test]
  fn a_module_is_only_taken_by_its_full_path() {
    let given = |module: &str| full_path(module.into()).ok();
    for module in [r"C:\Program Files\Card\module.dll", "C:/Program Files/Card/module.dll"] {
      assert_eq!(given(module).as_deref(), Some(module));
    }
    for module in [
      "",
      "module.dll",
      r"\usr\lib\module.dll",
      "/usr/lib/module.dll",
      r"C:module.dll",
      r"bin\module.dll",
    ] {
      assert_eq!(given(module), None, "{module}");
    }
  }
  #[test]
  fn a_sign_in_without_a_certificate_offers_none() {
    let config = build_client_config_without_certificate(true).unwrap();
    assert!(!config.client_auth_cert_resolver.has_certs());
  }

  fn token(serial: &str) -> TokenId {
    TokenId([
      "piv_II".to_string(),
      "PKCS#15".to_string(),
      serial.to_string(),
      "PIV".to_string(),
    ])
  }

  fn already_logged_in() -> cryptoki::error::Result<()> {
    Err(Pkcs11Error::Pkcs11(RvError::UserAlreadyLoggedIn, Function::Login))
  }

  #[test]
  fn a_login_the_token_already_has_counts_only_for_its_user_and_pin() {
    let logins = Mutex::new(Logins::new());
    let (card, other_card) = (token("01"), token("02"));
    let reuse = |token: &TokenId, user, pin| login(&logins, token, user, pin, already_logged_in);

    assert!(reuse(&card, 1000, "123456").is_err(), "a login this process never made");
    login(&logins, &card, 1000, "123456", || Ok(())).unwrap();
    assert!(reuse(&card, 1000, "123456").is_ok());
    assert!(reuse(&card, 1000, "000000").is_err(), "a wrong PIN");
    assert!(reuse(&card, 1001, "123456").is_err(), "another user");
    assert!(reuse(&other_card, 1000, "123456").is_err(), "another token");

    let refused = || Err(Pkcs11Error::Pkcs11(RvError::PinIncorrect, Function::Login));
    let wrong_pin = login(&logins, &card, 1001, "000000", refused).unwrap_err();
    assert_eq!((wrong_pin.kind, wrong_pin.reset), (TokenErrorKind::PinIncorrect, true));
    assert!(
      reuse(&card, 1000, "123456").is_ok(),
      "a failed login replaced the record"
    );
    login(&logins, &card, 1001, "123456", || Ok(())).unwrap();
    let in_use = reuse(&card, 1000, "123456").unwrap_err();
    assert_eq!(
      (in_use.kind, in_use.reset),
      (TokenErrorKind::TokenError, false),
      "the record kept an earlier user"
    );
  }

  #[test]
  fn after_three_guesses_a_login_serves_its_own_pin_no_more_and_the_next_login_does() {
    let logins = Mutex::new(Logins::new());
    let card = token("01");
    let reuse = |user, pin: &str| login(&logins, &card, user, pin, already_logged_in);
    login(&logins, &card, 1000, "123456", || Ok(())).unwrap();
    for _ in 0..5 {
      reuse(1001, "000000").unwrap_err();
    }
    reuse(1000, "123456").expect("another user made the guesses");

    let answers: Vec<_> = (0..50)
      .map(|guess| reuse(1000, &guess.to_string()).unwrap_err())
      .collect();
    let right = reuse(1000, "123456").unwrap_err();
    assert!(answers.iter().all(|answer| *answer == right), "{answers:?}");
    assert_eq!(right.kind, TokenErrorKind::TokenError);

    login(&logins, &card, 1000, "123456", || Ok(())).unwrap();
    reuse(1000, "123456").expect("the token looked at the PIN again");
  }

  #[test]
  fn the_logins_on_a_token_that_is_gone_are_forgotten() {
    let logins = Mutex::new(Logins::new());
    let (card, pulled) = (token("01"), token("02"));
    for token in [&card, &pulled] {
      login(&logins, token, 1000, "123456", || Ok(())).unwrap();
    }
    let reused = |token| login(&logins, token, 1000, "123456", already_logged_in).is_ok();

    let present = HashSet::from([card.clone()]);
    logins.lock().unwrap().forget_absent(Some(&present));
    assert!(reused(&card), "a token that is still there keeps its login");
    assert!(!reused(&pulled));
    logins.lock().unwrap().forget_absent(None);
    assert!(!reused(&card), "no token is known to be there");
  }

  #[test]
  fn return_values_map_to_the_token_error_kinds() {
    use TokenErrorKind as K;
    for (rv, kind, reset) in [
      (RvError::PinIncorrect, K::PinIncorrect, false),
      (RvError::PinLocked, K::PinLocked, false),
      (RvError::PinExpired, K::PinRejected, false),
      (RvError::PinLenRange, K::PinRejected, false),
      (RvError::PinInvalid, K::PinRejected, false),
      (RvError::DeviceRemoved, K::TokenRemoved, true),
      (RvError::TokenNotPresent, K::TokenRemoved, true),
      (RvError::DeviceError, K::TokenError, true),
      (RvError::SessionHandleInvalid, K::TokenError, true),
      (RvError::SessionClosed, K::TokenError, true),
      (RvError::CryptokiNotInitialized, K::TokenError, true),
      (RvError::DeviceMemory, K::TokenError, false),
      (RvError::FunctionFailed, K::TokenError, false),
      (RvError::GeneralError, K::TokenError, false),
    ] {
      let error = TokenError::from(Pkcs11Error::Pkcs11(rv, Function::Login));
      assert_eq!((error.kind, error.reset), (kind, reset), "{rv:?}");
      assert!(
        error.to_string().ends_with(&format!(": C_Login returned {rv:?}")),
        "{error}"
      );
    }
    let other = TokenError::from(Pkcs11Error::NotSupported);
    assert_eq!((other.kind, other.reset), (K::TokenError, false));
  }

  #[test]
  fn pct_decode_survives_non_ascii_after_percent() {
    assert_eq!(pct_decode_bytes("%41%a\u{e9}"), b"A%a\xc3\xa9".to_vec());
  }

  fn assert_names(uri: &str, expected: &[(Pkcs11Component, &str)]) {
    let expected: Vec<_> = expected.iter().map(|&(at, name)| (at, name.to_string())).collect();
    assert_eq!(pkcs11_attribute_names(uri), expected);
  }

  #[test]
  fn attribute_names_cover_path_and_query() {
    use Pkcs11Component::{Path, Query};
    assert_names(
      "pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value=1234&module-path=/x.so",
      &[
        (Path, "manufacturer"),
        (Path, "id"),
        (Path, "type"),
        (Query, "pin-value"),
        (Query, "module-path"),
      ],
    );
  }

  #[test]
  fn attribute_names_are_normalised() {
    use Pkcs11Component::{Path, Query};
    assert_names(
      "pkcs11:ID=%01; Type =cert?Module-Name=a& module%2dpath =b",
      &[
        (Path, "id"),
        (Path, "type"),
        (Query, "module-name"),
        (Query, "module-path"),
      ],
    );
  }

  #[test]
  fn attribute_names_split_like_p11_kit() {
    use Pkcs11Component::{Path, Query};
    for pin in ["12;34", "ab?cd", "12;module-path=/x.so", "a?pinfile=/y;type=cert"] {
      let uri = format!("pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value={pin}");
      assert_names(
        &uri,
        &[
          (Path, "manufacturer"),
          (Path, "id"),
          (Path, "type"),
          (Query, "pin-value"),
        ],
      );
      assert_eq!(parse_pkcs11_uri(&uri).unwrap().pin.unwrap().expose_secret(), pin);
    }
    assert_names("pkcs11:token=R&D;id=%01&PinFile=/x", &[(Path, "token"), (Path, "id")]);
    assert_eq!(
      parse_pkcs11_uri("pkcs11:token=R&D;id=%01").unwrap().token.0[3].as_deref(),
      Some("R&D")
    );
  }
}
