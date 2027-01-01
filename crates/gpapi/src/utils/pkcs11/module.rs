//! The PKCS#11 module of this process.
//!
//! What it sees of the readers can be over. When the card service of the system (pcscd) goes away,
//! as it does by itself a minute after its last client, opensc shows no token any more, without an
//! error, also once the card is out and in again. Only `C_Finalize` and `C_Initialize` show it the
//! readers anew, and [`renew`] is the one place that does that.
//!
//! `C_Finalize` counts for the whole process: it ends every session and login, those of a tunnel
//! included. Therefore the module is finalized only while it shows no token at all, as sessions and
//! logins end with their token, and while nobody is in a call of it. Whoever calls it holds its
//! [`View`]. A key that was open on a token before then opens it again for its next signature.

#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
  collections::HashSet,
  mem,
  sync::{Arc, Mutex, Weak},
};

use anyhow::{Result, anyhow};
use cryptoki::{
  context::{CInitializeArgs, CInitializeFlags, Function, Pkcs11},
  error::{Error as Pkcs11Error, Result as Pkcs11Result, RvError},
  mechanism::Mechanism,
  object::{Attribute, AttributeType, ObjectHandle},
  session::{Session, UserType},
  slot::Slot,
  types::AuthPin,
};
use log::{info, warn};

use super::{
  LOGINS, TokenError, TokenErrorKind, TokenId, lock,
  signer::Mechanisms,
  token::{OpenToken, Reader, TokenSession},
};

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

/// Module filenames in preference order. Concrete token modules come first:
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

/// Loaded on first use. A failure to load it is not kept, so a module installed later is found.
static MODULE: Mutex<Option<Arc<View>>> = Mutex::new(None);

/// The module between its `C_Initialize` and its `C_Finalize`.
pub(super) struct View {
  pub(super) pkcs11: Pkcs11,
  /// It was initialized here, so no other library in this process counts on that.
  ours: bool,
  /// It shows no token, as one does whose card service went away.
  #[cfg(test)]
  pub(super) blind: AtomicBool,
}

/// The module, for as long as the caller is in a call of it.
pub(super) fn module() -> Result<Arc<View>, TokenError> {
  let mut module = lock(&MODULE);
  if let Some(view) = &*module {
    return Ok(Arc::clone(view));
  }
  let view = Arc::new(View::new(load()?)?);
  Ok(Arc::clone(module.insert(view)))
}

fn load() -> Result<Pkcs11, TokenError> {
  let failed = |why: String| TokenError::new(TokenErrorKind::TokenError, why);
  let path = module_path().map_err(|error| failed(error.to_string()))?;
  info!("Loading PKCS#11 module: {path}");
  Pkcs11::new(&path).map_err(|error| failed(format!("failed to load PKCS#11 module: {error}")))
}

/// Shows the module the readers anew, unless there is a token to be seen, somebody is in a call of
/// it or another library initialized it. Returns whether it did.
pub(super) fn renew() -> Result<bool, TokenError> {
  let mut module = lock(&MODULE);
  let Some(view) = module.take_if(|view| Arc::strong_count(view) == 1 && view.is_over()) else {
    return Ok(false);
  };
  let pkcs11 = match Arc::try_unwrap(view) {
    Ok(view) => view.pkcs11,
    // A session came in between.
    Err(view) => {
      *module = Some(view);
      return Ok(false);
    }
  };
  info!("The PKCS#11 module shows no token; initializing it again");
  match pkcs11.clone().finalize() {
    Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::CryptokiNotInitialized, _)) => {}
    Err(error) => warn!("Failed to finalize the PKCS#11 module: {error}"),
  }
  // Before anybody can make another one.
  lock(&LOGINS).forget_absent(None);
  *module = Some(Arc::new(View::new(pkcs11)?));
  Ok(true)
}

/// After a device error, a token that is gone or a failed login: forget the logins on tokens that
/// are no longer there, as pulling a card ends its login.
pub(super) fn reset_after(error: &TokenError) {
  if !error.reset {
    return;
  }
  let Some(view) = lock(&MODULE).clone() else {
    return;
  };
  // Held during the look: a login that is made after it stays.
  let mut logins = lock(&LOGINS);
  let present = view
    .tokens()
    .map(|tokens| tokens.into_iter().map(|(_, token)| token).collect::<HashSet<_>>());
  logins.forget_absent(present.as_ref().ok());
}

impl View {
  fn new(pkcs11: Pkcs11) -> Result<Self, TokenError> {
    let ours = match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
      Ok(()) => true,
      Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {
        info!("PKCS#11 module already initialized in this process; reusing it");
        false
      }
      Err(error) => return Err(error.into()),
    };
    Ok(Self {
      pkcs11,
      ours,
      #[cfg(test)]
      blind: AtomicBool::new(false),
    })
  }

  fn slots(&self) -> Pkcs11Result<Vec<Slot>> {
    #[cfg(test)]
    if self.blind.load(Ordering::Relaxed) {
      return Ok(Vec::new());
    }
    self.pkcs11.get_slots_with_token()
  }

  /// Whether nothing is lost with it: no token, so no session and no login, or another user of the
  /// module in this process finalized it.
  fn is_over(&self) -> bool {
    match self.slots() {
      Ok(slots) => self.ours && slots.is_empty(),
      Err(error) => matches!(error, Pkcs11Error::Pkcs11(RvError::CryptokiNotInitialized, _)),
    }
  }

  /// The tokens in the readers, each with its slot.
  fn tokens(&self) -> Pkcs11Result<Vec<(Slot, TokenId)>> {
    let slots = match self.slots() {
      Err(Pkcs11Error::Pkcs11(RvError::CryptokiNotInitialized, _)) => Vec::new(),
      slots => slots?,
    };
    let named = |slot| Some((slot, TokenId::of(&self.pkcs11.get_token_info(slot).ok()?)));
    Ok(slots.into_iter().filter_map(named).collect())
  }

  pub(super) fn session(
    self: &Arc<Self>,
    open: impl FnOnce(&Pkcs11) -> Pkcs11Result<Session>,
  ) -> Pkcs11Result<ViewSession> {
    Ok(ViewSession {
      session: Some(open(&self.pkcs11)?),
      view: Arc::downgrade(self),
    })
  }
}

/// A session, which is over when its view is. The module can give its handle to another one then,
/// so nothing uses it any more.
pub(super) struct ViewSession {
  /// Until the drop.
  session: Option<Session>,
  view: Weak<View>,
}

impl ViewSession {
  pub(super) fn call<T>(&self, call: impl FnOnce(&Session) -> Pkcs11Result<T>) -> Pkcs11Result<T> {
    match (self.view.upgrade(), &self.session) {
      (Some(_view), Some(session)) => call(session),
      _ => Err(Pkcs11Error::Pkcs11(
        RvError::SessionHandleInvalid,
        Function::GetSessionInfo,
      )),
    }
  }
}

impl Drop for ViewSession {
  fn drop(&mut self) {
    let view = self.view.upgrade();
    let session = self.session.take();
    if view.is_none() {
      // Its own drop would close whatever has its handle now.
      mem::forget(session);
    }
  }
}

/// The tokens of the module.
pub(super) struct Module;

impl Reader for Module {
  type Session = ViewSession;

  fn tokens(&self) -> Result<Vec<(Slot, TokenId)>, TokenError> {
    Ok(module()?.tokens()?)
  }

  fn renew(&self) -> Result<bool, TokenError> {
    renew()
  }

  fn open(&self, slot: Slot) -> Result<OpenToken<ViewSession>, TokenError> {
    let view = module()?;
    // Before its token is asked who it is: a session ends with its card.
    let session = view.session(|pkcs11| pkcs11.open_ro_session(slot))?;
    let info = view.pkcs11.get_token_info(slot)?;
    Ok(OpenToken {
      session,
      id: TokenId::of(&info),
      login_required: info.login_required(),
      // Not by C_GetMechanismList: cryptoki logs an error for each mechanism
      // in it that it does not know.
      mechanisms: Mechanisms::ask(|mechanism| {
        let info = view.pkcs11.get_mechanism_info(slot, mechanism).ok()?;
        Some(info.sign())
      }),
    })
  }
}

impl TokenSession for ViewSession {
  fn login(&self, user: UserType, pin: &AuthPin) -> Pkcs11Result<()> {
    self.call(|session| {
      #[cfg(test)]
      super::softhsm::PINS_GIVEN.fetch_add(1, Ordering::Relaxed);
      session.login(user, Some(pin))
    })
  }

  fn find_objects(&self, template: &[Attribute]) -> Pkcs11Result<Vec<ObjectHandle>> {
    self.call(|session| session.find_objects(template))
  }

  fn get_attributes(&self, object: ObjectHandle, types: &[AttributeType]) -> Pkcs11Result<Vec<Attribute>> {
    self.call(|session| session.get_attributes(object, types))
  }

  fn sign(&self, mechanism: &Mechanism, key: ObjectHandle, data: &[u8]) -> Pkcs11Result<Vec<u8>> {
    self.call(|session| session.sign(mechanism, key, data))
  }

  fn sign_init(&self, mechanism: &Mechanism, key: ObjectHandle) -> Pkcs11Result<()> {
    self.call(|session| session.sign_init(mechanism, key))
  }

  fn sign_update(&self, data: &[u8]) -> Pkcs11Result<()> {
    self.call(|session| session.sign_update(data))
  }

  fn sign_final(&self) -> Pkcs11Result<Vec<u8>> {
    self.call(Session::sign_final)
  }
}

#[cfg(all(test, windows))]
mod tests {
  use super::*;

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
}
