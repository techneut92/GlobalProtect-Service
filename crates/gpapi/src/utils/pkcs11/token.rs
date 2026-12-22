//! What the signer needs of a token. The PKCS#11 module gives it, or in the
//! tests a token in memory.

use cryptoki::{
  error::Result as Pkcs11Result,
  mechanism::Mechanism,
  object::{Attribute, AttributeType, ObjectHandle},
  session::{Session, UserType},
  types::AuthPin,
};
use secrecy::ExposeSecret;

use super::{LOGINS, Module, TokenError, TokenErrorKind, TokenId, login, module, signer::Mechanisms, token_slot};

/// Which token to open.
#[derive(Clone, Copy)]
pub(super) enum Which<'a> {
  /// The first one with this label, or the first one when there is none.
  Label(Option<&'a str>),
  /// This one and no other: two cards can have the same label, and a PIN
  /// tried on the wrong one counts against it.
  Again(&'a TokenId),
}

impl Which<'_> {
  /// The error when there is no such token.
  pub(super) fn missing(self) -> TokenError {
    let detail = match self {
      Self::Label(label) => format!("no PKCS#11 token matching {label:?}"),
      Self::Again(_) => "the PKCS#11 token of this connection is not there".to_string(),
    };
    TokenError::new(TokenErrorKind::TokenRemoved, detail).resetting()
  }
}

/// A token with a new session on it.
pub(super) struct OpenToken<S> {
  pub(super) session: S,
  pub(super) id: TokenId,
  pub(super) login_required: bool,
  pub(super) mechanisms: Mechanisms,
}

pub(super) trait Reader: Send + Sync + 'static {
  type Session: TokenSession + 'static;

  fn open(&self, which: Which<'_>) -> Result<OpenToken<Self::Session>, TokenError>;
}

pub(super) trait TokenSession: Send {
  fn login(&self, user: UserType, pin: &AuthPin) -> Pkcs11Result<()>;
  fn find_objects(&self, template: &[Attribute]) -> Pkcs11Result<Vec<ObjectHandle>>;
  fn get_attributes(&self, object: ObjectHandle, types: &[AttributeType]) -> Pkcs11Result<Vec<Attribute>>;
  fn sign(&self, mechanism: &Mechanism, key: ObjectHandle, data: &[u8]) -> Pkcs11Result<Vec<u8>>;
  fn sign_init(&self, mechanism: &Mechanism, key: ObjectHandle) -> Pkcs11Result<()>;
  fn sign_update(&self, data: &[u8]) -> Pkcs11Result<()>;
  fn sign_final(&self) -> Pkcs11Result<Vec<u8>>;
}

/// Who logs in to a token, and with what.
pub(super) struct Login {
  pub(super) user: u32,
  pub(super) pin: Option<AuthPin>,
}

impl Login {
  /// Log in to `token`, unless there is no PIN: then it needs none.
  pub(super) fn log_in<S: TokenSession>(&self, token: &OpenToken<S>) -> Result<(), TokenError> {
    let Some(pin) = &self.pin else {
      return Ok(());
    };
    login(&LOGINS, &token.id, self.user, pin.expose_secret(), || {
      token.session.login(UserType::User, pin)
    })
  }
}

impl Reader for Module {
  type Session = Session;

  fn open(&self, which: Which<'_>) -> Result<OpenToken<Session>, TokenError> {
    let pkcs11 = module()?;
    let slot = token_slot(pkcs11, which)?;
    let info = pkcs11.get_token_info(slot)?;
    let mechanisms = pkcs11.get_mechanism_list(slot).unwrap_or_default();
    Ok(OpenToken {
      session: pkcs11.open_ro_session(slot)?,
      id: TokenId::of(&info),
      login_required: info.login_required(),
      mechanisms: Mechanisms::new(&mechanisms, |mechanism| {
        pkcs11
          .get_mechanism_info(slot, mechanism)
          .map_or(true, |info| info.sign())
      }),
    })
  }
}

impl TokenSession for Session {
  fn login(&self, user: UserType, pin: &AuthPin) -> Pkcs11Result<()> {
    Session::login(self, user, Some(pin))
  }

  fn find_objects(&self, template: &[Attribute]) -> Pkcs11Result<Vec<ObjectHandle>> {
    Session::find_objects(self, template)
  }

  fn get_attributes(&self, object: ObjectHandle, types: &[AttributeType]) -> Pkcs11Result<Vec<Attribute>> {
    Session::get_attributes(self, object, types)
  }

  fn sign(&self, mechanism: &Mechanism, key: ObjectHandle, data: &[u8]) -> Pkcs11Result<Vec<u8>> {
    Session::sign(self, mechanism, key, data)
  }

  fn sign_init(&self, mechanism: &Mechanism, key: ObjectHandle) -> Pkcs11Result<()> {
    Session::sign_init(self, mechanism, key)
  }

  fn sign_update(&self, data: &[u8]) -> Pkcs11Result<()> {
    Session::sign_update(self, data)
  }

  fn sign_final(&self) -> Pkcs11Result<Vec<u8>> {
    Session::sign_final(self)
  }
}
