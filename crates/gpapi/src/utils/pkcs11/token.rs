//! What the signer needs of a token. The PKCS#11 module gives it, or in the
//! tests a token in memory.

use cryptoki::{
  error::Result as Pkcs11Result,
  mechanism::Mechanism,
  object::{Attribute, AttributeType, ObjectHandle},
  session::{Session, UserType},
  slot::Slot,
  types::AuthPin,
};
use secrecy::ExposeSecret;

use super::{
  LOGINS, Module, TokenError, TokenErrorKind, TokenId, TokenNames, login, module, signer::Mechanisms, tokens,
};

/// Which token to open.
#[derive(Clone, Copy)]
pub(super) enum Which<'a> {
  /// One that every URI in `by` fits. Of several it is the first that shows
  /// `certificate` without a login, as for openconnect, or else the first that
  /// opens: a PIN tried on the wrong card counts against it.
  Named {
    by: &'a [&'a TokenNames],
    certificate: &'a [Attribute],
  },
  /// This one and no other.
  Again(&'a TokenId),
}

impl Which<'_> {
  pub(super) fn is(self, token: &TokenId) -> bool {
    match self {
      Self::Named { by, .. } => by.iter().all(|names| names.fit(token)),
      Self::Again(own) => own == token,
    }
  }

  /// The error when there is no such token.
  pub(super) fn missing(self) -> TokenError {
    let detail = match self {
      Self::Named { by, .. } => {
        let mut wanted = Vec::new();
        for (name, value) in by.iter().flat_map(|names| names.given()) {
          let attribute = format!("{name}={value:?}");
          if !wanted.contains(&attribute) {
            wanted.push(attribute);
          }
        }
        match &wanted[..] {
          [] => "no PKCS#11 token found".to_string(),
          wanted => format!("no PKCS#11 token matching {}", wanted.join(", ")),
        }
      }
      Self::Again(_) => "the PKCS#11 token of this connection is not there".to_string(),
    };
    TokenError::new(TokenErrorKind::TokenRemoved, detail).resetting()
  }

  pub(super) fn open<R: Reader>(self, reader: &R) -> Result<OpenToken<R::Session>, TokenError> {
    let mut found = reader.tokens()?;
    found.retain(|(_, id)| self.is(id));
    let shown = match self {
      Self::Named { certificate, .. } if found.len() > 1 => Some(certificate),
      _ => None,
    };
    let mut first = Err(self.missing());
    for (slot, id) in found {
      // Another card can be in the reader by now.
      let opened = reader
        .open(slot)
        .and_then(|token| if token.id == id { Ok(token) } else { Err(self.missing()) });
      let shows = |token: &OpenToken<R::Session>, certificate| {
        let certificates = token.session.find_objects(certificate);
        certificates.is_ok_and(|certificates| !certificates.is_empty())
      };
      if let Ok(token) = &opened
        && shown.is_none_or(|certificate| shows(token, certificate))
      {
        return opened;
      }
      if first.is_err() {
        first = opened;
      }
    }
    first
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

  /// The tokens in the readers, each with its slot.
  fn tokens(&self) -> Result<Vec<(Slot, TokenId)>, TokenError>;

  fn open(&self, slot: Slot) -> Result<OpenToken<Self::Session>, TokenError>;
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
  /// Log in to `token`, if it requires that. One that does not can refuse any
  /// PIN, and openconnect gives it none either.
  pub(super) fn log_in<S: TokenSession>(&self, token: &OpenToken<S>) -> Result<(), TokenError> {
    let Some(pin) = self.pin.as_ref().filter(|_| token.login_required) else {
      return Ok(());
    };
    login(&LOGINS, &token.id, self.user, pin.expose_secret(), || {
      token.session.login(UserType::User, pin)
    })
  }
}

impl Reader for Module {
  type Session = Session;

  fn tokens(&self) -> Result<Vec<(Slot, TokenId)>, TokenError> {
    Ok(tokens(module()?)?)
  }

  fn open(&self, slot: Slot) -> Result<OpenToken<Session>, TokenError> {
    let pkcs11 = module()?;
    // Before its token is asked who it is: a session ends with its card.
    let session = pkcs11.open_ro_session(slot)?;
    let info = pkcs11.get_token_info(slot)?;
    Ok(OpenToken {
      session,
      id: TokenId::of(&info),
      login_required: info.login_required(),
      // Not by C_GetMechanismList: cryptoki logs an error for each mechanism
      // in it that it does not know.
      mechanisms: Mechanisms::ask(|mechanism| {
        let info = pkcs11.get_mechanism_info(slot, mechanism).ok()?;
        Some(info.sign())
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
