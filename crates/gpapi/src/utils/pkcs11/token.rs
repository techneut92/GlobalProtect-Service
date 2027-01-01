//! What the signer needs of a token. The PKCS#11 module gives it, or in the
//! tests a token in memory.

use std::{
  sync::Arc,
  thread,
  time::{Duration, Instant},
};

use cryptoki::{
  error::Result as Pkcs11Result,
  mechanism::Mechanism,
  object::{Attribute, AttributeType, ObjectHandle},
  session::UserType,
  slot::Slot,
  types::AuthPin,
};
use secrecy::ExposeSecret;

use super::{LOGINS, TokenError, TokenErrorKind, TokenId, TokenNames, login, signer::Mechanisms};

/// How long a token that is not to be seen gets to show itself. A reader needs a moment after its
/// card went in, and so does the card service of the system when it has to start first.
pub(super) const SHOWS_WITHIN: Duration = Duration::from_secs(3);
/// Between two looks.
const PAUSE: Duration = Duration::from_millis(200);

/// Whether nobody waits for a token any more, so that no look for it waits either. By default
/// somebody always does.
#[derive(Clone, Default)]
pub struct GivenUp(Option<Arc<dyn Fn() -> bool + Send + Sync>>);

impl GivenUp {
  pub fn when(given_up: impl Fn() -> bool + Send + Sync + 'static) -> Self {
    Self(Some(Arc::new(given_up)))
  }

  pub fn now(&self) -> bool {
    self.0.as_ref().is_some_and(|given_up| given_up())
  }
}

/// Which token to open.
#[derive(Clone, Copy)]
pub(super) enum Which<'a> {
  /// One that every URI in `by` fits. Of several it is the first that shows
  /// `certificate` without a login, or else the first that opens: a PIN tried
  /// on the wrong card counts against it.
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

  /// The error when a look found no such token.
  fn missing(self) -> TokenError {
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
    TokenError::new(TokenErrorKind::TokenNotFound, detail).resetting()
  }

  /// The tokens that are the one, at least one, each with its slot. While there is none it looks
  /// again, for `patience` or until `given_up`, and lets the module see the readers anew when that
  /// shows no token at all.
  ///
  /// The time counts from an answer of the module, and again from the first one after it sees the
  /// readers anew. A card service that hangs or starts can hold up a call for longer than that, and
  /// the card shows only after it.
  pub(super) fn find<R: Reader>(
    self,
    reader: &R,
    patience: Duration,
    given_up: &GivenUp,
  ) -> Result<Vec<(Slot, TokenId)>, TokenError> {
    let mut until = None;
    let mut is_new = false;
    loop {
      let mut tokens = reader.tokens()?;
      let shows_none = tokens.is_empty();
      tokens.retain(|(_, id)| self.is(id));
      if !tokens.is_empty() {
        return Ok(tokens);
      }
      if shows_none && !is_new {
        is_new = reader.renew()?;
        if is_new {
          until = None;
          continue;
        }
      }
      let now = reader.now();
      let left = until.get_or_insert(now + patience).saturating_duration_since(now);
      if left.is_zero() || given_up.now() {
        return Err(self.missing());
      }
      reader.sleep(PAUSE.min(left));
    }
  }

  /// Opens the token with a new session on it. The rest is as in [`Self::find`].
  pub(super) fn open<R: Reader>(
    self,
    reader: &R,
    patience: Duration,
    given_up: &GivenUp,
  ) -> Result<OpenToken<R::Session>, TokenError> {
    let found = self.find(reader, patience, given_up)?;
    let shown = match self {
      Self::Named { certificate, .. } if found.len() > 1 => Some(certificate),
      _ => None,
    };
    let another = || {
      let detail = "another one is in its reader by now";
      TokenError::new(TokenErrorKind::TokenRemoved, detail).resetting()
    };
    let mut first = Err(another());
    for (slot, id) in found {
      let opened = reader
        .open(slot)
        .and_then(|token| if token.id == id { Ok(token) } else { Err(another()) });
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

  /// Lets the module see the readers anew, where nobody loses anything by it. Returns whether it did.
  fn renew(&self) -> Result<bool, TokenError>;

  fn open(&self, slot: Slot) -> Result<OpenToken<Self::Session>, TokenError>;

  fn now(&self) -> Instant {
    Instant::now()
  }

  fn sleep(&self, time: Duration) {
    thread::sleep(time);
  }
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
  /// PIN.
  pub(super) fn log_in<S: TokenSession>(&self, token: &OpenToken<S>) -> Result<(), TokenError> {
    let Some(pin) = self.pin.as_ref().filter(|_| token.login_required) else {
      return Ok(());
    };
    login(&LOGINS, &token.id, self.user, pin.expose_secret(), || {
      token.session.login(UserType::User, pin)
    })
  }
}
