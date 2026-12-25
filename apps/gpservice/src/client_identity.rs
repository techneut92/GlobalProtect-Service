//! The client certificate of a request as the sign-in and the tunnel use it
//! (design 3.6): the bytes for the TLS client of the prelogin and the logins,
//! sealed in-memory files that the tunnel reads, and a PKCS#11 URI whose PIN
//! travels apart until it is handed on in-process.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use gp_protocol::{ClientCertificate, Secret};
use gpapi::error::{TokenError, TokenErrorKind};
use gpapi::gp_params::GpParamsBuilder;
#[cfg(windows)]
use gpapi::utils::cng::CardIdentity;
use gpapi::utils::request::ClientCertificateData;

use crate::guard::{Credential, Sealed, sealed};
use crate::vpn_task::Link;

pub(crate) enum ClientIdentity {
  Pkcs11 {
    uri: String,
    pin: Option<Secret>,
  },
  #[cfg(windows)]
  Card(CardIdentity),
  File {
    data: ClientCertificateData,
    certificate: Arc<Sealed>,
    key: Option<Arc<Sealed>>,
    key_password: Option<Secret>,
  },
}

impl fmt::Debug for ClientIdentity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Pkcs11 { pin, .. } => f
        .debug_struct("Pkcs11")
        .field("pin", &pin.is_some())
        .finish_non_exhaustive(),
      #[cfg(windows)]
      Self::Card(card) => card.fmt(f),
      Self::File { data, key_password, .. } => f
        .debug_struct("File")
        .field("data", data)
        .field("key_password", &key_password.is_some())
        .finish_non_exhaustive(),
    }
  }
}

impl ClientIdentity {
  /// The identity of a checked certificate; certificate and key bytes go into
  /// sealed in-memory files.
  pub(crate) fn new(certificate: &ClientCertificate) -> io::Result<Self> {
    Ok(match certificate {
      ClientCertificate::Pkcs11 { uri, pin } => Self::Pkcs11 {
        uri: uri.trim().to_string(),
        pin: pin.clone(),
      },
      #[cfg(windows)]
      ClientCertificate::SmartCard { container, chain, pin } => Self::Card(CardIdentity::new(
        container,
        chain.iter().map(|certificate| certificate.expose().to_vec()).collect(),
        pin.as_ref().map_or("", Secret::expose),
      )),
      #[cfg(not(windows))]
      ClientCertificate::SmartCard { .. } => return Err(io::ErrorKind::Unsupported.into()),
      ClientCertificate::File {
        certificate,
        key,
        key_password,
      } => Self::File {
        data: ClientCertificateData::new(
          certificate.expose().to_vec(),
          key.as_ref().map(|key| key.expose().to_vec()),
        ),
        certificate: Arc::new(sealed(certificate.expose())?),
        key: key.as_ref().map(|key| sealed(key.expose()).map(Arc::new)).transpose()?,
        key_password: key_password.clone(),
      },
    })
  }

  pub(crate) fn key_password(&self) -> Option<&str> {
    match self {
      Self::File { key_password, .. } => key_password.as_ref().map(Secret::expose),
      Self::Pkcs11 { .. } => None,
      #[cfg(windows)]
      Self::Card(_) => None,
    }
  }

  /// The certificate as the tunnel's checked request carries it.
  pub(crate) fn credential(&self) -> Credential {
    match self {
      Self::Pkcs11 { uri, pin } => Credential::Pkcs11(uri_with(uri, pin.as_ref())),
      #[cfg(windows)]
      Self::Card(card) => Credential::Card(card.clone()),
      Self::File { certificate, .. } => Credential::File(Arc::clone(certificate)),
    }
  }

  /// The key file as the tunnel's checked request carries it.
  pub(crate) fn key_credential(&self) -> Option<Credential> {
    match self {
      Self::File { key: Some(key), .. } => Some(Credential::File(Arc::clone(key))),
      _ => None,
    }
  }

  /// The prelogin and login clients present the certificate from its bytes,
  /// or through the token.
  pub(crate) fn apply(&self, builder: &mut GpParamsBuilder) {
    match self {
      Self::Pkcs11 { uri, pin } => {
        builder.certificate(uri_with(uri, pin.as_ref()));
      }
      #[cfg(windows)]
      Self::Card(card) => {
        builder.card(card.clone());
      }
      Self::File { data, key_password, .. } => {
        builder
          .certificate_data(Some(data.clone()))
          .key_password(key_password.as_ref().map(|password| password.expose().to_string()));
      }
    }
  }
}

/// The URI with the PIN as `pin-value`, for this process only.
fn uri_with(uri: &str, pin: Option<&Secret>) -> String {
  match pin {
    Some(pin) => format!("{uri}?pin-value={}", urlencoding::encode(pin.expose())),
    None => uri.to_string(),
  }
}

/// How the smart card refused the PIN of an attempt, or failed for good with it,
/// once it has. All that would give the card that PIN again shares it, since a card
/// locks after a few wrong ones: the tunnel and its rebuilds, the logout and the
/// extension.
#[derive(Clone, Default)]
pub(crate) struct RefusedPin(Arc<Mutex<Refusal>>);

#[derive(Default)]
struct Refusal {
  known: Option<TokenError>,
  /// The connection of the tunnel, which can meet it and go on.
  link: Option<Weak<dyn Link>>,
}

impl RefusedPin {
  pub(crate) fn get(&self) -> Option<TokenErrorKind> {
    let refusal = self.refusal();
    if let Some(known) = &refusal.known {
      return Some(known.kind);
    }
    let link = refusal.link.as_ref().and_then(Weak::upgrade);
    drop(refusal);
    let met = link?.refused_pin()?;
    let mut refusal = self.refusal();
    let known = refusal
      .known
      .get_or_insert_with(|| TokenError::new(met, "not tried again").into_final());
    Some(known.kind)
  }

  /// From now on `link` is the tunnel's connection. It hears of a refusal
  /// that something else met, as its own reconnects use the PIN too.
  pub(crate) fn follow(&self, link: &Arc<dyn Link>) {
    let known = {
      let mut refusal = self.refusal();
      refusal.link = Some(Arc::downgrade(link));
      refusal.known.clone()
    };
    if let Some(known) = known {
      link.refuse_pin(&known);
    }
  }

  /// Keeps `error` when the card may not get the PIN again after it.
  pub(crate) fn note(&self, error: &anyhow::Error) {
    let Some(error) = TokenError::from_error(error).filter(|error| error.is_final()) else {
      return;
    };
    let link = {
      let mut refusal = self.refusal();
      refusal.known.get_or_insert_with(|| error.clone());
      refusal.link.clone()
    };
    if let Some(link) = link.and_then(|link| link.upgrade()) {
      link.refuse_pin(error);
    }
  }

  fn refusal(&self) -> MutexGuard<'_, Refusal> {
    self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }
}

impl fmt::Debug for RefusedPin {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let known = self.refusal().known.as_ref().map(|error| error.kind);
    f.debug_tuple("RefusedPin").field(&known).finish()
  }
}

#[cfg(test)]
mod tests {
  use gp_protocol::SecretBytes;

  use super::*;
  use crate::guard::contents;
  use crate::vpn_task::fake_engine::FakeLink;

  #[test]
  fn certificate_bytes_are_sealed_in_memory_for_the_tunnel() {
    let identity = ClientIdentity::new(&ClientCertificate::File {
      certificate: SecretBytes::new(b"CERTIFICATE".to_vec()).unwrap(),
      key: Some(SecretBytes::new(b"KEY".to_vec()).unwrap()),
      key_password: Some(Secret::new("hunter2-pw")),
    })
    .unwrap();
    let (Credential::File(certificate), Some(Credential::File(key))) =
      (identity.credential(), identity.key_credential())
    else {
      panic!("no certificate with a key");
    };
    assert_eq!(contents(&certificate).unwrap(), b"CERTIFICATE");
    assert_eq!(contents(&key).unwrap(), b"KEY");
    #[cfg(unix)]
    {
      use std::io::{Seek, Write};

      let path = identity.credential().arg();
      assert!(path.starts_with("/proc/self/fd/"), "{path}");
      assert_eq!(std::fs::read(&path).unwrap(), b"CERTIFICATE");
      let mut copy = std::fs::File::from(key.try_clone().unwrap());
      copy.rewind().unwrap();
      assert!(copy.write_all(b"changed").is_err(), "the key is not sealed");
      assert!(copy.set_len(0).is_err(), "the key is not sealed");
    }
    assert_eq!(identity.key_password(), Some("hunter2-pw"));
    let ClientIdentity::File { data, .. } = &identity else {
      panic!("not a file");
    };
    assert_eq!(data.certificate(), b"CERTIFICATE");
    assert_eq!(data.key(), Some(&b"KEY"[..]));

    let debug = format!("{identity:?}");
    assert!(!debug.contains("hunter2") && !debug.contains("CERTIFICATE"), "{debug}");
  }

  #[test]
  fn a_pin_is_handed_on_only_inside_the_uri() {
    let identity = ClientIdentity::new(&ClientCertificate::Pkcs11 {
      uri: "pkcs11:token=PIV;id=%01".to_string(),
      pin: Some(Secret::new("S3cr3t-PIN-4711&x")),
    })
    .unwrap();
    let uri = |identity: &ClientIdentity| match identity.credential() {
      Credential::Pkcs11(uri) => uri,
      _ => panic!("no URI"),
    };
    assert_eq!(uri(&identity), "pkcs11:token=PIV;id=%01?pin-value=S3cr3t-PIN-4711%26x");
    assert!(identity.key_credential().is_none());
    assert!(!format!("{identity:?}").contains("S3cr3t"));
    let without = ClientIdentity::new(&ClientCertificate::Pkcs11 {
      uri: "pkcs11:id=%01".to_string(),
      pin: None,
    })
    .unwrap();
    assert_eq!(uri(&without), "pkcs11:id=%01");
  }

  #[cfg(windows)]
  #[test]
  fn a_smart_card_of_windows_goes_on_as_one_and_shows_no_pin() {
    let identity = ClientIdentity::new(&ClientCertificate::SmartCard {
      container: "the-key-of-the-card".to_string(),
      chain: vec![SecretBytes::new(b"CERTIFICATE".to_vec()).unwrap()],
      pin: Some(Secret::new("S3cr3t-PIN-4711")),
    })
    .unwrap();
    assert!(matches!(identity.credential(), Credential::Card(_)));
    assert!(identity.key_credential().is_none() && identity.key_password().is_none());
    let mut builder = gpapi::gp_params::GpParams::builder();
    identity.apply(&mut builder);
    for shown in [
      format!("{identity:?}"),
      format!("{:?}", identity.credential()),
      format!("{:?}", builder.build()),
    ] {
      assert!(shown.contains("CardIdentity(1 certificates)"), "{shown}");
      assert!(!shown.contains("S3cr3t") && !shown.contains("the-key"), "{shown}");
    }
  }

  #[test]
  fn a_refused_pin_is_kept_for_all_that_share_it() {
    let refused = |kind| anyhow::Error::new(TokenError::new(kind, "C_Login failed")).context("the login failed");
    let pin = RefusedPin::default();
    for other in [
      refused(TokenErrorKind::TokenRemoved),
      refused(TokenErrorKind::TokenError),
      anyhow::anyhow!("Gateway login error"),
    ] {
      pin.note(&other);
      assert_eq!(pin.get(), None, "{other:?}");
    }
    pin.clone().note(&refused(TokenErrorKind::PinLocked));
    assert_eq!(pin.get(), Some(TokenErrorKind::PinLocked));

    // The card can have refused it without a word.
    let pin = RefusedPin::default();
    pin.note(
      &TokenError::new(TokenErrorKind::TokenError, "its process ended")
        .into_final()
        .into(),
    );
    assert_eq!(pin.get(), Some(TokenErrorKind::TokenError));

    let pin = RefusedPin::default();
    let followed = |pin: &RefusedPin| {
      let link = Arc::new(FakeLink::default());
      pin.follow(&(Arc::clone(&link) as _));
      link
    };
    let met = followed(&pin);
    assert_eq!(pin.get(), None);
    *met.refused_pin.lock().unwrap() = Some(TokenErrorKind::PinIncorrect);
    assert_eq!(pin.get(), Some(TokenErrorKind::PinIncorrect));
    let next = followed(&pin);
    assert_eq!(
      pin.get(),
      Some(TokenErrorKind::PinIncorrect),
      "the next connection forgot it"
    );
    assert_eq!(next.refused_pin(), pin.get(), "the next connection does not know");

    let pin = RefusedPin::default();
    let link = followed(&pin);
    pin.note(&refused(TokenErrorKind::TokenRemoved));
    assert_eq!(link.refused_pin(), None);
    pin.note(&refused(TokenErrorKind::PinLocked));
    assert_eq!(link.refused_pin(), Some(TokenErrorKind::PinLocked));
  }
}
