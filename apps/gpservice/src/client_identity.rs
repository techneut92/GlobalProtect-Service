//! The client certificate of a request as the sign-in and the tunnel use it
//! (design 3.6): the bytes for the TLS client of the prelogin and the logins,
//! sealed in-memory files that openconnect opens through `/proc/self/fd`, and
//! a PKCS#11 URI whose PIN travels apart until it is handed on in-process.

use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, MutexGuard};

use gp_protocol::{ClientCertificate, Secret};
use gpapi::error::{TokenError, TokenErrorKind};
use gpapi::gp_params::GpParamsBuilder;
use gpapi::utils::request::ClientCertificateData;

use crate::guard::{Credential, sealed};

pub(crate) enum ClientIdentity {
  Pkcs11 {
    uri: String,
    pin: Option<Secret>,
  },
  File {
    data: ClientCertificateData,
    certificate: Arc<OwnedFd>,
    key: Option<Arc<OwnedFd>>,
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
      Self::File { data, key_password, .. } => f
        .debug_struct("File")
        .field("data", data)
        .field("key_password", &key_password.is_some())
        .finish_non_exhaustive(),
    }
  }
}

impl ClientIdentity {
  /// The identity of a checked certificate; certificate and key bytes go
  /// into sealed in-memory files.
  pub(crate) fn new(certificate: &ClientCertificate) -> io::Result<Self> {
    Ok(match certificate {
      ClientCertificate::Pkcs11 { uri, pin } => Self::Pkcs11 {
        uri: uri.trim().to_string(),
        pin: pin.clone(),
      },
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

  /// The certificate as openconnect and gpapi take it, in this process
  /// only: the PKCS#11 URI with the PIN as `pin-value`, or the path of the
  /// sealed file.
  pub(crate) fn certificate_arg(&self) -> String {
    self.credential().arg()
  }

  pub(crate) fn key_password(&self) -> Option<&str> {
    match self {
      Self::File { key_password, .. } => key_password.as_ref().map(Secret::expose),
      Self::Pkcs11 { .. } => None,
    }
  }

  /// The certificate as the tunnel's checked request carries it.
  pub(crate) fn credential(&self) -> Credential {
    match self {
      Self::Pkcs11 { uri, pin: Some(pin) } => {
        Credential::Pkcs11(format!("{uri}?pin-value={}", urlencoding::encode(pin.expose())))
      }
      Self::Pkcs11 { uri, pin: None } => Credential::Pkcs11(uri.clone()),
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
      Self::Pkcs11 { .. } => {
        builder.certificate(self.certificate_arg());
      }
      Self::File { data, key_password, .. } => {
        builder
          .certificate_data(Some(data.clone()))
          .key_password(key_password.as_ref().map(|password| password.expose().to_string()));
      }
    }
  }
}

type Ask = Box<dyn Fn() -> Option<TokenErrorKind> + Send>;

/// How the smart card refused the PIN of an attempt, once it has. All that
/// would give the card that PIN again shares it, since a card locks after a
/// few wrong ones: the tunnel's rebuilds, the logout and the extension.
#[derive(Clone, Default)]
pub(crate) struct RefusedPin(Arc<Mutex<Refusal>>);

#[derive(Default)]
struct Refusal {
  known: Option<TokenErrorKind>,
  /// The connection of the tunnel, which can meet it and go on.
  link: Option<Ask>,
}

impl RefusedPin {
  pub(crate) fn get(&self) -> Option<TokenErrorKind> {
    let mut refusal = self.refusal();
    if refusal.known.is_none() {
      refusal.known = refusal.link.as_ref().and_then(|ask| ask());
    }
    refusal.known
  }

  /// From now on `ask` tells what the tunnel's connection met.
  pub(crate) fn follow(&self, ask: impl Fn() -> Option<TokenErrorKind> + Send + 'static) {
    self.refusal().link = Some(Box::new(ask));
  }

  /// Keeps it when `error` is the card's refusal.
  pub(crate) fn note(&self, error: &anyhow::Error) {
    if let Some(error) = TokenError::from_error(error).filter(|error| error.kind.is_pin()) {
      self.refusal().known.get_or_insert(error.kind);
    }
  }

  fn refusal(&self) -> MutexGuard<'_, Refusal> {
    self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }
}

impl fmt::Debug for RefusedPin {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("RefusedPin").field(&self.refusal().known).finish()
  }
}

#[cfg(test)]
mod tests {
  use std::fs::File;
  use std::io::{Read, Seek, Write};

  use gp_protocol::SecretBytes;

  use super::*;

  #[test]
  fn certificate_bytes_are_sealed_in_memory_for_openconnect() {
    let identity = ClientIdentity::new(&ClientCertificate::File {
      certificate: SecretBytes::new(b"CERTIFICATE".to_vec()).unwrap(),
      key: Some(SecretBytes::new(b"KEY".to_vec()).unwrap()),
      key_password: Some(Secret::new("hunter2-pw")),
    })
    .unwrap();
    let path = identity.certificate_arg();
    assert!(path.starts_with("/proc/self/fd/"), "{path}");
    let mut contents = String::new();
    File::open(&path).unwrap().read_to_string(&mut contents).unwrap();
    assert_eq!(contents, "CERTIFICATE");
    let Some(Credential::File(key)) = identity.key_credential() else {
      panic!("no key");
    };
    let mut copy = File::from(key.try_clone().unwrap());
    copy.rewind().unwrap();
    assert!(copy.write_all(b"changed").is_err(), "the key is not sealed");
    assert!(copy.set_len(0).is_err(), "the key is not sealed");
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
    assert_eq!(
      identity.certificate_arg(),
      "pkcs11:token=PIV;id=%01?pin-value=S3cr3t-PIN-4711%26x"
    );
    assert!(identity.key_credential().is_none());
    assert!(!format!("{identity:?}").contains("S3cr3t"));
    let without = ClientIdentity::new(&ClientCertificate::Pkcs11 {
      uri: "pkcs11:id=%01".to_string(),
      pin: None,
    })
    .unwrap();
    assert_eq!(without.certificate_arg(), "pkcs11:id=%01");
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

    let pin = RefusedPin::default();
    let (met, link) = (Arc::new(Mutex::new(None)), pin.clone());
    let asked = Arc::clone(&met);
    link.follow(move || *asked.lock().unwrap());
    assert_eq!(pin.get(), None);
    *met.lock().unwrap() = Some(TokenErrorKind::PinIncorrect);
    assert_eq!(pin.get(), Some(TokenErrorKind::PinIncorrect));
    link.follow(|| None);
    assert_eq!(
      pin.get(),
      Some(TokenErrorKind::PinIncorrect),
      "the next connection forgot it"
    );
  }
}
