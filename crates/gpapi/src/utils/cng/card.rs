//! The certificate of a smart card as a request names it, for all that signs
//! with it: the prelogin, the logins, the tunnel and the logout.

use std::{fmt, sync::Arc};

use openssl::x509::X509;
use rustls::{client::ResolvesClientCert, pki_types::CertificateDer};
use secrecy::{ExposeSecret, SecretString};

#[cfg(not(any(test, feature = "test-support")))]
use super::calls::SmartCard;
use super::{TokenError, unusable};

/// More than the names of keys that Windows takes.
pub(super) const LONGEST_NAME: usize = 512;
/// No real chain is longer.
const LONGEST_CHAIN: usize = 16;

/// Its clones are the same certificate and PIN.
#[derive(Clone)]
pub struct CardIdentity {
  container: String,
  chain: Vec<CertificateDer<'static>>,
  pin: SecretString,
  user: u32,
}

impl fmt::Debug for CardIdentity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "CardIdentity({} certificates)", self.chain.len())
  }
}

impl CardIdentity {
  /// `container` is the name of the key at the provider of Windows for smart
  /// cards. `chain` is in DER, the leaf first and without the root. `user` gave
  /// the PIN, see [`super::client_cert_resolver`].
  pub fn new(container: String, chain: Vec<Vec<u8>>, pin: &str, user: u32) -> Self {
    Self {
      container,
      chain: chain.into_iter().map(CertificateDer::from).collect(),
      pin: pin.into(),
      user,
    }
  }

  /// Whether `container` can be the name of a key, and `chain` is of certificates.
  pub fn is_one<'a>(container: &str, mut chain: impl ExactSizeIterator<Item = &'a [u8]>) -> bool {
    let named = !container.is_empty() && container.len() <= LONGEST_NAME && !container.contains('\0');
    let long = (1..=LONGEST_CHAIN).contains(&chain.len());
    named && long && chain.all(|certificate| X509::from_der(certificate).is_ok())
  }

  /// As [`super::client_cert_resolver`].
  pub fn client_cert_resolver(&self) -> Result<Arc<dyn ResolvesClientCert>, TokenError> {
    super::client_cert_resolver(self.calls()?, self.chain.clone(), self.pin.expose_secret(), self.user)
  }

  /// Whether the card with the key is there.
  pub fn present(&self) -> bool {
    self.calls().is_ok_and(super::card_present)
  }

  #[cfg(not(any(test, feature = "test-support")))]
  fn calls(&self) -> Result<SmartCard, TokenError> {
    let leaf = self.chain.first().ok_or_else(|| unusable("no client certificate"))?;
    SmartCard::new(&self.container, leaf)
  }

  /// No test reaches a real card: only the ones that it inserted.
  #[cfg(any(test, feature = "test-support"))]
  fn calls(&self) -> Result<super::FakeCard, TokenError> {
    super::FakeCard::inserted(&self.container).ok_or_else(|| unusable("no such card in this test"))
  }
}
