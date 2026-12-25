//! The certificate of a smart card as a request names it, for all that signs
//! with it: the prelogin, the logins, the tunnel and the logout.

use std::{fmt, sync::Arc};

use openssl::x509::X509;
use rustls::{client::ResolvesClientCert, pki_types::CertificateDer};

use super::{CardKey, TokenError, remote::Remote, unusable};

/// More than the names of keys that Windows takes.
pub(super) const LONGEST_NAME: usize = 512;
/// No real chain is longer.
const LONGEST_CHAIN: usize = 16;

/// The argument that makes the service the process for the calls to a card.
pub const COMMAND: &str = "smart-card";

/// Its clones and all that signs for them are the same certificate and PIN, and
/// have one process for the calls. It starts at the first call and ends with the
/// last of them, and with it goes the PIN that Windows keeps for a process.
#[derive(Clone)]
pub struct CardIdentity {
  chain: Vec<CertificateDer<'static>>,
  key: Result<CardKey<Remote>, TokenError>,
}

impl fmt::Debug for CardIdentity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "CardIdentity({} certificates)", self.chain.len())
  }
}

impl CardIdentity {
  /// `container` is the name of the key at the provider of Windows for smart
  /// cards. `chain` is in DER, the leaf first and without the root. What is wrong
  /// with them, or with the PIN, comes with the first use.
  pub fn new(container: &str, chain: Vec<Vec<u8>>, pin: &str) -> Self {
    #[cfg(not(any(test, feature = "test-support")))]
    let calls = |leaf: &[u8]| Remote::of_this_program(COMMAND, container, leaf);
    // No test reaches a real card: only the ones that it inserted.
    #[cfg(any(test, feature = "test-support"))]
    let calls = |leaf: &[u8]| super::FakeCard::remote(container, leaf);
    Self::with(calls, chain, pin)
  }

  /// With a process as the service has it. This program has to be one for
  /// [`COMMAND`]. A call takes no longer than `limit`.
  #[cfg(any(test, feature = "test-support"))]
  pub fn in_a_process(container: &str, chain: Vec<Vec<u8>>, pin: &str, limit: std::time::Duration) -> Self {
    let start = || super::process::Started::this_program(COMMAND);
    Self::with(|leaf| Remote::new(start, limit, container, leaf), chain, pin)
  }

  pub(super) fn with(calls: impl FnOnce(&[u8]) -> Remote, chain: Vec<Vec<u8>>, pin: &str) -> Self {
    let leaf = chain.first().ok_or_else(|| unusable("no client certificate"));
    Self {
      key: leaf.and_then(|leaf| CardKey::new(calls(leaf), leaf, pin)),
      chain: chain.into_iter().map(CertificateDer::from).collect(),
    }
  }

  /// Whether `container` can be the name of a key, and `chain` is of certificates.
  pub fn is_one<'a>(container: &str, mut chain: impl ExactSizeIterator<Item = &'a [u8]>) -> bool {
    let named = !container.is_empty() && container.len() <= LONGEST_NAME && !container.contains('\0');
    let long = (1..=LONGEST_CHAIN).contains(&chain.len());
    named && long && chain.all(|certificate| X509::from_der(certificate).is_ok())
  }

  /// As [`CardKey::resolver`].
  pub fn client_cert_resolver(&self) -> Result<Arc<dyn ResolvesClientCert>, TokenError> {
    self.key.as_ref().map_err(Clone::clone)?.resolver(self.chain.clone())
  }

  /// Whether the card with the key is there, see [`CardKey::present`]. A certificate or
  /// PIN that cannot be used says nothing of it.
  pub fn present(&self) -> bool {
    self.key.as_ref().map_or(true, CardKey::present)
  }

  /// See [`CardKey::sleeps`].
  pub fn sleeps(&self) {
    let _ = self.key.as_ref().map(CardKey::sleeps);
  }

  pub fn woke(&self) {
    let _ = self.key.as_ref().map(CardKey::woke);
  }
}
