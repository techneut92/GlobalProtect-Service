//! What a test puts in the place of the system. Public only with the feature
//! `testing`; without it every hook is unset.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use gpst_core::Limits;
use rustls::{client::ResolvesClientCert, pki_types::CertificateDer};

use crate::identity::OpenToken;

pub type Resolve = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

/// Each hook that is set replaces one production path; None keeps it.
#[derive(Default)]
pub struct TestHooks {
  /// Trusted instead of the system's store.
  pub roots: Option<Vec<CertificateDer<'static>>>,
  /// Instead of the limits a user gets.
  pub limits: Option<Limits>,
  /// A signer, slow or failing, instead of `Spec::client_cert`. It uses
  /// rustls, as a PKCS#11 identity does.
  pub client_cert: Option<Arc<dyn ResolvesClientCert>>,
  /// How a token is opened, or fails to, instead of through its module.
  /// `client_cert` goes before it.
  pub open_token: Option<OpenToken>,
  /// Whether the token is there, instead of gpapi's `token_present`.
  pub token_present: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
  /// Instead of the system's resolver.
  pub resolve: Option<Resolve>,
  /// When a script that still runs gets its line, instead of after 10 s.
  pub slow_script: Option<Duration>,
  /// Set by `Tunnel::with_test_hooks`: no real tun device opens.
  #[doc(hidden)]
  pub testing: bool,
}
