//! The tunnel of a connect, on the engine chosen for it.

use gpapi::error::{TokenError, TokenErrorKind};
use openconnect::{ConnectEnd, Vpn, VpnSessionInfo};

pub(crate) enum Tunnel {
  Openconnect(Box<Vpn>),
  #[cfg(target_os = "linux")]
  Native(Box<gpst::Tunnel>),
}

impl Tunnel {
  /// Runs the tunnel until it ends, and calls `on_connected` once it is up.
  pub(crate) fn connect(&self, on_connected: impl FnOnce(VpnSessionInfo) + Send + Sync + 'static) -> ConnectEnd {
    match self {
      Self::Openconnect(vpn) => vpn.connect(on_connected),
      // The engine starts a runtime of its own, which a thread of gpclient's
      // runtime must not.
      #[cfg(target_os = "linux")]
      Self::Native(tunnel) => std::thread::scope(|scope| {
        let end = scope.spawn(|| tunnel.connect(on_connected)).join();
        end.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
      }),
    }
  }

  pub(crate) fn disconnect(&self) {
    match self {
      Self::Openconnect(vpn) => vpn.disconnect(),
      #[cfg(target_os = "linux")]
      Self::Native(tunnel) => tunnel.disconnect(),
    }
  }

  /// The line about a gateway that the engine cannot serve, when that ended
  /// the tunnel. openconnect tells such an end from no other.
  pub(crate) fn cannot_serve(&self) -> Option<String> {
    match self {
      Self::Openconnect(_) => None,
      #[cfg(target_os = "linux")]
      Self::Native(tunnel) => {
        let reason = tunnel.unsupported()?;
        Some(tunnel.last_error_line().unwrap_or(reason))
      }
    }
  }

  /// What went wrong last.
  pub(crate) fn last_error_line(&self) -> Option<String> {
    match self {
      Self::Openconnect(vpn) => vpn.last_error_line(),
      #[cfg(target_os = "linux")]
      Self::Native(tunnel) => tunnel.last_error_line(),
    }
  }

  /// Whether the engine is known to have logged the session out as the tunnel
  /// ended. The native one does so at every end once the first setup succeeded,
  /// openconnect not at each, and it does not tell.
  pub(crate) fn logged_out(&self) -> bool {
    match self {
      Self::Openconnect(_) => false,
      #[cfg(target_os = "linux")]
      Self::Native(tunnel) => tunnel.transport().is_some(),
    }
  }

  /// How the smart card refused the PIN, once the tunnel knows. openconnect
  /// does not tell.
  pub(crate) fn refused_pin(&self) -> Option<TokenErrorKind> {
    match self {
      Self::Openconnect(_) => None,
      #[cfg(target_os = "linux")]
      Self::Native(tunnel) => tunnel.refused_pin(),
    }
  }

  /// Tells the tunnel when `error` is a refused PIN, so that it does not give
  /// the card that PIN again.
  pub(crate) fn note_refused_pin(&self, error: &anyhow::Error) {
    match (self, TokenError::from_error(error)) {
      #[cfg(target_os = "linux")]
      (Self::Native(tunnel), Some(error)) => tunnel.refuse_pin(error),
      _ => (),
    }
  }
}
