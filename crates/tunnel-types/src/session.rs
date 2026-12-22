use std::time::Duration;

/// How long openconnect waits for the gateway to answer the logout that ends
/// a session. The attempt ends after that wait and the tunnel's teardown, so a
/// caller that waits for the end needs a longer limit.
pub const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnSessionInfo {
  pub lifetime_secs: Option<u32>,
  pub user_expires: Option<u32>,
  pub lifetime_warning: Option<VpnSessionWarning>,
  /// Tunnel interface name (e.g. `tun0`), set once the tun device is up.
  pub tun_iface: Option<String>,
  pub ipv4: Option<String>,
  pub ipv6: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnSessionWarning {
  pub prior_secs: u32,
  pub message: String,
}

/// How `openconnect::Vpn::connect` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectEnd {
  /// The server certificate failed verification, so the tunnel never came up.
  PeerCertRejected,
  /// `openconnect::Vpn::disconnect` came before the attempt ended, other than
  /// on a refused certificate. openconnect's code is then that of the step it
  /// interrupted, such as `-EINTR` or `-EIO`, and is only logged.
  Cancelled,
  /// Any other end: 1 when the local setup failed, else openconnect's
  /// negative errno, such as `-EPIPE` when the gateway ended the session or
  /// `-EPERM` when it no longer accepts the cookie. An
  /// `openconnect::Vpn::pause` that ends the attempt ends it here too, often
  /// with `-EINTR`.
  Exited(i32),
}

impl ConnectEnd {
  /// The gateway no longer accepts the session's cookie: only signing in
  /// again brings the tunnel back.
  pub fn session_ended(self) -> bool {
    self == Self::Exited(-libc::EPERM)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn only_a_refused_cookie_ends_the_session() {
    assert!(ConnectEnd::Exited(-libc::EPERM).session_ended());
    assert!(!ConnectEnd::Exited(-libc::EPIPE).session_ended());
    assert!(!ConnectEnd::Cancelled.session_ended());
  }
}
