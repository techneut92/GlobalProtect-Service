/// Why an exchange, a setup or the attempt failed, as openconnect's errno
/// tells it (design §3.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
  /// The gateway refused the session; no retry helps.
  Refused,
  /// HTTP 512.
  BadCredentials,
  NoSuchGateway,
  /// Something the engine does not serve, such as an NLB gateway.
  NotSupported(String),
  /// A malformed or unexpected answer.
  Invalid,
  /// No answer: a connection, handshake, deadline, read or write failed.
  OutOfReach,
  /// The gateway closed the connection right after the tunnel GET.
  GatewayClosed,
  Interrupted,
  /// The HIP wrapper wrote too much.
  HipTooBig,
  /// The signer failed and the token is absent.
  TokenGone,
  /// A failure on this machine.
  Local,
}

impl Failure {
  /// The code openconnect gives for the same failure.
  pub fn errno(&self) -> i32 {
    match self {
      Failure::Refused => -libc_errno::EPERM,
      Failure::BadCredentials => -libc_errno::EACCES,
      Failure::NoSuchGateway => -libc_errno::EEXIST,
      Failure::NotSupported(_) => -libc_errno::EOPNOTSUPP,
      Failure::Invalid => -libc_errno::EINVAL,
      Failure::OutOfReach => -libc_errno::EIO,
      Failure::GatewayClosed => -libc_errno::EPIPE,
      Failure::Interrupted => -libc_errno::EINTR,
      Failure::HipTooBig => -libc_errno::E2BIG,
      Failure::TokenGone => -libc_errno::ENODEV,
      Failure::Local => 1,
    }
  }
}

/// Linux's values, which openconnect's codes carry.
mod libc_errno {
  pub const EPERM: i32 = 1;
  pub const EINTR: i32 = 4;
  pub const EIO: i32 = 5;
  pub const E2BIG: i32 = 7;
  pub const EACCES: i32 = 13;
  pub const EEXIST: i32 = 17;
  pub const ENODEV: i32 = 19;
  pub const EINVAL: i32 = 22;
  pub const EPIPE: i32 = 32;
  pub const EOPNOTSUPP: i32 = 95;
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn failures_carry_openconnects_codes() {
    assert_eq!(Failure::Refused.errno(), -1);
    assert_eq!(Failure::BadCredentials.errno(), -13);
    assert_eq!(Failure::NoSuchGateway.errno(), -17);
    assert_eq!(Failure::NotSupported("NLB gateway".into()).errno(), -95);
    assert_eq!(Failure::Invalid.errno(), -22);
    assert_eq!(Failure::OutOfReach.errno(), -5);
    assert_eq!(Failure::GatewayClosed.errno(), -32);
    assert_eq!(Failure::Interrupted.errno(), -4);
    assert_eq!(Failure::HipTooBig.errno(), -7);
    assert_eq!(Failure::TokenGone.errno(), -19);
    assert_eq!(Failure::Local.errno(), 1);
  }
}
