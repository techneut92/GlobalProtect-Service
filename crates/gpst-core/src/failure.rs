use std::fmt;

/// Why an exchange, a setup or the attempt failed (design §3.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
  /// The gateway refused the session; no retry helps.
  Refused,
  /// HTTP 512.
  BadCredentials,
  NoSuchGateway,
  /// Something the engine does not serve, such as an old TLS version.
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
  /// The token refused the PIN, or can have done so: another try could lock it.
  PinRefused,
  /// The program in the place of the tun device ended.
  TunProgramExited,
  /// A failure on this machine.
  Local,
}

impl Failure {
  /// Whether the client's own token failed, so the user is to read what it
  /// said, and no other try helps.
  pub fn blames_token(&self) -> bool {
    matches!(self, Failure::TokenGone | Failure::PinRefused)
  }

  /// Its code in the end of the attempt: a negative errno, or 1 for a failure
  /// on this machine.
  pub fn errno(&self) -> i32 {
    match self {
      Failure::Refused => -libc_errno::EPERM,
      Failure::BadCredentials => -libc_errno::EACCES,
      Failure::NoSuchGateway => -libc_errno::EEXIST,
      Failure::NotSupported(_) => -libc_errno::EOPNOTSUPP,
      Failure::Invalid => -libc_errno::EINVAL,
      Failure::OutOfReach => -libc_errno::EIO,
      Failure::GatewayClosed | Failure::TunProgramExited => -libc_errno::EPIPE,
      Failure::Interrupted => -libc_errno::EINTR,
      Failure::HipTooBig => -libc_errno::E2BIG,
      Failure::TokenGone => -libc_errno::ENODEV,
      Failure::PinRefused => -libc_errno::EKEYREJECTED,
      Failure::Local => 1,
    }
  }
}

impl fmt::Display for Failure {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Failure::Refused => "the gateway refused the session",
      Failure::BadCredentials => "the gateway refused the credentials",
      Failure::NoSuchGateway => "there is no such GlobalProtect gateway",
      Failure::NotSupported(what) => return write!(f, "not supported: {what}"),
      Failure::Invalid => "the gateway's answer or the HIP report is not valid",
      Failure::OutOfReach => "the gateway is out of reach",
      Failure::GatewayClosed => "the gateway closed the connection",
      Failure::Interrupted => "interrupted",
      Failure::HipTooBig => "the HIP report is too large",
      Failure::TokenGone => "the smart card is gone",
      Failure::PinRefused => "the smart card refused the PIN",
      Failure::TunProgramExited => "the tunnel program ended",
      Failure::Local => "a failure on this machine",
    })
  }
}

/// Linux's values for these codes.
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
  pub const EKEYREJECTED: i32 = 129;
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn each_failure_has_its_code() {
    assert_eq!(Failure::Refused.errno(), -1);
    assert_eq!(Failure::BadCredentials.errno(), -13);
    assert_eq!(Failure::NoSuchGateway.errno(), -17);
    assert_eq!(Failure::NotSupported("TLS 1.0".into()).errno(), -95);
    assert_eq!(Failure::Invalid.errno(), -22);
    assert_eq!(Failure::OutOfReach.errno(), -5);
    assert_eq!(Failure::GatewayClosed.errno(), -32);
    assert_eq!(Failure::Interrupted.errno(), -4);
    assert_eq!(Failure::HipTooBig.errno(), -7);
    assert_eq!(Failure::TokenGone.errno(), -19);
    assert_eq!(Failure::PinRefused.errno(), -129);
    assert_eq!(Failure::TunProgramExited.errno(), -32);
    assert_eq!(Failure::Local.errno(), 1);
  }

  #[test]
  fn a_failure_says_what_is_not_supported() {
    let failure = Failure::NotSupported("TLS 1.0".into());
    assert_eq!(failure.to_string(), "not supported: TLS 1.0");
    assert_eq!(Failure::OutOfReach.to_string(), "the gateway is out of reach");
  }
}
