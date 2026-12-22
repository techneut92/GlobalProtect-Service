//! The certificate verdict after a failed WebPKI check, a port of
//! `validate_peer_cert` (`crates/openconnect/src/ffi/vpn.c:79-107`) and of
//! openconnect's `known_peer_only` (`oc/gnutls.c:2213-2228`), with its lines.

use crate::{Line, VerifyPolicy};

/// Why the WebPKI check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertError {
  UnknownIssuer,
  Expired,
  NotYetValid,
  WrongName,
  Other,
}

impl CertError {
  /// openconnect's words for it.
  pub fn reason(self) -> &'static str {
    match self {
      CertError::UnknownIssuer => "signer not found",
      CertError::Expired => "certificate expired",
      CertError::NotYetValid => "certificate not yet activated",
      CertError::WrongName => "certificate does not match hostname",
      CertError::Other => "certificate invalid",
    }
  }
}

/// What the verifier knows of a certificate that failed WebPKI.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
  pub policy: &'a VerifyPolicy,
  /// The SHA-256 of the certificate's SubjectPublicKeyInfo.
  pub spki_sha256: [u8; 32],
  pub error: CertError,
}

/// Why a certificate passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acceptance {
  WebPki,
  ErrorsIgnored(String),
  Pinned(String),
  /// The key of the session's last main connection, with the reason WebPKI
  /// gave.
  KnownKey(String),
}

/// A refused certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
  pub pin: String,
  pub reason: String,
}

/// `pin-sha256:` and the base64 of the SubjectPublicKeyInfo's SHA-256, as
/// gpapi and openconnect write it.
pub fn pin(spki_sha256: &[u8; 32]) -> String {
  format!("pin-sha256:{}", base64(spki_sha256))
}

fn base64(bytes: &[u8]) -> String {
  const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let symbol = |index: u32| char::from(ALPHABET[(index & 63) as usize]);
  let mut out = String::new();
  for chunk in bytes.chunks(3) {
    let mut group = [0u8; 3];
    group[..chunk.len()].copy_from_slice(chunk);
    let value = u32::from(group[0]) << 16 | u32::from(group[1]) << 8 | u32::from(group[2]);
    out.push(symbol(value >> 18));
    out.push(symbol(value >> 12));
    out.push(if chunk.len() > 1 { symbol(value >> 6) } else { '=' });
    out.push(if chunk.len() > 2 { symbol(value) } else { '=' });
  }
  out
}

/// The verdict on a certificate that failed WebPKI.
pub fn decide(facts: &Facts<'_>) -> Result<Acceptance, Rejection> {
  let reason = facts.error.reason().to_owned();
  let pin = pin(&facts.spki_sha256);
  match facts.policy {
    VerifyPolicy::Main {
      ignore_errors: true, ..
    } => Ok(Acceptance::ErrorsIgnored(reason)),
    VerifyPolicy::Main { pin: Some(wanted), .. } if *wanted == pin => Ok(Acceptance::Pinned(reason)),
    VerifyPolicy::KnownKey(key) if *key == facts.spki_sha256 => Ok(Acceptance::KnownKey(reason)),
    _ => Err(Rejection { pin, reason }),
  }
}

fn verify_failed(reason: &str) -> Line {
  Line::info(format!("Server certificate verify failed: {reason}"))
}

/// The lines for an accepted certificate.
pub fn accepted_lines(acceptance: &Acceptance) -> Vec<Line> {
  match acceptance {
    Acceptance::WebPki => Vec::new(),
    Acceptance::ErrorsIgnored(reason) => vec![
      verify_failed(reason),
      Line::warning(format!(
        "Accepting the server certificate though {reason} (TLS errors are ignored for this connection)"
      )),
    ],
    Acceptance::Pinned(reason) => vec![
      verify_failed(reason),
      Line::info(format!(
        "Accepting the server certificate though {reason}: it is the one the gateway sign-in verified"
      )),
    ],
    Acceptance::KnownKey(reason) => vec![verify_failed(reason)],
  }
}

/// The lines for a refused certificate. A background connection's refusal
/// calls no callback in openconnect, so it has no error line.
pub fn rejected_lines(policy: &VerifyPolicy, rejection: &Rejection) -> Vec<Line> {
  let mut lines = vec![verify_failed(&rejection.reason)];
  if let VerifyPolicy::Main { .. } = policy {
    lines.push(Line::error(format!(
      "Rejecting the server certificate {}: {}",
      rejection.pin, rejection.reason
    )));
  }
  lines
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Level;

  const KEY: [u8; 32] = [7; 32];

  fn main(ignore_errors: bool, pin: Option<&str>) -> VerifyPolicy {
    VerifyPolicy::Main {
      ignore_errors,
      pin: pin.map(str::to_owned),
    }
  }

  fn facts(policy: &VerifyPolicy) -> Facts<'_> {
    Facts {
      policy,
      spki_sha256: KEY,
      error: CertError::Expired,
    }
  }

  #[test]
  fn base64_matches_rfc_4648() {
    for (input, output) in [
      (&b""[..], ""),
      (b"f", "Zg=="),
      (b"fo", "Zm8="),
      (b"foo", "Zm9v"),
      (b"foob", "Zm9vYg=="),
      (b"fooba", "Zm9vYmE="),
      (b"foobar", "Zm9vYmFy"),
      (&[0xfb, 0xff], "+/8="),
    ] {
      assert_eq!(base64(input), output);
    }
  }

  #[test]
  fn the_pin_is_44_characters_of_base64() {
    let pin = pin(&KEY);
    assert_eq!(pin, "pin-sha256:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
    assert_eq!(pin.len(), "pin-sha256:".len() + 44);
  }

  #[test]
  fn ignored_errors_accept_anything() {
    let policy = main(true, Some("pin-sha256:other"));
    let verdict = decide(&facts(&policy));
    assert_eq!(verdict, Ok(Acceptance::ErrorsIgnored("certificate expired".into())));
    let lines = accepted_lines(&verdict.unwrap());
    assert_eq!(lines[0].text, "Server certificate verify failed: certificate expired");
    assert_eq!(lines[0].level, Level::Info);
    assert_eq!(
      lines[1].text,
      "Accepting the server certificate though certificate expired (TLS errors are ignored for this connection)"
    );
    assert_eq!((lines[1].level, lines[1].cause), (Level::Error, false));
  }

  #[test]
  fn only_the_whole_pin_accepts() {
    let good = pin(&KEY);
    let policy = main(false, Some(&good));
    let verdict = decide(&facts(&policy)).unwrap();
    assert_eq!(verdict, Acceptance::Pinned("certificate expired".into()));
    let lines = accepted_lines(&verdict);
    assert_eq!(
      lines[1].text,
      "Accepting the server certificate though certificate expired: it is the one the gateway sign-in verified"
    );
    assert_eq!(lines[1].level, Level::Info);
    for wrong in [&good[..good.len() - 1], &good.to_lowercase(), "pin-sha256:", ""] {
      let policy = main(false, Some(wrong));
      assert!(decide(&facts(&policy)).is_err(), "{wrong}");
    }
  }

  #[test]
  fn a_main_rejection_is_the_last_error_line() {
    let policy = main(false, None);
    let rejection = decide(&facts(&policy)).unwrap_err();
    assert_eq!(rejection.pin, pin(&KEY));
    let lines = rejected_lines(&policy, &rejection);
    assert_eq!(lines.len(), 2);
    assert_eq!(
      lines[1].text,
      format!("Rejecting the server certificate {}: certificate expired", pin(&KEY))
    );
    assert_eq!((lines[1].level, lines[1].cause), (Level::Error, true));
  }

  #[test]
  fn a_known_key_accepts_only_that_key_and_rejects_quietly() {
    let policy = VerifyPolicy::KnownKey(KEY);
    let verdict = decide(&facts(&policy)).unwrap();
    assert_eq!(verdict, Acceptance::KnownKey("certificate expired".into()));
    assert_eq!(accepted_lines(&verdict).len(), 1);
    let policy = VerifyPolicy::KnownKey([8; 32]);
    let rejection = decide(&facts(&policy)).unwrap_err();
    let lines = rejected_lines(&policy, &rejection);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].level, Level::Info);
  }

  #[test]
  fn reasons_use_openconnects_words() {
    let reasons: Vec<_> = [
      CertError::UnknownIssuer,
      CertError::Expired,
      CertError::NotYetValid,
      CertError::WrongName,
      CertError::Other,
    ]
    .map(CertError::reason)
    .into();
    assert_eq!(
      reasons,
      [
        "signer not found",
        "certificate expired",
        "certificate not yet activated",
        "certificate does not match hostname",
        "certificate invalid"
      ]
    );
    assert!(accepted_lines(&Acceptance::WebPki).is_empty());
  }
}
