//! One classifier from an error chain to the typed [`Failure`] the state and
//! the replies carry (design 4.1), and the redaction of its `detail`.

use std::error::Error as StdError;
use std::io;

use gp_protocol::{CertificateReason, Failure, FailureKind};
use gpapi::error::{
  AuthDataParseError, CertificateReason as TlsReason, NonTunnelGateway, PortalError, ProtocolError, ProxyError,
  ServerTlsErrorKind, TokenError, TokenErrorKind,
};
#[cfg(test)]
use gpapi::error::{ProxyErrorKind, ServerTlsError};
use gpapi::utils::GpError;
use gpapi::utils::redact::redact_secrets;

/// The longest `detail` sent, in characters.
const MAX_DETAIL: usize = 512;
/// The longest gateway address, and the longest reason, in front of where to
/// report it, which has to fit in [`MAX_DETAIL`] as well.
const MAX_NAMED: usize = 128;
/// What GP Client 2.1.0 shows of a reason.
const MAX_SHOWN: usize = 120;

/// `error` as a [`Failure`] about `server`.
pub(crate) fn failure(error: &anyhow::Error, server: Option<&str>) -> Failure {
  Failure {
    kind: classify(error),
    detail: detail(&format!("{error:#}")),
    server: server.map(str::to_owned),
    unsupported: None,
  }
}

/// A failure of `kind` with a `detail` written by the service.
pub(crate) fn of(kind: FailureKind, detail: &str, server: Option<&str>) -> Failure {
  Failure {
    kind,
    detail: self::detail(detail),
    server: server.map(str::to_owned),
    unsupported: None,
  }
}

/// The smart card refused the PIN, or can have done so, and does not get it again.
pub(crate) fn refused_pin(refused: TokenErrorKind, server: &str) -> Failure {
  let detail = match refused {
    // Also when its driver ended with the PIN, and nobody knows whether it is right.
    TokenErrorKind::PinRejected => "The smart card refused the PIN, or failed while it had it",
    _ => "The smart card refused the PIN",
  };
  of(token_kind(refused), detail, Some(server))
}

/// `reason` for a user who asked for openconnect. GP Client 2.1.0 puts the
/// advice to choose it behind the reason, and shows nothing else of the failure.
pub(crate) fn without_openconnect(reason: &str) -> String {
  const NOTE: &str = " (openconnect is gone, so choosing it does not help)";
  cut(shown(reason), MAX_SHOWN - NOTE.len()) + NOTE
}

/// A failure of `kind` whose detail starts with the gateway at `address`, which
/// the engine cannot serve for `reason`, and where to report it. The limit cuts
/// `rest` only.
pub(crate) fn cannot_serve(
  kind: FailureKind,
  (address, reason): (&str, &str),
  rest: &str,
  server: Option<&str>,
) -> Failure {
  let (address, named) = (cut(shown(address), MAX_NAMED), cut(shown(reason), MAX_NAMED));
  let text = format!("{}. {}", tunnel_types::cannot_serve(&address, &named), shown(rest));
  Failure {
    kind,
    detail: cut(text, MAX_DETAIL),
    server: server.map(str::to_owned),
    unsupported: Some(detail(reason)),
  }
}

/// What failed, from the most specific error in the chain: a smart card, the
/// TLS handshake, the proxy or the network, then what the portal or gateway
/// answered.
pub(crate) fn classify(error: &anyhow::Error) -> FailureKind {
  if let Some(token) = TokenError::from_error(error) {
    return token_kind(token.kind);
  }
  if let Some(tls) = ServerTlsErrorKind::from_error(error) {
    return tls_kind(tls);
  }
  // Also when it refused the password: that is none of the portal's, and the
  // detail says it.
  if ProxyError::from_error(error).is_some() {
    return FailureKind::Network;
  }
  let chain: Vec<&(dyn StdError + 'static)> = error.chain().collect();
  if chain.iter().any(|source| network(*source)) {
    return FailureKind::Network;
  }
  if let Some(kind) = chain.iter().find_map(|source| answered(*source)) {
    return kind;
  }
  chain
    .iter()
    .find_map(|source| said(&source.to_string()))
    .unwrap_or(FailureKind::Internal)
}

/// What gpapi's plain-text errors say.
fn said(text: &str) -> Option<FailureKind> {
  const PROTOCOL: &[&str] = &[
    "Prelogin error",
    "Prelogin response does not contain",
    "Got empty gateway login response",
    "Failed to parse",
    "Failed to decode",
    "Failed to read",
  ];
  if text.starts_with("Gateway login error") {
    Some(FailureKind::GatewayRejected)
  } else if text.starts_with("Portal config error") {
    Some(FailureKind::PortalRejected)
  } else if PROTOCOL.iter().any(|prefix| text.starts_with(prefix)) {
    Some(FailureKind::Protocol)
  } else {
    None
  }
}

fn token_kind(kind: TokenErrorKind) -> FailureKind {
  match kind {
    TokenErrorKind::PinIncorrect => FailureKind::PinIncorrect,
    TokenErrorKind::PinLocked => FailureKind::PinLocked,
    TokenErrorKind::PinRejected => FailureKind::PinRejected,
    TokenErrorKind::TokenNotFound | TokenErrorKind::TokenRemoved => FailureKind::TokenRemoved,
    TokenErrorKind::TokenError => FailureKind::TokenError,
  }
}

fn tls_kind(kind: ServerTlsErrorKind) -> FailureKind {
  match kind {
    ServerTlsErrorKind::ServerCertificate(reason) => FailureKind::ServerCertificate {
      reason: match reason {
        TlsReason::Untrusted => CertificateReason::Untrusted,
        TlsReason::Expired => CertificateReason::Expired,
        TlsReason::NotYetValid => CertificateReason::NotYetValid,
        TlsReason::HostnameMismatch => CertificateReason::HostnameMismatch,
        TlsReason::Invalid => CertificateReason::Invalid,
      },
    },
    ServerTlsErrorKind::TlsHandshake => FailureKind::TlsHandshake,
    ServerTlsErrorKind::ClientCertificateRequired => FailureKind::ClientCertificateRequired,
    ServerTlsErrorKind::ClientCertificateRejected => FailureKind::ClientCertificateRejected,
  }
}

/// A request that got no answer: no route, no name, refused, reset or timed out.
fn network(source: &(dyn StdError + 'static)) -> bool {
  if let Some(PortalError::NetworkError(error)) = source.downcast_ref::<PortalError>() {
    return error.is_connect() || error.is_timeout() || error.is_request() || error.is_body();
  }
  source.downcast_ref::<io::Error>().is_some_and(|error| {
    matches!(
      error.kind(),
      io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected
        | io::ErrorKind::TimedOut
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NetworkDown
        | io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::UnexpectedEof
    )
  })
}

/// What an answer of the portal or gateway that the service could not use says.
fn answered(source: &(dyn StdError + 'static)) -> Option<FailureKind> {
  if let Some(error) = source.downcast_ref::<GpError>() {
    return Some(match error.status.as_u16() {
      401 | 403 | 512 => FailureKind::PortalRejected,
      _ => FailureKind::Protocol,
    });
  }
  if source.is::<ProtocolError>() {
    return Some(FailureKind::Protocol);
  }
  if source.is::<NonTunnelGateway>() {
    return Some(FailureKind::NonTunnelGateway);
  }
  if let Some(AuthDataParseError::AuthenticationFailed(status)) = source.downcast_ref() {
    return Some(FailureKind::SamlRejected { status: detail(status) });
  }
  match source.downcast_ref::<PortalError>()? {
    PortalError::PreloginError(_) | PortalError::ConfigError(_) => Some(FailureKind::Protocol),
    PortalError::TlsError => Some(FailureKind::ServerCertificate {
      reason: CertificateReason::Invalid,
    }),
    PortalError::NetworkError(_) => Some(FailureKind::Network),
  }
}

/// `text` without secrets, user names and control characters, at most
/// [`MAX_DETAIL`] characters. The redaction is the one of the logs.
pub(crate) fn detail(text: &str) -> String {
  cut(shown(text), MAX_DETAIL)
}

fn shown(text: &str) -> String {
  redact_secrets(text)
    .chars()
    .map(|c| if c.is_control() { ' ' } else { c })
    .collect()
}

fn cut(text: String, limit: usize) -> String {
  if text.chars().count() <= limit {
    return text;
  }
  text.chars().take(limit - 3).collect::<String>() + "..."
}

#[cfg(test)]
mod tests {
  use anyhow::anyhow;

  use super::*;

  fn tls(kind: ServerTlsErrorKind) -> anyhow::Error {
    anyhow::Error::new(ServerTlsError {
      server: "vpn.example.com".to_string(),
      kind,
    })
  }

  fn proxy_refused() -> ProxyError {
    ProxyError {
      proxy: "proxy.example.com:3128".to_string(),
      kind: ProxyErrorKind::LoginRefused,
    }
  }

  #[test]
  fn a_detail_names_what_the_proxy_did() {
    let failure = failure(&proxy_refused().into(), Some("vpn.example.com"));
    assert_eq!(
      failure.detail,
      "The proxy proxy.example.com:3128 refused the user name or password"
    );
  }

  #[test]
  fn classify_table() {
    let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
    let table: Vec<(anyhow::Error, FailureKind)> = vec![
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::PinIncorrect, "C_Login")).context("prelogin"),
        FailureKind::PinIncorrect,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::PinLocked, "C_Login")),
        FailureKind::PinLocked,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::PinRejected, "C_Login")),
        FailureKind::PinRejected,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::TokenRemoved, "C_Sign")),
        FailureKind::TokenRemoved,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::TokenError, "C_Sign")),
        FailureKind::TokenError,
      ),
      (
        tls(ServerTlsErrorKind::ServerCertificate(TlsReason::Expired)).context("gateway login failed"),
        FailureKind::ServerCertificate {
          reason: CertificateReason::Expired,
        },
      ),
      (
        tls(ServerTlsErrorKind::ServerCertificate(TlsReason::HostnameMismatch)),
        FailureKind::ServerCertificate {
          reason: CertificateReason::HostnameMismatch,
        },
      ),
      (tls(ServerTlsErrorKind::TlsHandshake), FailureKind::TlsHandshake),
      (
        tls(ServerTlsErrorKind::ClientCertificateRequired),
        FailureKind::ClientCertificateRequired,
      ),
      (
        tls(ServerTlsErrorKind::ClientCertificateRejected),
        FailureKind::ClientCertificateRejected,
      ),
      (
        anyhow::Error::new(PortalError::TlsError),
        FailureKind::ServerCertificate {
          reason: CertificateReason::Invalid,
        },
      ),
      (anyhow::Error::new(refused).context("prelogin"), FailureKind::Network),
      (
        anyhow::Error::new(proxy_refused()).context("gateway login failed"),
        FailureKind::Network,
      ),
      // It got as far as the portal, whose certificate is the matter then.
      (
        tls(ServerTlsErrorKind::ServerCertificate(TlsReason::Untrusted)).context(proxy_refused()),
        FailureKind::ServerCertificate {
          reason: CertificateReason::Untrusted,
        },
      ),
      (
        anyhow::Error::new(io::Error::from(io::ErrorKind::TimedOut)),
        FailureKind::Network,
      ),
      (
        anyhow::Error::new(PortalError::PreloginError("Prelogin endpoint not found".into())),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(PortalError::ConfigError("Empty portal config response".into())),
        FailureKind::Protocol,
      ),
      (
        anyhow!("Gateway login error: Authentication failure").context("gateway login failed"),
        FailureKind::GatewayRejected,
      ),
      (
        anyhow!("Portal config error: Invalid username or password"),
        FailureKind::PortalRejected,
      ),
      (anyhow!("Got empty gateway login response"), FailureKind::Protocol),
      (
        anyhow!("Failed to decode gateway login argument 3: invalid"),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(ProtocolError::InvalidGatewayLogin).context("gateway login failed"),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(ProtocolError::UnsupportedSamlBinding("ARTIFACT".into())),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(NonTunnelGateway {
          connection_type: "internal".into(),
        }),
        FailureKind::NonTunnelGateway,
      ),
      (
        anyhow::Error::new(AuthDataParseError::AuthenticationFailed("-1".into())),
        FailureKind::SamlRejected { status: "-1".into() },
      ),
      (anyhow!("something else"), FailureKind::Internal),
    ];
    for (error, kind) in table {
      assert_eq!(classify(&error), kind, "{error:#}");
    }
  }

  #[test]
  fn a_smart_card_failure_wins_over_the_tls_error_around_it() {
    let error = anyhow::Error::new(TokenError::new(TokenErrorKind::PinIncorrect, "C_Login")).context(ServerTlsError {
      server: "vpn.example.com".to_string(),
      kind: ServerTlsErrorKind::TlsHandshake,
    });
    assert_eq!(classify(&error), FailureKind::PinIncorrect);
  }

  /// A card that failed with the PIN did not say that it is wrong.
  #[test]
  fn a_pin_that_can_be_right_is_not_told_as_a_refused_one() {
    let shown = |kind| refused_pin(kind, "vpn.example.com");
    for kind in [TokenErrorKind::PinIncorrect, TokenErrorKind::PinLocked] {
      assert_eq!(shown(kind).detail, "The smart card refused the PIN");
    }
    let doubtful = shown(TokenErrorKind::PinRejected);
    assert_eq!(doubtful.kind, FailureKind::PinRejected);
    assert_eq!(
      doubtful.detail,
      "The smart card refused the PIN, or failed while it had it"
    );
  }

  #[test]
  fn details_hold_no_secret() {
    let canaries = ["cookie-ABCDEF", "hunter2-pw", "S3cr3t-PIN-4711"];
    let texts = [
      "login failed: authcookie=cookie-ABCDEF&portal=vpn",
      "portal-userauthcookie=cookie-ABCDEF portal-prelogonuserauthcookie=cookie-ABCDEF;",
      "{\"passwd\":\"hunter2-pw\",\"user\":\"u\"}",
      "<prelogin-cookie>cookie-ABCDEF</prelogin-cookie> token=cookie-ABCDEF",
      "pkcs11:id=%01?pin-value=S3cr3t-PIN-4711 refused",
      "password='hunter2-pw' inputStr=cookie-ABCDEF",
      "passwd=\"hunter2-pw S3cr3t-PIN-4711\" refused",
      "{\"password\":\"hunter2-pw S3cr3t-PIN-4711\"}",
    ];
    for text in texts {
      let detail = detail(text);
      for canary in canaries {
        assert!(!detail.contains(canary), "{detail}");
      }
      assert!(detail.contains("[**********]"), "{detail}");
    }
    assert_eq!(
      detail("portal=vpn.example.com user=alice"),
      "portal=vpn.example.com user=[**********]"
    );
  }

  #[test]
  fn details_stay_on_one_line_and_short() {
    assert_eq!(detail("a\nb\tc"), "a b c");
    let long = "x".repeat(4 * MAX_DETAIL);
    let cut = detail(&long);
    assert_eq!(cut.chars().count(), MAX_DETAIL);
    assert!(cut.ends_with("..."));
  }

  #[test]
  fn what_the_engine_cannot_serve_comes_before_what_the_limit_cuts() {
    let kind = || FailureKind::AllGatewaysFailed { count: 2 };
    let failure = cannot_serve(
      kind(),
      ("gw1.example.com", "no cipher suite in common"),
      "No gateway",
      Some("p"),
    );
    assert_eq!(
      (failure.kind, failure.server.as_deref(), failure.unsupported.as_deref()),
      (kind(), Some("p"), Some("no cipher suite in common"))
    );
    assert_eq!(
      failure.detail,
      "The tunnel engine cannot serve gw1.example.com: no cipher suite in common. Report it at \
       https://github.com/techneut92/GlobalProtect-Service/issues, without the name of your gateway. No gateway"
    );

    let report = format!(
      ". Report it at {}, without the name of your gateway. ",
      tunnel_types::ISSUES
    );
    let canaries = ["cookie-ABCDEF", "hunter2-pw"];
    let long = "é".repeat(4 * MAX_DETAIL);
    for text in [
      long.clone(),
      format!("authcookie=cookie-ABCDEF\r\nX: \0{long}"),
      format!("password='hunter2-pw {long}"),
      format!("{} password='hunter2-pw' {long}", "x".repeat(MAX_NAMED - 19)),
      format!("{{\"passwd\":\"hunter2-pw {long}"),
    ] {
      for (address, reason, rest) in [
        (&*text, "reason", "rest"),
        ("gw", &*text, "rest"),
        ("gw", "reason", &*text),
        (&*text, &*text, &*text),
      ] {
        let failure = cannot_serve(kind(), (address, reason), rest, None);
        let detail = &failure.detail;
        assert!(detail.contains(&report), "{detail}");
        assert!(detail.chars().count() <= MAX_DETAIL, "{detail}");
        let unsupported = failure.unsupported.unwrap();
        assert_eq!(unsupported, super::detail(reason));
        for shown in [detail, &unsupported] {
          assert!(!shown.contains(char::is_control), "{shown:?}");
          assert!(canaries.iter().all(|canary| !shown.contains(canary)), "{shown}");
        }
      }
    }
  }

  /// The reason can be cut, but not what follows it.
  #[test]
  fn a_user_who_asked_for_openconnect_reads_that_it_is_gone() {
    let note = " (openconnect is gone, so choosing it does not help)";
    let reason = "client key: no signature scheme the gateway accepts";
    assert_eq!(without_openconnect(reason), format!("{reason}{note}"));
    for long in [
      "é".repeat(4 * MAX_DETAIL),
      format!("authcookie=cookie-ABCDEF\n{}", "x".repeat(120)),
    ] {
      let reason = without_openconnect(&long);
      assert!(reason.ends_with(&format!("...{note}")), "{reason}");
      assert_eq!(reason.chars().count(), 120, "what the app shows");
      assert!(!reason.contains("cookie-ABCDEF"), "{reason}");
      let failure = cannot_serve(FailureKind::TunnelFailed, ("gw", &reason), "rest", None);
      assert!(failure.detail.contains(note), "{}", failure.detail);
    }
  }

  #[test]
  fn a_failure_keeps_the_chain_redacted() {
    let error = anyhow!("Gateway login error: authcookie=cookie-ABCDEF").context("gateway login failed");
    let failure = failure(&error, Some("gw.example.com"));
    assert_eq!(failure.kind, FailureKind::GatewayRejected);
    assert_eq!(failure.server.as_deref(), Some("gw.example.com"));
    assert!(failure.detail.starts_with("gateway login failed: Gateway login error"));
    assert!(!failure.detail.contains("cookie-ABCDEF"), "{}", failure.detail);
    assert_eq!(failure.unsupported, None);
  }
}
