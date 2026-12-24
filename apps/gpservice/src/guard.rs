//! Checks on the caller-supplied parts of a request, applied once, where a call
//! comes in, before gpservice acts on them as root: the programs it would run
//! and the files it would read, in [`files`], and the PKCS#11 URIs it would hand
//! to the TLS stack and the texts it would pass on, which may hold no control
//! character. Every consumer (prelogin, gateway login, tunnel, reconnects)
//! reads the [`Vetted`] result, never the raw request fields.

use std::fmt;
use std::sync::Arc;

#[cfg(windows)]
use gp_protocol::SecretBytes;
use gp_protocol::{
  AuthCredential as WireCredential, ClientCertificate, ConnectAuthRequest as WireRequest, Failure, FailureKind,
  GatewayMode, RejectedField, Secret, Target,
};
#[cfg(windows)]
use gpapi::utils::cng::CardIdentity;
use gpapi::utils::pkcs11::{Pkcs11Component, is_pkcs11_uri, pkcs11_attribute_names};
use gpapi::utils::redact::redact_pkcs11_pin;
use log::warn;

use crate::caller::Caller;
use crate::failure;
use crate::proxy;

#[cfg_attr(windows, path = "windows/files.rs")]
mod files;

#[cfg(unix)]
use files::{FileFault, MAX_CREDENTIAL_MIB, ProgramFault, TRUSTED_PROGRAM_DIRS};
pub(crate) use files::{Sealed, contents, sealed, vpnc_scripts};

/// The RFC 7512 attributes that pick a token or an object, the only ones a
/// `pkcs11:` URI may have before its `?`; after it only `pin-value` is
/// accepted. So the PKCS#11 stack loads only the system's registered modules
/// and reads no PIN source.
const PKCS11_PATH_ATTRIBUTES: &[&str] = &[
  "token",
  "manufacturer",
  "serial",
  "model",
  "library-manufacturer",
  "library-description",
  "library-version",
  "object",
  "type",
  "id",
  "slot-description",
  "slot-manufacturer",
  "slot-id",
];
const PKCS11_PIN_VALUE: &str = "pin-value";
/// The RFC 7512 query attributes, named in a rejection; other names are not
/// repeated, as they may be part of a misplaced PIN.
const PKCS11_QUERY_ATTRIBUTES: &[&str] = &[PKCS11_PIN_VALUE, "pin-source", "module-name", "module-path"];

/// `text` with its control characters escaped, so it stays one line.
fn one_line(text: &str) -> String {
  text.chars().fold(String::new(), |mut out, c| {
    if c.is_control() {
      out.extend(c.escape_default());
    } else {
      out.push(c);
    }
    out
  })
}

/// A request the service refuses. Its message, which the caller gets, holds
/// only the caller's own input and the rule it broke; the fault, which can
/// name what root sees, is the error's source and goes to the service log.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Rejection {
  #[cfg(unix)]
  #[error(
    "{what} {path} is not allowed. Use an executable that only root can modify, in one of: {dirs}",
    dirs = TRUSTED_PROGRAM_DIRS.join(", ")
  )]
  Program {
    what: &'static str,
    path: String,
    #[source]
    fault: ProgramFault,
  },
  #[cfg(windows)]
  #[error("{what} {path} is not allowed. On Windows the service runs no program that a request names")]
  Program { what: &'static str, path: String },
  #[cfg(unix)]
  #[error(
    "{what} {path} cannot be used. Give the path of a regular file of at most {MAX_CREDENTIAL_MIB} MiB that you \
     can read, not a symbolic link"
  )]
  File {
    what: &'static str,
    path: String,
    #[source]
    fault: FileFault,
  },
  #[cfg(unix)]
  #[error(
    "{what} uses {attribute}, which is not accepted. A pkcs11: URI may only name a token and an object, \
     with pin-value as the only attribute after \"?\""
  )]
  Pkcs11Attribute {
    what: &'static str,
    attribute: Pkcs11Attribute,
  },
  #[error("The {what} contains a control character, which is not accepted")]
  ControlCharacter { what: &'static str },
}

impl Rejection {
  /// What the service log records: the message and the fault, on one line.
  /// The fault can name a file the caller chose, such as a symlink target.
  pub fn logged(&self) -> String {
    let line = match std::error::Error::source(self) {
      Some(fault) => format!("{self} ({fault})"),
      None => self.to_string(),
    };
    one_line(&line)
  }
}

/// A refused `pkcs11:` URI attribute, named only when RFC 7512 defines it.
#[derive(Debug)]
pub(crate) struct Pkcs11Attribute(Option<&'static str>);

impl Pkcs11Attribute {
  fn new(name: &str) -> Self {
    let known = PKCS11_PATH_ATTRIBUTES.iter().chain(PKCS11_QUERY_ATTRIBUTES);
    Self(known.copied().find(|known| *known == name))
  }
}

impl fmt::Display for Pkcs11Attribute {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self.0 {
      Some(name) => write!(f, "the PKCS#11 attribute \"{name}\""),
      None => f.write_str("a PKCS#11 attribute that RFC 7512 does not define"),
    }
  }
}

/// A client certificate or key the request may use.
#[derive(Clone)]
pub enum Credential {
  Pkcs11(String),
  /// On a smart card, with its PIN.
  #[cfg(windows)]
  Card(CardIdentity),
  /// A sealed in-memory copy of a caller file, read when it was checked.
  File(Arc<Sealed>),
}

/// A `pkcs11:` URI can carry the PIN; never print it.
impl fmt::Debug for Credential {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Credential::Pkcs11(uri) => f.debug_tuple("Pkcs11").field(&redact_pkcs11_pin(uri)).finish(),
      #[cfg(windows)]
      Credential::Card(card) => card.fmt(f),
      Credential::File(copy) => f.debug_tuple("File").field(copy).finish(),
    }
  }
}

/// A request's caller-controlled inputs after the checks. Cloning shares the
/// pinned descriptors, which stay open while any clone (e.g. the stored
/// request a tunnel is rebuilt from) is alive.
#[derive(Debug, Clone)]
pub struct Vetted {
  pub certificate: Option<Credential>,
  pub sslkey: Option<Credential>,
  /// Canonical path; `None` keeps openconnect's default script.
  #[cfg_attr(all(windows, not(test)), expect(dead_code, reason = "no program is run yet"))]
  pub vpnc_script: Option<String>,
  /// Canonical path; `None` keeps the default HIP wrapper lookup.
  #[cfg_attr(all(windows, not(test)), expect(dead_code, reason = "no program is run yet"))]
  pub csd_wrapper: Option<String>,
  /// The caller's uid. The CSD wrapper runs as this user, with its primary
  /// group and no other groups, so never with more rights than the caller,
  /// and the PKCS#11 token logins are made for it.
  pub uid: u32,
  pub ignore_tls_errors: bool,
}

/// Refuse a control character in `value`: a NUL cannot reach the C code that
/// takes most request texts, and none has a use for one. The rejection names
/// the field, never its value, which can be a secret.
pub(crate) fn plain(what: &'static str, value: &str) -> Result<(), Rejection> {
  if value.chars().any(char::is_control) {
    return Err(Rejection::ControlCharacter { what });
  }
  Ok(())
}

fn plain_text<S: AsRef<str>>(fields: impl IntoIterator<Item = (&'static str, Option<S>)>) -> Result<(), Rejection> {
  fields
    .into_iter()
    .try_for_each(|(what, value)| value.map_or(Ok(()), |value| plain(what, value.as_ref())))
}

/// Why a protocol 6 request is refused before anything runs.
#[derive(Debug)]
pub(crate) enum Refusal {
  /// The request asks for something the service does not allow: `Rejected`.
  Rejected(Failure),
  /// The request is malformed: `InvalidRequest`.
  Invalid(String),
}

impl Refusal {
  fn of(caller: Caller, rejection: Rejection) -> Self {
    warn!("rejected a request from {caller}: {}", rejection.logged());
    let detail = rejection.to_string();
    let field = match &rejection {
      Rejection::Program { .. } => RejectedField::VpncScript,
      #[cfg(unix)]
      Rejection::Pkcs11Attribute { .. } => RejectedField::Pkcs11Uri,
      #[cfg(unix)]
      Rejection::File { what, .. } if *what == "client key" => RejectedField::Key,
      #[cfg(unix)]
      Rejection::File { .. } => RejectedField::Certificate,
      Rejection::ControlCharacter { .. } => return Self::Invalid(detail),
    };
    refused(FailureKind::RequestRejected { field }, &detail)
  }
}

fn refused(kind: FailureKind, detail: &str) -> Refusal {
  Refusal::Rejected(failure::of(kind, detail, None))
}

/// The target of a v6 `Probe` or `ConnectAuth`: plain texts, and a proxy and
/// a client certificate the service can use.
/// Certificate and key are bytes, at most
/// [`gp_protocol::SecretBytes::MAX_LEN`] each, which the request's parser
/// already enforced.
pub(crate) fn vet_target(target: &Target, caller: Caller) -> Result<(), Refusal> {
  if let Some(proxy) = &target.proxy {
    proxy::of_request(proxy).map_err(|why| {
      warn!("rejected a request from {caller}: {why}");
      refused(FailureKind::Internal, &why)
    })?;
  }
  let profile = &target.profile;
  plain("server", &target.server)
    .and_then(|()| {
      plain_text([
        ("OS version", profile.os_version.as_deref()),
        ("user agent", profile.user_agent.as_deref()),
        ("client version", profile.client_version.as_deref()),
      ])
    })
    .map_err(|rejection| Refusal::of(caller, rejection))?;
  match &target.client_certificate {
    None => Ok(()),
    Some(ClientCertificate::Pkcs11 { uri, pin }) => {
      plain("client certificate", uri)
        .and_then(|()| plain_text([("PIN", pin.as_ref().map(Secret::expose))]))
        .map_err(|rejection| Refusal::of(caller, rejection))?;
      pkcs11_object(uri)
    }
    #[cfg(windows)]
    Some(ClientCertificate::SmartCard { container, chain, pin }) => {
      plain_text([
        ("name of the key", Some(container.as_str())),
        ("PIN", pin.as_ref().map(Secret::expose)),
      ])
      .map_err(|rejection| Refusal::of(caller, rejection))?;
      if CardIdentity::is_one(container, chain.iter().map(SecretBytes::expose)) {
        return Ok(());
      }
      Err(refused(
        FailureKind::RequestRejected {
          field: RejectedField::Certificate,
        },
        "The certificate of the smart card cannot be read",
      ))
    }
    #[cfg(not(windows))]
    Some(ClientCertificate::SmartCard { .. }) => Err(refused(
      FailureKind::RequestRejected {
        field: RejectedField::Certificate,
      },
      "Only a service on Windows takes a smart card this way",
    )),
    Some(ClientCertificate::File {
      certificate,
      key,
      key_password,
    }) => {
      let empty = |field, what| {
        refused(
          FailureKind::RequestRejected { field },
          &format!("The client {what} is empty"),
        )
      };
      if certificate.expose().is_empty() {
        return Err(empty(RejectedField::Certificate, "certificate"));
      }
      if key.as_ref().is_some_and(|key| key.expose().is_empty()) {
        return Err(empty(RejectedField::Key, "key"));
      }
      plain_text([("key password", key_password.as_ref().map(Secret::expose))])
        .map_err(|rejection| Refusal::of(caller, rejection))
    }
  }
}

/// A v6 `pkcs11:` URI names a token and an object only; the PIN travels on
/// its own (design 3.6).
fn pkcs11_object(uri: &str) -> Result<(), Refusal> {
  let rejected = |detail: String| {
    refused(
      FailureKind::RequestRejected {
        field: RejectedField::Pkcs11Uri,
      },
      &detail,
    )
  };
  if !is_pkcs11_uri(uri) {
    return Err(rejected("The client certificate is not a pkcs11: URI".to_string()));
  }
  let refused_attribute = pkcs11_attribute_names(uri)
    .into_iter()
    .find(|(component, name)| *component == Pkcs11Component::Query || !PKCS11_PATH_ATTRIBUTES.contains(&name.as_str()));
  match refused_attribute {
    None => Ok(()),
    Some((_, name)) => Err(rejected(format!(
      "The client certificate uses {}, which is not accepted. A pkcs11: URI may only name a token and an \
       object; the PIN goes in its own field",
      Pkcs11Attribute::new(&name)
    ))),
  }
}

/// A v6 `ConnectAuth`, checked as [`vet_target`] does and with its
/// vpnc-script replaced by the canonical path of a trusted program.
pub(crate) fn vet_sign_in(request: &mut WireRequest, caller: Caller) -> Result<(), Refusal> {
  vet_sign_in_with(request, caller, |script| files::trusted_script(script, caller))
}

fn vet_sign_in_with(
  request: &mut WireRequest,
  caller: Caller,
  trusted: impl FnOnce(&str) -> Result<String, Rejection>,
) -> Result<(), Refusal> {
  vet_target(&request.target, caller)?;
  #[cfg(windows)]
  if request.tunnel.engine == Some(gp_protocol::TunnelEngine::Openconnect) {
    return Err(refused(
      FailureKind::TunnelFailed,
      "The connection asks for the openconnect engine, which Windows does not have. Choose the native engine",
    ));
  }
  let texts = |request: &WireRequest| -> Result<(), Rejection> {
    match &request.credential {
      WireCredential::Password { username, password } => plain_text([
        ("username", Some(username.as_str())),
        ("password", Some(password.expose())),
      ])?,
      WireCredential::Saml {
        username,
        prelogin_cookie,
        portal_userauthcookie,
        token,
      } => plain_text([
        ("username", Some(username.as_str())),
        ("prelogin cookie", prelogin_cookie.as_ref().map(Secret::expose)),
        ("portal user cookie", portal_userauthcookie.as_ref().map(Secret::expose)),
        ("token", token.as_ref().map(Secret::expose)),
      ])?,
      WireCredential::SavedSignIn { sign_in } => plain_text([
        ("saved server", Some(sign_in.server.as_str())),
        ("username", Some(sign_in.username.as_str())),
        ("host ID", Some(sign_in.host_id.as_str())),
        ("last gateway", Some(sign_in.last_gateway.address.as_str())),
        ("last gateway name", Some(sign_in.last_gateway.name.as_str())),
        ("portal user cookie", Some(sign_in.user_auth_cookie.expose())),
        (
          "portal prelogon cookie",
          sign_in.prelogon_user_auth_cookie.as_ref().map(Secret::expose),
        ),
      ])?,
    }
    if let GatewayMode::Fixed { address } = &request.gateway {
      plain("gateway", address)?;
    }
    plain_text([("local hostname", request.tunnel.local_hostname.as_deref())])?;
    plain_text(
      request
        .tunnel
        .dns_domains
        .iter()
        .map(|domain| ("DNS domain", Some(domain))),
    )
  };
  texts(request).map_err(|rejection| Refusal::of(caller, rejection))?;
  let script = request
    .tunnel
    .vpnc_script
    .as_deref()
    .map(str::trim)
    .filter(|script| !script.is_empty())
    .map(|script| plain("vpnc-script", script).and_then(|()| trusted(script)))
    .transpose()
    .map_err(|rejection| Refusal::of(caller, rejection))?;
  request.tunnel.vpnc_script = script;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn me() -> Caller {
    Caller::fake(4242)
  }

  pub(super) fn wire_request(certificate: Option<ClientCertificate>, vpnc_script: Option<&str>) -> WireRequest {
    let mut request = crate::attempt::fake::request();
    request.target.client_certificate = certificate;
    request.tunnel.vpnc_script = vpnc_script.map(str::to_owned);
    request
  }

  fn rejected_kind(refusal: Refusal) -> FailureKind {
    match refusal {
      Refusal::Rejected(failure) => failure.kind,
      Refusal::Invalid(message) => panic!("invalid: {message}"),
    }
  }

  #[cfg(windows)]
  #[test]
  fn a_smart_card_names_a_key_and_has_certificates() {
    let bytes = |data: &[u8]| SecretBytes::new(data.to_vec()).unwrap();
    let good = bytes(&gpapi::utils::cng::FakeCard::new().chain()[0]);
    let vetted = |container: &str, chain: Vec<SecretBytes>| {
      let certificate = ClientCertificate::SmartCard {
        container: container.to_string(),
        chain,
        pin: Some(Secret::new("1234")),
      };
      vet_target(&wire_request(Some(certificate), None).target, me())
    };
    vetted("a key", vec![good.clone()]).unwrap();
    for (container, chain) in [
      ("", vec![good.clone()]),
      (&*"k".repeat(513), vec![good.clone()]),
      ("a key", vec![]),
      ("a key", vec![good.clone(); 17]),
      ("a key", vec![good.clone(), bytes(b"no certificate")]),
    ] {
      let kind = rejected_kind(vetted(container, chain).unwrap_err());
      let field = RejectedField::Certificate;
      assert_eq!(kind, FailureKind::RequestRejected { field });
    }
    assert!(matches!(vetted("a key\0", vec![good]), Err(Refusal::Invalid(_))));
  }

  #[test]
  fn v6_refusals_name_the_field() {
    let rejected = |field| FailureKind::RequestRejected { field };
    let with_pin = ClientCertificate::Pkcs11 {
      uri: "pkcs11:id=%01?pin-value=1234".to_string(),
      pin: None,
    };
    let refused = vet_target(&wire_request(Some(with_pin), None).target, me()).unwrap_err();
    assert_eq!(rejected_kind(refused), rejected(RejectedField::Pkcs11Uri));
    let module = ClientCertificate::Pkcs11 {
      uri: "pkcs11:module-path=/tmp/evil.so;id=%01".to_string(),
      pin: None,
    };
    let mut request = wire_request(Some(module), None);
    assert_eq!(
      rejected_kind(vet_sign_in(&mut request, me()).unwrap_err()),
      rejected(RejectedField::Pkcs11Uri)
    );
    let mut request = wire_request(None, Some("/tmp/script.sh"));
    assert_eq!(
      rejected_kind(vet_sign_in(&mut request, me()).unwrap_err()),
      rejected(RejectedField::VpncScript)
    );
    let empty = ClientCertificate::File {
      certificate: gp_protocol::SecretBytes::default(),
      key: None,
      key_password: None,
    };
    let refused = vet_target(&wire_request(Some(empty), None).target, me()).unwrap_err();
    assert_eq!(rejected_kind(refused), rejected(RejectedField::Certificate));
    let mut nul = wire_request(None, None);
    nul.target.profile.user_agent = Some("x\0".to_string());
    assert!(matches!(vet_sign_in(&mut nul, me()), Err(Refusal::Invalid(_))));
    let mut fixed = wire_request(None, None);
    fixed.gateway = GatewayMode::Fixed {
      address: "gw\n.example.com".to_string(),
    };
    assert!(matches!(vet_sign_in(&mut fixed, me()), Err(Refusal::Invalid(_))));
  }

  #[cfg(windows)]
  #[test]
  fn another_engine_than_native_is_refused() {
    use gp_protocol::TunnelEngine;

    let mut request = wire_request(None, None);
    request.tunnel.engine = Some(TunnelEngine::Openconnect);
    let refused = vet_sign_in(&mut request, me()).unwrap_err();
    assert_eq!(rejected_kind(refused), FailureKind::TunnelFailed);
    for engine in [None, Some(TunnelEngine::Native)] {
      request.tunnel.engine = engine;
      vet_sign_in(&mut request, me()).unwrap();
    }
  }

  #[test]
  fn pkcs11_credential_debug_hides_the_pin() {
    let credential = Credential::Pkcs11("pkcs11:id=%03?pin-value=123456".to_string());
    assert!(!format!("{credential:?}").contains("123456"));
  }
}
