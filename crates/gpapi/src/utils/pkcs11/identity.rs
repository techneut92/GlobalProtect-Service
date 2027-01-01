//! The client certificate on a token, its private key and its issuers.

use std::sync::Arc;

use anyhow::{Result, bail};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use log::{debug, warn};
use openssl::{
  nid::Nid,
  pkey::Id,
  x509::{X509, X509Ref, X509VerifyResult},
};
use rustls::{pki_types::CertificateDer, sign::CertifiedKey};

use super::{
  Pkcs11Uri, TokenError, TokenErrorKind,
  signer::{Curve, KeyKind, OpenKey, TokenKey, signing_key},
  token::{GivenUp, Login, Reader, SHOWS_WITHIN, TokenSession, Which},
};
use crate::utils::redact::redact_pkcs11_pin;

/// What a caller asks for.
pub(super) struct Wanted<'a> {
  /// As the caller wrote it, for an error.
  pub(super) cert_uri: &'a str,
  pub(super) cert: Pkcs11Uri,
  /// Only when the key has a URI of its own.
  pub(super) key: Option<Pkcs11Uri>,
  pub(super) login: Login,
  pub(super) given_up: GivenUp,
}

fn unusable(detail: impl Into<String>) -> TokenError {
  TokenError::new(TokenErrorKind::TokenError, detail)
}

/// Log in to the token and find the certificate and its private key.
/// `authorities` gives the CA certificates of the system.
pub(super) fn certified_key<R: Reader>(
  reader: R,
  wanted: Wanted<'_>,
  authorities: impl FnOnce() -> Vec<X509>,
) -> Result<Arc<CertifiedKey>> {
  let template = wanted.cert.template(ObjectClass::CERTIFICATE);
  let by: Vec<_> = [Some(&wanted.cert), wanted.key.as_ref()]
    .into_iter()
    .flatten()
    .map(|uri| &uri.token)
    .collect();
  let token = Which::Named {
    by: &by,
    certificate: &template,
  }
  .open(&reader, SHOWS_WITHIN, &wanted.given_up)?;
  if token.login_required && wanted.login.pin.is_none() {
    bail!(
      "a PIN is required for the PKCS#11 token: pass it with gpclient's --key-password, or in the \
       identity's PIN field in GP Client. Avoid pin-value= in the URI, which can end up in logs"
    );
  }
  wanted.login.log_in(&token)?;

  let session = token.session;
  let certificate = *session
    .find_objects(&template)
    .map_err(TokenError::from)?
    .first()
    .ok_or_else(|| {
      unusable(format!(
        "no certificate found on token for {}",
        redact_pkcs11_pin(wanted.cert_uri)
      ))
    })?;
  let der = session
    .get_attributes(certificate, &[AttributeType::Value])
    .map_err(TokenError::from)?
    .into_iter()
    .find_map(value)
    .ok_or_else(|| unusable("certificate object has no value"))?;
  let parsed = X509::from_der(&der)
    .inspect_err(|_| warn!("The certificate on the token could not be parsed; its issuers are not sent"))
    .ok();

  let search = KeySearch {
    template: wanted
      .key
      .as_ref()
      .unwrap_or(&wanted.cert)
      .template(ObjectClass::PRIVATE_KEY),
    certificate_id: id(&session, certificate),
    by_certificate: wanted.key.is_none(),
    modulus: parsed.as_deref().and_then(modulus),
  };
  let open = OpenKey::find(session, &search)?;
  let key_type = open
    .session
    .get_attributes(open.key, &[AttributeType::KeyType])
    .map_err(TokenError::from)?
    .into_iter()
    .find_map(|attribute| match attribute {
      Attribute::KeyType(key_type) => Some(key_type),
      _ => None,
    })
    .ok_or_else(|| unusable("private key has no key type"))?;
  let kind = kind(key_type, parsed.as_deref()).map_err(TokenError::unsupported_key)?;
  let schemes = token.mechanisms.schemes(kind);
  debug!("The {kind} key on the token signs with {schemes:?}");
  if schemes.is_empty() {
    return Err(TokenError::unsupported_key(kind.to_string()).into());
  }

  let mut chain = vec![CertificateDer::from(der)];
  if let Some(leaf) = &parsed {
    let authorities = authorities();
    let issuers = issuers(leaf, |certificate| {
      authorities
        .iter()
        .find(|authority| issued(authority, certificate))
        .cloned()
        .or_else(|| issuer_on_token(&open.session, certificate))
    });
    debug!("Adding {} supporting CA certificates", issuers.len());
    for issuer in issuers {
      chain.push(CertificateDer::from(issuer.to_der()?));
    }
  }
  let mut key = TokenKey::new(
    reader,
    token.id,
    wanted.login,
    search,
    (kind, token.mechanisms),
    open,
    wanted.given_up,
  );
  key.try_pss()?;
  Ok(Arc::new(CertifiedKey::new(chain, signing_key(key))))
}

/// How to find the private key of a certificate, again after a card was
/// pulled as well.
pub(super) struct KeySearch {
  /// What the URI says of the key.
  template: Vec<Attribute>,
  certificate_id: Option<Vec<u8>>,
  /// The certificate leads to its key when the URI does not: one with the
  /// label of the certificate finds no key that has a label of its own.
  by_certificate: bool,
  /// Of the certificate, for an RSA key.
  modulus: Option<Vec<u8>>,
}

impl KeySearch {
  pub(super) fn find(&self, session: &impl TokenSession) -> Result<ObjectHandle, TokenError> {
    let mut keys = session.find_objects(&self.template)?;
    if keys.is_empty()
      && self.by_certificate
      && let Some(id) = &self.certificate_id
    {
      debug!("No private key matches the URI; looking for the one with the ID of the certificate");
      keys = session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Id(id.clone())])?;
    }
    match keys[..] {
      [] => Err(unusable("no private key found on token")),
      [key] => Ok(key),
      _ => self.of_several(session, keys),
    }
  }

  /// The one of `keys` that belongs to the certificate, never just the first.
  fn of_several(&self, session: &impl TokenSession, mut keys: Vec<ObjectHandle>) -> Result<ObjectHandle, TokenError> {
    let has_id = |key: ObjectHandle| self.certificate_id.is_some() && id(session, key) == self.certificate_id;
    keys.sort_by_cached_key(|key| !has_id(*key));
    let first = keys[0];
    let mut first_differs = false;
    if let Some(wanted) = &self.modulus {
      for key in keys {
        match key_modulus(session, key) {
          Some(modulus) if modulus == *wanted => return Ok(key),
          Some(_) if key == first => first_differs = true,
          _ => {}
        }
      }
    }
    if has_id(first) && !first_differs {
      return Ok(first);
    }
    Err(unusable(
      "several private keys on the token, and none is known to belong to the certificate; \
       name the key with id= in the URI",
    ))
  }
}

impl Pkcs11Uri {
  fn template(&self, class: ObjectClass) -> Vec<Attribute> {
    let mut template = vec![Attribute::Class(class)];
    template.extend(self.id.clone().map(Attribute::Id));
    template.extend(
      self
        .object
        .as_ref()
        .map(|label| Attribute::Label(label.as_bytes().to_vec())),
    );
    template
  }
}

fn value(attribute: Attribute) -> Option<Vec<u8>> {
  match attribute {
    Attribute::Value(value) => Some(value),
    _ => None,
  }
}

fn id(session: &impl TokenSession, object: ObjectHandle) -> Option<Vec<u8>> {
  match session.get_attributes(object, &[AttributeType::Id]).ok()?.pop()? {
    Attribute::Id(id) if !id.is_empty() => Some(id),
    _ => None,
  }
}

fn key_modulus(session: &impl TokenSession, key: ObjectHandle) -> Option<Vec<u8>> {
  match session.get_attributes(key, &[AttributeType::Modulus]).ok()?.pop()? {
    Attribute::Modulus(modulus) if !modulus.is_empty() => {
      let zeros = modulus.iter().take_while(|byte| **byte == 0).count();
      Some(modulus[zeros..].to_vec())
    }
    _ => None,
  }
}

fn modulus(certificate: &X509Ref) -> Option<Vec<u8>> {
  Some(certificate.public_key().ok()?.rsa().ok()?.n().to_vec())
}

/// The kind of a key of `key_type` whose public half is in `certificate`, or
/// the name of a kind that the signer cannot use.
pub(in crate::utils) fn kind(key_type: KeyType, certificate: Option<&X509Ref>) -> Result<KeyKind, String> {
  let public = certificate.and_then(|certificate| certificate.public_key().ok());
  if key_type == KeyType::RSA {
    let modulus = public.and_then(|key| key.rsa().ok()).map(|key| key.size() as usize);
    return Ok(KeyKind::Rsa(modulus));
  }
  if key_type != KeyType::EC && key_type != KeyType::EC_EDWARDS {
    return Err(key_type.to_string());
  }
  // Tokens differ in what they say of a key on a curve, so the certificate
  // decides, as it does for the server.
  let public = public.ok_or_else(|| key_type.to_string())?;
  match public.id() {
    Id::ED25519 => Ok(KeyKind::Ed25519),
    Id::ED448 => Err("Ed448".to_string()),
    Id::EC => {
      let curve = public.ec_key().ok().and_then(|key| key.group().curve_name());
      match curve {
        Some(Nid::X9_62_PRIME256V1) => Ok(KeyKind::Ecdsa(Curve::P256)),
        Some(Nid::SECP384R1) => Ok(KeyKind::Ecdsa(Curve::P384)),
        Some(Nid::SECP521R1) => Ok(KeyKind::Ecdsa(Curve::P521)),
        Some(other) => Err(format!("ECDSA {}", other.short_name().unwrap_or("on an unknown curve"))),
        None => Err("ECDSA on an unnamed curve".to_string()),
      }
    }
    _ => Err(key_type.to_string()),
  }
}

/// Whether `authority` issued `certificate`, by their names and extensions.
pub(crate) fn issued(authority: &X509Ref, certificate: &X509Ref) -> bool {
  authority.issued(certificate) == X509VerifyResult::OK
}

/// The certificates that lead from `leaf` towards its root, for a server that
/// knows only the root. The root itself is left out: a server that does not
/// have it gains nothing from it.
pub(in crate::utils) fn issuers(leaf: &X509Ref, find: impl Fn(&X509Ref) -> Option<X509>) -> Vec<X509> {
  let mut chain: Vec<X509> = Vec::new();
  loop {
    let last = chain.last().map_or(leaf, |last| last.as_ref());
    match find(last) {
      Some(issuer) if !issued(&issuer, &issuer) && !chain.contains(&issuer) => chain.push(issuer),
      _ => return chain,
    }
  }
}

fn issuer_on_token(session: &impl TokenSession, certificate: &X509Ref) -> Option<X509> {
  let subject = certificate.issuer_name().to_der().ok()?;
  let candidates = session
    .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE), Attribute::Subject(subject)])
    .inspect_err(|error| debug!("The token did not search for an issuer: {error}"))
    .ok()?;
  candidates
    .into_iter()
    .filter_map(|object| session.get_attributes(object, &[AttributeType::Value]).ok())
    .filter_map(|attributes| attributes.into_iter().find_map(value))
    .filter_map(|der| X509::from_der(&der).ok())
    .find(|authority| issued(authority, certificate))
}
