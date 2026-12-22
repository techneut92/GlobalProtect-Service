//! The gateway's certificates: a test CA, and under it a valid, an expired,
//! a not yet valid and a wrong-host certificate, plus a self-signed one of
//! an unknown issuer.

use gpapi::testing::{Issued, issue};
use openssl::{hash::MessageDigest, x509::X509};

/// The name the gateway's certificates are issued for.
pub const HOST: &str = "gateway.gp-testgw.test";
/// The name of the wrong-host certificate.
pub const OTHER_HOST: &str = "other.gp-testgw.test";
/// The name of the second listener's certificate.
pub const SECOND_HOST: &str = "second.gp-testgw.test";

/// What a listener presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertKind {
  /// Valid for [`HOST`], under the test CA.
  Valid,
  Expired,
  NotYetValid,
  /// Valid, for [`OTHER_HOST`].
  WrongHost,
  /// Self-signed, for [`HOST`].
  SelfSigned,
}

/// A test CA and the certificates of one gateway.
pub struct Certificates {
  pub ca: Issued,
  pub valid: Issued,
  pub expired: Issued,
  pub not_yet_valid: Issued,
  pub wrong_host: Issued,
  pub self_signed: Issued,
  /// The second listener's, valid for [`SECOND_HOST`] under the test CA.
  pub second: Issued,
}

impl Certificates {
  pub fn issue() -> Certificates {
    let ca = issue("gp-testgw CA", (-1, 30), None, true);
    let valid = issue(HOST, (-1, 30), Some(&ca), false);
    let expired = issue(HOST, (-30, -1), Some(&ca), false);
    let not_yet_valid = issue(HOST, (1, 30), Some(&ca), false);
    let wrong_host = issue(OTHER_HOST, (-1, 30), Some(&ca), false);
    let self_signed = issue(HOST, (-1, 30), None, false);
    let second = issue(SECOND_HOST, (-1, 30), Some(&ca), false);
    Certificates {
      ca,
      valid,
      expired,
      not_yet_valid,
      wrong_host,
      self_signed,
      second,
    }
  }

  pub fn get(&self, kind: CertKind) -> &Issued {
    match kind {
      CertKind::Valid => &self.valid,
      CertKind::Expired => &self.expired,
      CertKind::NotYetValid => &self.not_yet_valid,
      CertKind::WrongHost => &self.wrong_host,
      CertKind::SelfSigned => &self.self_signed,
    }
  }

  /// The test CA in DER, to trust it.
  pub fn ca_der(&self) -> Vec<u8> {
    self.ca.cert.to_der().unwrap()
  }
}

/// `pin-sha256:` and the base64 of the SHA-256 of `cert`'s public key, as
/// openconnect and gpapi compute a pin.
pub fn pin(cert: &X509) -> String {
  let spki = cert.public_key().unwrap().public_key_to_der().unwrap();
  let hash = openssl::hash::hash(MessageDigest::sha256(), &spki).unwrap();
  format!("pin-sha256:{}", openssl::base64::encode_block(&hash))
}

#[cfg(test)]
mod tests {
  use super::*;
  use openssl::{
    stack::Stack,
    x509::{X509StoreContext, store::X509StoreBuilder, verify::X509VerifyFlags},
  };

  fn verifies(certs: &Certificates, cert: &X509) -> Result<(), String> {
    let mut store = X509StoreBuilder::new().unwrap();
    store.add_cert(certs.ca.cert.clone()).unwrap();
    store.set_flags(X509VerifyFlags::empty()).unwrap();
    let store = store.build();
    let mut context = X509StoreContext::new().unwrap();
    let chain = Stack::new().unwrap();
    context
      .init(&store, cert, &chain, |context| {
        Ok(match context.verify_cert()? {
          true => Ok(()),
          false => Err(context.error().to_string()),
        })
      })
      .unwrap()
  }

  #[test]
  fn each_certificate_has_its_defect_alone() {
    let certs = Certificates::issue();
    assert_eq!(verifies(&certs, &certs.valid.cert), Ok(()));
    assert_eq!(verifies(&certs, &certs.wrong_host.cert), Ok(()));
    assert_eq!(verifies(&certs, &certs.second.cert), Ok(()));
    assert!(verifies(&certs, &certs.expired.cert).unwrap_err().contains("expired"));
    assert!(
      verifies(&certs, &certs.not_yet_valid.cert)
        .unwrap_err()
        .contains("not yet valid")
    );
    assert!(verifies(&certs, &certs.self_signed.cert).is_err());
    let names = |cert: &X509| {
      cert
        .subject_alt_names()
        .unwrap()
        .iter()
        .map(|name| name.dnsname().unwrap().to_owned())
        .collect::<Vec<_>>()
    };
    assert_eq!(names(&certs.valid.cert), [HOST]);
    assert_eq!(names(&certs.wrong_host.cert), [OTHER_HOST]);
  }

  #[test]
  fn a_pin_is_44_characters_of_base64() {
    let certs = Certificates::issue();
    let pin = pin(&certs.valid.cert);
    let hash = pin.strip_prefix("pin-sha256:").unwrap();
    assert_eq!(hash.len(), 44);
    assert_ne!(pin, self::pin(&certs.self_signed.cert));
  }
}
