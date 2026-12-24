//! The gateway's certificate: the TLS library's own check first, and after a
//! failure the one verdict of gpst-core (design §3.16).

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use gpst_core::{
  VerifyPolicy,
  verify::{Acceptance, CertError, Facts, Rejection, decide},
};
use log::warn;
use openssl::{
  sha::sha256,
  ssl::{SslRef, SslVerifyMode},
  x509::{X509, X509Ref, X509VerifyResult},
};
use rustls::{
  CertificateError, DigitallySignedStruct, Error, SignatureScheme,
  client::{
    WebPkiServerVerifier,
    danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
  },
  crypto::WebPkiSupportedAlgorithms,
  pki_types::{CertificateDer, ServerName, UnixTime},
};

/// What became of the certificate of one connection.
#[derive(Debug, Default)]
pub struct Verdict(Mutex<Option<Result<Acceptance, Rejection>>>);

impl Verdict {
  pub fn get(&self) -> Option<Result<Acceptance, Rejection>> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
  }

  /// Why it passed, once the handshake is done. That stands for every later
  /// handshake with the same certificate, see [`watch`].
  pub fn accepted(&self) -> Acceptance {
    let accepted = self.get().and_then(Result::ok).unwrap_or(Acceptance::WebPki);
    self.set(Ok(accepted.clone()));
    accepted
  }

  fn set(&self, verdict: Result<Acceptance, Rejection>) {
    *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(verdict);
  }
}

/// The SHA-256 of a certificate's SubjectPublicKeyInfo, as gpapi's
/// `peer_cert_pin` takes it at the sign-in.
pub fn spki_sha256(certificate: &X509Ref) -> Option<[u8; 32]> {
  let key = certificate.public_key().and_then(|key| key.public_key_to_der());
  key.ok().map(|der| sha256(&der))
}

/// The verdict on a certificate that failed the library's check. One without
/// a readable key matches no pin.
fn judge(policy: &VerifyPolicy, certificate: Option<&X509Ref>, error: CertError) -> Result<Acceptance, Rejection> {
  let spki_sha256 = certificate.and_then(spki_sha256);
  let nothing_to_match = VerifyPolicy::Main {
    ignore_errors: matches!(
      policy,
      VerifyPolicy::Main {
        ignore_errors: true,
        ..
      }
    ),
    pin: None,
  };
  decide(&Facts {
    policy: if spki_sha256.is_some() {
      policy
    } else {
      &nothing_to_match
    },
    spki_sha256: spki_sha256.unwrap_or_default(),
    error,
  })
}

/// rustls's verifier of one connection.
#[derive(Debug)]
pub struct Verifier {
  /// None when no root is trusted, so no certificate has a known issuer.
  pub webpki: Option<Arc<WebPkiServerVerifier>>,
  pub algorithms: WebPkiSupportedAlgorithms,
  pub policy: VerifyPolicy,
  pub verdict: Arc<Verdict>,
}

impl ServerCertVerifier for Verifier {
  fn verify_server_cert(
    &self,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    ocsp_response: &[u8],
    now: UnixTime,
  ) -> Result<ServerCertVerified, Error> {
    let checked = match &self.webpki {
      Some(webpki) => webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now),
      None => Err(Error::InvalidCertificate(CertificateError::UnknownIssuer)),
    };
    let error = match checked {
      Ok(verified) => {
        self.verdict.set(Ok(Acceptance::WebPki));
        return Ok(verified);
      }
      Err(error) => error,
    };
    let certificate = X509::from_der(end_entity).ok();
    let verdict = judge(&self.policy, certificate.as_deref(), webpki_error(&error));
    let accepted = verdict.is_ok();
    self.verdict.set(verdict);
    if accepted {
      Ok(ServerCertVerified::assertion())
    } else {
      Err(error)
    }
  }

  // Always the library's: a pin stands for the chain and the name, never for
  // the proof that the gateway holds the key.
  fn verify_tls12_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.algorithms.supported_schemes()
  }
}

fn webpki_error(error: &Error) -> CertError {
  let Error::InvalidCertificate(error) = error else {
    return CertError::Other;
  };
  match error {
    CertificateError::UnknownIssuer => CertError::UnknownIssuer,
    CertificateError::Expired | CertificateError::ExpiredContext { .. } => CertError::Expired,
    CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => CertError::NotYetValid,
    CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => CertError::WrongName,
    _ => CertError::Other,
  }
}

/// Makes `ssl` ask for the same verdict. OpenSSL calls back for each error of
/// a chain, and for each certificate without one; the first error gives the
/// reason, and the verdict holds for all.
///
/// A renegotiation asks again. The gateway then has to show the very same
/// certificate, which is not judged a second time, and no policy accepts
/// another one.
pub fn watch(ssl: &mut SslRef, policy: VerifyPolicy, verdict: Arc<Verdict>) {
  let first = OnceLock::<X509>::new();
  ssl.set_verify_callback(SslVerifyMode::PEER, move |valid, context| {
    let shown = context.chain().and_then(|chain| chain.get(0));
    if let Some(shown) = shown
      && shown != first.get_or_init(|| shown.to_owned())
    {
      warn!(target: "gpst", "Server presented different cert on rehandshake");
      return false;
    }
    if valid {
      return true;
    }
    if let Some(verdict) = verdict.get() {
      return verdict.is_ok();
    }
    let judged = judge(&policy, shown, openssl_error(context.error()));
    let accepted = judged.is_ok();
    verdict.set(judged);
    accepted
  });
}

/// OpenSSL's numbers (`openssl/x509_vfy.h`), as gpapi reads them for the
/// sign-in.
fn openssl_error(result: X509VerifyResult) -> CertError {
  match result.as_raw() {
    2 | 18 | 19 | 20 | 21 | 27 => CertError::UnknownIssuer,
    9 => CertError::NotYetValid,
    10 => CertError::Expired,
    62 | 64 => CertError::WrongName,
    _ => CertError::Other,
  }
}

#[cfg(test)]
mod tests {
  use gpapi::{gateway::peer_cert_pin, testing::issue};
  use gpst_core::verify::pin;
  use tunnel_types::{CertificateProblem, PeerCertRejection};

  use super::*;

  #[test]
  fn the_pin_is_the_one_of_the_sign_in() {
    let ca = issue("CA", (-1, 30), None, true);
    let hash = spki_sha256(&ca.cert).unwrap();
    assert_eq!(pin(&hash), peer_cert_pin(&ca.cert.to_der().unwrap()).unwrap());
  }

  #[test]
  fn a_certificate_without_a_readable_key_matches_no_key() {
    let known = VerifyPolicy::KnownKey([0; 32]);
    assert!(judge(&known, None, CertError::Other).is_err());
    let zeros = pin(&[0; 32]);
    let main = |ignore_errors| VerifyPolicy::Main {
      ignore_errors,
      pin: Some(zeros.clone()),
    };
    assert!(judge(&main(false), None, CertError::Other).is_err());
    assert!(judge(&main(true), None, CertError::Other).is_ok());
  }

  #[test]
  fn both_libraries_give_the_same_reasons_and_each_names_its_problem() {
    for (webpki, openssl, reason, problem) in [
      (
        CertificateError::UnknownIssuer,
        20,
        "signer not found",
        CertificateProblem::Untrusted,
      ),
      (
        CertificateError::Expired,
        10,
        "certificate expired",
        CertificateProblem::Expired,
      ),
      (
        CertificateError::NotValidYet,
        9,
        "certificate not yet activated",
        CertificateProblem::NotYetValid,
      ),
      (
        CertificateError::NotValidForName,
        62,
        "certificate does not match hostname",
        CertificateProblem::HostnameMismatch,
      ),
      (
        CertificateError::BadSignature,
        7,
        "certificate invalid",
        CertificateProblem::Invalid,
      ),
    ] {
      assert_eq!(webpki_error(&Error::InvalidCertificate(webpki)).reason(), reason);
      // SAFETY: any number is a valid verify result.
      let openssl = unsafe { X509VerifyResult::from_raw(openssl) };
      assert_eq!(openssl_error(openssl).reason(), reason);
      let rejection = PeerCertRejection {
        pin: String::new(),
        reason: reason.to_owned(),
      };
      assert_eq!(rejection.problem(), problem, "{reason}");
    }
  }
}
