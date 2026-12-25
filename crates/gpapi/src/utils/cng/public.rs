//! The public key of a certificate, and the one that CNG gives for a key.

use openssl::{bn::BigNumContext, ec::PointConversionForm, x509::X509};

/// All of it, so that another key is never taken for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum PublicKey {
  /// Two numbers, without zeros in front.
  Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
  /// The two numbers of its point, each as long as the curve is wide.
  Ec(Vec<u8>),
}

impl PublicKey {
  pub(super) fn of(certificate: &X509) -> Option<Self> {
    let key = certificate.public_key().ok()?;
    if let Ok(rsa) = key.rsa() {
      return Some(Self::rsa(&rsa.n().to_vec(), &rsa.e().to_vec()));
    }
    let key = key.ec_key().ok()?;
    let mut context = BigNumContext::new().ok()?;
    let form = PointConversionForm::UNCOMPRESSED;
    let point = key.public_key().to_bytes(key.group(), form, &mut context).ok()?;
    Some(Self::Ec(point.get(1..)?.to_vec()))
  }

  /// `blob` is a BCRYPT_RSAPUBLIC_BLOB, or else a BCRYPT_ECCPUBLIC_BLOB.
  #[cfg(any(windows, test))]
  pub(super) fn read(blob: &[u8], rsa: bool) -> Option<Self> {
    // Both begin with numbers of 32 bits, with the lengths of the others among them.
    let length = |at: usize| {
      let bytes = blob.get(4 * at..)?.first_chunk()?;
      usize::try_from(u32::from_le_bytes(*bytes)).ok()
    };
    if rsa {
      let (exponent, modulus) = blob.get(24..)?.split_at_checked(length(2)?)?;
      return Some(Self::rsa(modulus.get(..length(3)?)?, exponent));
    }
    let both = length(1)?.checked_mul(2)?;
    Some(Self::Ec(blob.get(8..)?.get(..both)?.to_vec()))
  }

  fn rsa(modulus: &[u8], exponent: &[u8]) -> Self {
    let number = |bytes: &[u8]| bytes.iter().copied().skip_while(|byte| *byte == 0).collect();
    Self::Rsa {
      modulus: number(modulus),
      exponent: number(exponent),
    }
  }
}
