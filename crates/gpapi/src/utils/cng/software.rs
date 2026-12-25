//! A key of Windows that is in no card and is not stored, for tests.

use std::{ptr::null, sync::Arc};

use openssl::{
  bn::{BigNum, BigNumContext},
  ec::{EcGroup, EcKey, EcPoint},
  nid::Nid,
  pkey::{PKey, Public},
  rsa::Rsa,
};
use rustls::SignatureScheme;
use windows_sys::Win32::Security::Cryptography::{
  BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECDSA_P384_ALGORITHM, BCRYPT_RSA_ALGORITHM, MS_KEY_STORAGE_PROVIDER,
  NCRYPT_LENGTH_PROPERTY, NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptFinalizeKey, NCryptSetProperty,
};

use super::{
  Calls, Code, Failure, PinPolicy, PublicKey,
  calls::{Handle, Key, done, provider},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
  Rsa,
  P256,
  P384,
}

/// It signs as a key on a card does, and takes any PIN. Its calls are those for a
/// card, with flags that the provider for smart cards takes.
#[derive(Clone)]
pub struct SoftwareKey {
  key: Arc<Key>,
  algorithm: Algorithm,
}

impl SoftwareKey {
  #[expect(unsafe_code, reason = "calls CNG")]
  pub fn new(algorithm: Algorithm) -> Result<Self, Code> {
    let provider = provider(MS_KEY_STORAGE_PROVIDER)?;
    let name = match algorithm {
      Algorithm::Rsa => BCRYPT_RSA_ALGORITHM,
      Algorithm::P256 => BCRYPT_ECDSA_P256_ALGORITHM,
      Algorithm::P384 => BCRYPT_ECDSA_P384_ALGORITHM,
    };
    let mut key = 0;
    // SAFETY: constant texts. Without a name the key is not stored.
    done(unsafe { NCryptCreatePersistedKey(provider.0, &raw mut key, name, null(), 0, 0) })?;
    let key = Handle(key);
    if algorithm == Algorithm::Rsa {
      let bits = 2048u32.to_ne_bytes();
      // SAFETY: the value has the length that it says.
      done(unsafe { NCryptSetProperty(key.0, NCRYPT_LENGTH_PROPERTY, bits.as_ptr(), bits.len() as u32, 0) })?;
    }
    // SAFETY: a key that was just made.
    done(unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) })?;
    let key = Key {
      key,
      _provider: provider,
    };
    Ok(Self {
      key: Arc::new(key),
      algorithm,
    })
  }

  pub fn public_key(&self) -> PKey<Public> {
    let point = match self.key.public(self.algorithm == Algorithm::Rsa).unwrap() {
      PublicKey::Rsa { modulus, exponent } => {
        let [modulus, exponent] = [modulus, exponent].map(|number| BigNum::from_slice(&number).unwrap());
        return PKey::from_rsa(Rsa::from_public_components(modulus, exponent).unwrap()).unwrap();
      }
      PublicKey::Ec(point) => point,
    };
    let curve = match self.algorithm {
      Algorithm::P256 => Nid::X9_62_PRIME256V1,
      _ => Nid::SECP384R1,
    };
    let group = EcGroup::from_curve_name(curve).unwrap();
    let point = [&[4], &point[..]].concat();
    let point = EcPoint::from_bytes(&group, &point, &mut BigNumContext::new().unwrap()).unwrap();
    PKey::from_ec_key(EcKey::from_public_key(&group, &point).unwrap()).unwrap()
  }
}

impl Calls for SoftwareKey {
  type Key = Arc<Key>;

  fn open(&self) -> Result<Arc<Key>, Failure> {
    Ok(Arc::clone(&self.key))
  }

  /// Without a card it has none, and Windows says so.
  fn pin_cache(&self, key: &Arc<Key>) -> PinPolicy {
    key.pin_cache()
  }

  fn give_pin(&self, key: &Arc<Key>, pin: &str) -> Result<(), Code> {
    // It has no password, and Windows says so. The call is the real one.
    let _ = key.give_pin(pin);
    Ok(())
  }

  fn sign(&self, key: &Arc<Key>, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    key.sign(scheme, digest)
  }
}
