//! The calls themselves, for a key on a card. Each is silent: where Windows
//! needs a window, it fails.

use std::{ffi::c_void, ptr::null};

use openssl::x509::X509;
use rustls::SignatureScheme;
use secrecy::zeroize::Zeroizing;
use windows_sys::{
  Win32::Security::Cryptography::{
    AT_KEYEXCHANGE, AT_SIGNATURE, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO,
    BCRYPT_RSAPUBLIC_BLOB, BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA384_ALGORITHM, BCRYPT_SHA512_ALGORITHM,
    MS_SMART_CARD_KEY_STORAGE_PROVIDER, NCRYPT_HANDLE, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PAD_PSS_FLAG, NCRYPT_PIN_PROPERTY,
    NCRYPT_SCARD_PIN_ID, NCRYPT_SCARD_PIN_INFO, NCRYPT_SILENT_FLAG, NCRYPT_SMARTCARD_GUID_PROPERTY, NCryptExportKey,
    NCryptFreeObject, NCryptGetProperty, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
  },
  core::PCWSTR,
};

use super::{Calls, CardPin, Code, PinCache, PublicKey, TokenError, TokenErrorKind, card::LONGEST_NAME};
use crate::utils::pkcs11::signer::Hash;

pub(super) fn wide(text: &str) -> Vec<u16> {
  text.encode_utf16().chain([0]).collect()
}

pub(super) fn done(result: i32) -> Result<(), Code> {
  if result == 0 { Ok(()) } else { Err(Code(result)) }
}

/// A key or a provider, closed on drop.
pub(super) struct Handle(pub(super) NCRYPT_HANDLE);

impl Drop for Handle {
  #[expect(unsafe_code, reason = "calls CNG")]
  fn drop(&mut self) {
    // SAFETY: it is open, and nobody uses it after this.
    unsafe { NCryptFreeObject(self.0) };
  }
}

#[expect(unsafe_code, reason = "calls CNG")]
pub(super) fn provider(name: PCWSTR) -> Result<Handle, Code> {
  let mut provider = 0;
  // SAFETY: `name` is a constant text with a zero at its end.
  done(unsafe { NCryptOpenStorageProvider(&raw mut provider, name, 0) })?;
  Ok(Handle(provider))
}

/// An open key.
pub struct Key {
  pub(super) key: Handle,
  /// Closed after the key.
  pub(super) _provider: Handle,
}

impl Key {
  /// The public key, of RSA or on a curve.
  #[expect(unsafe_code, reason = "calls CNG")]
  pub(super) fn public(&self, rsa: bool) -> Result<PublicKey, Code> {
    let blob = if rsa {
      BCRYPT_RSAPUBLIC_BLOB
    } else {
      BCRYPT_ECCPUBLIC_BLOB
    };
    let mut data = vec![0; 2048];
    let mut length = 0;
    // SAFETY: the buffer has the length that it says.
    done(unsafe {
      NCryptExportKey(
        self.key.0,
        0,
        blob,
        null(),
        data.as_mut_ptr(),
        data.len() as u32,
        &raw mut length,
        NCRYPT_SILENT_FLAG,
      )
    })?;
    data.truncate(length as usize);
    PublicKey::read(&data, rsa).ok_or(Code::BAD_PUBLIC_KEY)
  }

  #[expect(unsafe_code, reason = "calls CNG")]
  pub(super) fn give_pin(&self, pin: &str) -> Result<(), Code> {
    // The length counts the zero at the end. With this room no copy stays.
    let mut wide = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
    wide.extend(pin.encode_utf16().chain([0]));
    // SAFETY: the text has the length that it says.
    done(unsafe {
      NCryptSetProperty(
        self.key.0,
        NCRYPT_PIN_PROPERTY,
        wide.as_ptr().cast(),
        (2 * wide.len()) as u32,
        NCRYPT_SILENT_FLAG,
      )
    })
  }

  #[expect(unsafe_code, reason = "calls CNG")]
  pub(super) fn sign(&self, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    use SignatureScheme as S;
    let hash = Hash::of(scheme).ok_or(Code::NOT_SUPPORTED)?;
    let algorithm = match hash {
      Hash::Sha256 => BCRYPT_SHA256_ALGORITHM,
      Hash::Sha384 => BCRYPT_SHA384_ALGORITHM,
      Hash::Sha512 => BCRYPT_SHA512_ALGORITHM,
    };
    let pkcs1 = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: algorithm };
    let pss = BCRYPT_PSS_PADDING_INFO {
      pszAlgId: algorithm,
      cbSalt: hash.bytes() as u32,
    };
    let (padding, flag): (*const c_void, _) = match scheme {
      S::RSA_PKCS1_SHA256 | S::RSA_PKCS1_SHA384 | S::RSA_PKCS1_SHA512 => {
        ((&raw const pkcs1).cast(), NCRYPT_PAD_PKCS1_FLAG)
      }
      S::RSA_PSS_SHA256 | S::RSA_PSS_SHA384 | S::RSA_PSS_SHA512 => ((&raw const pss).cast(), NCRYPT_PAD_PSS_FLAG),
      _ => (null(), 0),
    };
    // Room for RSA with 16384 bits. A call that only asks for the length could
    // be one more for the card.
    let mut signature = vec![0; 2048];
    let mut length = 0;
    // SAFETY: the buffers have the lengths that they say, and the padding is
    // the one of the flag and lives through the call.
    done(unsafe {
      NCryptSignHash(
        self.key.0,
        padding,
        digest.as_ptr(),
        digest.len() as u32,
        signature.as_mut_ptr(),
        signature.len() as u32,
        &raw mut length,
        flag | NCRYPT_SILENT_FLAG,
      )
    })?;
    signature.truncate(length as usize);
    Ok(signature)
  }

  /// What the driver says of the key without a PIN, when it has `LONGEST` bytes at
  /// most.
  #[expect(unsafe_code, reason = "calls CNG")]
  fn property(&self, name: PCWSTR) -> Option<Vec<u8>> {
    const LONGEST: usize = 256;
    let mut data = vec![0; LONGEST];
    let mut length = 0;
    // SAFETY: `name` is a constant text with a zero at its end, and the buffer has
    // the length that it says.
    let got = done(unsafe {
      NCryptGetProperty(
        self.key.0,
        name,
        data.as_mut_ptr(),
        data.len() as u32,
        &raw mut length,
        NCRYPT_SILENT_FLAG,
      )
    });
    data.truncate(length as usize);
    (got.is_ok() && !data.is_empty()).then_some(data)
  }

  /// Numbers of 32 bits, when there are `N`.
  fn numbers<const N: usize>(&self, name: PCWSTR) -> Option<[u32; N]> {
    let data = self.property(name)?;
    let (numbers, rest) = data.as_chunks();
    let numbers: Vec<_> = numbers.iter().map(|number| u32::from_le_bytes(*number)).collect();
    numbers.try_into().ok().filter(|_| rest.is_empty())
  }

  fn card_pin(&self) -> Option<CardPin> {
    let [id] = self.numbers(NCRYPT_SCARD_PIN_ID)?;
    let card = self.property(NCRYPT_SMARTCARD_GUID_PROPERTY)?;
    Some(CardPin { card, id })
  }

  fn pin_cache(&self) -> Option<PinCache> {
    // PIN_INFO of cardmod.h: nine numbers. The seventh is the kind of its policy,
    // and the eighth the seconds of that.
    let info: [u32; 9] = self.numbers(NCRYPT_SCARD_PIN_INFO)?;
    match info[6] {
      0 => Some(PinCache::Normal),
      1 => Some(PinCache::Timed(info[7])),
      2 => Some(PinCache::None),
      3 => Some(PinCache::AlwaysPrompt),
      _ => None,
    }
  }
}

/// A key on a smart card, by the name of its container. The provider is always
/// the one of Windows for smart cards.
pub struct SmartCard {
  container: Vec<u16>,
  /// That of the certificate.
  public: PublicKey,
}

impl SmartCard {
  /// The key of the certificate `leaf`, in DER, in `container`.
  pub fn new(container: &str, leaf: &[u8]) -> Result<Self, TokenError> {
    let wrong = |detail: &str| TokenError::new(TokenErrorKind::TokenError, detail);
    if container.is_empty() || container.len() > LONGEST_NAME || container.contains('\0') {
      return Err(wrong("the name of the key on the smart card is not one"));
    }
    let certificate = X509::from_der(leaf).map_err(|_| wrong("the client certificate cannot be read"))?;
    let public = PublicKey::of(&certificate).ok_or_else(|| wrong("the client certificate has no key to sign with"))?;
    Ok(Self {
      container: wide(container),
      public,
    })
  }

  #[expect(unsafe_code, reason = "calls CNG")]
  fn open_as(&self, kind: u32) -> Result<Key, Code> {
    let provider = provider(MS_SMART_CARD_KEY_STORAGE_PROVIDER)?;
    let mut key = 0;
    // SAFETY: the name has a zero at its end.
    done(unsafe {
      NCryptOpenKey(
        provider.0,
        &raw mut key,
        self.container.as_ptr(),
        kind,
        NCRYPT_SILENT_FLAG,
      )
    })?;
    let key = Key {
      key: Handle(key),
      _provider: provider,
    };
    // Before it gets any PIN. A key that does not show it is not used either.
    let public = key.public(matches!(self.public, PublicKey::Rsa { .. }))?;
    if public == self.public {
      Ok(key)
    } else {
      Err(Code::BAD_PUBLIC_KEY)
    }
  }
}

impl Calls for SmartCard {
  type Key = Key;

  /// A container of the older kind has its keys by their use.
  fn open(&self) -> Result<Key, Code> {
    let mut first = None;
    for kind in [0, AT_SIGNATURE, AT_KEYEXCHANGE] {
      match self.open_as(kind) {
        Ok(key) => return Ok(key),
        Err(code) if code.is_removed() => return Err(code),
        Err(code) => {
          first.get_or_insert(code);
        }
      }
    }
    Err(first.unwrap_or(Code::NO_KEY))
  }

  fn pin_cache(&self, key: &Key) -> Option<PinCache> {
    key.pin_cache()
  }

  fn card_pin(&self, key: &Key) -> Option<CardPin> {
    key.card_pin()
  }

  fn give_pin(&self, key: &Key, pin: &str) -> Result<(), Code> {
    key.give_pin(pin)
  }

  fn sign(&self, key: &Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    key.sign(scheme, digest)
  }
}
