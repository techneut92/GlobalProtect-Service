//! The calls themselves, for a key on a card. Those that could need a window are
//! silent, and fail there. [`takes`] has what the provider for smart cards allows.

use std::{ffi::c_void, ptr::null};

use openssl::x509::X509;
use rustls::SignatureScheme;
use secrecy::zeroize::Zeroizing;
use windows_sys::{
  Win32::Security::Cryptography::{
    AT_KEYEXCHANGE, AT_SIGNATURE, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO,
    BCRYPT_RSAPUBLIC_BLOB, BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA384_ALGORITHM, BCRYPT_SHA512_ALGORITHM,
    MS_SMART_CARD_KEY_STORAGE_PROVIDER, NCRYPT_HANDLE, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PAD_PSS_FLAG, NCRYPT_PIN_PROPERTY,
    NCRYPT_SCARD_PIN_INFO, NCRYPT_SILENT_FLAG, NCryptExportKey, NCryptFreeObject, NCryptGetProperty, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
  },
  core::PCWSTR,
};

use super::{
  Call, Calls, Code, Failure, PinCache, PinPolicy, PublicKey, TokenError, TokenErrorKind, card::LONGEST_NAME,
  open_as_one_of,
};
use crate::utils::pkcs11::signer::Hash;

pub(super) fn wide(text: &str) -> Vec<u16> {
  text.encode_utf16().chain([0]).collect()
}

pub(super) fn done(result: i32) -> Result<(), Code> {
  if result == 0 { Ok(()) } else { Err(Code(result)) }
}

/// Whether the provider for smart cards takes `flags` at `call`. A real card showed it for
/// NCRYPT_SILENT_FLAG, which is left out where none did. The two paddings are from the
/// documentation of NCryptSignHash: which of them a real card took is not known.
fn takes(call: Call, flags: u32) -> bool {
  let known = match call {
    // It answers NCRYPT_SILENT_FLAG at the export with NTE_BAD_FLAGS, though the
    // documentation has it for all providers.
    Call::Open | Call::Provider | Call::ExportKey | Call::PinCache => 0,
    Call::OpenKey | Call::GivePin => NCRYPT_SILENT_FLAG,
    Call::Sign => NCRYPT_SILENT_FLAG | NCRYPT_PAD_PKCS1_FLAG | NCRYPT_PAD_PSS_FLAG,
  };
  flags & !known == 0
}

/// `flags`, for `call`. The tests have a key in software only, whose provider takes
/// more than that for smart cards.
fn flags(call: Call, flags: u32) -> u32 {
  if cfg!(any(test, feature = "test-support")) {
    assert!(
      takes(call, flags),
      "the provider for smart cards refuses the flags {flags:#x} at {call}"
    );
  }
  flags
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
  let flags = flags(Call::Provider, 0);
  // SAFETY: `name` is a constant text with a zero at its end.
  done(unsafe { NCryptOpenStorageProvider(&raw mut provider, name, flags) })?;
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
    let flags = flags(Call::ExportKey, 0);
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
        flags,
      )
    })?;
    data.truncate(length as usize);
    PublicKey::read(&data, rsa).ok_or(Code::UNREADABLE)
  }

  #[expect(unsafe_code, reason = "calls CNG")]
  pub(super) fn give_pin(&self, pin: &str) -> Result<(), Code> {
    // The length counts the zero at the end. With this room no copy stays.
    let mut wide = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
    wide.extend(pin.encode_utf16().chain([0]));
    let flags = flags(Call::GivePin, NCRYPT_SILENT_FLAG);
    // SAFETY: the text has the length that it says.
    done(unsafe {
      NCryptSetProperty(
        self.key.0,
        NCRYPT_PIN_PROPERTY,
        wide.as_ptr().cast(),
        (2 * wide.len()) as u32,
        flags,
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
    let (padding, way): (*const c_void, _) = match scheme {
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
    let flags = flags(Call::Sign, way | NCRYPT_SILENT_FLAG);
    // SAFETY: the buffers have the lengths that they say, and the padding is
    // the one of the flags and lives through the call.
    done(unsafe {
      NCryptSignHash(
        self.key.0,
        padding,
        digest.as_ptr(),
        digest.len() as u32,
        signature.as_mut_ptr(),
        signature.len() as u32,
        &raw mut length,
        flags,
      )
    })?;
    signature.truncate(length as usize);
    Ok(signature)
  }

  /// The driver says it, without a PIN.
  #[expect(unsafe_code, reason = "calls CNG")]
  pub(super) fn pin_cache(&self) -> PinPolicy {
    // PIN_INFO of cardmod.h: nine numbers of 32 bits. The seventh is the kind
    // of its policy, and the eighth the seconds of that.
    let mut info = [0u32; 9];
    let mut length = 0;
    let flags = flags(Call::PinCache, 0);
    // SAFETY: the buffer has the length that it says.
    done(unsafe {
      NCryptGetProperty(
        self.key.0,
        NCRYPT_SCARD_PIN_INFO,
        info.as_mut_ptr().cast(),
        size_of_val(&info) as u32,
        &raw mut length,
        flags,
      )
    })?;
    if length as usize != size_of_val(&info) {
      return Err(Code::UNREADABLE);
    }
    match info[6] {
      0 => Ok(PinCache::Normal),
      1 => Ok(PinCache::Timed(info[7])),
      2 => Ok(PinCache::None),
      3 => Ok(PinCache::AlwaysPrompt),
      _ => Err(Code::UNREADABLE),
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
  fn open_as(&self, kind: u32) -> Result<Key, Failure> {
    let provider = provider(MS_SMART_CARD_KEY_STORAGE_PROVIDER).map_err(|code| Call::Provider.failed(code))?;
    let mut key = 0;
    let flags = flags(Call::OpenKey, NCRYPT_SILENT_FLAG);
    // SAFETY: the name has a zero at its end.
    done(unsafe { NCryptOpenKey(provider.0, &raw mut key, self.container.as_ptr(), kind, flags) })
      .map_err(|code| Call::OpenKey.failed(code))?;
    let key = Key {
      key: Handle(key),
      _provider: provider,
    };
    // Before it gets any PIN. A key that does not show it is not used either.
    let public = key.public(matches!(self.public, PublicKey::Rsa { .. }));
    match public {
      Ok(public) if public == self.public => Ok(key),
      Ok(_) => Err(Call::ExportKey.failed(Code::ANOTHER_KEY)),
      Err(code) => Err(Call::ExportKey.failed(code)),
    }
  }
}

impl Calls for SmartCard {
  type Key = Key;

  /// A container of the older kind has its keys by their use.
  fn open(&self) -> Result<Key, Failure> {
    open_as_one_of(&[0, AT_SIGNATURE, AT_KEYEXCHANGE], |kind| self.open_as(kind))
  }

  fn pin_cache(&self, key: &Key) -> PinPolicy {
    key.pin_cache()
  }

  fn give_pin(&self, key: &Key, pin: &str) -> Result<(), Code> {
    key.give_pin(pin)
  }

  fn sign(&self, key: &Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    key.sign(scheme, digest)
  }
}
