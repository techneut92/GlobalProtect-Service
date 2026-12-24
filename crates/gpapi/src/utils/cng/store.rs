//! The certificates that Windows has in a store of the user. Windows puts those
//! of a card there when it goes in, and leaves them when it is taken out. Nothing
//! here opens a key.

use std::{ffi::CStr, io, ptr::null_mut, slice};

use openssl::{asn1::Asn1Time, x509::X509};
use rustls::pki_types::CertificateDer;
use windows_sys::{
  Win32::{
    Foundation::CRYPT_E_NOT_FOUND,
    Security::Cryptography::{
      CERT_CONTEXT, CERT_KEY_PROV_INFO_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
      CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER, CRYPT_KEY_PROV_INFO, CTL_USAGE, CertCloseStore,
      CertEnumCertificatesInStore, CertGetCertificateContextProperty, CertGetEnhancedKeyUsage, CertOpenStore,
      HCERTSTORE, MS_SCARD_PROV, MS_SMART_CARD_KEY_STORAGE_PROVIDER,
    },
  },
  core::PCWSTR,
};

use super::calls::wide;
use crate::utils::pkcs11::identity::{issued, issuers};

const CLIENT_AUTHENTICATION: &str = "1.3.6.1.5.5.7.3.2";
const ANY_USE: &str = "2.5.29.37.0";

/// A store of certificates, open to read.
pub struct Store(HCERTSTORE);

/// A certificate, and where its key is.
#[derive(Debug, Clone)]
pub struct Certificate {
  pub der: Vec<u8>,
  pub key: Option<KeyPlace>,
  /// The uses it is limited to.
  uses: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPlace {
  pub provider: String,
  pub container: String,
}

/// Why a certificate is not one to sign in with from a smart card.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unfit {
  NoKey,
  /// Its key is at this provider, which is not one for smart cards.
  NotOnACard(String),
  NotValidNow,
  NotForClients,
}

impl Certificate {
  /// Whether it can sign in from a smart card. Whether that card is there it
  /// does not say.
  pub fn fit(&self) -> Result<(), Unfit> {
    let place = self.key.as_ref().ok_or(Unfit::NoKey)?;
    let cards = [MS_SMART_CARD_KEY_STORAGE_PROVIDER, MS_SCARD_PROV].map(text);
    if !cards.contains(&place.provider) {
      return Err(Unfit::NotOnACard(place.provider.clone()));
    }
    let valid = X509::from_der(&self.der).ok().zip(Asn1Time::days_from_now(0).ok());
    if !valid.is_some_and(|(own, now)| own.not_before() <= now && own.not_after() >= now) {
      return Err(Unfit::NotValidNow);
    }
    let for_clients = |uses: &Vec<String>| uses.iter().any(|used| used == CLIENT_AUTHENTICATION || used == ANY_USE);
    if !self.uses.as_ref().is_none_or(for_clients) {
      return Err(Unfit::NotForClients);
    }
    Ok(())
  }
}

impl Store {
  /// The store `name` of this user, with what the machine adds to it. "MY" has
  /// the user's own certificates, "CA" those of authorities between.
  #[expect(unsafe_code, reason = "calls the certificate store")]
  pub fn of_user(name: &str) -> io::Result<Self> {
    let flags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG;
    let name = wide(name);
    // SAFETY: this kind of store takes a text with a zero at its end.
    let store = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, name.as_ptr().cast()) };
    if store.is_null() {
      return Err(io::Error::last_os_error());
    }
    Ok(Self(store))
  }

  #[expect(unsafe_code, reason = "calls the certificate store")]
  pub fn certificates(&self) -> Vec<Certificate> {
    let mut found = Vec::new();
    let mut last = null_mut();
    loop {
      // SAFETY: an open store, and its last certificate, which the call frees.
      last = unsafe { CertEnumCertificatesInStore(self.0, last) };
      if last.is_null() {
        return found;
      }
      // SAFETY: the certificate stays until the next call.
      found.push(unsafe { read(last) });
    }
  }
}

impl Drop for Store {
  #[expect(unsafe_code, reason = "calls the certificate store")]
  fn drop(&mut self) {
    // SAFETY: it is open, and nobody uses it after this.
    unsafe { CertCloseStore(self.0, 0) };
  }
}

/// The certificate `leaf` and those that lead from it towards its root, from
/// `authorities`. The root is left out.
pub fn chain(leaf: &[u8], authorities: &[Certificate]) -> Vec<CertificateDer<'static>> {
  let authorities: Vec<_> = authorities
    .iter()
    .filter_map(|certificate| X509::from_der(&certificate.der).ok())
    .collect();
  let issuers = X509::from_der(leaf).map(|leaf| {
    issuers(&leaf, |certificate| {
      authorities
        .iter()
        .find(|authority| issued(authority, certificate))
        .cloned()
    })
  });
  let issuers = issuers.unwrap_or_default().into_iter();
  [leaf.to_vec()]
    .into_iter()
    .chain(issuers.filter_map(|issuer| issuer.to_der().ok()))
    .map(CertificateDer::from)
    .collect()
}

/// # Safety
/// `context` is a certificate of an open store.
#[expect(unsafe_code, reason = "calls the certificate store")]
unsafe fn read(context: *const CERT_CONTEXT) -> Certificate {
  // SAFETY: a certificate is as long as it says.
  let der = unsafe { slice::from_raw_parts((*context).pbCertEncoded, (*context).cbCertEncoded as usize) };
  // SAFETY: as the caller says.
  let (key, uses) = unsafe { (key_place(context), uses(context)) };
  Certificate {
    der: der.to_vec(),
    key,
    uses,
  }
}

/// # Safety
/// `context` is a certificate of an open store.
#[expect(unsafe_code, reason = "calls the certificate store")]
unsafe fn key_place(context: *const CERT_CONTEXT) -> Option<KeyPlace> {
  let mut length = 0;
  // SAFETY: without a buffer it gives the length. The buffer has that length and
  // is aligned for the structure, whose texts lie in it.
  unsafe {
    if CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, null_mut(), &raw mut length) == 0 {
      return None;
    }
    let mut data = vec![0u64; (length as usize).div_ceil(8).max(size_of::<CRYPT_KEY_PROV_INFO>())];
    let buffer = data.as_mut_ptr().cast();
    if CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, buffer, &raw mut length) == 0 {
      return None;
    }
    let info = &*data.as_ptr().cast::<CRYPT_KEY_PROV_INFO>();
    if info.pwszContainerName.is_null() || info.pwszProvName.is_null() {
      return None;
    }
    Some(KeyPlace {
      provider: text(info.pwszProvName),
      container: text(info.pwszContainerName),
    })
  }
}

/// The uses in the certificate and in what Windows knows of it, or nothing when
/// neither limits them.
///
/// # Safety
/// `context` is a certificate of an open store.
#[expect(unsafe_code, reason = "calls the certificate store")]
unsafe fn uses(context: *const CERT_CONTEXT) -> Option<Vec<String>> {
  let mut length = 0;
  // SAFETY: as in `key_place`.
  unsafe {
    if CertGetEnhancedKeyUsage(context, 0, null_mut(), &raw mut length) == 0 {
      return Some(Vec::new());
    }
    let mut data = vec![0u64; (length as usize).div_ceil(8).max(size_of::<CTL_USAGE>())];
    let usage = data.as_mut_ptr().cast::<CTL_USAGE>();
    if CertGetEnhancedKeyUsage(context, 0, usage, &raw mut length) == 0 {
      return Some(Vec::new());
    }
    // The way of this call to say that nothing limits the uses.
    let unlimited = io::Error::last_os_error().raw_os_error() == Some(CRYPT_E_NOT_FOUND);
    if (*usage).cUsageIdentifier == 0 {
      return (!unlimited).then(Vec::new);
    }
    let uses = slice::from_raw_parts((*usage).rgpszUsageIdentifier, (*usage).cUsageIdentifier as usize);
    let text = |used: &*mut u8| CStr::from_ptr(used.cast()).to_string_lossy().into_owned();
    Some(uses.iter().map(text).collect())
  }
}

/// The text at `text`, which ends with a zero.
#[expect(unsafe_code, reason = "reads a text of Windows")]
fn text(text: PCWSTR) -> String {
  // SAFETY: only for constants and for the texts of a key's place, which end so.
  unsafe {
    let length = (0..).take_while(|at| *text.add(*at) != 0).count();
    String::from_utf16_lossy(slice::from_raw_parts(text, length))
  }
}

#[cfg(test)]
mod tests {
  use openssl::{
    hash::MessageDigest,
    x509::extension::{BasicConstraints, ExtendedKeyUsage},
  };
  use windows_sys::Win32::Security::Cryptography::{
    CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CertAddEncodedCertificateToStore, CertFreeCertificateContext,
    CertSetCertificateContextProperty, X509_ASN_ENCODING,
  };

  use super::*;
  use crate::testing::{Issued, issue};

  impl Store {
    /// One of this test, which no program and no card sees.
    #[expect(unsafe_code, reason = "calls the certificate store")]
    fn in_memory() -> Self {
      // SAFETY: a store in memory takes nothing else.
      let store = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, std::ptr::null()) };
      assert!(!store.is_null());
      Self(store)
    }

    #[expect(unsafe_code, reason = "calls the certificate store")]
    fn add(&self, der: &[u8], place: Option<(&str, &str)>) {
      let mut context = null_mut();
      // SAFETY: a certificate with its length; the names live through the call.
      unsafe {
        let (data, length) = (der.as_ptr(), der.len() as u32);
        let (kind, how) = (X509_ASN_ENCODING, CERT_STORE_ADD_ALWAYS);
        assert_ne!(
          CertAddEncodedCertificateToStore(self.0, kind, data, length, how, &raw mut context),
          0
        );
        if let Some((provider, container)) = place {
          let (mut provider, mut container) = (wide(provider), wide(container));
          let info = CRYPT_KEY_PROV_INFO {
            pwszContainerName: container.as_mut_ptr(),
            pwszProvName: provider.as_mut_ptr(),
            ..CRYPT_KEY_PROV_INFO::default()
          };
          let info = (&raw const info).cast();
          assert_ne!(
            CertSetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, 0, info),
            0
          );
        }
        CertFreeCertificateContext(context);
      }
    }
  }

  const CARD: &str = "Microsoft Smart Card Key Storage Provider";

  fn der(issued: &Issued) -> Vec<u8> {
    issued.cert.to_der().unwrap()
  }

  /// A certificate that is only for `extension`.
  fn limited(extension: &mut ExtendedKeyUsage) -> Vec<u8> {
    let own = issue("limited", (-1, 1), None, false);
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(own.cert.subject_name()).unwrap();
    certificate.set_issuer_name(own.cert.subject_name()).unwrap();
    certificate.set_pubkey(&own.key).unwrap();
    certificate.set_not_before(own.cert.not_before()).unwrap();
    certificate.set_not_after(own.cert.not_after()).unwrap();
    let constraints = BasicConstraints::new().build().unwrap();
    certificate.append_extension(constraints).unwrap();
    certificate.append_extension(extension.build().unwrap()).unwrap();
    certificate.sign(&own.key, MessageDigest::sha256()).unwrap();
    certificate.build().to_der().unwrap()
  }

  #[test]
  fn only_what_can_sign_in_from_a_card_is_fit() {
    let current = der(&issue("current", (-1, 1), None, false));
    let on_card = Some((CARD, "container"));
    for (name, der, place, fit) in [
      ("new provider", current.clone(), on_card, Ok(())),
      (
        "old provider",
        current.clone(),
        Some(("Microsoft Base Smart Card Crypto Provider", "container")),
        Ok(()),
      ),
      (
        "for clients",
        limited(ExtendedKeyUsage::new().client_auth()),
        on_card,
        Ok(()),
      ),
      (
        "for all",
        limited(ExtendedKeyUsage::new().other("2.5.29.37.0")),
        on_card,
        Ok(()),
      ),
      ("no key", current.clone(), None, Err(Unfit::NoKey)),
      (
        "in software",
        current,
        Some(("Microsoft Software Key Storage Provider", "container")),
        Err(Unfit::NotOnACard("Microsoft Software Key Storage Provider".into())),
      ),
      (
        "expired",
        der(&issue("old", (-2, -1), None, false)),
        on_card,
        Err(Unfit::NotValidNow),
      ),
      (
        "not yet",
        der(&issue("new", (1, 2), None, false)),
        on_card,
        Err(Unfit::NotValidNow),
      ),
      (
        "for servers",
        limited(ExtendedKeyUsage::new().server_auth()),
        on_card,
        Err(Unfit::NotForClients),
      ),
    ] {
      let store = Store::in_memory();
      store.add(&der, place);
      let [certificate] = &store.certificates()[..] else {
        panic!("{name}: not one certificate");
      };
      assert_eq!(certificate.fit(), fit, "{name}");
      assert_eq!(certificate.der, der, "{name}");
      let container = certificate.key.as_ref().map(|place| place.container.as_str());
      assert_eq!(container, place.map(|(_, container)| container), "{name}");
    }
  }

  #[test]
  fn the_chain_goes_up_to_the_root_without_it() {
    let root = issue("root", (-1, 1), None, true);
    let between = issue("between", (-1, 1), Some(&root), true);
    let leaf = der(&issue("leaf", (-1, 1), Some(&between), false));
    let store = Store::in_memory();
    for authority in [&root, &between, &issue("other", (-1, 1), None, true)] {
      store.add(&der(authority), None);
    }
    let found = chain(&leaf, &store.certificates());
    assert_eq!(found, [leaf.clone().into(), der(&between).into()]);
    assert_eq!(chain(&leaf, &[]), [leaf.into()]);
  }
}
