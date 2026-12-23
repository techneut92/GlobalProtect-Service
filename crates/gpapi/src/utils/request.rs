use std::{fmt, fs};

use anyhow::{Context, anyhow, bail};
use log::warn;
use openssl::{
  pkcs12::Pkcs12,
  pkey::{PKey, Private},
  x509::X509,
};
use pem::{Pem, parse_many};
#[cfg(not(windows))]
use reqwest::Identity;

use super::pkcs11::issued;
#[cfg(any(test, windows))]
use {
  openssl::{
    ec::{EcGroup, EcKey},
    error::ErrorStack,
  },
  rustls::{
    crypto::ring::sign::any_supported_type,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
  },
  std::sync::Arc,
};

#[derive(Debug, thiserror::Error)]
pub enum RequestIdentityError {
  #[error("Failed to find the private key")]
  NoKey,
  #[error("No passphrase provided")]
  NoPassphrase(&'static str),
  #[error("Failed to decrypt private key")]
  DecryptError(&'static str),
}

/// A client certificate and its key as bytes, as a caller hands them over
/// when the backend cannot open the caller's files. `Debug` shows sizes only.
#[derive(Clone)]
pub struct ClientCertificateData {
  certificate: Vec<u8>,
  key: Option<Vec<u8>>,
}

impl ClientCertificateData {
  pub fn new(certificate: Vec<u8>, key: Option<Vec<u8>>) -> Self {
    Self { certificate, key }
  }

  pub fn certificate(&self) -> &[u8] {
    &self.certificate
  }

  pub fn key(&self) -> Option<&[u8]> {
    self.key.as_deref()
  }
}

impl fmt::Debug for ClientCertificateData {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientCertificateData")
      .field("certificate_len", &self.certificate.len())
      .field("key_len", &self.key.as_ref().map(Vec::len))
      .finish()
  }
}

/// Create an identity object from a certificate and key
/// The file is expected to be the PKCS#8 PEM or PKCS#12 format
/// When using a PKCS#12 file, the key is NOT required, but a passphrase is required
///
/// Not on Windows: reqwest would leave the key in the user's key store there.
#[cfg(not(windows))]
pub fn create_identity(cert: &str, key: Option<&str>, passphrase: Option<&str>) -> anyhow::Result<Identity> {
  // PKCS#11 (smart-card / YubiKey PIV) client certs cannot be expressed as a
  // reqwest native-tls Identity (no key material to read). The openconnect tunnel
  // side accepts `pkcs11:` URIs natively, but the portal/gateway *prelogin* runs
  // through reqwest+native-tls here.
  // TODO(pkcs11): present the pkcs11 client cert for prelogin via a rustls
  // ClientConfig with a cryptoki-backed signing key, wired in through
  // `reqwest::ClientBuilder::tls_backend_preconfigured` in gp_params.rs.
  if cert.starts_with("pkcs11:") {
    anyhow::bail!(
      "PKCS#11 client certificates are not yet supported for the portal/gateway prelogin \
       (only the openconnect tunnel accepts pkcs11 URIs). See TODO(pkcs11) in gpapi/src/utils/request.rs."
    );
  }

  let (cert_data, key_data) = read_files(cert, key)?;
  create_identity_from_bytes(&cert_data, key_data.as_deref(), passphrase)
}

pub(crate) fn read_files(cert: &str, key: Option<&str>) -> anyhow::Result<(Vec<u8>, Option<Vec<u8>>)> {
  let cert_data = fs::read(cert).map_err(|err| anyhow::anyhow!("Failed to read certificate file: {}", err))?;
  let key_data = key
    .map(|key| fs::read(key).map_err(|err| anyhow::anyhow!("Failed to read key file: {}", err)))
    .transpose()?;
  Ok((cert_data, key_data))
}

/// The same identity from bytes: a PEM certificate with its key in the same
/// bytes or in `key`, or a PKCS#12 archive. Decided by content, not by name.
#[cfg(not(windows))]
pub fn create_identity_from_bytes(
  cert: &[u8],
  key: Option<&[u8]>,
  passphrase: Option<&str>,
) -> anyhow::Result<Identity> {
  let identity = openssl_identity(cert, key, passphrase)?;
  let mut certificates = identity.certificate.to_pem()?;
  for certificate in &identity.chain {
    certificates.extend(certificate.to_pem()?);
  }
  Ok(Identity::from_pkcs8_pem(
    &certificates,
    &identity.key.private_key_to_pem_pkcs8()?,
  )?)
}

/// A client certificate and its key for a TLS context of OpenSSL. `Debug`
/// shows no key.
#[derive(Clone)]
pub struct OpenSslIdentity {
  pub certificate: X509,
  pub key: PKey<Private>,
  /// The certificates to send behind it, the issuer of each after it.
  pub chain: Vec<X509>,
}

impl fmt::Debug for OpenSslIdentity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("OpenSslIdentity")
      .field("chain_len", &self.chain.len())
      .finish_non_exhaustive()
  }
}

#[cfg(any(test, windows))]
impl OpenSslIdentity {
  /// The same identity for rustls, which knows fewer keys than OpenSSL.
  pub(crate) fn certified_key(&self) -> anyhow::Result<Arc<CertifiedKey>> {
    let certificates = std::iter::once(&self.certificate)
      .chain(&self.chain)
      .map(|certificate| Ok(CertificateDer::from(certificate.to_der()?)))
      .collect::<Result<_, ErrorStack>>()?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(with_public_key(&self.key)?));
    let key = any_supported_type(&key).map_err(|_| {
      anyhow!(
        "The private key is of a kind that cannot sign in here: use RSA with 2048 to 4096 bits, P-256, P-384 or Ed25519"
      )
    })?;
    Ok(Arc::new(CertifiedKey::new(certificates, key)))
  }
}

/// `key` in PKCS#8. The public key of an elliptic curve is always in it, as a
/// whole point: a file may leave it out or have it compressed, OpenSSL writes
/// it as it was read, and rustls takes neither.
#[cfg(any(test, windows))]
fn with_public_key(key: &PKey<Private>) -> Result<Vec<u8>, ErrorStack> {
  let Ok(read) = key.ec_key() else {
    return key.private_key_to_pkcs8();
  };
  let Some(curve) = read.group().curve_name() else {
    return key.private_key_to_pkcs8();
  };
  let group = EcGroup::from_curve_name(curve)?;
  let whole = EcKey::from_private_components(&group, read.private_key(), read.public_key())?;
  PKey::from_ec_key(whole)?.private_key_to_pkcs8()
}

/// The identity in the bytes that `create_identity_from_bytes` takes, which
/// signs in with the same one.
pub fn openssl_identity(cert: &[u8], key: Option<&[u8]>, password: Option<&str>) -> anyhow::Result<OpenSslIdentity> {
  if is_pem(cert) {
    identity_from_pem(cert, key, password)
  } else {
    identity_from_pkcs12(cert, password)
  }
}

fn is_pem(data: &[u8]) -> bool {
  data.windows(11).any(|window| window == b"-----BEGIN ")
}

fn identity_from_pem(cert_pem: &[u8], key: Option<&[u8]>, password: Option<&str>) -> anyhow::Result<OpenSslIdentity> {
  // Use the certificate as the key if no key is provided
  let key_pem = parse_many(key.unwrap_or(cert_pem))
    // The parser's error can quote a line of the key.
    .map_err(|_| anyhow!("The file with the private key is not valid PEM"))?
    .into_iter()
    .find(|pem| pem.tag().ends_with("PRIVATE KEY"))
    .ok_or(RequestIdentityError::NoKey)?;
  let key = private_key(&key_pem, password)?;

  let mut certificates = X509::stack_from_pem(cert_pem)?;
  if certificates.is_empty() {
    bail!("No certificate found in the certificate file");
  }
  let own = certificates
    .iter()
    .position(|certificate| certificate.public_key().is_ok_and(|public| public.public_eq(&key)))
    .context("The private key does not belong to the certificate")?;
  let certificate = certificates.remove(own);
  Ok(OpenSslIdentity {
    chain: issuers_first(&certificate, certificates),
    certificate,
    key,
  })
}

/// The key in `key_pem`, decrypted with `password` when it is encrypted, as
/// PKCS#8 or in the older way of OpenSSL, with a header.
fn private_key(key_pem: &Pem, password: Option<&str>) -> anyhow::Result<PKey<Private>> {
  let encrypted = key_pem.tag().ends_with("ENCRYPTED PRIVATE KEY")
    || key_pem
      .headers()
      .get("Proc-Type")
      .is_some_and(|value| value.contains("ENCRYPTED"));
  let content = pem::encode(key_pem);
  if !encrypted {
    // Without a callback OpenSSL can ask for a passphrase on the terminal.
    return Ok(PKey::private_key_from_pem_callback(content.as_bytes(), |_| Ok(0))?);
  }
  let password = password.ok_or_else(|| {
    warn!("Key is encrypted but no passphrase provided");
    RequestIdentityError::NoPassphrase("PEM")
  })?;
  let key = PKey::private_key_from_pem_passphrase(content.as_bytes(), password.as_bytes()).map_err(|err| {
    warn!("Failed to decrypt key: {}", err);
    RequestIdentityError::DecryptError("PEM")
  })?;
  Ok(key)
}

fn identity_from_pkcs12(pkcs12: &[u8], password: Option<&str>) -> anyhow::Result<OpenSslIdentity> {
  let Some(password) = password else {
    bail!(RequestIdentityError::NoPassphrase("PKCS#12"));
  };

  let parsed = Pkcs12::from_der(pkcs12)?.parse2(password)?;
  let key = parsed.pkey.context("The PKCS#12 file has no private key")?;
  let certificate = parsed
    .cert
    .context("The PKCS#12 file has no certificate for its private key")?;
  let others = parsed.ca.into_iter().flatten().collect();
  Ok(OpenSslIdentity {
    chain: issuers_first(&certificate, others),
    certificate,
    key,
  })
}

/// `others` in the order TLS wants them: what issued `certificate`, what
/// issued that one, and so on, then the rest. The order in which OpenSSL gives
/// those of a PKCS#12 file depends on its version.
fn issuers_first(certificate: &X509, mut others: Vec<X509>) -> Vec<X509> {
  let mut chain: Vec<X509> = Vec::new();
  while let Some(next) = others
    .iter()
    .position(|other| issued(other, chain.last().unwrap_or(certificate)))
  {
    chain.push(others.remove(next));
  }
  chain.extend(others);
  chain
}

#[cfg(test)]
mod tests {
  use std::{
    io::{self, Read, Write},
    net::TcpStream,
  };

  use openssl::{
    bn::BigNumContext,
    ec::PointConversionForm,
    nid::Nid,
    rsa::Rsa,
    ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion},
    stack::Stack,
    symm::Cipher,
  };
  use reqwest::Client;

  use super::*;
  use crate::{
    gp_params::GpParams,
    test_support::{SignedIn, logged, only, serve_client_auth},
    testing::{Issued, issue, issue_for},
  };

  /// Without the import into the key store of the user, which nothing takes back.
  #[cfg(windows)]
  fn create_identity(cert: &str, key: Option<&str>, password: Option<&str>) -> anyhow::Result<OpenSslIdentity> {
    let (cert, key) = read_files(cert, key)?;
    openssl_identity(&cert, key.as_deref(), password)
  }
  #[cfg(windows)]
  use super::openssl_identity as create_identity_from_bytes;

  fn pkcs12_der(password: &str) -> Vec<u8> {
    use openssl::{asn1::Asn1Time, hash::MessageDigest, pkcs12::Pkcs12, rsa::Rsa, x509::X509, x509::X509Name};

    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "client").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();

    let mut builder = Pkcs12::builder();
    builder.name("client").pkey(&key).cert(&cert);
    builder.build2(password).unwrap().to_der().unwrap()
  }

  #[test]
  fn create_identity_detects_pkcs12_without_an_extension() {
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), pkcs12_der("secret")).unwrap();
    let path = file.path().to_str().unwrap();

    assert!(create_identity(path, None, Some("secret")).is_ok());
    let err = create_identity(path, None, None).unwrap_err();
    assert!(err.to_string().contains("No passphrase provided"));
  }

  #[test]
  fn identity_from_bytes_matches_identity_from_files() {
    let pem = fs::read("tests/files/badssl.com-client.pem").unwrap();
    assert!(create_identity_from_bytes(&pem, None, Some("badssl.com")).is_ok());
    let err = create_identity_from_bytes(&pem, None, None).unwrap_err();
    assert!(err.to_string().contains("No passphrase provided"));

    let pkcs12 = pkcs12_der("secret");
    assert!(create_identity_from_bytes(&pkcs12, None, Some("secret")).is_ok());
    assert!(create_identity_from_bytes(&pkcs12, None, Some("wrong")).is_err());
  }

  #[test]
  fn identity_from_bytes_takes_a_separate_key() {
    let pem = String::from_utf8(fs::read("tests/files/badssl.com-client.pem").unwrap()).unwrap();
    let cert_end = pem.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len();
    let key_start = pem.find("-----BEGIN ENCRYPTED PRIVATE KEY-----").unwrap();
    let (cert, key) = (
      &pem[pem.find("-----BEGIN CERTIFICATE-----").unwrap()..cert_end],
      &pem[key_start..],
    );

    assert!(create_identity_from_bytes(cert.as_bytes(), Some(key.as_bytes()), Some("badssl.com")).is_ok());
    let err = create_identity_from_bytes(cert.as_bytes(), None, Some("badssl.com")).unwrap_err();
    assert!(err.to_string().contains("Failed to find the private key"));
  }

  #[test]
  fn certificate_data_debug_shows_sizes_only() {
    let data = ClientCertificateData::new(b"hunter2-pw".to_vec(), Some(b"cookie-ABCDEF".to_vec()));
    let text = format!("{data:?}");
    assert!(!text.contains("hunter2") && !text.contains("cookie-ABCDEF"), "{text}");
    assert!(text.contains("10"), "{text}");
  }

  #[test]
  fn create_identity_from_pem_requires_passphrase() {
    let cert = "tests/files/badssl.com-client.pem";
    let identity = create_identity(cert, None, None);

    assert!(identity.is_err());
    assert!(identity.unwrap_err().to_string().contains("No passphrase provided"));
  }

  #[test]
  fn create_identity_from_pem_with_passphrase() {
    let cert = "tests/files/badssl.com-client.pem";
    let passphrase = "badssl.com";

    let identity = create_identity(cert, None, Some(passphrase));

    assert!(identity.is_ok());
  }

  #[test]
  fn create_identity_from_pem_unencrypted_key() {
    let cert = "tests/files/badssl.com-client-unencrypted.pem";
    let identity = create_identity(cert, None, None);
    println!("{:?}", identity);

    assert!(identity.is_ok());
  }

  #[test]
  fn create_identity_from_pem_cert_and_encrypted_key() {
    let cert = "tests/files/badssl.com-client.pem";
    let key = "tests/files/badssl.com-client.pem";
    let passphrase = "badssl.com";

    let identity = create_identity(cert, Some(key), Some(passphrase));

    assert!(identity.is_ok());
  }

  #[test]
  fn create_identity_from_pem_cert_and_encrypted_key_no_passphrase() {
    let cert = "tests/files/badssl.com-client.pem";
    let key = "tests/files/badssl.com-client.pem";

    let identity = create_identity(cert, Some(key), None);

    assert!(identity.is_err());
    assert!(identity.unwrap_err().to_string().contains("No passphrase provided"));
  }

  #[test]
  fn create_identity_from_pem_cert_and_unencrypted_key() {
    let cert = "tests/files/badssl.com-client.pem";
    let key = "tests/files/badssl.com-client-unencrypted.pem";

    let identity = create_identity(cert, Some(key), None);

    assert!(identity.is_ok());
  }

  /// A key, and what has it signed: `leaf` under `lower` under `root`.
  struct Chain {
    root: Issued,
    lower: Issued,
    leaf: Issued,
  }

  fn chain(key: PKey<Private>) -> Chain {
    let root = issue("root", (-1, 1), None, true);
    let lower = issue("lower", (-1, 1), Some(&root), true);
    let leaf = issue_for(key, "client", (-1, 1), Some(&lower), false);
    Chain { root, lower, leaf }
  }

  impl Chain {
    /// The certificates in PEM, the client's own in between the others.
    fn certificates(&self) -> Vec<u8> {
      [&self.root, &self.leaf, &self.lower]
        .map(|issued| issued.cert.to_pem().unwrap())
        .concat()
    }

    fn expected(&self) -> Vec<Vec<u8>> {
      [&self.leaf, &self.lower, &self.root]
        .map(|issued| issued.cert.to_der().unwrap())
        .to_vec()
    }
  }

  fn ec(curve: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(curve).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
  }

  fn rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
  }

  fn sign_in_with_openssl(identity: &OpenSslIdentity, ca: &Issued, version: SslVersion) -> SignedIn {
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_certificate(&identity.certificate).unwrap();
    connector.set_private_key(&identity.key).unwrap();
    for certificate in &identity.chain {
      connector.add_extra_chain_cert(certificate.clone()).unwrap();
    }
    let connector = connector.build();
    serve_client_auth(ca, only(version), |address| {
      let stream = TcpStream::connect(address)?;
      let mut tls = connector.connect("localhost", stream).map_err(io::Error::other)?;
      tls.write_all(b"x")?;
      tls.read_exact(&mut [0])
    })
    .unwrap()
  }

  /// What the sign-in's client sends for the same bytes.
  fn sign_in_with_reqwest(cert: &[u8], key: Option<&[u8]>, password: Option<&str>, ca: &Issued) -> SignedIn {
    let params = GpParams::builder()
      .certificate_data(Some(ClientCertificateData::new(cert.to_vec(), key.map(<[u8]>::to_vec))))
      .key_password(password.map(str::to_string))
      .ignore_tls_errors(true)
      .build();
    let client = Client::try_from(&params).unwrap();
    serve_client_auth(
      ca,
      |_| (),
      |address| {
        let runtime = tokio::runtime::Runtime::new()?;
        // The server's answer is no HTTP; what it saw counts.
        let _ = runtime.block_on(async { client.get(format!("https://{address}/")).send().await });
        Ok(())
      },
    )
    .unwrap()
  }

  /// The kinds of key that sign in on every system.
  fn keys_of_rustls() -> Vec<PKey<Private>> {
    vec![
      rsa(),
      ec(Nid::X9_62_PRIME256V1),
      ec(Nid::SECP384R1),
      PKey::generate_ed25519().unwrap(),
    ]
  }

  #[test]
  fn rustls_gets_a_key_whose_file_has_no_public_key_or_a_short_one() {
    for (curve, size, oid) in [
      (
        Nid::X9_62_PRIME256V1,
        32,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..],
      ),
      (Nid::SECP384R1, 48, &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22][..]),
    ] {
      let chain = chain(ec(curve));
      let key = chain.leaf.key.ec_key().unwrap();
      let mut context = BigNumContext::new().unwrap();
      let short = key
        .public_key()
        .to_bytes(key.group(), PointConversionForm::COMPRESSED, &mut context)
        .unwrap();
      let field = |tag: u8, content: &[u8]| [&[tag, u8::try_from(content.len()).unwrap()], content].concat();
      let private = field(0x04, &key.private_key().to_vec_padded(size).unwrap());
      let without = [field(0x02, &[1]), private, field(0xa0, oid)].concat();
      let compressed = [without.clone(), field(0xa1, &field(0x03, &[&[0], &short[..]].concat()))].concat();
      for content in [without, compressed] {
        let read = PKey::private_key_from_der(&field(0x30, &content)).unwrap();
        let file = read.private_key_to_pem_pkcs8().unwrap();
        let identity = openssl_identity(&chain.certificates(), Some(&file), None).unwrap();
        let der = PrivateKeyDer::Pkcs8(identity.key.private_key_to_pkcs8().unwrap().into());
        assert!(any_supported_type(&der).is_err(), "as it was read");
        identity.certified_key().unwrap();
      }
    }
  }

  #[test]
  fn rustls_gets_the_same_identity_or_says_which_keys_it_takes() {
    let identity = |key: PKey<Private>| {
      let chain = chain(key);
      let key = chain.leaf.key.private_key_to_pem_pkcs8().unwrap();
      let identity = openssl_identity(&chain.certificates(), Some(&key), None).unwrap();
      (chain.expected(), identity.certified_key())
    };
    for key in keys_of_rustls() {
      let (expected, certified) = identity(key);
      let certified = certified.unwrap();
      assert!(certified.cert.iter().map(|der| der.as_ref()).eq(&expected));
      certified.keys_match().unwrap();
    }
    let refused = identity(ec(Nid::SECP521R1)).1.unwrap_err().to_string();
    assert!(refused.contains("P-256, P-384"), "{refused}");
  }

  #[test]
  fn every_kind_of_key_file_signs_in_with_both_versions_and_its_chain() {
    let password = "correct horse";
    let mut keys = keys_of_rustls();
    if !cfg!(windows) {
      keys.push(ec(Nid::SECP521R1));
    }
    for key in keys {
      let chain = chain(key);
      let certificates = chain.certificates();
      let key = &chain.leaf.key;
      let aes = Cipher::aes_256_cbc();
      let mut files = vec![
        (key.private_key_to_pem_pkcs8().unwrap(), None),
        (
          key
            .private_key_to_pem_pkcs8_passphrase(aes, password.as_bytes())
            .unwrap(),
          Some(password),
        ),
      ];
      if let Ok(rsa) = key.rsa() {
        files.push((rsa.private_key_to_pem().unwrap(), None));
        let encrypted = rsa.private_key_to_pem_passphrase(aes, password.as_bytes()).unwrap();
        files.push((encrypted, Some(password)));
      }
      if let Ok(ec) = key.ec_key() {
        files.push((ec.private_key_to_pem().unwrap(), None));
        let encrypted = ec.private_key_to_pem_passphrase(aes, password.as_bytes()).unwrap();
        files.push((encrypted, Some(password)));
      }
      let mut inputs: Vec<_> = files
        .into_iter()
        .map(|(key, password)| (certificates.clone(), Some(key), password))
        .collect();
      let mut others = Stack::new().unwrap();
      others.push(chain.root.cert.clone()).unwrap();
      others.push(chain.lower.cert.clone()).unwrap();
      let pkcs12 = Pkcs12::builder()
        .pkey(key)
        .cert(&chain.leaf.cert)
        .ca(others)
        .build2(password)
        .unwrap();
      inputs.push((pkcs12.to_der().unwrap(), None, Some(password)));

      for (cert, key, password) in inputs {
        let identity = openssl_identity(&cert, key.as_deref(), password).unwrap();
        for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
          let seen = sign_in_with_openssl(&identity, &chain.root, version);
          assert_eq!(seen.version, version);
          assert_eq!(seen.certificates, chain.expected());
        }
        let seen = sign_in_with_reqwest(&cert, key.as_deref(), password, &chain.root);
        assert_eq!(seen.certificates, chain.expected());
      }
    }
  }

  #[test]
  fn an_encrypted_key_file_of_either_kind_asks_for_its_passphrase() {
    let chain = chain(rsa());
    let aes = Cipher::aes_256_cbc();
    let rsa = chain.leaf.key.rsa().unwrap();
    for key in [
      rsa.private_key_to_pem_passphrase(aes, b"secret").unwrap(),
      chain
        .leaf
        .key
        .private_key_to_pem_pkcs8_passphrase(aes, b"secret")
        .unwrap(),
    ] {
      let kind = |password| {
        openssl_identity(&chain.certificates(), Some(&key), password)
          .unwrap_err()
          .downcast::<RequestIdentityError>()
          .unwrap()
      };
      assert!(matches!(kind(None), RequestIdentityError::NoPassphrase("PEM")));
      assert!(matches!(kind(Some("wrong")), RequestIdentityError::DecryptError("PEM")));
    }
  }

  #[test]
  fn a_key_of_another_certificate_is_refused_and_so_is_a_file_without_one() {
    let chain = chain(ec(Nid::X9_62_PRIME256V1));
    let other = ec(Nid::X9_62_PRIME256V1).private_key_to_pem_pkcs8().unwrap();
    let error = |cert: &[u8], key: &[u8]| openssl_identity(cert, Some(key), None).unwrap_err().to_string();
    assert_eq!(
      error(&chain.certificates(), &other),
      "The private key does not belong to the certificate"
    );
    assert_eq!(error(&other, &other), "No certificate found in the certificate file");

    let pkcs12 = |builder: &mut openssl::pkcs12::Pkcs12Builder| builder.build2("secret").unwrap().to_der().unwrap();
    let without_key = pkcs12(Pkcs12::builder().cert(&chain.leaf.cert));
    let error = openssl_identity(&without_key, None, Some("secret")).unwrap_err();
    assert_eq!(error.to_string(), "The PKCS#12 file has no private key");
  }

  #[test]
  fn no_key_or_passphrase_is_shown_by_an_error_a_log_line_or_debug() {
    let chain = chain(ec(Nid::X9_62_PRIME256V1));
    let pem = String::from_utf8(chain.leaf.key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let secret = pem.lines().nth(1).unwrap().to_string();
    let encrypted = chain
      .leaf
      .key
      .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"hunter2-pw")
      .unwrap();
    // A line of the key where a header is expected, and one that is cut short.
    let (begin, end) = ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----");
    let as_header = format!("{begin}\n{secret}\n\n{secret}\n{end}\n");
    let cut = format!("{begin}\n{}\n{end}\n", &secret[..secret.len() - 3]);
    let not_base64 = format!("{begin}\n{secret}!\n{end}\n");

    let (texts, lines) = logged(|| {
      let read = |key: &[u8], password| openssl_identity(&chain.certificates(), Some(key), password);
      let mut texts = vec![format!("{:?}", read(pem.as_bytes(), None).unwrap())];
      for file in [&as_header, &cut, &not_base64] {
        let error = read(file.as_bytes(), None).unwrap_err();
        texts.push(format!("{error} {error:?}"));
      }
      for password in ["hunter2-pw?", "hunter2-pw!"] {
        let error = read(&encrypted, Some(password)).unwrap_err();
        texts.push(format!("{error} {error:?}"));
      }
      texts
    });
    assert!(lines.iter().any(|line| line.contains("Failed to decrypt")), "{lines:?}");
    for text in texts.iter().chain(&lines) {
      assert!(!text.contains(&secret[..12]) && !text.contains("hunter2"), "{text}");
    }
  }
}
