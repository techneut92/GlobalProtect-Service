//! For the tests of this crate and of other crates.

use std::{
  net::TcpStream,
  time::{SystemTime, UNIX_EPOCH},
};

use openssl::{
  asn1::Asn1Time,
  bn::BigNum,
  ec::{EcGroup, EcKey},
  hash::MessageDigest,
  nid::Nid,
  pkey::{PKey, Private},
  ssl::{SslAcceptor, SslMethod, SslStream},
  x509::{
    X509, X509NameBuilder,
    extension::{BasicConstraints, SubjectAlternativeName},
  },
};

const DAY: i64 = 86_400;

/// A certificate and its key.
pub struct Issued {
  pub key: PKey<Private>,
  pub cert: X509,
}

/// A certificate for `name` on a P-256 key, valid from `from` to `to` days
/// from now, issued by `issuer`, or self-signed. A CA certificate when `ca`,
/// else one with `name` as its DNS name.
pub fn issue(name: &str, validity: (i64, i64), issuer: Option<&Issued>, ca: bool) -> Issued {
  let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
  let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
  issue_for(key, name, validity, issuer, ca)
}

/// [`issue`] for a key of the caller's, which must not sign its own
/// certificate when it is an Ed25519 key.
pub fn issue_for(key: PKey<Private>, name: &str, (from, to): (i64, i64), issuer: Option<&Issued>, ca: bool) -> Issued {
  let mut subject = X509NameBuilder::new().unwrap();
  subject.append_entry_by_text("CN", name).unwrap();
  let subject = subject.build();
  let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
  let mut cert = X509::builder().unwrap();
  cert.set_version(2).unwrap();
  let serial = BigNum::from_u32(rand_serial()).unwrap().to_asn1_integer().unwrap();
  cert.set_serial_number(&serial).unwrap();
  cert.set_subject_name(&subject).unwrap();
  cert
    .set_issuer_name(issuer.map_or(&subject, |issuer| issuer.cert.subject_name()))
    .unwrap();
  cert.set_pubkey(&key).unwrap();
  cert
    .set_not_before(&Asn1Time::from_unix(now + from * DAY).unwrap())
    .unwrap();
  cert
    .set_not_after(&Asn1Time::from_unix(now + to * DAY).unwrap())
    .unwrap();
  if ca {
    cert
      .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
      .unwrap();
  } else {
    let san = SubjectAlternativeName::new()
      .dns(name)
      .build(&cert.x509v3_context(issuer.map(|issuer| issuer.cert.as_ref()), None))
      .unwrap();
    cert.append_extension(san).unwrap();
  }
  cert
    .sign(issuer.map_or(&key, |issuer| &issuer.key), MessageDigest::sha256())
    .unwrap();
  Issued {
    key,
    cert: cert.build(),
  }
}

fn rand_serial() -> u32 {
  let mut bytes = [0; 4];
  openssl::rand::rand_bytes(&mut bytes).unwrap();
  u32::from_be_bytes(bytes) >> 1
}

/// The TLS side of a local test server.
pub struct TlsServer {
  acceptor: SslAcceptor,
}

impl TlsServer {
  /// A server that presents the certificate and the key of `pem`.
  pub fn from_pem(pem: &[u8]) -> anyhow::Result<Self> {
    let certificate = X509::from_pem(pem)?;
    let key = PKey::private_key_from_pem(pem)?;
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    acceptor.set_certificate(&certificate)?;
    acceptor.set_private_key(&key)?;
    acceptor.check_private_key()?;
    Ok(Self {
      acceptor: acceptor.build(),
    })
  }

  /// `stream` once the handshake is done; `None` when it failed.
  pub fn accept(&self, stream: TcpStream) -> Option<SslStream<TcpStream>> {
    self.acceptor.accept(stream).ok()
  }
}
