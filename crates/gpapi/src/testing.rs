//! For the tests of this crate and of other crates.

use std::{
  env,
  ffi::OsStr,
  net::{TcpListener, TcpStream},
  process::Command,
  sync::mpsc,
  thread,
  time::{SystemTime, UNIX_EPOCH},
};

use openssl::{
  asn1::Asn1Time,
  bn::BigNum,
  ec::{EcGroup, EcKey},
  hash::MessageDigest,
  nid::Nid,
  pkey::{HasPublic, PKey, PKeyRef, Private},
  rsa::Padding,
  sign::{RsaPssSaltlen, Verifier},
  ssl::{SslAcceptor, SslMethod, SslStream},
  x509::{
    X509, X509NameBuilder,
    extension::{BasicConstraints, SubjectAlternativeName},
  },
};
use rustls::SignatureScheme;

mod proxy;

pub use crate::utils::pkcs11::TestCard;
pub use proxy::{Asked, ProxyDoes, TestProxy};

const DAY: i64 = 86_400;

/// Every form in which programs and libraries look for a proxy.
pub const PROXY_VARIABLES: [&str; 9] = [
  "http_proxy",
  "HTTP_PROXY",
  "https_proxy",
  "HTTPS_PROXY",
  "all_proxy",
  "ALL_PROXY",
  "ftp_proxy",
  "no_proxy",
  "NO_PROXY",
];

/// Whether `name` is a variable by which programs and libraries find a proxy,
/// or what goes past it: one of [`PROXY_VARIABLES`], or of that form.
pub fn is_proxy_variable(name: &OsStr) -> bool {
  name.to_string_lossy().to_ascii_lowercase().ends_with("_proxy")
}

/// No test may use the proxy of the machine it runs on. So every test process
/// with this module in it drops the variables that name one before `main`,
/// while it has no other thread: for the libraries in it and for its children.
#[cfg(target_os = "linux")]
#[used]
#[unsafe(link_section = ".init_array")]
static DROP_PROXY_VARIABLES: extern "C" fn() = drop_proxy_variables;

#[cfg(target_os = "linux")]
extern "C" fn drop_proxy_variables() {
  let names: Vec<_> = env::vars_os()
    .map(|(name, _)| name)
    .filter(|name| is_proxy_variable(name))
    .collect();
  for name in names {
    // SAFETY: called before main, when no other thread reads the environment.
    unsafe { env::remove_var(name) };
  }
}

/// Runs `tests` of this test program again, also those that are ignored, in a
/// process that starts with every one of [`PROXY_VARIABLES`], and returns how
/// many connections came to the proxy they name, which closes each at once.
/// Panics unless all of them ran and passed.
pub fn connections_to_a_proxy_of_the_machine(tests: &[&str]) -> usize {
  let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
  let address = proxy.local_addr().unwrap();
  let url = format!("http://{address}");
  let (seen, clients) = mpsc::channel();
  thread::spawn(move || {
    while let Ok((_, client)) = proxy.accept() {
      if seen.send(client).is_err() {
        return;
      }
    }
  });
  let output = Command::new(env::current_exe().unwrap())
    .args(["--include-ignored", "--exact"])
    .args(tests)
    .envs(PROXY_VARIABLES.map(|name| (name, url.as_str())))
    .output()
    .unwrap();
  // Connections are taken in their order, so this one ends the count.
  let last = TcpStream::connect(address).unwrap().local_addr().unwrap();
  let count = clients.iter().take_while(|client| *client != last).count();
  let text = String::from_utf8_lossy(&output.stdout);
  let passed = format!("test result: ok. {} passed", tests.len());
  assert!(
    output.status.success() && text.contains(&passed),
    "{count} connections to the proxy: {text}"
  );
  count
}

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
pub fn issue_for(key: PKey<Private>, name: &str, validity: (i64, i64), issuer: Option<&Issued>, ca: bool) -> Issued {
  let signer = issuer.map_or(&key, |issuer| &issuer.key);
  let cert = certificate(&key, signer, name, validity, issuer, ca);
  Issued { key, cert }
}

/// The certificate that [`issue_for`] gives, when only the public `key` is at
/// hand.
pub fn certify<T: HasPublic>(key: &PKeyRef<T>, name: &str, validity: (i64, i64), issuer: &Issued) -> X509 {
  certificate(key, &issuer.key, name, validity, Some(issuer), false)
}

fn certificate<T: HasPublic>(
  key: &PKeyRef<T>,
  signer: &PKeyRef<Private>,
  name: &str,
  (from, to): (i64, i64),
  issuer: Option<&Issued>,
  ca: bool,
) -> X509 {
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
  cert.set_pubkey(key).unwrap();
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
  cert.sign(signer, MessageDigest::sha256()).unwrap();
  cert.build()
}

/// Whether `signature` is one of `message` for `scheme` by the key of
/// `certificate`, in the form that TLS sends.
pub fn verifies(certificate: &X509, scheme: SignatureScheme, message: &[u8], signature: &[u8]) -> bool {
  use SignatureScheme as S;
  let digest = match scheme {
    S::RSA_PSS_SHA256 | S::RSA_PKCS1_SHA256 | S::ECDSA_NISTP256_SHA256 => MessageDigest::sha256(),
    S::RSA_PSS_SHA384 | S::RSA_PKCS1_SHA384 | S::ECDSA_NISTP384_SHA384 => MessageDigest::sha384(),
    _ => MessageDigest::sha512(),
  };
  let key = certificate.public_key().unwrap();
  let mut verifier = Verifier::new(digest, &key).unwrap();
  if matches!(scheme, S::RSA_PSS_SHA256 | S::RSA_PSS_SHA384 | S::RSA_PSS_SHA512) {
    verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).unwrap();
  }
  verifier.verify_oneshot(signature, message).unwrap_or(false)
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

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn proxy_variables_are_known_in_any_case() {
    for name in PROXY_VARIABLES.into_iter().chain(["No_Proxy", "FTP_PROXY"]) {
      assert!(is_proxy_variable(OsStr::new(name)), "{name}");
    }
    for name in ["PATH", "PROXY_HOST", "GP_PROXY_X", "proxy"] {
      assert!(!is_proxy_variable(OsStr::new(name)), "{name}");
    }
  }

  /// Three tests whose client is the sign-in's.
  #[cfg(any(target_os = "linux", windows))]
  const OF_THE_SIGN_IN: [&str; 3] = [
    "gp_params::tests::a_preconfigured_rustls_client_reports_the_server_certificate",
    "gp_params::tests::a_tls_handshake_that_gets_no_answer_times_out",
    "gp_params::tests::a_request_that_gets_no_answer_times_out",
  ];

  /// There the variables stay for the test, and the client does not ask them.
  #[cfg(windows)]
  #[test]
  fn the_sign_in_asks_no_proxy_of_this_machine() {
    assert_eq!(connections_to_a_proxy_of_the_machine(&OF_THE_SIGN_IN), 0);
  }

  /// The client of the sign-in looks for a proxy in the environment.
  #[cfg(target_os = "linux")]
  #[test]
  fn no_test_uses_the_proxy_of_this_machine() {
    assert_eq!(connections_to_a_proxy_of_the_machine(&OF_THE_SIGN_IN), 0);
    let control = ["testing::tests::a_client_uses_the_proxy_that_the_environment_names"];
    assert_eq!(connections_to_a_proxy_of_the_machine(&control), 1);
  }

  /// The control: with the variable back in the environment, the same client
  /// goes to the proxy.
  #[cfg(target_os = "linux")]
  #[test]
  #[ignore = "started by no_test_uses_the_proxy_of_this_machine"]
  fn a_client_uses_the_proxy_that_the_environment_names() {
    let given = std::fs::read_to_string("/proc/self/environ").unwrap();
    let mut variables = given.split('\0');
    let Some(proxy) = variables.find_map(|variable| variable.strip_prefix("http_proxy=")) else {
      return; // Started by hand, beside other tests.
    };
    assert_eq!(env::var_os("http_proxy"), None);
    // SAFETY: that test starts a process for this one alone.
    unsafe { env::set_var("http_proxy", proxy) };
    let client = reqwest::Client::try_from(&crate::gp_params::GpParams::builder().build()).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let answer = runtime.block_on(async { client.get("http://gateway.example.com/").send().await });
    assert!(answer.is_err());
  }
}
