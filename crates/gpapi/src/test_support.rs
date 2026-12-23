//! Local servers for the tests.

use std::{
  cell::RefCell,
  io::{self, Read, Write},
  net::{SocketAddr, TcpListener, TcpStream},
  sync::{Arc, mpsc},
  thread,
  time::Duration,
};

use log::{LevelFilter, Log, Metadata, Record};
use openssl::{
  hash::MessageDigest,
  sign::Verifier,
  ssl::{HandshakeError, SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion},
  x509::X509,
};
use rustls::{
  ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, ServerConfig, ServerConnection,
  SignatureScheme,
  client::danger::HandshakeSignatureValid,
  pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime},
  server::danger::{ClientCertVerified, ClientCertVerifier},
};

use crate::testing::{Issued, issue};

/// A whole HTTP/1.1 answer with `status` and `body`, closing the connection.
pub(crate) fn http_response(status: &str, body: &str) -> String {
  format!(
    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
    body.len()
  )
}

/// A TLS server for one connection with `server`'s certificate; it answers
/// one request with `response`, or reads what the client sends after a failed
/// handshake, so the client gets the alert and not a reset.
pub(crate) fn serve_tls(
  server: &Issued,
  configure: impl FnOnce(&mut SslAcceptorBuilder),
  response: String,
) -> SocketAddr {
  let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
  acceptor.set_private_key(&server.key).unwrap();
  acceptor.set_certificate(&server.cert).unwrap();
  configure(&mut acceptor);
  let acceptor = acceptor.build();
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let address = listener.local_addr().unwrap();
  thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buffer = [0; 4096];
    match acceptor.accept(stream) {
      Ok(mut tls) => {
        let _ = tls.read(&mut buffer);
        let _ = tls.write_all(response.as_bytes());
        let _ = tls.shutdown();
        while matches!(tls.read(&mut buffer), Ok(1..)) {}
      }
      Err(HandshakeError::Failure(mut failed)) => while matches!(failed.get_mut().read(&mut buffer), Ok(1..)) {},
      Err(_) => {}
    }
  });
  address
}

/// The request line and the body of an HTTP request, read whole.
pub(crate) fn read_request(stream: &mut impl Read) -> (String, String) {
  let mut request = Vec::new();
  let mut buf = [0; 4096];
  loop {
    let n = stream.read(&mut buf).unwrap();
    request.extend_from_slice(&buf[..n]);
    let text = String::from_utf8_lossy(&request);
    if let Some(end) = text.find("\r\n\r\n") {
      let length = text[..end]
        .lines()
        .find_map(|line| {
          line
            .to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(str::to_owned)
        })
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
      if n == 0 || request.len() >= end + 4 + length {
        let line = text.lines().next().unwrap_or_default().to_string();
        return (line, text[end + 4..].to_string());
      }
    }
    assert!(n > 0, "request ended early");
  }
}

/// A plain HTTP server on localhost that answers its connections in turn with
/// `answers`, each sent once `release` says so, and reports each request
/// before answering it.
pub(crate) fn serve_http_held(answers: Vec<String>) -> (String, mpsc::Receiver<(String, String)>, mpsc::Sender<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let address = format!("http://{}", listener.local_addr().unwrap());
  let (requests, received) = mpsc::channel();
  let (release, released) = mpsc::channel::<()>();
  thread::spawn(move || {
    for answer in answers {
      let (mut stream, _) = listener.accept().unwrap();
      requests.send(read_request(&mut stream)).unwrap();
      if released.recv().is_err() {
        return;
      }
      stream.write_all(answer.as_bytes()).unwrap();
    }
  });
  (address, received, release)
}

/// [`serve_http_held`] that answers at once.
pub(crate) fn serve_http(answers: Vec<String>) -> (String, mpsc::Receiver<(String, String)>) {
  let count = answers.len();
  let (address, requests, release) = serve_http_held(answers);
  for _ in 0..count {
    release.send(()).unwrap();
  }
  (address, requests)
}

/// What a TLS server saw of a client that signed in with a certificate.
#[derive(Debug)]
pub(crate) struct SignedIn {
  pub(crate) version: SslVersion,
  /// The certificates in DER, the client's own first.
  pub(crate) certificates: Vec<Vec<u8>>,
}

/// A server that `connect` signs in to with a certificate under `ca`, which it
/// demands and verifies; `configure` changes what it offers.
pub(crate) fn serve_client_auth<T>(
  ca: &Issued,
  configure: impl FnOnce(&mut SslAcceptorBuilder),
  connect: impl FnOnce(SocketAddr) -> io::Result<T>,
) -> io::Result<SignedIn> {
  let server = issue("localhost", (-1, 1), None, false);
  let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
  acceptor.set_private_key(&server.key).unwrap();
  acceptor.set_certificate(&server.cert).unwrap();
  acceptor.cert_store_mut().add_cert(ca.cert.clone()).unwrap();
  acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
  configure(&mut acceptor);
  let acceptor = acceptor.build();
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let address = listener.local_addr().unwrap();
  let accepted = thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut buffer = [0; 4096];
    match acceptor.accept(stream) {
      Ok(mut tls) => {
        let ssl = tls.ssl();
        let own = ssl.peer_certificate().unwrap().to_der().unwrap();
        // The server's side of OpenSSL leaves the client's own one out.
        let chain = ssl.peer_cert_chain().into_iter().flatten();
        let seen = SignedIn {
          version: ssl.version2().unwrap(),
          certificates: [own]
            .into_iter()
            .chain(chain.map(|certificate| certificate.to_der().unwrap()))
            .collect(),
        };
        let read = tls.read(&mut buffer);
        let _ = tls.write_all(b"y");
        let _ = tls.shutdown();
        read.map(|_| seen)
      }
      Err(HandshakeError::Failure(mut failed)) => {
        let error = io::Error::other(format!("the server refused: {}", failed.error()));
        while matches!(failed.get_mut().read(&mut buffer), Ok(1..)) {}
        Err(error)
      }
      Err(error) => Err(io::Error::other(error.to_string())),
    }
  });
  let connected = connect(address);
  let seen = accepted.join().unwrap();
  match (connected, seen) {
    (Err(client), Err(server)) => Err(io::Error::new(client.kind(), format!("{client}; {server}"))),
    (connected, seen) => connected.and(seen),
  }
}

/// [`serve_client_auth`] for a rustls client.
pub(crate) fn sign_in_with(
  config: ClientConfig,
  ca: &Issued,
  configure: impl FnOnce(&mut SslAcceptorBuilder),
) -> io::Result<SignedIn> {
  serve_client_auth(ca, configure, |address| {
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut client = ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
    let mut tls = rustls::Stream::new(&mut client, &mut stream);
    tls.write_all(b"x")?;
    tls.read_exact(&mut [0])
  })
}

/// Takes a certificate on P-521 whatever groups the client offers.
#[derive(Debug)]
struct WithoutGroups;

impl ClientCertVerifier for WithoutGroups {
  fn root_hint_subjects(&self) -> &[DistinguishedName] {
    &[]
  }

  fn verify_client_cert(
    &self,
    _: &CertificateDer<'_>,
    _: &[CertificateDer<'_>],
    _: UnixTime,
  ) -> Result<ClientCertVerified, rustls::Error> {
    Ok(ClientCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signed: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    let key = X509::from_der(certificate).unwrap().public_key().unwrap();
    let mut verifier = Verifier::new(MessageDigest::sha512(), &key).unwrap();
    match verifier.verify_oneshot(signed.signature(), message) {
      Ok(true) => Ok(HandshakeSignatureValid::assertion()),
      _ => Err(rustls::CertificateError::BadSignature.into()),
    }
  }

  fn verify_tls13_signature(
    &self,
    _: &[u8],
    _: &CertificateDer<'_>,
    _: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    unreachable!("the server speaks TLS 1.2 only")
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    vec![SignatureScheme::ECDSA_NISTP521_SHA512]
  }
}

/// A TLS 1.2 handshake with a client certificate on P-521, with a server that
/// does not compare its curve with the groups the client offers.
pub(crate) fn sign_in_without_groups(config: ClientConfig) -> Result<(), rustls::Error> {
  let own = issue("localhost", (-1, 1), None, false);
  let certificate = CertificateDer::from(own.cert.to_der().unwrap());
  let key = PrivatePkcs8KeyDer::from(own.key.private_key_to_pkcs8().unwrap());
  #[allow(deprecated)] // as the client's, which says why
  let provider = Arc::new(rustls::crypto::ring::default_provider());
  let server = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS12])?
    .with_client_cert_verifier(Arc::new(WithoutGroups))
    .with_single_cert(vec![certificate], key.into())?;
  let mut server = ServerConnection::new(Arc::new(server))?;
  let mut client = ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())?;
  while client.is_handshaking() || server.is_handshaking() {
    let mut bytes = Vec::new();
    while client.wants_write() {
      client.write_tls(&mut bytes).unwrap();
    }
    let mut unread = &bytes[..];
    while !unread.is_empty() {
      server.read_tls(&mut unread).unwrap();
      server.process_new_packets()?;
    }
    let mut bytes = Vec::new();
    while server.wants_write() {
      server.write_tls(&mut bytes).unwrap();
    }
    let mut unread = &bytes[..];
    while !unread.is_empty() {
      client.read_tls(&mut unread).unwrap();
      client.process_new_packets()?;
    }
  }
  assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
  assert!(server.peer_certificates().is_some());
  Ok(())
}

/// A server that speaks `version` only.
pub(crate) fn only(version: SslVersion) -> impl FnOnce(&mut SslAcceptorBuilder) {
  move |acceptor| {
    acceptor.set_min_proto_version(Some(version)).unwrap();
    acceptor.set_max_proto_version(Some(version)).unwrap();
  }
}

thread_local! {
  static LINES: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

struct Capture;

impl Log for Capture {
  fn enabled(&self, _: &Metadata) -> bool {
    LINES.with_borrow(Option::is_some)
  }

  fn log(&self, record: &Record) {
    LINES.with_borrow_mut(|lines| {
      if let Some(lines) = lines {
        lines.push(format!("{} {}", record.level(), record.args()));
      }
    });
  }

  fn flush(&self) {}
}

/// What `run` gives, and every line its thread logs meanwhile, at any level.
pub(crate) fn logged<T>(run: impl FnOnce() -> T) -> (T, Vec<String>) {
  if log::set_logger(&Capture).is_ok() {
    log::set_max_level(LevelFilter::Trace);
  }
  LINES.set(Some(Vec::new()));
  let result = run();
  (result, LINES.take().unwrap_or_default())
}
