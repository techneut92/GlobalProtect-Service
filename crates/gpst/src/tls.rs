//! TLS without IO: rustls for a client key on a token, OpenSSL for
//! everything else, as at the sign-in (design §3.16). The connection task
//! moves the bytes.

use std::{
  io::{self, BufRead as _, Read, Write},
  sync::Arc,
};

use gpst_core::{VerifyPolicy, core::ConnError, verify::Acceptance};
use openssl::{
  error::ErrorStack,
  ssl::{self, ErrorCode, SslConnector, SslConnectorBuilder, SslMethod, SslStream, SslVersion},
  x509::{X509, store::X509StoreBuilder},
};
use rustls::{
  ClientConfig, ClientConnection, Error, RootCertStore,
  client::{Resumption, WebPkiServerVerifier},
  crypto::CryptoProvider,
  pki_types::{CertificateDer, ServerName},
};

use crate::{
  identity::{Identity, Outcome, Present, Token, Watch, Watched},
  verify::{Verdict, Verifier, spki_sha256, watch},
};

/// What is read from a TLS session at a time.
const CHUNK: usize = 16 * 1024;

/// The TLS settings of an attempt.
pub enum Tls {
  Rustls {
    provider: Arc<CryptoProvider>,
    /// None when no root is trusted.
    webpki: Option<Arc<WebPkiServerVerifier>>,
    token: Token,
  },
  OpenSsl(SslConnector),
}

impl Tls {
  pub fn new(identity: Option<Identity>, roots: &[CertificateDer<'static>]) -> Result<Tls, String> {
    match identity {
      Some(Identity::Token(token)) => {
        // ring has no post-quantum key exchange, but needs no C build.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut store = RootCertStore::empty();
        store.add_parsable_certificates(roots.iter().cloned());
        let webpki = (!store.is_empty())
          .then(|| WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider)).build());
        Ok(Tls::Rustls {
          webpki: webpki.transpose().map_err(|error| error.to_string())?,
          provider,
          token,
        })
      }
      identity => {
        let builder = openssl_settings(identity, roots);
        Ok(Tls::OpenSsl(builder.map_err(|error| error.to_string())?.build()))
      }
    }
  }

  /// A handshake with `server_name`, which begins with its first step.
  pub fn handshake(&self, server_name: &str, policy: VerifyPolicy) -> Result<Handshake, ConnError> {
    let verdict = Arc::<Verdict>::default();
    let (session, signer) = match self {
      Tls::Rustls {
        provider,
        webpki,
        token,
      } => {
        let watch = Watch::new(Arc::clone(&token.refused));
        let verifier = Verifier {
          webpki: webpki.clone(),
          algorithms: provider.signature_verification_algorithms,
          policy,
          verdict: Arc::clone(&verdict),
        };
        let watched = Watched {
          inner: Arc::clone(&token.resolver),
          watch: Arc::clone(&watch),
        };
        let session = rustls_session(provider, token, verifier, watched, server_name);
        let session = session.map_err(|error| ConnError::Tls(error.to_string()))?;
        (
          TlsSession::Rustls(Box::new(session)),
          Some((watch, Arc::clone(&token.present))),
        )
      }
      Tls::OpenSsl(connector) => {
        let session = openssl_session(connector, server_name, policy, &verdict);
        let session = session.map_err(|error| ConnError::Tls(error.to_string()))?;
        (TlsSession::OpenSsl(session), None)
      }
    };
    Ok(Handshake {
      session,
      verdict,
      signer,
      first: None,
    })
  }
}

fn rustls_session(
  provider: &Arc<CryptoProvider>,
  token: &Token,
  verifier: Verifier,
  watched: Watched,
  server_name: &str,
) -> Result<ClientConnection, Box<dyn std::error::Error>> {
  let mut config = ClientConfig::builder_with_provider(Arc::clone(provider))
    .with_protocol_versions(token.versions)?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(verifier))
    .with_client_cert_resolver(Arc::new(watched));
  config.resumption = Resumption::disabled();
  let name = ServerName::try_from(server_name.to_owned())?;
  let mut session = ClientConnection::new(Arc::new(config), name)?;
  // The connection task bounds what it gives.
  session.set_buffer_limit(None);
  Ok(session)
}

/// The settings native-tls makes for the sign-in, with the roots and the
/// identity of the engine.
fn openssl_settings(
  identity: Option<Identity>,
  roots: &[CertificateDer<'static>],
) -> Result<SslConnectorBuilder, ErrorStack> {
  let mut builder = SslConnector::builder(SslMethod::tls_client())?;
  builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
  let mut store = X509StoreBuilder::new()?;
  for root in roots.iter().filter_map(|root| X509::from_der(root).ok()) {
    store.add_cert(root)?;
  }
  builder.set_cert_store(store.build());
  if let Some(Identity::File(identity)) = identity {
    builder.set_certificate(&identity.certificate)?;
    builder.set_private_key(&identity.key)?;
    for certificate in identity.chain {
      builder.add_extra_chain_cert(certificate)?;
    }
  }
  Ok(builder)
}

fn openssl_session(
  connector: &SslConnector,
  server_name: &str,
  policy: VerifyPolicy,
  verdict: &Arc<Verdict>,
) -> Result<SslStream<Pipe>, ErrorStack> {
  // It sends no server name for an IP address, and checks the certificate
  // against the name or the address.
  let mut session = connector.configure()?.into_ssl(server_name)?;
  watch(&mut session, policy, Arc::clone(verdict));
  SslStream::new(session, Pipe::default())
}

/// The bytes on their way between OpenSSL and the socket.
#[derive(Debug, Default)]
pub struct Pipe {
  incoming: Vec<u8>,
  taken: usize,
  outgoing: Vec<u8>,
}

impl Pipe {
  fn feed(&mut self, bytes: &[u8]) {
    self.incoming.drain(..self.taken);
    self.taken = 0;
    self.incoming.extend_from_slice(bytes);
  }
}

impl Read for Pipe {
  fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
    let mut rest = self.incoming.get(self.taken..).unwrap_or_default();
    if rest.is_empty() {
      return Err(io::ErrorKind::WouldBlock.into());
    }
    let read = rest.read(out)?;
    self.taken += read;
    Ok(read)
  }
}

impl Write for Pipe {
  fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
    self.outgoing.extend_from_slice(bytes);
    Ok(bytes.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

pub enum TlsSession {
  Rustls(Box<ClientConnection>),
  OpenSsl(SslStream<Pipe>),
}

/// The gateway's side of a session is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Over {
  /// It said so.
  Closed,
  Failed(String),
}

impl TlsSession {
  /// Takes bytes of the gateway, and puts what they carry into `plain`, also
  /// before an error.
  pub fn receive(&mut self, mut bytes: &[u8], plain: &mut Vec<u8>) -> Result<(), Over> {
    match self {
      TlsSession::Rustls(session) => loop {
        if !bytes.is_empty() {
          let read = session.read_tls(&mut bytes);
          read.map_err(|error| Over::Failed(error.to_string()))?;
        }
        let state = session.process_new_packets();
        drain(session, plain);
        match state {
          Ok(state) if state.peer_has_closed() => return Err(Over::Closed),
          Ok(_) if bytes.is_empty() => return Ok(()),
          Ok(_) => {}
          Err(error) => return Err(Over::Failed(error.to_string())),
        }
      },
      TlsSession::OpenSsl(session) => {
        session.get_mut().feed(bytes);
        let mut len = plain.len();
        let end = loop {
          // Only when it is full: a gateway can send many small records.
          if len == plain.len() {
            plain.resize(len + CHUNK, 0);
          }
          match session.ssl_read(&mut plain[len..]) {
            Ok(read) => len += read,
            Err(error) if error.code() == ErrorCode::WANT_READ => break Ok(()),
            Err(error) if error.code() == ErrorCode::ZERO_RETURN => break Err(Over::Closed),
            Err(error) => break Err(Over::Failed(openssl_text(&error))),
          }
        };
        plain.truncate(len);
        end
      }
    }
  }

  /// Seals bytes of `plain`, and says how many. None is no error: a
  /// renegotiation then waits for the gateway, and the same bytes come again
  /// after the next [`receive`](Self::receive).
  pub fn send(&mut self, plain: &[u8]) -> Result<usize, String> {
    match self {
      TlsSession::Rustls(session) => session.writer().write(plain).map_err(|error| error.to_string()),
      TlsSession::OpenSsl(session) => match session.ssl_write(plain) {
        Ok(written) => Ok(written),
        Err(error) if error.code() == ErrorCode::WANT_READ => Ok(0),
        Err(error) => Err(openssl_text(&error)),
      },
    }
  }

  /// Moves what is to go to the gateway behind `out`.
  pub fn take_output(&mut self, out: &mut Vec<u8>) {
    match self {
      TlsSession::Rustls(session) => {
        while session.wants_write() {
          // A Vec takes everything.
          if session.write_tls(out).is_err() {
            return;
          }
        }
      }
      TlsSession::OpenSsl(session) => out.append(&mut session.get_mut().outgoing),
    }
  }

  fn peer_spki(&self) -> Option<[u8; 32]> {
    match self {
      TlsSession::Rustls(session) => spki_sha256(X509::from_der(session.peer_certificates()?.first()?).ok()?.as_ref()),
      TlsSession::OpenSsl(session) => spki_sha256(session.ssl().peer_certificate()?.as_ref()),
    }
  }
}

fn drain(session: &mut ClientConnection, plain: &mut Vec<u8>) {
  let mut reader = session.reader();
  while let Ok(chunk) = reader.fill_buf()
    && !chunk.is_empty()
  {
    plain.extend_from_slice(chunk);
    let len = chunk.len();
    reader.consume(len);
  }
}

/// The reason OpenSSL gives, without its numbers.
fn openssl_text(error: &ssl::Error) -> String {
  let reason = error
    .ssl_error()
    .and_then(|stack| stack.errors().iter().find_map(|error| error.reason()));
  reason.map_or_else(|| error.to_string(), str::to_owned)
}

pub struct Handshake {
  session: TlsSession,
  verdict: Arc<Verdict>,
  signer: Option<(Arc<Watch>, Present)>,
  /// The first byte of the gateway.
  first: Option<u8>,
}

/// Why a step failed, as far as the library knows.
struct Fault {
  text: String,
  /// The gateway offers nothing this library speaks.
  incompatible: bool,
  alert: Option<u8>,
}

/// A finished handshake.
pub struct Done {
  pub session: TlsSession,
  pub spki: [u8; 32],
  pub accepted: Acceptance,
}

impl Handshake {
  /// Takes what the gateway sent, and puts what goes back into `out`, also
  /// the alert of a failure. True when the handshake is done; what came
  /// behind it then stands in `plain`. A signature blocks.
  pub fn step(&mut self, received: &[u8], out: &mut Vec<u8>, plain: &mut Vec<u8>) -> Result<bool, ConnError> {
    self.first = self.first.or_else(|| received.first().copied());
    let result = self.session.handshake(received, plain);
    self.session.take_output(out);
    result.map_err(|fault| self.failure(fault))
  }

  /// The gateway closed the connection, or reading it failed.
  pub fn lost(&self, text: String) -> ConnError {
    self.failure(Fault {
      text,
      incompatible: false,
      alert: None,
    })
  }

  pub fn finish(self) -> Done {
    Done {
      // One without a readable key is no known key later, see `verify`.
      spki: self.session.peer_spki().unwrap_or_default(),
      accepted: match self.verdict.get() {
        Some(Ok(accepted)) => accepted,
        _ => Acceptance::WebPki,
      },
      session: self.session,
    }
  }

  /// The class of a failure (design §4.7).
  fn failure(&self, fault: Fault) -> ConnError {
    if let Some(Err(rejection)) = self.verdict.get() {
      return ConnError::CertRejected(rejection);
    }
    if let Some((watch, present)) = &self.signer {
      match watch.outcome() {
        Outcome::PinRefused(text) => return ConnError::PinRefused(text),
        Outcome::Failed(text) => {
          return if present() {
            ConnError::Tls(text)
          } else {
            ConnError::TokenGone
          };
        }
        Outcome::NoScheme => {
          let reason = "client key: no signature scheme the gateway accepts";
          return ConnError::Unsupported(reason.into());
        }
        Outcome::Nothing => {}
      }
    }
    // An alert as its first word refuses the ClientHello, before the gateway
    // could ask for a certificate.
    let hello_refused =
      self.first == Some(ALERT_RECORD) && fault.alert.is_some_and(|alert| NOTHING_IN_COMMON.contains(&alert));
    if fault.incompatible || hello_refused {
      ConnError::Unsupported(fault.text)
    } else {
      ConnError::Tls(fault.text)
    }
  }
}

const ALERT_RECORD: u8 = 21;
/// handshake_failure, protocol_version and insufficient_security.
const NOTHING_IN_COMMON: [u8; 3] = [40, 70, 71];

impl TlsSession {
  fn handshake(&mut self, mut received: &[u8], plain: &mut Vec<u8>) -> Result<bool, Fault> {
    match self {
      TlsSession::Rustls(session) => loop {
        if !received.is_empty() {
          session.read_tls(&mut received).map_err(|error| Fault {
            text: error.to_string(),
            incompatible: false,
            alert: None,
          })?;
        }
        session.process_new_packets().map_err(|error| rustls_fault(&error))?;
        drain(session, plain);
        if received.is_empty() {
          return Ok(!session.is_handshaking());
        }
      },
      TlsSession::OpenSsl(stream) => {
        stream.get_mut().feed(received);
        match stream.connect() {
          Ok(()) => match self.receive(&[], plain) {
            // The end of a session that has begun shows at the next read.
            Ok(()) | Err(Over::Closed) => Ok(true),
            Err(Over::Failed(text)) => Err(Fault {
              text,
              incompatible: false,
              alert: None,
            }),
          },
          Err(error) if error.code() == ErrorCode::WANT_READ => Ok(false),
          Err(error) => Err(openssl_fault(&error)),
        }
      }
    }
  }
}

fn rustls_fault(error: &Error) -> Fault {
  Fault {
    text: error.to_string(),
    incompatible: matches!(error, Error::PeerIncompatible(_)),
    alert: match error {
      Error::AlertReceived(alert) => Some(u8::from(*alert)),
      _ => None,
    },
  }
}

fn openssl_fault(error: &ssl::Error) -> Fault {
  /// `SSL_R_UNSUPPORTED_PROTOCOL` and `SSL_R_NO_PROTOCOLS_AVAILABLE`.
  const INCOMPATIBLE: [i32; 2] = [258, 191];
  /// `SSL_AD_REASON_OFFSET`: an alert's number comes on top.
  const ALERT: i32 = 1000;
  let codes = || {
    let errors = error.ssl_error().map(ErrorStack::errors).unwrap_or_default();
    errors.iter().map(|error| error.reason_code())
  };
  Fault {
    text: openssl_text(error),
    incompatible: codes().any(|code| INCOMPATIBLE.contains(&code)),
    alert: codes().find_map(|code| u8::try_from(code - ALERT).ok()),
  }
}

#[cfg(test)]
mod tests;
