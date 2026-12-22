//! Local servers for the tests.

use std::{
  io::{Read, Write},
  net::{SocketAddr, TcpListener},
  sync::mpsc,
  thread,
  time::Duration,
};

use openssl::ssl::{HandshakeError, SslAcceptor, SslAcceptorBuilder, SslMethod};

use crate::testing::Issued;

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
