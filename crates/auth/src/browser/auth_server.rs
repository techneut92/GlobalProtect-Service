use std::io::Cursor;

use anyhow::anyhow;
use log::info;
use tiny_http::{Header, Method, Response, Server};
use uuid::Uuid;

pub(super) struct AuthServer {
  server: Server,
  auth_id: String,
  auth_response: AuthResponse,
}

impl AuthServer {
  /// `auth_request` is the address of the sign-in page, or the page itself.
  pub fn new(addr: &str, auth_request: &str) -> anyhow::Result<Self> {
    let auth_response = AuthResponse::new(auth_request)?;
    let server = Server::http(addr).map_err(|err| anyhow!(err))?;
    let auth_id = Uuid::new_v4().to_string();

    Ok(Self {
      server,
      auth_id,
      auth_response,
    })
  }

  pub fn auth_url(&self) -> String {
    format!("http://{}/{}", self.server.server_addr(), self.auth_id)
  }

  pub fn serve_request(&self) {
    info!("auth server started at: {}", self.auth_url());

    for req in self.server.incoming_requests() {
      info!("received request, method: {}, url: {}", req.method(), req.url());

      if req.url() != format!("/{}", self.auth_id) {
        let forbidden = Response::from_string("forbidden").with_status_code(403);
        let _ = req.respond(forbidden);
      } else if req.method() == &Method::Head {
        // Browsers / link-preview probes may send a HEAD request first; answer it
        // without consuming the single-use auth URL.
        if let Err(err) = req.respond(Response::empty(200)) {
          info!("failed to respond to HEAD request: {}", err);
        }
      } else {
        if let Err(err) = req.respond(self.auth_response.build()) {
          info!("failed to respond to request: {}", err);
        } else {
          info!("stop the auth server");
          break;
        }
      }
    }
  }
}

/// What sends the browser to the sign-in page. It is made before the browser
/// opens: the address comes from the portal, and not every text fits in a header.
struct AuthResponse {
  status: u16,
  header: Header,
  body: String,
}

impl AuthResponse {
  fn new(auth_request: &str) -> anyhow::Result<Self> {
    let (status, header, body) = if auth_request.starts_with("http") {
      (302, format!("location: {auth_request}"), "redirect")
    } else {
      (200, "content-type: text/html".to_string(), auth_request)
    };
    let header = header.parse().map_err(|()| {
      anyhow!("The server gave an address for the sign-in page with characters that an address cannot have")
    })?;

    Ok(Self {
      status,
      header,
      body: body.to_string(),
    })
  }

  fn build(&self) -> Response<Cursor<Vec<u8>>> {
    Response::from_string(&self.body)
      .with_status_code(self.status)
      .with_header(self.header.clone())
  }
}

#[cfg(test)]
mod tests {
  use std::{
    io::{Read, Write},
    net::TcpStream,
    thread,
  };

  use super::*;
  use crate::browser::browser_auth::BrowserAuthenticator;

  /// What a browser gets for `auth_request`.
  fn answer(auth_request: &str) -> String {
    let server = AuthServer::new("127.0.0.1:0", auth_request).unwrap();
    let url = server.auth_url();
    let (host, path) = url.strip_prefix("http://").unwrap().split_once('/').unwrap();
    let mut stream = TcpStream::connect(host).unwrap();
    write!(
      stream,
      "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let served = thread::spawn(move || server.serve_request());
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    served.join().unwrap();
    answer.to_ascii_lowercase()
  }

  #[test]
  fn the_browser_goes_to_the_address_or_gets_the_page() {
    let redirect = answer("https://idp.example.com/sso?SAMLRequest=a%2Bb\r\n");
    assert!(redirect.starts_with("http/1.1 302 "), "{redirect}");
    assert!(
      redirect.contains("\r\nlocation: https://idp.example.com/sso?samlrequest=a%2bb\r\n"),
      "{redirect}"
    );

    let page = answer("<html>\n<body>\u{e9}</body></html>");
    assert!(page.starts_with("http/1.1 200 "), "{page}");
    assert!(page.contains("\r\ncontent-type: text/html\r\n"), "{page}");
    assert!(page.ends_with("<html>\n<body>\u{e9}</body></html>"), "{page}");
  }

  #[tokio::test]
  async fn an_address_that_is_none_is_an_error_before_a_browser_opens() {
    for address in [
      "https://idp.example.com/\r\nSet-Cookie: a=b",
      "https://idp.example.com/\na",
      "https://idp.example.com/\0",
      "https://idp.example.com/\u{e9}",
    ] {
      // No program has this name, so an attempt to open it is another error.
      let waits = BrowserAuthenticator::new(address, "/nonexistent/browser");
      let error = waits.authenticate().await.err().unwrap().to_string();
      assert!(error.starts_with("The server gave an address"), "{address:?}: {error}");
    }
  }
}
