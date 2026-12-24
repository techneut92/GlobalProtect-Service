use std::{error::Error, fmt};

use reqwest::{Response, StatusCode};
use tunnel_types::{Proxy, ProxyKind};

use super::server_tls::sources;

/// What failed at the proxy in front of a portal or gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyErrorKind {
  Unreachable,
  LoginRefused,
  LoginRequired,
  /// A SOCKS5 proxy that does not know this way to sign in, or wants none.
  LoginNotTaken,
  /// It opened no connection to the server, and why.
  NotConnected(&'static str),
  /// The connection ended, or got no answer, before the server's TLS handshake
  /// was done: the proxy or the server.
  Interrupted,
}

/// A request that failed at the proxy, given as host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyError {
  pub proxy: String,
  pub kind: ProxyErrorKind,
}

impl fmt::Display for ProxyError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let proxy = &self.proxy;
    match self.kind {
      ProxyErrorKind::Unreachable => write!(f, "The proxy {proxy} cannot be reached"),
      ProxyErrorKind::LoginRefused => write!(f, "The proxy {proxy} refused the user name or password"),
      ProxyErrorKind::LoginRequired => write!(f, "The proxy {proxy} asks for a user name and password"),
      ProxyErrorKind::LoginNotTaken => write!(f, "The proxy {proxy} does not take a user name and password"),
      ProxyErrorKind::NotConnected(why) => write!(f, "The proxy {proxy} did not connect to the server: {why}"),
      ProxyErrorKind::Interrupted => write!(f, "The connection through the proxy {proxy} failed"),
    }
  }
}

impl Error for ProxyError {}

impl ProxyError {
  /// The failure at a proxy behind `error`, if it is one.
  pub fn from_error(error: &anyhow::Error) -> Option<&ProxyError> {
    error
      .downcast_ref::<ProxyError>()
      .or_else(|| sources(error.as_ref()).find_map(|source| source.downcast_ref::<ProxyError>()))
  }

  /// Whether a request to any other server fails here the same way. Another one
  /// would only send a login that was refused again, and an account locks after a
  /// few of those.
  pub fn is_for_every_server(&self) -> bool {
    match self.kind {
      ProxyErrorKind::Unreachable
      | ProxyErrorKind::LoginRefused
      | ProxyErrorKind::LoginRequired
      | ProxyErrorKind::LoginNotTaken => true,
      ProxyErrorKind::NotConnected(_) | ProxyErrorKind::Interrupted => false,
    }
  }

  fn new(proxy: &Proxy, kind: ProxyErrorKind) -> Self {
    Self {
      proxy: proxy.address(),
      kind,
    }
  }

  /// What failed at `proxy` when `error`, not one of TLS, is of a connection
  /// that never opened.
  pub(super) fn of(proxy: &Proxy, error: &reqwest::Error) -> Option<Self> {
    if !error.is_connect() {
      return None;
    }
    let said = sources(error).find_map(|source| said(&source.to_string(), proxy.login().is_some()));
    let kind = said.unwrap_or_else(|| {
      // A request for an http:// server goes to the proxy as it is, so that a
      // connection that never opened was one to the proxy.
      let direct = proxy.kind() == ProxyKind::Http && error.url().is_some_and(|url| url.scheme() == "http");
      if direct && !error.is_timeout() {
        ProxyErrorKind::Unreachable
      } else {
        ProxyErrorKind::Interrupted
      }
    });
    Some(Self::new(proxy, kind))
  }

  /// The refusal of `proxy` in the answer to a request for an http:// server,
  /// which would read as one of the server.
  pub(crate) fn of_answer(proxy: &Proxy, answer: &Response) -> Option<Self> {
    let refused = proxy.kind() == ProxyKind::Http
      && answer.url().scheme() == "http"
      && answer.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED;
    refused.then(|| Self::new(proxy, refused_login(proxy.login().is_some())))
  }
}

fn refused_login(signed_in: bool) -> ProxyErrorKind {
  if signed_in {
    ProxyErrorKind::LoginRefused
  } else {
    ProxyErrorKind::LoginRequired
  }
}

/// What an error text of hyper-util means, whose types have no public name. It
/// says neither the status of an HTTP proxy nor the methods that one offers.
fn said(text: &str, signed_in: bool) -> Option<ProxyErrorKind> {
  use ProxyErrorKind::{LoginNotTaken, LoginRefused, LoginRequired, NotConnected, Unreachable};

  const CLOSED: &str = "it closed the connection";
  const TOO_LONG: &str = "the name of the server is too long for a SOCKS5 proxy";
  // hyper-util writes its whole handshake into one buffer of 262 bytes.
  const TOO_LONG_WITH_LOGIN: &str =
    "the user name, the password and the name of the server have more than 249 bytes together";

  if let Some(text) = text.strip_prefix("tunnel error: ") {
    return Some(match text {
      "failed to create underlying connection" => Unreachable,
      "proxy authorization required" => refused_login(signed_in),
      "unexpected end of file" | "io error establishing tunnel" => NotConnected(CLOSED),
      _ => NotConnected("its answer was not 200"),
    });
  }
  Some(match text.strip_prefix("SOCKS error: ")? {
    "failed to create underlying connection" => Unreachable,
    "credentials not accepted" => LoginRefused,
    "server does not support user/pass authentication" | "server implements authentication incorrectly" => {
      if signed_in { LoginNotTaken } else { LoginRequired }
    }
    "io error during SOCKS handshake" => NotConnected(CLOSED),
    "failed serialize request" if signed_in => NotConnected(TOO_LONG_WITH_LOGIN),
    "failed serialize request" | "host address is more than 255 characters" => NotConnected(TOO_LONG),
    "general server failure" => NotConnected("general failure"),
    "connection not allowed" => NotConnected("its rules do not allow the connection"),
    "network unreachable" => NotConnected("network unreachable"),
    "host unreachable" => NotConnected("host unreachable"),
    "connection refused" => NotConnected("connection refused"),
    "ttl expired" => NotConnected("the TTL expired"),
    "command not supported" => NotConnected("it does not know the CONNECT command"),
    "address type not supported" => NotConnected("it does not take this type of address"),
    _ => NotConnected("its answer was not one of a SOCKS5 proxy"),
  })
}
