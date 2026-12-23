//! The proxy between this machine and the portal and gateway, for the sign-in
//! and the native engine (design §3.19).

use std::{error::Error, fmt, net::Ipv6Addr};

use zeroize::Zeroizing;

/// The longest name DNS and SOCKS5 can carry, in bytes.
const MAX_HOST: usize = 255;
/// The longest user name and password of SOCKS5 (RFC 1929), in bytes.
const MAX_SOCKS5_LOGIN: usize = 255;
/// Basic sets no limit, but reqwest drops a proxy whose URL reaches 64 KiB with
/// the login in it, and connects past it.
const MAX_HTTP_LOGIN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
  /// HTTP CONNECT, without TLS to the proxy.
  Http,
  Socks5,
}

/// What to say when the tunnel refuses the gateway's certificate and a sign-in
/// through a proxy left no key to accept it by: not every proxy lets the
/// sign-in see the certificate.
pub const WITHOUT_A_PIN: &str = "Through this proxy the sign-in could not remember the certificate of the gateway, so \
                                 the tunnel takes only one whose CA is in the CA store of the system";

/// Where the proxy is and who signs in to it. Shows neither the user name nor
/// the password: [`fmt::Display`] is the URL without them.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
  kind: ProxyKind,
  host: String,
  port: u16,
  login: Option<ProxyLogin>,
}

/// A user name and a password, which [`Proxy::with_login`] checks.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyLogin {
  username: String,
  password: Zeroizing<String>,
}

/// Why a proxy is refused, without a word of what it was given as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidProxy {
  LoginInUrl,
  Scheme,
  Host,
  Port,
  NoUsername,
  ColonInUsername,
  Nul,
  HttpLoginLength,
  NoSocks5Password,
  Socks5LoginLength,
}

impl fmt::Display for InvalidProxy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::LoginInUrl => "a user name and password do not go into the URL",
      Self::Scheme => "it does not start with http:// or socks5://",
      Self::Host => "its host is not a name, an IPv4 address or an IPv6 address in brackets",
      Self::Port => "its host has to be followed by a port from 1 to 65535 and nothing else",
      Self::NoUsername => "the user name is empty",
      Self::ColonInUsername => "an HTTP proxy cannot get a user name with a colon in it",
      Self::Nul => "the user name or the password has a NUL character in it",
      Self::HttpLoginLength => "the user name or the password is longer than 4096 bytes",
      Self::NoSocks5Password => "a SOCKS5 proxy takes no user name without a password",
      Self::Socks5LoginLength => "a SOCKS5 proxy takes a user name and a password of 1 to 255 bytes each",
    })
  }
}

impl Error for InvalidProxy {}

impl Proxy {
  /// Reads `http://host:port` or `socks5://host:port`, with an IPv6 address in
  /// brackets. The port has to be there, since programs do not agree on a
  /// default one.
  pub fn parse(url: &str) -> Result<Proxy, InvalidProxy> {
    if url.contains('@') {
      return Err(InvalidProxy::LoginInUrl);
    }
    let (kind, rest) = [("http://", ProxyKind::Http), ("socks5://", ProxyKind::Socks5)]
      .into_iter()
      .find_map(|(scheme, kind)| Some((kind, url.strip_prefix(scheme)?)))
      .ok_or(InvalidProxy::Scheme)?;
    let (host, port) = match rest.strip_prefix('[') {
      Some(rest) => {
        let (host, port) = rest.split_once(']').ok_or(InvalidProxy::Host)?;
        host.parse::<Ipv6Addr>().map_err(|_| InvalidProxy::Host)?;
        (host, port.strip_prefix(':').ok_or(InvalidProxy::Port)?)
      }
      None => {
        let (host, port) = rest.split_once(':').ok_or(InvalidProxy::Port)?;
        let named = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
        if host.is_empty() || host.len() > MAX_HOST || !host.bytes().all(named) {
          return Err(InvalidProxy::Host);
        }
        (host, port)
      }
    };
    // `parse` alone takes a sign as well.
    let port = Some(port)
      .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
      .and_then(|port| port.parse().ok())
      .filter(|port| *port != 0)
      .ok_or(InvalidProxy::Port)?;
    Ok(Proxy {
      kind,
      host: host.to_owned(),
      port,
      login: None,
    })
  }

  /// This proxy with `login`, which it can carry.
  pub fn with_login(self, login: ProxyLogin) -> Result<Proxy, InvalidProxy> {
    let ProxyLogin { username, password } = &login;
    let longest = username.len().max(password.len());
    if username.is_empty() {
      return Err(InvalidProxy::NoUsername);
    }
    if username.contains('\0') || password.contains('\0') {
      return Err(InvalidProxy::Nul);
    }
    match self.kind {
      ProxyKind::Http if username.contains(':') => return Err(InvalidProxy::ColonInUsername),
      ProxyKind::Http if longest > MAX_HTTP_LOGIN => return Err(InvalidProxy::HttpLoginLength),
      ProxyKind::Socks5 if password.is_empty() => return Err(InvalidProxy::NoSocks5Password),
      ProxyKind::Socks5 if longest > MAX_SOCKS5_LOGIN => return Err(InvalidProxy::Socks5LoginLength),
      ProxyKind::Http | ProxyKind::Socks5 => {}
    }
    Ok(Proxy {
      login: Some(login),
      ..self
    })
  }

  pub fn kind(&self) -> ProxyKind {
    self.kind
  }

  /// The name or the address, an IPv6 one without its brackets.
  pub fn host(&self) -> &str {
    &self.host
  }

  pub fn port(&self) -> u16 {
    self.port
  }

  pub fn login(&self) -> Option<&ProxyLogin> {
    self.login.as_ref()
  }

  /// `host:port`, as the messages name it.
  pub fn address(&self) -> String {
    let Self { host, port, .. } = self;
    if host.contains(':') {
      format!("[{host}]:{port}")
    } else {
      format!("{host}:{port}")
    }
  }

  /// What the log shows of it.
  pub fn summary(&self) -> String {
    let login = if self.login.is_some() { "with" } else { "without" };
    format!("{self}, {login} a password")
  }
}

impl fmt::Display for Proxy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let scheme = match self.kind {
      ProxyKind::Http => "http",
      ProxyKind::Socks5 => "socks5",
    };
    write!(f, "{scheme}://{}", self.address())
  }
}

impl fmt::Debug for Proxy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Proxy")
      .field("url", &self.to_string())
      .field("login", &self.login.is_some())
      .finish()
  }
}

impl ProxyLogin {
  pub fn new(username: impl Into<String>, password: impl Into<Zeroizing<String>>) -> ProxyLogin {
    ProxyLogin {
      username: username.into(),
      password: password.into(),
    }
  }

  pub fn username(&self) -> &str {
    &self.username
  }

  pub fn password(&self) -> &str {
    &self.password
  }
}

impl fmt::Debug for ProxyLogin {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ProxyLogin").finish_non_exhaustive()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn login(username: &str, password: &str) -> ProxyLogin {
    ProxyLogin::new(username, password.to_owned())
  }

  #[test]
  fn a_url_gives_the_kind_the_host_and_the_port() {
    use ProxyKind::{Http, Socks5};
    for (url, kind, host, port) in [
      ("http://proxy.example.com:3128", Http, "proxy.example.com", 3128),
      ("socks5://proxy.example.com:1080", Socks5, "proxy.example.com", 1080),
      ("http://Proxy_1-a.example.com.:1", Http, "Proxy_1-a.example.com.", 1),
      ("http://192.0.2.7:65535", Http, "192.0.2.7", 65535),
      ("http://localhost:0080", Http, "localhost", 80),
      ("http://[2001:db8::7]:8080", Http, "2001:db8::7", 8080),
      ("socks5://[::ffff:192.0.2.7]:1080", Socks5, "::ffff:192.0.2.7", 1080),
    ] {
      let proxy = Proxy::parse(url).unwrap();
      assert_eq!((proxy.kind(), proxy.host(), proxy.port()), (kind, host, port), "{url}");
      assert_eq!(proxy.login(), None);
      let shown = proxy.to_string();
      assert_eq!(shown, url.replace(":0080", ":80"));
      assert_eq!(shown.split_once("://").unwrap().1, proxy.address());
      assert_eq!(Proxy::parse(&shown), Ok(proxy), "what is shown reads as the same proxy");
    }
    let longest = format!("http://{}:1", "a".repeat(255));
    assert_eq!(Proxy::parse(&longest).unwrap().to_string(), longest);
  }

  #[test]
  fn a_url_that_is_not_one_is_refused_without_repeating_it() {
    use InvalidProxy::{Host, LoginInUrl, Port, Scheme};
    let long = format!("http://{}:1", "a".repeat(256));
    for (url, why) in [
      ("http://alice:hunter2@proxy.example.com:3128", LoginInUrl),
      ("http://alice@proxy.example.com:3128", LoginInUrl),
      ("http://@proxy.example.com:3128", LoginInUrl),
      ("https://alice:hunter2@proxy.example.com:3128", LoginInUrl),
      ("alice:hunter2@proxy.example.com:3128", LoginInUrl),
      ("http://alice:hun/ter2@proxy.example.com:3128", LoginInUrl),
      ("http://proxy.example.com:3128/@", LoginInUrl),
      ("http://alice:hunter2%40proxy.example.com:3128", Port),
      ("", Scheme),
      ("proxy.example.com:3128", Scheme),
      ("https://proxy.example.com:3128", Scheme),
      ("socks4://proxy.example.com:1080", Scheme),
      ("socks5h://proxy.example.com:1080", Scheme),
      ("socks://proxy.example.com:1080", Scheme),
      ("HTTP://proxy.example.com:3128", Scheme),
      ("http:/proxy.example.com:3128", Scheme),
      (" http://proxy.example.com:3128", Scheme),
      ("\0http://proxy.example.com:3128", Scheme),
      ("http://", Port),
      ("http://:3128", Host),
      ("http://proxy example.com:3128", Host),
      ("http:// proxy.example.com:3128", Host),
      ("http://proxy.example.com :3128", Host),
      ("http://proxy.example.com\r\nX: y:3128", Host),
      ("http://proxy\0.example.com:3128", Host),
      ("http://proxy.example.com/:3128", Host),
      ("http://proxy.example.com?a:3128", Host),
      ("http://proxy.example.com#a:3128", Host),
      ("http://pr%6fxy.example.com:3128", Host),
      ("http://pröxy.example.com:3128", Host),
      (long.as_str(), Host),
      ("http://[proxy.example.com]:3128", Host),
      ("http://[192.0.2.7]:3128", Host),
      ("http://[fe80::1%eth0]:3128", Host),
      ("http://[2001:db8::7:3128", Host),
      ("http://[]:3128", Host),
      ("http://::1:3128", Host),
      ("http://2001:db8::7:3128", Port),
      ("http://[2001:db8::7]", Port),
      ("http://[2001:db8::7]3128", Port),
      ("http://proxy.example.com", Port),
      ("http://proxy.example.com/", Port),
      ("http://proxy.example.com:", Port),
      ("http://proxy.example.com:0", Port),
      ("http://proxy.example.com:65536", Port),
      ("http://proxy.example.com:+80", Port),
      ("http://proxy.example.com:-1", Port),
      ("http://proxy.example.com:http", Port),
      ("http://proxy.example.com: 3128", Port),
      ("http://proxy.example.com:3128 ", Port),
      ("http://proxy.example.com:3128\n", Port),
      ("http://proxy.example.com:3128\0", Port),
      ("http://proxy.example.com:3128/", Port),
      ("http://proxy.example.com:3128/path", Port),
      ("http://proxy.example.com:3128?query", Port),
      ("http://proxy.example.com:3128#part", Port),
      ("http://proxy.example.com:٣١٢٨", Port),
    ] {
      let refused = Proxy::parse(url).unwrap_err();
      assert_eq!(refused, why, "{url:?}");
      for said in [refused.to_string(), format!("{refused:?}")] {
        for part in ["proxy.example", "alice", "hunter2", "3128"] {
          assert!(!said.contains(part), "{url:?}: {said}");
        }
      }
    }
  }

  #[test]
  fn a_login_is_what_its_proxy_can_carry() {
    use InvalidProxy::{ColonInUsername, HttpLoginLength, NoSocks5Password, NoUsername, Nul, Socks5LoginLength};
    let (http, socks5) = ("http://proxy.example.com:3128", "socks5://proxy.example.com:1080");
    let long = |length: usize| "é".repeat(length / 2) + &"x".repeat(length % 2);
    for (url, username, password, result) in [
      (http, "alice", "hunter2", Ok(())),
      (http, "alice", "", Ok(())),
      (http, "", "hunter2", Err(NoUsername)),
      (http, "", "", Err(NoUsername)),
      (http, "al:ice", "hunter2", Err(ColonInUsername)),
      (http, "alice", "hun:ter2", Ok(())),
      (http, "corp\\älice", " p@ss=w#rd%41 /é\t", Ok(())),
      (http, "al\0ice", "hunter2", Err(Nul)),
      (http, "alice", "hunter2\0", Err(Nul)),
      (http, &long(4096), &long(4096), Ok(())),
      (http, &long(4097), "hunter2", Err(HttpLoginLength)),
      (http, "alice", &long(4097), Err(HttpLoginLength)),
      (socks5, "alice", "hunter2", Ok(())),
      (socks5, "alice", "", Err(NoSocks5Password)),
      (socks5, &long(256), "", Err(NoSocks5Password)),
      (socks5, "", "hunter2", Err(NoUsername)),
      (socks5, "al:ice", "hun:ter2", Ok(())),
      (socks5, "alice\0", "hunter2", Err(Nul)),
      (socks5, "alice", "hun\0ter2", Err(Nul)),
      (socks5, &long(255), &long(255), Ok(())),
      (socks5, &long(256), "hunter2", Err(Socks5LoginLength)),
      (socks5, "alice", &long(256), Err(Socks5LoginLength)),
    ] {
      let proxy = Proxy::parse(url).unwrap().with_login(login(username, password));
      let shape = (url, username.len(), password.len());
      match (proxy, result) {
        (Ok(proxy), Ok(())) => {
          let login = proxy.login().unwrap();
          assert_eq!((login.username(), login.password()), (username, password));
          assert_eq!(proxy.to_string(), url);
        }
        (Err(refused), Err(why)) => {
          assert_eq!(refused, why, "{shape:?}");
          assert!(!refused.to_string().contains("alice"), "{refused}");
        }
        (proxy, result) => panic!("{shape:?}: {proxy:?}, not {result:?}"),
      }
    }
  }

  #[test]
  fn nothing_shows_the_login() {
    let login = login("alice", "hunter2");
    let proxy = Proxy::parse("http://[2001:db8::7]:3128").unwrap();
    let signed_in = proxy.clone().with_login(login.clone()).unwrap();
    assert_ne!(proxy, signed_in);
    assert_eq!(
      format!("{proxy:?} {signed_in:?} {login:?} {signed_in}"),
      "Proxy { url: \"http://[2001:db8::7]:3128\", login: false } \
       Proxy { url: \"http://[2001:db8::7]:3128\", login: true } \
       ProxyLogin { .. } http://[2001:db8::7]:3128"
    );
  }
}
