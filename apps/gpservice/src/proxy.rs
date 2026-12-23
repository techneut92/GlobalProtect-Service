//! The proxy of an attempt (design 3.19), from its request or `tunnel.conf`.

use gp_protocol::{Failure, FailureKind, ProxyOptions, Secret};
use log::warn;
use tunnel_types::settings_file::{Anchor, AttemptProxy, Requested};
use tunnel_types::{InvalidProxy, Proxy, ProxyLogin};

use crate::failure;

/// The proxy that a request gives, or else that of `tunnel.conf`. `requested`
/// is what the request says about the engine.
pub(crate) fn choose(
  settings: &Anchor,
  given: Option<&ProxyOptions>,
  requested: Requested,
) -> Result<Option<AttemptProxy>, Failure> {
  let given = given.map(of_request).transpose();
  let chosen = given.and_then(|given| AttemptProxy::choose(settings, given, requested));
  let (proxy, warnings) = chosen.map_err(|why| failure::of(FailureKind::Internal, &why, None))?;
  for warning in warnings {
    warn!("{warning}");
  }
  Ok(proxy)
}

/// Fails when the engine for `gateway` cannot use the proxy, or without a
/// gateway, when none of them can.
pub(crate) fn allowed(proxy: &AttemptProxy, gateway: Option<&str>) -> Result<(), Failure> {
  match proxy.refusal(gateway) {
    Some(refusal) => Err(failure::of(FailureKind::TunnelFailed, &refusal, gateway)),
    None => Ok(()),
  }
}

/// The proxy of a request. The text of an `Err` repeats nothing of it.
pub(crate) fn of_request(options: &ProxyOptions) -> Result<Proxy, String> {
  let ProxyOptions {
    url,
    username,
    password,
  } = options;
  let password = password.as_ref().map_or("", Secret::expose);
  let proxy = Proxy::parse(url).and_then(|proxy| match username {
    Some(username) => proxy.with_login(ProxyLogin::new(username, password.to_owned())),
    None if password.is_empty() => Ok(proxy),
    None => Err(InvalidProxy::NoUsername),
  });
  proxy.map_err(|why| match why {
    InvalidProxy::LoginInUrl => format!("Cannot use the proxy of the request: {why} but into fields of their own"),
    why => format!("Cannot use the proxy of the request: {why}"),
  })
}

#[cfg(test)]
pub(crate) mod fake {
  use tunnel_types::settings_file::ChosenProxy;

  use super::*;
  use crate::attempt::fake::no_settings;

  pub(crate) fn options(url: &str, username: Option<&str>, password: Option<&str>) -> ProxyOptions {
    ProxyOptions {
      url: url.to_string(),
      username: username.map(str::to_string),
      password: password.map(Secret::new),
    }
  }

  /// What a request with `options` gives its tunnel.
  pub(crate) fn chosen(options: &ProxyOptions) -> ChosenProxy {
    let proxy = choose(&no_settings(), Some(options), Requested::default());
    proxy.unwrap().unwrap().chosen
  }
}

#[cfg(test)]
mod tests {
  use super::fake::options;
  use super::*;

  #[test]
  fn a_request_gives_a_proxy_with_or_without_a_login() {
    let long = "x".repeat(255);
    for (url, username, password, login) in [
      ("http://proxy.example.com:3128", None, None, None),
      ("http://proxy.example.com:3128", None, Some(""), None),
      (
        "http://proxy.example.com:3128",
        Some("alice"),
        Some("p@ss:w/rd \r\n"),
        Some(("alice", "p@ss:w/rd \r\n")),
      ),
      (
        "http://proxy.example.com:3128",
        Some("alice"),
        None,
        Some(("alice", "")),
      ),
      (
        "http://proxy.example.com:3128",
        Some("alice"),
        Some(""),
        Some(("alice", "")),
      ),
      ("socks5://[2001:db8::7]:1080", None, None, None),
      (
        "socks5://192.0.2.7:1080",
        Some(&long),
        Some(&long),
        Some((long.as_str(), long.as_str())),
      ),
    ] {
      let proxy = of_request(&options(url, username, password)).unwrap();
      assert_eq!(proxy.to_string(), url);
      let given = proxy.login().map(|login| (login.username(), login.password()));
      assert_eq!(given, login, "{url}");
    }
  }

  #[test]
  fn a_proxy_that_cannot_be_used_is_refused_without_repeating_it() {
    let (http, socks5) = ("http://proxy.example.com:3128", "socks5://proxy.example.com:1080");
    let (long, longer) = ("x".repeat(256), "x".repeat(4097));
    for (url, username, password, why) in [
      (
        "http://alice:hunter2@proxy.example.com:3128",
        None,
        None,
        "a user name and password do not go into the URL but into fields of their own",
      ),
      (
        "proxy.example.com:3128",
        None,
        None,
        "it does not start with http:// or socks5://",
      ),
      (
        "http://proxy.example.com",
        Some("alice"),
        Some("hunter2"),
        "its host has to be followed by a port from 1 to 65535 and nothing else",
      ),
      (
        "http://proxy.example.com\r\nX: hunter2:3128",
        None,
        None,
        "its host is not a name, an IPv4 address or an IPv6 address in brackets",
      ),
      (http, None, Some("hunter2"), "the user name is empty"),
      (http, Some(""), Some("hunter2"), "the user name is empty"),
      (
        http,
        Some("alice:x"),
        Some("hunter2"),
        "an HTTP proxy cannot get a user name with a colon in it",
      ),
      (
        http,
        Some("alice"),
        Some("hunter2\0"),
        "the user name or the password has a NUL character in it",
      ),
      (
        http,
        Some("alice"),
        Some(&longer),
        "the user name or the password is longer than 4096 bytes",
      ),
      (
        socks5,
        Some("alice"),
        Some(&long),
        "a SOCKS5 proxy takes a user name and a password of 1 to 255 bytes each",
      ),
      (
        socks5,
        Some("alice"),
        None,
        "a SOCKS5 proxy takes no user name without a password",
      ),
      (
        socks5,
        Some("alice"),
        Some(""),
        "a SOCKS5 proxy takes no user name without a password",
      ),
    ] {
      let refused = of_request(&options(url, username, password)).unwrap_err();
      assert_eq!(refused, format!("Cannot use the proxy of the request: {why}"));
      assert!(!refused.contains("hunter2") && !refused.contains("alice"), "{refused}");
    }
  }
}
