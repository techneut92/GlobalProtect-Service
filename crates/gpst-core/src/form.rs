//! The bodies of the `.esp` requests, byte for byte as openconnect builds
//! them (`oc/gpst.c:870-921`, `:1205-1240`, `oc/auth-globalprotect.c`).

use std::fmt::Write as _;

use crate::{Failure, config::CoreConfig, cookie::Cookie};

/// The largest HIP report openconnect submits.
pub const HIP_REPORT_MAX: usize = 1024 * 1024;

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
  bytes.iter().fold(
    String::with_capacity(bytes.len().saturating_mul(2)),
    |mut text, byte| {
      let _ = write!(text, "{byte:02x}");
      text
    },
  )
}

/// openconnect's `buf_append_urlencoded`: ASCII letters, digits and `-_.~`
/// as they are, any other byte as `%xx` in lowercase. The value ends at a
/// NUL, as its C string would.
pub fn urlencode(out: &mut Vec<u8>, value: &[u8]) {
  for byte in value.iter().take_while(|byte| **byte != 0) {
    if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
      out.push(*byte);
    } else {
      out.extend_from_slice(format!("%{byte:02x}").as_bytes());
    }
  }
}

/// openconnect's `append_opt`: `&name=value`, without the `&` at the start.
pub fn append_opt(out: &mut Vec<u8>, name: &str, value: &[u8]) {
  if !out.is_empty() {
    out.push(b'&');
  }
  urlencode(out, name.as_bytes());
  out.push(b'=');
  urlencode(out, value);
}

/// The getconfig body. `previous` holds the IPv4 and IPv6 addresses of the
/// configuration before, on a reconnect or a rekey.
pub fn getconfig(config: &CoreConfig, previous: Option<(Option<&str>, Option<&str>)>) -> Vec<u8> {
  let mut body = b"client-type=1&protocol-version=p1&internal=no".to_vec();
  append_opt(&mut body, "app-version", config.app_version.as_bytes());
  append_opt(&mut body, "ipv6-support", if config.ipv6 { b"yes" } else { b"no" });
  append_opt(&mut body, "clientos", config.client_os.name().as_bytes());
  append_opt(&mut body, "os-version", config.os_version.as_bytes());
  append_opt(&mut body, "hmac-algo", b"sha1,");
  append_opt(&mut body, "enc-algo", b"aes-256-gcm,aes-128-gcm,aes-128-cbc,");
  append_opt(&mut body, "clientgpversion", config.app_version.as_bytes());
  if let Some(host_id) = &config.host_id {
    append_opt(&mut body, "host-id", host_id.as_bytes());
  }
  match previous {
    Some((addr, addr6)) if addr.is_some() || addr6.is_some() => {
      append_opt(&mut body, "preferred-ip", addr.unwrap_or_default().as_bytes());
      append_opt(&mut body, "preferred-ipv6", addr6.unwrap_or_default().as_bytes());
      config.cookie.filter(&mut body, "preferred-ip,preferred-ipv6", false);
    }
    _ => {
      body.push(b'&');
      body.extend_from_slice(config.cookie.as_bytes());
    }
  }
  config
    .cookie
    .filter(&mut body, "serialno,clientgpversion,host-id", true);
  body
}

fn hip_start(cookie: &Cookie, addr: Option<&str>, addr6: Option<&str>) -> Vec<u8> {
  let mut body = b"client-role=global-protect-full&".to_vec();
  body.extend_from_slice(cookie.as_bytes());
  if let Some(addr) = addr {
    append_opt(&mut body, "client-ip", addr.as_bytes());
  }
  if let Some(addr6) = addr6 {
    append_opt(&mut body, "client-ipv6", addr6.as_bytes());
  }
  body
}

/// The body of `hipreportcheck.esp`, with the client's tunnel addresses.
pub fn hip_check(cookie: &Cookie, csd_token: &str, addr: Option<&str>, addr6: Option<&str>) -> Vec<u8> {
  let mut body = hip_start(cookie, addr, addr6);
  append_opt(&mut body, "md5", csd_token.as_bytes());
  body
}

/// The body of `hipreport.esp`. A report over 1 MiB is `HipTooBig`, and one
/// with a NUL `Invalid`.
pub fn hip_report(cookie: &Cookie, report: &[u8], addr: Option<&str>, addr6: Option<&str>) -> Result<Vec<u8>, Failure> {
  if report.len() > HIP_REPORT_MAX {
    return Err(Failure::HipTooBig);
  }
  if report.contains(&0) {
    return Err(Failure::Invalid);
  }
  let mut body = hip_start(cookie, addr, addr6);
  body.reserve(report.len().saturating_mul(3).saturating_add(8));
  append_opt(&mut body, "report", report);
  Ok(body)
}

/// The body of `logout.esp`: the cookie as it is.
pub fn logout(cookie: &Cookie) -> Vec<u8> {
  cookie.as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config::ClientOs;

  const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=fedcba9876543210fedcba9876543210\
&portal=portal.example.com&user=jdoe&domain=EXAMPLE&preferred-ip=10.0.0.7&preferred-ipv6=fd00%3A%3A7&computer=host";

  fn config(os: ClientOs, os_version: &str, host_id: Option<&str>) -> CoreConfig {
    let mut config = CoreConfig::new("gw.example.com", Cookie::new(COOKIE));
    config.client_os = os;
    config.os_version = os_version.into();
    config.app_version = "6.3.0-33".into();
    config.host_id = host_id.map(str::to_owned);
    config
  }

  fn text(body: Vec<u8>) -> String {
    String::from_utf8(body).unwrap_or_default()
  }

  #[test]
  fn urlencoding_is_openconnects() {
    let mut out = Vec::new();
    urlencode(&mut out, "a-Z_0.~ ,/%\u{e9}".as_bytes());
    assert_eq!(out, b"a-Z_0.~%20%2c%2f%25%c3%a9");
    let mut out = Vec::new();
    urlencode(&mut out, b"ab\0cd");
    assert_eq!(out, b"ab");
  }

  #[test]
  fn the_getconfig_body_names_the_client() {
    let body = text(getconfig(&config(ClientOs::Mac, "Apple Mac OS X 14.5.0", None), None));
    assert!(body.starts_with(
      "client-type=1&protocol-version=p1&internal=no&app-version=6.3.0-33&ipv6-support=yes&clientos=Mac\
&os-version=Apple%20Mac%20OS%20X%2014.5.0&hmac-algo=sha1%2c&enc-algo=aes-256-gcm%2caes-128-gcm%2caes-128-cbc%2c\
&clientgpversion=6.3.0-33&authcookie="
    ));
    assert!(body.ends_with("&computer=host"));

    let mut windows = config(ClientOs::Windows, "Windows", Some("deadbeef"));
    windows.ipv6 = false;
    let body = text(getconfig(&windows, None));
    assert!(body.contains("&ipv6-support=no&clientos=Windows&"));
    assert!(body.contains("&clientgpversion=6.3.0-33&host-id=deadbeef&authcookie="));
  }

  #[test]
  fn a_previous_address_replaces_the_cookies_preferred_ones() {
    let config = config(ClientOs::Linux, "linux", None);
    let body = text(getconfig(&config, Some((Some("10.0.0.2"), None))));
    assert!(body.contains("&clientgpversion=6.3.0-33&preferred-ip=10.0.0.2&preferred-ipv6=&authcookie="));
    assert!(!body.contains("10.0.0.7"));
    let body = text(getconfig(&config, Some((None, Some("fd00::2")))));
    assert!(body.contains("&preferred-ip=&preferred-ipv6=fd00%3a%3a2&authcookie="));
    let body = text(getconfig(&config, Some((None, None))));
    assert!(
      body.contains("preferred-ip=10.0.0.7"),
      "no previous address: the cookie as it is"
    );
  }

  #[test]
  fn client_fields_of_the_cookie_come_again_at_the_end() {
    let mut config = config(ClientOs::Linux, "linux", None);
    config.cookie = Cookie::new("authcookie=a&serialno=S&user=u&host-id=H");
    let body = text(getconfig(&config, None));
    assert!(body.ends_with("&authcookie=a&serialno=S&user=u&host-id=H&serialno=S&host-id=H"));
  }

  #[test]
  fn the_hip_bodies_carry_the_tunnel_addresses() {
    let cookie = Cookie::new(COOKIE);
    let token = cookie.csd_token();
    let body = text(hip_check(&cookie, &token, Some("10.0.0.2"), Some("fd00::2")));
    assert_eq!(
      body,
      format!("client-role=global-protect-full&{COOKIE}&client-ip=10.0.0.2&client-ipv6=fd00%3a%3a2&md5={token}")
    );
    let body = text(hip_report(&cookie, b"<hip-report/>\n", Some("10.0.0.2"), None).unwrap_or_default());
    assert_eq!(
      body,
      format!("client-role=global-protect-full&{COOKIE}&client-ip=10.0.0.2&report=%3chip-report%2f%3e%0a")
    );
  }

  #[test]
  fn a_hip_report_over_1_mib_or_with_a_nul_is_refused() {
    let cookie = Cookie::new(COOKIE);
    assert_eq!(
      hip_report(&cookie, &vec![b'a'; HIP_REPORT_MAX + 1], None, None),
      Err(Failure::HipTooBig)
    );
    assert!(hip_report(&cookie, &vec![b'a'; HIP_REPORT_MAX], None, None).is_ok());
    assert_eq!(hip_report(&cookie, b"a\0b", None, None), Err(Failure::Invalid));
  }

  #[test]
  fn the_logout_body_is_the_cookie() {
    assert_eq!(logout(&Cookie::new(COOKIE)), COOKIE.as_bytes());
  }
}
