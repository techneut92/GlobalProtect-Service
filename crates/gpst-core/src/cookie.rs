//! The session cookie, a secret, and the parts of it that the requests carry.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::fmt;

use md5::{Digest, Md5};
use zeroize::Zeroize;

use crate::form::hex;

/// The authentication cookie: `name=value` fields joined by `&`, as the
/// gateway's login gave them. Its `Debug` hides it, and its memory is
/// cleared on drop.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Cookie(Vec<u8>);

impl Cookie {
  /// The cookie up to a NUL, which no request may carry.
  pub fn new(cookie: impl Into<Vec<u8>>) -> Cookie {
    let mut bytes = cookie.into();
    if let Some(nul) = bytes.iter().position(|byte| *byte == 0) {
      bytes.get_mut(nul..).unwrap_or_default().zeroize();
      bytes.truncate(nul);
    }
    Cookie(bytes)
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.0
  }

  /// [`filter_opts`] on this cookie.
  pub fn filter(&self, out: &mut Vec<u8>, names: &str, include: bool) {
    filter_opts(out, &self.0, names.as_bytes(), include);
  }

  /// The csd token of the HIP check: the lowercase hex MD5 of the cookie
  /// without `authcookie`, `preferred-ip` and `preferred-ipv6`.
  pub fn csd_token(&self) -> String {
    let mut rest = Vec::new();
    self.filter(&mut rest, "authcookie,preferred-ip,preferred-ipv6", false);
    let token = hex(&Md5::digest(&rest));
    rest.zeroize();
    token
  }
}

impl Drop for Cookie {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

impl fmt::Debug for Cookie {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Cookie(<redacted>)")
  }
}

/// The byte at `at`, or 0 beyond the end.
fn at(text: &[u8], at: usize) -> u8 {
  text.get(at).copied().unwrap_or(0)
}

/// Whether `len` bytes of `a` from `a_at` on and of `b` from `b_at` on are the
/// same, or are so up to a NUL in both.
fn strncmp_equal(a: &[u8], a_at: usize, b: &[u8], b_at: usize, len: usize) -> bool {
  for offset in 0..len {
    let (Some(a_index), Some(b_index)) = (a_at.checked_add(offset), b_at.checked_add(offset)) else {
      return false;
    };
    let (x, y) = (at(a, a_index), at(b, b_index));
    if x != y {
      return false;
    }
    if x == 0 {
      return true;
    }
  }
  true
}

/// The end of the field of `text` that starts at `from`: the next `separator`
/// or the end.
fn field_end(text: &[u8], from: usize, separator: u8) -> usize {
  text
    .get(from..)
    .and_then(|rest| rest.iter().position(|byte| *byte == separator))
    .and_then(|offset| from.checked_add(offset))
    .unwrap_or(text.len())
}

/// Appends to `out` the fields of `query` whose name is (`include`) or is not
/// in the comma-separated `names`, each after a `&` unless `out` is empty or
/// ends in `?` or `&`. Two names compare up to the end of the longer one.
pub fn filter_opts(out: &mut Vec<u8>, query: &[u8], names: &[u8], include: bool) {
  let query = until_nul(query);
  let names = until_nul(names);
  let mut field = 0usize;
  while field < query.len() {
    let end = field_end(query, field, b'&');
    let eq = field_end(query, field, b'=').min(end);
    let mut found = 0usize;
    let mut matched = false;
    while found < names.len() {
      let comma = field_end(names, found, b',');
      let len = comma.saturating_sub(found).max(eq.saturating_sub(field));
      if strncmp_equal(names, found, query, field, len) {
        matched = true;
        break;
      }
      found = if comma < names.len() {
        comma.saturating_add(1)
      } else {
        comma
      };
    }
    if matched == include {
      if !matches!(out.last(), None | Some(b'?') | Some(b'&')) {
        out.push(b'&');
      }
      out.extend_from_slice(query.get(field..end).unwrap_or_default());
    }
    field = if end < query.len() { end.saturating_add(1) } else { end };
  }
}

fn until_nul(text: &[u8]) -> &[u8] {
  text.split(|byte| *byte == 0).next().unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
  use super::*;

  const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=fedcba9876543210fedcba9876543210\
&portal=portal.example.com&user=jdoe&domain=EXAMPLE&preferred-ip=10.0.0.7&preferred-ipv6=fd00%3A%3A7&computer=host";

  fn filtered(query: &str, names: &str, include: bool) -> String {
    let mut out = Vec::new();
    filter_opts(&mut out, query.as_bytes(), names.as_bytes(), include);
    String::from_utf8(out).unwrap()
  }

  #[test]
  fn filter_opts_keeps_or_drops_whole_keys() {
    assert_eq!(
      filtered(COOKIE, "user,authcookie", true),
      "authcookie=0123456789abcdef0123456789abcdef&user=jdoe"
    );
    assert_eq!(
      filtered(COOKIE, "preferred-ip,preferred-ipv6", false),
      "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=fedcba9876543210fedcba9876543210\
&portal=portal.example.com&user=jdoe&domain=EXAMPLE&computer=host"
    );
    assert_eq!(filtered("username=x&user=y&use=z", "user", true), "user=y");
    assert_eq!(filtered("user&x=1", "user", true), "user");
    assert_eq!(
      filtered("a&&b", "", false),
      "a&b",
      "an empty field adds only its separator"
    );
    assert_eq!(filtered("a=1&b=2", "b", false), "a=1");
  }

  #[test]
  fn names_compare_up_to_the_end_of_the_longer_one() {
    // The name in the cookie runs over the comma of the list.
    assert_eq!(
      filtered("user,authcookie=1&user=2", "user,authcookie", true),
      "user,authcookie=1&user=2"
    );
    assert_eq!(filtered("=1&x=2", "x", true), "x=2");
  }

  #[test]
  fn the_separator_follows_what_is_already_there() {
    let mut out = b"GET /path?".to_vec();
    filter_opts(&mut out, b"user=a&b=c", b"user", true);
    assert_eq!(out, b"GET /path?user=a");
    let mut out = b"x=1".to_vec();
    filter_opts(&mut out, b"user=a", b"user", true);
    assert_eq!(out, b"x=1&user=a");
  }

  #[test]
  fn the_csd_token_leaves_out_the_authcookie_and_the_addresses() {
    assert_eq!(Cookie::new(COOKIE).csd_token(), "6f8b10c9749add7bfbc7d3257bf7c17f");
  }

  #[test]
  fn the_cookie_ends_at_a_nul_and_hides_in_debug() {
    let cookie = Cookie::new("user=a\0secret");
    assert_eq!(cookie.as_bytes(), b"user=a");
    assert_eq!(format!("{cookie:?}"), "Cookie(<redacted>)");
  }
}
