//! The GET that turns a connection into the TLS tunnel, and its answer
//! (`oc/gpst.c:1024-1130`).

use crate::{Bytes, Failure, Line, cookie::Cookie};
use tunnel_types::cparse::atoi;

const START_TUNNEL: &[u8; 12] = b"START_TUNNEL";
const NLB: &[u8] = b"110 ";
/// The most bytes read before a decision.
pub const MAX_ANSWER: usize = 512;

/// `GET <path>?<user and authcookie> HTTP/1.1`, and an empty line.
pub fn request(path: &str, cookie: &Cookie) -> Vec<u8> {
  let mut request = format!("GET {path}?").into_bytes();
  cookie.filter(&mut request, "user,authcookie", true);
  request.extend_from_slice(b" HTTP/1.1\r\n\r\n");
  request
}

/// Where the answer stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
  /// More bytes are needed for a decision.
  Pending,
  /// The tunnel runs; the bytes after `START_TUNNEL` are its first.
  Started(Bytes),
  Failed(Failure),
}

/// Reads the answer to the tunnel GET, whatever reads it arrives in.
#[derive(Debug, Default)]
pub struct AnswerDecoder {
  buf: Bytes,
}

impl AnswerDecoder {
  pub fn new() -> AnswerDecoder {
    AnswerDecoder::default()
  }

  pub fn feed(&mut self, data: &[u8], lines: &mut Vec<Line>) -> Progress {
    self.buf.0.extend_from_slice(data);
    let buf = &self.buf[..];
    if buf.len() >= START_TUNNEL.len() && buf.starts_with(START_TUNNEL) {
      let first = buf.get(START_TUNNEL.len()..).unwrap_or_default();
      return Progress::Started(Bytes(first.to_vec()));
    }
    let prefix_of = |whole: &[u8]| buf.len() < whole.len() && whole.starts_with(buf);
    if prefix_of(START_TUNNEL) || prefix_of(NLB) || prefix_of(b"HTTP") || buf.is_empty() {
      return Progress::Pending;
    }
    if buf.starts_with(NLB) {
      return Progress::Failed(Failure::NotSupported("NLB gateway".into()));
    }
    if buf.starts_with(b"HTTP") {
      let line_end = buf.iter().position(|byte| *byte == b'\n');
      if line_end.is_none() && buf.len() < MAX_ANSWER {
        return Progress::Pending;
      }
      let end = line_end.unwrap_or(buf.len()).min(MAX_ANSWER);
      let status = http_status(buf.get(..end).unwrap_or_default());
      if status == Some(502) {
        return Progress::Failed(Failure::Refused);
      }
      lines.push(Line::error(match status {
        Some(status) => format!("Got unexpected HTTP response: status {status}"),
        None => format!("Got unexpected HTTP response ({} bytes)", buf.len()),
      }));
      return Progress::Failed(Failure::Invalid);
    }
    lines.push(Line::error(format!(
      "Got unexpected SSL tunnel response ({} bytes)",
      buf.len()
    )));
    Progress::Failed(Failure::Invalid)
  }

  /// The connection closed before a decision.
  pub fn eof(&mut self, lines: &mut Vec<Line>) -> Failure {
    if self.buf.is_empty() {
      lines.push(Line::error(
        "Gateway disconnected immediately after GET-tunnel request.",
      ));
      Failure::GatewayClosed
    } else {
      lines.push(Line::error("Error fetching GET-tunnel HTTPS response."));
      Failure::OutOfReach
    }
  }
}

/// openconnect's `check_http_status` (`oc/ppp.c:1047-1056`): the number after
/// the first space when a second space comes before the end of the line,
/// else 500; None without `HTTP/`.
fn http_status(line: &[u8]) -> Option<i32> {
  if !line.starts_with(b"HTTP/") {
    return None;
  }
  let eol = line
    .iter()
    .position(|byte| *byte == b'\r')
    .or_else(|| line.iter().position(|byte| *byte == b'\n'));
  let sp1 = line.iter().position(|byte| *byte == b' ')?;
  let after = sp1.saturating_add(1);
  let sp2 = line
    .get(after..)
    .and_then(|rest| rest.iter().position(|byte| *byte == b' '))
    .and_then(|offset| after.checked_add(offset));
  Some(match sp2 {
    Some(sp2) if eol.is_none_or(|eol| sp2 < eol) => atoi(line.get(after..).unwrap_or_default()),
    _ => 500,
  })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
  use super::*;

  fn decode(chunks: &[&[u8]]) -> (Progress, Vec<Line>) {
    let mut decoder = AnswerDecoder::new();
    let mut lines = Vec::new();
    for chunk in chunks {
      match decoder.feed(chunk, &mut lines) {
        Progress::Pending => {}
        decided => return (decided, lines),
      }
    }
    let failure = decoder.eof(&mut lines);
    (Progress::Failed(failure), lines)
  }

  #[test]
  fn the_request_carries_user_and_authcookie_only() {
    let cookie = Cookie::new("authcookie=abc&portal=p&user=jdoe&preferred-ip=10.0.0.7");
    assert_eq!(
      request("/ssl-tunnel-connect.sslvpn", &cookie),
      b"GET /ssl-tunnel-connect.sslvpn?authcookie=abc&user=jdoe HTTP/1.1\r\n\r\n"
    );
  }

  #[test]
  fn start_tunnel_is_exactly_12_bytes_and_what_follows_is_kept() {
    assert_eq!(decode(&[b"START_TUNNEL"]).0, Progress::Started(Bytes::default()));
    assert_eq!(
      decode(&[b"START", b"_TUN", b"NEL\x1a\x2b"]).0,
      Progress::Started(Bytes(vec![0x1a, 0x2b]))
    );
    assert_eq!(decode(&[b"START_TUNNEX"]).0, Progress::Failed(Failure::Invalid));
    assert_eq!(decode(&[b"start_tunnel"]).0, Progress::Failed(Failure::Invalid));
  }

  #[test]
  fn the_debug_forms_show_no_content() {
    let mut decoder = AnswerDecoder::new();
    assert_eq!(decoder.feed(b"START", &mut Vec::new()), Progress::Pending);
    assert_eq!(format!("{decoder:?}"), "AnswerDecoder { buf: Bytes(5) }");
    let started = decoder.feed(b"_TUNNELsecret", &mut Vec::new());
    assert_eq!(format!("{started:?}"), "Started(Bytes(6))");
  }

  #[test]
  fn an_http_answer_is_refused_on_502_only() {
    assert_eq!(
      decode(&[b"HTTP/1.1 502 Bad Gateway\r\n"]).0,
      Progress::Failed(Failure::Refused)
    );
    assert_eq!(
      decode(&[b"HTTP/1.1 50", b"2 Bad Gateway\r\n\r\n"]).0,
      Progress::Failed(Failure::Refused)
    );
    let (progress, lines) = decode(&[b"HTTP/1.1 403 Forbidden\r\n"]);
    assert_eq!(progress, Progress::Failed(Failure::Invalid));
    assert_eq!(lines[0].text, "Got unexpected HTTP response: status 403");
    assert_eq!(http_status(b"HTTP/1.1 502\r\n"), Some(500), "no second space: 500");
    assert_eq!(http_status(b"HTTP/1.1 502 x"), Some(502));
    assert_eq!(http_status(b"HTTPS 502 x"), None);
  }

  #[test]
  fn nlb_and_anything_else_end_the_attempt() {
    assert_eq!(
      decode(&[b"110 ", b"vip=1"]).0,
      Progress::Failed(Failure::NotSupported("NLB gateway".into()))
    );
    let (progress, lines) = decode(&[b"<html>secret</html>"]);
    assert_eq!(progress, Progress::Failed(Failure::Invalid));
    assert_eq!(lines[0].text, "Got unexpected SSL tunnel response (19 bytes)");
    let (progress, _) = decode(&[&[b'H'; 3], b"X"]);
    assert_eq!(progress, Progress::Failed(Failure::Invalid));
    let long = [b"HTTP/1.1 200 ".as_slice(), &[b'x'; MAX_ANSWER]].concat();
    assert_eq!(decode(&[&long]).0, Progress::Failed(Failure::Invalid));
  }

  #[test]
  fn the_end_of_the_connection_before_a_decision() {
    let (progress, lines) = decode(&[]);
    assert_eq!(progress, Progress::Failed(Failure::GatewayClosed));
    assert_eq!(
      lines[0].text,
      "Gateway disconnected immediately after GET-tunnel request."
    );
    assert_eq!(decode(&[b"STA"]).0, Progress::Failed(Failure::OutOfReach));
  }
}
