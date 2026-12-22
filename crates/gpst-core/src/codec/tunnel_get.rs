//! The GET that turns a connection into the TLS tunnel, and its answer
//! (`oc/gpst.c:1024-1130`).

use zeroize::Zeroizing;

use super::{
  gpst,
  nlb::{self, Assigned},
};
use crate::{Bytes, Failure, Line, cookie::Cookie, form::append_opt};
use tunnel_types::cparse::atoi;

pub const START_TUNNEL: &[u8; 12] = b"START_TUNNEL";
const NLB: &[u8] = b"110 ";
/// The most bytes read before a decision.
pub const MAX_ANSWER: usize = 512;

/// `GET <path>?<user and authcookie> HTTP/1.1`, and an empty line. An NLB
/// gateway also gets the client's IPv4 and IPv6 address, `preferred`.
pub fn request(path: &str, cookie: &Cookie, preferred: Option<(Option<&str>, Option<&str>)>) -> Zeroizing<Vec<u8>> {
  let mut request = Zeroizing::new(format!("GET {path}?").into_bytes());
  cookie.filter(&mut request, "user,authcookie", true);
  if let Some((addr, addr6)) = preferred {
    append_opt(&mut request, "install", b"yes");
    for (name, addr) in [("preferred-ip", addr), ("preferred-ipv6", addr6)] {
      if let Some(addr) = addr {
        append_opt(&mut request, name, addr.as_bytes());
      }
    }
  }
  request.extend_from_slice(b" HTTP/1.1\r\n\r\n");
  request
}

/// Where the answer stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
  /// More bytes are needed for a decision.
  Pending,
  /// The tunnel runs.
  Started(Started),
  Failed(Failure),
}

/// How the tunnel began.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Started {
  /// Its first bytes.
  pub first: Bytes,
  /// What a `110 ` line gave the client.
  pub assigned: Option<Assigned>,
  /// The text behind `START_TUNNEL` in such a line, when more may come.
  pub text: Option<Text>,
}

/// The text behind the `START_TUNNEL` of a `110 ` line, which goes on up to a
/// line feed, the first frame of the tunnel or byte 512 of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
  /// How many bytes of the answer were read.
  read: usize,
  /// How many bytes of a frame's magic the last ones are.
  magic: usize,
}

impl Text {
  /// The bytes of `data`, the next ones of the answer, that are the tunnel's;
  /// None while the text goes on.
  pub fn skip(&mut self, data: &[u8]) -> Option<Bytes> {
    let tunnel = |held: &[u8], from: usize| Bytes([held, data.get(from..).unwrap_or_default()].concat());
    for (index, byte) in data.iter().enumerate() {
      let next = index.saturating_add(1);
      if self.magic > 0 && gpst::MAGIC.get(self.magic) == Some(byte) {
        self.magic = self.magic.saturating_add(1);
        if self.magic == gpst::MAGIC.len() {
          return Some(tunnel(&gpst::MAGIC, next));
        }
      } else if self.read >= MAX_ANSWER {
        // No magic after all, so what it had beyond the limit is no text.
        let beyond = self.read.saturating_sub(MAX_ANSWER).min(self.magic);
        let held = gpst::MAGIC.get(self.magic.saturating_sub(beyond)..self.magic);
        return Some(tunnel(held.unwrap_or_default(), index));
      } else {
        self.magic = usize::from(gpst::MAGIC.first() == Some(byte));
        if *byte == b'\n' {
          return Some(tunnel(&[], next));
        }
      }
      self.read = self.read.saturating_add(1);
    }
    None
  }
}

/// Reads the answer to the tunnel GET, whatever reads it arrives in.
#[derive(Debug, Default)]
pub struct AnswerDecoder {
  buf: Bytes,
  /// The bytes of a `110 ` line that earlier reads gave, whose end they did
  /// not hold.
  searched: usize,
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
      return Progress::Started(Started {
        first: Bytes(first.to_vec()),
        ..Started::default()
      });
    }
    let prefix_of = |whole: &[u8]| buf.len() < whole.len() && whole.starts_with(buf);
    if prefix_of(START_TUNNEL) || prefix_of(NLB) || prefix_of(b"HTTP") || buf.is_empty() {
      return Progress::Pending;
    }
    if buf.starts_with(NLB) {
      let line = buf.get(..MAX_ANSWER).unwrap_or(buf);
      // The word can have begun in an earlier read.
      let from = self.searched.saturating_sub(START_TUNNEL.len());
      let rest = line.get(from..).unwrap_or_default();
      // A NUL ends openconnect's string.
      let end = rest.iter().position(|byte| matches!(byte, b'\n' | 0));
      let rest = rest.get(..end.unwrap_or(rest.len())).unwrap_or_default();
      let start = rest.windows(START_TUNNEL.len()).position(|word| word == START_TUNNEL);
      let start = start.and_then(|start| from.checked_add(start));
      if start.is_none() && end.is_none() && line.len() < MAX_ANSWER {
        self.searched = line.len();
        return Progress::Pending;
      }
      if let Some(started) = start.and_then(|start| started_by_line(buf, start)) {
        return Progress::Started(started);
      }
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

/// The tunnel as the `110 ` line of `answer` starts it, whose `START_TUNNEL` is
/// at `start`; None without its IPv4 addresses.
fn started_by_line(answer: &[u8], start: usize) -> Option<Started> {
  let assigned = nlb::line(answer.get(..start)?)?;
  let behind = start.checked_add(START_TUNNEL.len())?;
  let mut text = Text { read: behind, magic: 0 };
  let first = text.skip(answer.get(behind..)?);
  Some(Started {
    text: first.is_none().then_some(text),
    first: first.unwrap_or_default(),
    assigned: Some(assigned),
  })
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
      *request("/ssl-tunnel-connect.sslvpn", &cookie, None),
      b"GET /ssl-tunnel-connect.sslvpn?authcookie=abc&user=jdoe HTTP/1.1\r\n\r\n"
    );
  }

  #[test]
  fn an_nlb_gateway_gets_the_addresses_the_client_has() {
    let cookie = Cookie::new("authcookie=abc&user=jdoe");
    let cases = [
      (
        (Some("10.0.0.2"), Some("fd00::2")),
        "&preferred-ip=10.0.0.2&preferred-ipv6=fd00%3a%3a2",
      ),
      ((Some("10.0.0.2"), None), "&preferred-ip=10.0.0.2"),
      ((None, Some("fd00::2")), "&preferred-ipv6=fd00%3a%3a2"),
      ((None, None), ""),
      // An address of the getconfig is text of the gateway's.
      (
        (Some("10.0.0.2 HTTP/1.1\r\nX: y"), None),
        "&preferred-ip=10.0.0.2%20HTTP%2f1.1%0d%0aX%3a%20y",
      ),
    ];
    for (addresses, query) in cases {
      let request = request("/t", &cookie, Some(addresses));
      let expected = format!("GET /t?authcookie=abc&user=jdoe&install=yes{query} HTTP/1.1\r\n\r\n");
      assert_eq!(String::from_utf8_lossy(&request), expected);
    }
  }

  #[test]
  fn start_tunnel_is_exactly_12_bytes_and_what_follows_is_kept() {
    let started = |first: &[u8]| {
      Progress::Started(Started {
        first: Bytes(first.to_vec()),
        ..Started::default()
      })
    };
    assert_eq!(decode(&[b"START_TUNNEL"]).0, started(b""));
    assert_eq!(decode(&[b"START", b"_TUN", b"NEL\x1a\x2b"]).0, started(b"\x1a\x2b"));
    assert_eq!(decode(&[b"START_TUNNEX"]).0, Progress::Failed(Failure::Invalid));
    assert_eq!(decode(&[b"start_tunnel"]).0, Progress::Failed(Failure::Invalid));
  }

  #[test]
  fn the_debug_forms_show_no_content() {
    let mut decoder = AnswerDecoder::new();
    assert_eq!(decoder.feed(b"START", &mut Vec::new()), Progress::Pending);
    assert_eq!(format!("{decoder:?}"), "AnswerDecoder { buf: Bytes(5), searched: 0 }");
    let started = decoder.feed(b"_TUNNELsecret", &mut Vec::new());
    let shown = format!("{started:?}");
    assert!(
      shown.contains("first: Bytes(6)") && !shown.contains("secret"),
      "{shown}"
    );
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
  fn anything_else_ends_the_attempt() {
    let (progress, lines) = decode(&[b"<html>secret</html>"]);
    assert_eq!(progress, Progress::Failed(Failure::Invalid));
    assert_eq!(lines[0].text, "Got unexpected SSL tunnel response (19 bytes)");
    let (progress, _) = decode(&[&[b'H'; 3], b"X"]);
    assert_eq!(progress, Progress::Failed(Failure::Invalid));
    let long = [b"HTTP/1.1 200 ".as_slice(), &[b'x'; MAX_ANSWER]].concat();
    assert_eq!(decode(&[&long]).0, Progress::Failed(Failure::Invalid));
  }

  const IPV4: &str = "110 10.107.0.108   10.107.0.1     c057fc7f START_TUNNEL";
  const FRAME: &[u8] = b"\x1a\x2b\x3c\x4d\x08\x00\x00\x02\x01\x00\x00\x00\x00\x00\x00\x00\n\n";

  fn both_families() -> String {
    let ipv4 = &IPV4[..34];
    format!("{ipv4:<98}{:<39}{:<39}START_TUNNEL", "fd00:107::108", "fd00:107::1")
  }

  /// The tunnel's bytes in `answer`, read in these pieces and then one of
  /// `after`; None when it does not start.
  fn started(pieces: &[&[u8]]) -> Option<(Option<Assigned>, Vec<u8>)> {
    let mut decoder = AnswerDecoder::new();
    let mut pieces = pieces.iter();
    while let Some(piece) = pieces.next() {
      let started = match decoder.feed(piece, &mut Vec::new()) {
        Progress::Pending => continue,
        Progress::Started(started) => started,
        Progress::Failed(_) => return None,
      };
      let (mut text, mut tunnel) = (started.text, started.first.to_vec());
      for piece in pieces {
        match &mut text {
          Some(skipping) => {
            if let Some(first) = skipping.skip(piece) {
              text = None;
              tunnel.extend_from_slice(&first);
            }
          }
          None => tunnel.extend_from_slice(piece),
        }
      }
      return Some((started.assigned, tunnel));
    }
    None
  }

  /// The same, whatever the reads.
  fn started_in_any_pieces(answer: &[u8]) -> Option<(Option<Assigned>, Vec<u8>)> {
    let whole = started(&[answer]);
    for at in 0..=answer.len() {
      let (one, two) = answer.split_at(at);
      assert_eq!(started(&[one, two]), whole, "cut at {at}");
    }
    let bytes: Vec<&[u8]> = answer.chunks(1).collect();
    assert_eq!(started(&bytes), whole, "byte by byte");
    whole
  }

  #[test]
  fn a_110_line_starts_the_tunnel_however_it_is_cut() {
    let (assigned, tunnel) = started_in_any_pieces(IPV4.as_bytes()).unwrap();
    let assigned = assigned.unwrap();
    assert_eq!(assigned.vip.as_deref(), Some("10.107.0.108"));
    assert_eq!(assigned.gateway.as_deref(), Some("10.107.0.1"));
    assert_eq!((assigned.vip6, tunnel), (None, Vec::new()));

    let both = both_families();
    assert_eq!(both.len(), 188);
    let (assigned, _) = started_in_any_pieces(both.as_bytes()).unwrap();
    let assigned = assigned.unwrap();
    assert_eq!(assigned.vip6.as_deref(), Some("fd00:107::108"));
    assert_eq!(assigned.gateway6.as_deref(), Some("fd00:107::1"));
  }

  #[test]
  fn what_follows_a_110_line_is_the_tunnels() {
    let long = [&[b'x'; 40][..], b" \r\n"].concat();
    for line in [IPV4.to_owned(), both_families()] {
      for text in [
        &b""[..],
        b"\n",
        b"\r\n",
        b" and more\r\n",
        b" and more",
        b"\x1a\x2b\n",
        &long,
      ] {
        let frames = [FRAME, FRAME].concat();
        let answer = [line.as_bytes(), text, &frames].concat();
        let (assigned, tunnel) = started_in_any_pieces(&answer).unwrap();
        assert!(assigned.is_some());
        assert_eq!(tunnel, frames, "{text:?}");
      }
    }
    // The line ends once.
    let answer = [IPV4.as_bytes(), b"\n\n", FRAME].concat();
    assert_eq!(started_in_any_pieces(&answer).unwrap().1, [b"\n", FRAME].concat());
  }

  #[test]
  fn the_text_of_a_110_line_ends_at_byte_512() {
    let line = IPV4.as_bytes();
    let text = |len: usize, tail: &[u8]| [line, &vec![b'x'; len - line.len()], tail].concat();
    let tunnel = |answer: &[u8]| started_in_any_pieces(answer).unwrap().1;
    assert_eq!(tunnel(&text(511, b"\nrest")), b"rest");
    assert_eq!(tunnel(&text(512, b"\nrest")), b"\nrest");
    assert_eq!(tunnel(&text(512, FRAME)), FRAME);
    // A frame that begins before that byte and ends after it.
    for begins in 505..512 {
      assert_eq!(tunnel(&text(begins, FRAME)), FRAME, "at {begins}");
    }
    // What only began like one is text up to that byte.
    assert_eq!(tunnel(&text(510, b"\x1a\x2b\x3crest")), b"\x3crest");
    assert_eq!(tunnel(&text(511, b"\x1a\x2b\x1a\x2b\x3c\x4d")), b"\x2b\x1a\x2b\x3c\x4d");
    assert_eq!(tunnel(&text(509, b"\x1a\x1a\x2b\x3c\x4d")), b"\x1a\x2b\x3c\x4d");
  }

  #[test]
  fn a_110_line_without_its_word_or_an_address_is_refused() {
    let line = IPV4.replace("START_TUNNEL", "");
    let refused = |answer: &[u8]| {
      assert_eq!(started_in_any_pieces(answer), None);
      decode(&[answer])
    };
    for (answer, bytes) in [
      (format!("{line}\nSTART_TUNNEL"), line.len() + 13),
      (format!("{line}\0START_TUNNEL"), line.len() + 13),
      (format!("{line:<501}START_TUNNEL"), 513),
      (format!("{line:<512}"), 512),
      (IPV4.replace("10.107.0.1 ", "10.107.0.x "), IPV4.len()),
      ("110 START_TUNNEL".to_owned(), 16),
    ] {
      let (progress, lines) = refused(answer.as_bytes());
      assert_eq!(progress, Progress::Failed(Failure::Invalid), "{answer:?}");
      assert_eq!(
        lines[0].text,
        format!("Got unexpected SSL tunnel response ({bytes} bytes)")
      );
      assert_eq!(lines.len(), 1);
    }
    // The word may end at byte 512.
    assert!(started_in_any_pieces(format!("{line:<500}START_TUNNEL").as_bytes()).is_some());
    // The end of the connection comes before the word.
    assert_eq!(refused(line.as_bytes()).0, Progress::Failed(Failure::OutOfReach));
    // Another number is no line at all.
    let (progress, _) = decode(&[IPV4.replace("110 ", "111 ").as_bytes()]);
    assert_eq!(progress, Progress::Failed(Failure::Invalid));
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
