//! The text format of the golden vectors in `crates/gpst-core/tests/vectors/`:
//! `#` comments, blocks separated by blank lines, and in each block lines of
//! a name, a space and a value. Bytes are hex; requests are escaped text.

pub mod nlb;

use std::{
  fmt::Write as _,
  net::{IpAddr, Ipv6Addr},
  path::{Path, PathBuf},
};

use gp_testgw::{Suite, device, icmp::Echo, lzo};

use crate::{build_id::fnv1a, oracle::lzo_decode};

/// The ESP packets kept per suite, from sequence number 1 on.
pub const ESP_PACKETS: usize = 8;
/// The corpus documents captured with a user MTU, as their `<mtu>` is 0.
pub const USER_MTU: &[(&str, u32)] = &[("06-mtu-zero", 1300)];

/// Where the vectors live.
pub fn dir() -> PathBuf {
  crate::build_id::root().join("crates/gpst-core/tests/vectors")
}

/// The name of a suite's ESP vector file.
pub fn suite_name(suite: Suite) -> String {
  match suite.hmac_algo() {
    Some(hmac) => format!("{}-{hmac}", suite.enc_algo()),
    None => format!("aes-{}-gcm-{}", suite.cipher_key_len() * 8, suite.icv_len()),
  }
}

/// The packets written into the tun for the frame vectors: IPv4 echoes of
/// several sizes, odd ones included, and an IPv6 echo.
pub fn frame_packets() -> Vec<Vec<u8>> {
  let v6 = |last: u16| IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last));
  let mut packets: Vec<Vec<u8>> = [56, 0, 1, 1371]
    .into_iter()
    .zip(1..)
    .map(|(size, ping)| {
      let mut echo = device::ping(ping);
      echo.payload.resize(size, 0xa5);
      echo.packet()
    })
    .collect();
  let echo = Echo {
    source: v6(2),
    destination: v6(9),
    request: true,
    id: device::ECHO_ID,
    seq: 5,
    payload: vec![0x5a; 56],
  };
  packets.push(echo.packet());
  packets
}

/// The longest output an LZO vector holds in full; a longer one is there as
/// its length and its hash.
const LZO_IN_FULL: usize = 512;

/// An LZO stream with the bytes that stand behind it, and the output's
/// limit.
struct Lzo {
  name: &'static str,
  stream: Vec<u8>,
  after: &'static [u8],
  limit: usize,
}

const LZO_TEXT: &[u8] = b"A packet that repeats itself compresses well: a packet that repeats itself, repeats \
                          itself, repeats itself.";

/// The streams of the LZO vectors: each kind of instruction, each error, and
/// two packets as gp-testgw compresses them.
fn lzo_streams() -> Vec<Lzo> {
  let stream = |name, parts: &[&[u8]]| Lzo {
    name,
    stream: parts.concat(),
    after: &[],
    limit: 2048,
  };
  let long_stream = |name, parts: &[&[u8]]| Lzo {
    limit: 65_535,
    ..stream(name, parts)
  };
  let end: &[u8] = &[17, 0, 0];
  let run: &[u8] = b"\x01abcd";
  let letters: Vec<u8> = (b'a'..=b'z').cycle().take(240).collect();
  // 240 literals, then 16144 bytes that repeat them: 16384 in all.
  let start: &[u8] = &[&[0, 222], &letters[..], &[32], &[0; 63], &[46, 239 << 2, 3]].concat();
  let ping = device::ping(1).reply().packet();
  vec![
    stream("the-end-marker-alone", &[end]),
    stream("a-first-run", &[b"\x15wxyz", end]),
    stream("a-run", &[run, end]),
    stream("a-run-with-its-length-in-a-byte", &[&[0, 1], &letters[..19], end]),
    stream(
      "a-run-with-its-length-in-two-bytes",
      &[&[0, 0, 1], &letters, &letters[..34], end],
    ),
    stream("a-near-reference-that-overlaps", &[run, &[7 << 5, 0], end]),
    stream(
      "a-near-reference-and-literals",
      &[run, &[2 << 5 | 3 << 2 | 3, 0], b"xyz", end],
    ),
    stream("a-middle-reference", &[run, &[33, 3 << 2, 0], end]),
    stream(
      "a-middle-reference-with-a-long-length",
      &[run, &[32, 0, 9, 2 << 2, 0], end],
    ),
    stream(
      "a-short-reference-after-literals",
      &[run, &[2 << 5 | 1, 0], b"x", &[2 << 2, 1], end],
    ),
    long_stream("a-short-reference-after-a-run", &[start, run, &[1 << 2, 0], end]),
    long_stream("a-far-reference", &[start, b"\x01wxyz", &[23, 3 << 2, 0], end]),
    long_stream(
      "a-far-reference-of-the-farther-half",
      &[start, &[32], &[0; 70], &[1, 100 << 2, 1], &[24, 1, 5 << 2, 0], end],
    ),
    stream("bytes-after-the-end-marker", &[run, end, b"more"]),
    stream("a-stream-without-its-end-marker", &[run]),
    stream("a-middle-reference-cut-short", &[run, &[33, 0]]),
    Lzo {
      after: &[0, 5, 0xee],
      ..stream("an-end-marker-the-pad-length-completes", &[run, &end[..2]])
    },
    Lzo {
      after: &[1, 1, 5],
      ..stream("an-end-marker-the-padding-does-not-complete", &[run, &end[..2]])
    },
    Lzo {
      limit: 4,
      ..stream("an-output-of-the-limit", &[run, end])
    },
    Lzo {
      limit: 3,
      ..stream("an-output-beyond-the-limit", &[run, end])
    },
    stream("a-reference-before-the-start", &[run, &[2 << 5 | 4 << 2, 0], end]),
    stream("a-run-after-the-first-run", &[b"\x15wxyz", &[15], end]),
    stream("an-end-marker-of-another-length", &[run, &[18, 0, 0]]),
    stream("a-ping", &[&lzo::compress(&ping)]),
    stream("a-text", &[&lzo::compress(LZO_TEXT)]),
  ]
}

/// The blocks of the LZO vectors: each stream, and what openconnect's
/// decoder makes of it.
pub fn lzo_blocks() -> String {
  lzo_streams().iter().fold(String::new(), |mut text, case| {
    let decoded = lzo_decode(&case.stream, case.after, case.limit);
    let output = if decoded.output.len() <= LZO_IN_FULL {
      format!("output {}", hex(&decoded.output))
    } else {
      let hash = fnv1a(decoded.output.iter().copied());
      format!("output-length {}\noutput-fnv1a {hash:016x}", decoded.output.len())
    };
    let _ = write!(
      text,
      "\ncase {}\nstream {}\n{}\nlimit {}\nerrors {}\nunread {}\n{}\n",
      case.name,
      hex(&case.stream),
      format!("after {}", hex(case.after)).trim_end(),
      case.limit,
      decoded.errors,
      decoded.unread,
      output.trim_end()
    );
    text
  })
}

/// The getconfig documents of the fixed corpus.
pub fn corpus() -> Vec<PathBuf> {
  files(&dir().join("getconfig"), "xml")
}

/// A file's name without its extension.
pub fn stem(path: &Path) -> String {
  path.file_stem().unwrap_or_default().to_string_lossy().into_owned()
}

pub fn hex(bytes: &[u8]) -> String {
  bytes
    .iter()
    .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
      let _ = write!(text, "{byte:02x}");
      text
    })
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
  if !text.len().is_multiple_of(2) {
    return None;
  }
  (0..text.len())
    .step_by(2)
    .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
    .collect()
}

/// `bytes` as printable ASCII with Rust's escapes, broken into lines after
/// each `\n`, so that a request reads as it went.
pub fn escape(bytes: &[u8]) -> String {
  bytes
    .split_inclusive(|byte| *byte == b'\n')
    .map(|line| {
      let mut text = escape_line(line);
      if line.ends_with(b"\n") {
        text.push('\n');
      }
      text
    })
    .collect()
}

/// `bytes` as printable ASCII with Rust's escapes, on one line.
pub fn escape_line(bytes: &[u8]) -> String {
  bytes.escape_ascii().to_string()
}

/// The bytes [`escape`] gave `text` for; line breaks in `text` are layout.
pub fn unescape(text: &str) -> Option<Vec<u8>> {
  let mut bytes = Vec::new();
  let mut chars = text.chars().filter(|c| *c != '\n');
  while let Some(c) = chars.next() {
    if c != '\\' {
      bytes.push(u8::try_from(c).ok().filter(u8::is_ascii)?);
      continue;
    }
    match chars.next()? {
      'n' => bytes.push(b'\n'),
      'r' => bytes.push(b'\r'),
      't' => bytes.push(b'\t'),
      '\\' => bytes.push(b'\\'),
      '\'' => bytes.push(b'\''),
      '"' => bytes.push(b'"'),
      'x' => {
        let high = chars.next()?.to_digit(16)?;
        let low = chars.next()?.to_digit(16)?;
        bytes.push(u8::try_from(high * 16 + low).ok()?);
      }
      _ => return None,
    }
  }
  Some(bytes)
}

/// A block's lines as names and values.
pub type Block = Vec<(String, String)>;

/// The blocks of a vector file.
pub fn blocks(text: &str) -> Vec<Block> {
  let mut blocks = Vec::new();
  let mut block = Block::new();
  for line in text.lines().filter(|line| !line.starts_with('#')) {
    if line.trim().is_empty() {
      if !block.is_empty() {
        blocks.push(std::mem::take(&mut block));
      }
      continue;
    }
    let (name, value) = line.split_once(' ').unwrap_or((line, ""));
    block.push((name.to_owned(), value.to_owned()));
  }
  if !block.is_empty() {
    blocks.push(block);
  }
  blocks
}

/// The value of `name` in `block`.
pub fn value<'a>(block: &'a Block, name: &str) -> Option<&'a str> {
  block
    .iter()
    .find(|(field, _)| field == name)
    .map(|(_, value)| value.as_str())
}

/// The files under `dir` with `extension`, sorted.
pub fn files(dir: &Path, extension: &str) -> Vec<PathBuf> {
  let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
    .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
    .unwrap_or_default();
  files.retain(|path| path.extension().is_some_and(|found| found == extension));
  files.sort();
  files
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn escaped_bytes_come_back() {
    let bytes = b"POST /x HTTP/1.1\r\nHost: {gateway}\r\n\r\na=b&c='d'\"\\\x00\xff\t".to_vec();
    let text = escape(&bytes);
    assert!(text.contains("HTTP/1.1\\r\\n\nHost"), "{text}");
    assert_eq!(unescape(&text), Some(bytes.clone()));
    assert!(!escape_line(&bytes).contains('\n'));
    assert_eq!(unescape(&escape_line(&bytes)), Some(bytes));
    assert_eq!(unescape("\\q"), None);
  }

  #[test]
  fn hex_comes_back() {
    assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
    assert_eq!(unhex("00ab10"), Some(vec![0, 0xab, 0x10]));
    assert_eq!(unhex("0"), None);
    assert_eq!(unhex("zz"), None);
  }

  #[test]
  fn blocks_skip_comments_and_split_on_blank_lines() {
    let blocks = blocks("# head\nsuite aes\n\n\nseq 1\nwire 00\n\nseq 2\n");
    assert_eq!(blocks.len(), 3);
    assert_eq!(value(&blocks[1], "wire"), Some("00"));
    assert_eq!(value(&blocks[2], "seq"), Some("2"));
  }
}
