//! A small LZO 1x encoder, for a gateway that compresses what it sends over
//! ESP: runs of literals, and one kind of back reference, the one of any
//! length from up to 16384 bytes back.

const FARTHEST: usize = 1 << 14;
const SHORTEST: usize = 3;
const END: [u8; 3] = [17, 0, 0];

/// `packet` as an LZO 1x stream.
pub fn compress(packet: &[u8]) -> Vec<u8> {
  let mut stream = Vec::new();
  let mut reference = None;
  let (mut written, mut at) = (0, 0);
  while at < packet.len() {
    let (len, back) = longest_match(packet, at);
    if len < SHORTEST {
      at += 1;
      continue;
    }
    literals(&mut stream, &packet[written..at], reference);
    length(&mut stream, 32, len - 2, 31);
    reference = Some(stream.len());
    let offset = back - 1;
    stream.extend([(offset << 2) as u8, (offset >> 6) as u8]);
    at += len;
    written = at;
  }
  literals(&mut stream, &packet[written..], reference);
  stream.extend(END);
  stream
}

/// The length and the distance back of the longest repeat of what stands at
/// `at`, the nearest one of those.
fn longest_match(packet: &[u8], at: usize) -> (usize, usize) {
  let mut best = (0, 0);
  for back in 1..=at.min(FARTHEST) {
    let earlier = packet[at - back..].iter();
    let len = packet[at..]
      .iter()
      .zip(earlier)
      .take_while(|(byte, earlier)| byte == earlier)
      .count();
    if len > best.0 {
      best = (len, back);
    }
  }
  best
}

/// Writes a run of literals. Up to 3 after a back reference count in its low
/// bits, at `reference`; at the start of a stream, up to 238 have an
/// instruction of their own.
fn literals(stream: &mut Vec<u8>, run: &[u8], reference: Option<usize>) {
  match (run.len(), reference) {
    (0, _) => {}
    (len @ 1..=3, Some(reference)) => stream[reference] |= len as u8,
    (len @ 1..=238, None) => stream.push(17 + len as u8),
    (len, _) => length(stream, 0, len - 3, 15),
  }
  stream.extend(run);
}

/// Writes `instruction` with a length: in its low bits, or, beyond their
/// `most`, as 255 for each byte of 0 and a last byte.
fn length(stream: &mut Vec<u8>, instruction: u8, len: usize, most: usize) {
  if len <= most {
    stream.push(instruction | len as u8);
    return;
  }
  stream.push(instruction);
  let rest = len - most - 1;
  stream.extend(vec![0; rest / 255]);
  stream.push((rest % 255 + 1) as u8);
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Worked out by hand. That a decoder gives the packet back is checked in
  /// tunnel-compare, with openconnect's and the engine's.
  #[test]
  fn literals_and_references_are_written_as_lzo_has_them() {
    let cases: [(&[u8], &[u8]); 8] = [
      (b"", &[17, 0, 0]),
      (b"ab", b"\x13ab\x11\0\0"),
      (b"abcdef", b"\x17abcdef\x11\0\0"),
      // 5 bytes from 3 back, then none, 2 and 4 literals.
      (b"abcabcab", b"\x14abc\x23\x08\0\x11\0\0"),
      (b"abcabcabxy", b"\x14abc\x23\x0a\0xy\x11\0\0"),
      (b"abcabcabwxyz", b"\x14abc\x23\x08\0\x01wxyz\x11\0\0"),
      // Lengths of 33 and of 34, the first with a byte of its own.
      (&[7; 34], b"\x12\x07\x3f\0\0\x11\0\0"),
      (&[7; 35], b"\x12\x07\x20\x01\0\0\x11\0\0"),
    ];
    for (packet, stream) in cases {
      assert_eq!(compress(packet), stream, "{packet:?}");
    }
    // Lengths that take a 0 for 255, and one below that.
    assert_eq!(compress(&[7; 289]), b"\x12\x07\x20\xff\0\0\x11\0\0");
    assert_eq!(compress(&[7; 290]), b"\x12\x07\x20\0\x01\0\0\x11\0\0");
    let distinct: Vec<u8> = (0..=255).collect();
    for (len, start) in [(238, &[255][..]), (239, &[0, 221]), (256, &[0, 238])] {
      let run = &distinct[..len];
      assert_eq!(compress(run), [start, run, &END].concat(), "{len}");
    }
  }
}
