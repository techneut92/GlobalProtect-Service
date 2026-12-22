// SPDX-License-Identifier: LGPL-2.1-or-later
//
// A port to Rust of openconnect's lzo.c, which is FFmpeg's. Changed on
// 2026-12-22: written in safe Rust, with an output that grows up to a limit
// and the bytes after the input as an argument. The notice of the original:
//
// LZO 1x decompression
// Copyright (c) 2006 Reimar Doeffinger
//
// This file is part of FFmpeg.
//
// FFmpeg is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 2.1 of the License, or (at your option) any later version.
//
// FFmpeg is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public
// License along with FFmpeg; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA

//! LZO 1x decompression, for ESP packets with next header 5 (`oc/lzo.c`).

use std::fmt;

/// The stream ended before its end marker.
pub const INPUT_DEPLETED: u8 = 1;
/// The output does not fit the limit.
pub const OUTPUT_FULL: u8 = 2;
/// A back reference to before the start of the output.
pub const INVALID_BACKPTR: u8 = 4;
/// Another error in the stream.
pub const ERROR: u8 = 8;

/// How many bytes after a stream can play a part in decoding it.
pub const AFTER: usize = 3;

/// A length this long is an error, as C's `int` would soon overflow.
const LENGTH_MAX: usize = i32::MAX as usize - 1000;
/// How far a reference with a length of its own points back at least, and
/// with the end marker exactly.
const FAR: usize = 1 << 14;

/// What a stream decoded to.
#[derive(Clone, PartialEq, Eq)]
pub struct Decoded {
  /// 0, or the errors, or-ed. The output is then what was decoded so far.
  pub errors: u8,
  pub output: Vec<u8>,
  /// The bytes of the stream after its end marker, or after the error.
  pub unread: usize,
}

/// Without the output, which is a packet of the user's.
impl fmt::Debug for Decoded {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (errors, len, unread) = (self.errors, self.output.len(), self.unread);
    write!(f, "Decoded({len} bytes, errors {errors}, {unread} unread)")
  }
}

/// Decodes `stream` into at most `limit` bytes.
///
/// `after` is what stands behind the stream in memory, zeros where it is
/// shorter than [`AFTER`]: openconnect's decoder reads instructions without
/// looking for the end, so there these bytes can complete an end marker cut
/// short.
pub fn decode(stream: &[u8], after: &[u8], limit: usize) -> Decoded {
  let mut decoder = Decoder {
    stream,
    after,
    at: 0,
    output: Vec::new(),
    limit,
    errors: 0,
  };
  if limit == 0 {
    decoder.errors |= OUTPUT_FULL;
  }
  if stream.is_empty() {
    decoder.errors |= INPUT_DEPLETED;
  }
  if decoder.errors == 0 {
    decoder.run();
  }
  Decoded {
    errors: decoder.errors,
    output: decoder.output,
    unread: stream.len().saturating_sub(decoder.at),
  }
}

struct Decoder<'a> {
  stream: &'a [u8],
  after: &'a [u8],
  /// The next byte to read, up to [`AFTER`] and one beyond the stream.
  at: usize,
  output: Vec<u8>,
  limit: usize,
  errors: u8,
}

impl Decoder<'_> {
  fn run(&mut self) {
    // The literals copied after the last back reference: 0 to 3.
    let mut state = 0;
    let mut x = self.byte();
    if x > 17 {
      self.literals(x.saturating_sub(17));
      x = self.byte();
      if x < 16 {
        self.errors |= ERROR;
      }
    }
    if self.at > self.stream.len() {
      self.errors |= INPUT_DEPLETED;
    }
    while self.errors == 0 {
      let (back, count) = if x > 63 {
        let back = (self.byte() << 3 | (x >> 2) & 7).saturating_add(1);
        (back, (x >> 5).saturating_add(1))
      } else if x > 31 {
        let count = self.length(x, 31).saturating_add(2);
        x = self.byte();
        ((self.byte() << 6 | x >> 2).saturating_add(1), count)
      } else if x > 15 {
        let count = self.length(x, 7).saturating_add(2);
        let far = FAR.saturating_add((x & 8) << 11);
        x = self.byte();
        let back = far.saturating_add(self.byte() << 6 | x >> 2);
        if back == FAR {
          if count != 3 {
            self.errors |= ERROR;
          }
          return;
        }
        (back, count)
      } else if state == 0 {
        let count = self.length(x, 15).saturating_add(3);
        self.literals(count);
        x = self.byte();
        if x > 15 {
          continue;
        }
        ((self.byte() << 2 | x >> 2).saturating_add(0x801), 3)
      } else {
        ((self.byte() << 2 | x >> 2).saturating_add(1), 2)
      };
      self.back_reference(back, count);
      state = x & 3;
      self.literals(state);
      x = self.byte();
    }
  }

  /// The next byte, on into what stands after the stream.
  fn byte(&mut self) -> usize {
    let byte = match self.at.checked_sub(self.stream.len()) {
      None => self.stream.get(self.at),
      Some(past) => self.after.get(past),
    };
    self.at = self.at.saturating_add(1);
    byte.copied().map_or(0, usize::from)
  }

  /// The length in the bits of `x` under `mask`, or, when they are 0, in the
  /// bytes that follow: 255 for each 0, then the first that is none.
  fn length(&mut self, x: usize, mask: usize) -> usize {
    let bits = x & mask;
    if bits != 0 {
      return bits;
    }
    let mut length = 0usize;
    loop {
      let byte = match self.stream.get(self.at) {
        Some(byte) => {
          self.at = self.at.saturating_add(1);
          usize::from(*byte)
        }
        None => {
          self.errors |= INPUT_DEPLETED;
          1
        }
      };
      if byte == 0 && length < LENGTH_MAX {
        length = length.saturating_add(255);
        continue;
      }
      if byte == 0 {
        self.errors |= ERROR;
      }
      return length.saturating_add(mask).saturating_add(byte);
    }
  }

  /// Copies `count` bytes of the stream, or as many as it still has and as
  /// fit.
  fn literals(&mut self, count: usize) {
    let rest = self.stream.get(self.at..);
    let run = rest.and_then(|rest| rest.get(..count)).unwrap_or_else(|| {
      self.errors |= INPUT_DEPLETED;
      rest.unwrap_or_default()
    });
    let run = run.get(..self.room(run.len())).unwrap_or_default();
    self.output.extend_from_slice(run);
    self.at = self.at.saturating_add(run.len());
  }

  /// Copies `count` bytes from `back` bytes before the end of the output. A
  /// count beyond `back` repeats what it copied.
  fn back_reference(&mut self, back: usize, count: usize) {
    let Some(from) = self.output.len().checked_sub(back).filter(|_| back > 0) else {
      self.errors |= INVALID_BACKPTR;
      return;
    };
    let mut left = self.room(count);
    while left > 0 {
      let there = self.output.len().saturating_sub(from);
      let piece = left.min(there);
      self.output.extend_from_within(from..from.saturating_add(piece));
      left = left.saturating_sub(piece);
    }
  }

  /// How many of `count` bytes fit the output.
  fn room(&mut self, count: usize) -> usize {
    let room = self.limit.saturating_sub(self.output.len());
    if count > room {
      self.errors |= OUTPUT_FULL;
    }
    count.min(room)
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  const END: [u8; 3] = [17, 0, 0];
  const LIMIT: usize = 100_000;

  /// Bytes that do not repeat within 251.
  fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|at| (at % 251) as u8).collect()
  }

  fn decoded(parts: &[&[u8]]) -> Decoded {
    decode(&parts.concat(), &[], LIMIT)
  }

  fn whole(output: Vec<u8>) -> Decoded {
    Decoded {
      errors: 0,
      output,
      unread: 0,
    }
  }

  /// `output` with `count` bytes from `back` before its end appended, one by
  /// one.
  fn referred(mut output: Vec<u8>, back: usize, count: usize) -> Vec<u8> {
    for _ in 0..count {
      output.push(output[output.len() - back]);
    }
    output
  }

  /// A run of `len` literals at the start, or after a back reference that no
  /// literals follow.
  fn run(len: usize) -> Vec<u8> {
    let mut stream = match len {
      4..=18 => vec![(len - 3) as u8],
      _ => {
        let mut stream = vec![0; 1 + (len - 19) / 255];
        stream.push(((len - 19) % 255 + 1) as u8);
        stream
      }
    };
    stream.extend(bytes(len));
    stream
  }

  #[test]
  fn literal_runs() {
    // As the first instruction: 1 to 238 in the byte itself.
    for len in [1, 3, 4, 17, 238] {
      let first = (17 + len) as u8;
      assert_eq!(decoded(&[&[first], &bytes(len), &END]), whole(bytes(len)), "{len}");
    }
    // 4 to 18 in the instruction, and any length beyond in the bytes after.
    for len in [4, 5, 18, 19, 20, 273, 274, 275, 528, 529, 5000] {
      assert_eq!(decoded(&[&run(len), &END]), whole(bytes(len)), "{len}");
    }
  }

  #[test]
  fn an_empty_stream_and_one_of_the_end_marker_alone() {
    assert_eq!(decoded(&[&END]), whole(Vec::new()));
    let errors = |stream: &[u8], limit| decode(stream, &[], limit).errors;
    assert_eq!(errors(&[], LIMIT), INPUT_DEPLETED);
    assert_eq!(errors(&END, 0), OUTPUT_FULL);
    assert_eq!(errors(&[], 0), INPUT_DEPLETED | OUTPUT_FULL);
    assert_eq!(decode(&END, &[], 0).unread, 3, "not looked at");
  }

  /// Each kind of back reference, at the ends of its ranges, before literals
  /// of its own and without.
  #[test]
  fn each_kind_of_back_reference() {
    // Literals, then a run that repeats 300 of them, far enough for all.
    let far = 50_000usize;
    let length = far - 300 - 2 - 31;
    let mut start = run(300);
    start.push(32);
    start.extend(vec![0; (length - 1) / 255]);
    start.push(((length - 1) % 255 + 1) as u8);
    start.extend([(299u16 << 2) as u8, (299 >> 6) as u8]);
    let output = referred(bytes(300), 300, far - 300);
    assert_eq!(decoded(&[&start, &END]), whole(output.clone()));

    let reference = |instruction: &[u8], back: usize, count: usize| {
      let expected = referred(output.clone(), back, count);
      let given = decoded(&[&start, instruction, &END]);
      assert_eq!(given.errors, 0, "{instruction:?}");
      assert!(given.output == expected, "{instruction:?}");
      // The low 2 bits of its second byte from the end count the literals.
      let mut with_literals = instruction.to_vec();
      let at = instruction.len() - 2;
      with_literals[at] |= 3;
      let given = decoded(&[&start, &with_literals, b"xyz", &END]);
      assert_eq!(given.errors, 0, "{with_literals:?}");
      assert!(given.output == [&expected[..], b"xyz"].concat(), "{with_literals:?}");
    };
    // 3 to 8 bytes from up to 2048 back.
    reference(&[64, 0], 1, 3);
    reference(&[64 | 7 << 2, 0], 8, 3);
    reference(&[7 << 5 | 7 << 2, 255], 2048, 8);
    // Any length from up to 16384 back.
    reference(&[33, 0, 0], 1, 3);
    reference(&[63, 63 << 2, 255], 16384, 33);
    reference(&[32, 1, 0, 0], 1, 34);
    reference(&[32, 0, 0, 2, 0, 1], 65, 545);
    // Any length from 16385 to 49151 back, 16384 being the end marker's.
    reference(&[17, 1 << 2, 0], 16385, 3);
    reference(&[23, 63 << 2, 255], 32767, 9);
    reference(&[25, 0, 0], 32768, 3);
    reference(&[31, 63 << 2, 255], 49151, 9);
    reference(&[24, 5, 0, 1], 32768 + 64, 14);
  }

  /// The instructions below 16, which mean a literal run only where no
  /// literals came right before.
  #[test]
  fn a_short_back_reference_after_literals() {
    let start = run(3000);
    // After a run: 3 bytes from 2049 to 3072 back.
    for (instruction, back) in [([0, 0], 2049), ([12, 0], 2052), ([4, 237], 2998)] {
      let expected = referred(bytes(3000), back, 3);
      assert_eq!(decoded(&[&start, &instruction, &END]), whole(expected), "{back}");
    }
    // After the literals of a back reference: 2 bytes from 1 to 1024 back.
    for (instruction, back) in [([0, 0], 1), ([12, 0], 4), ([12, 255], 1024)] {
      let mut expected = referred(bytes(3000), 1, 3);
      expected.push(b'x');
      let expected = referred(expected, back, 2);
      let given = decoded(&[&start, &[65, 0, b'x'], &instruction, &END]);
      assert_eq!(given, whole(expected), "{back}");
    }
  }

  #[test]
  fn an_output_of_the_limit_and_a_byte_more() {
    let literals = [&run(100)[..], &END].concat();
    let reference = [&run(90)[..], &[64 | 7 << 5, 0], &END].concat();
    let literals_after = [&run(94)[..], &[64 | 3, 0], b"xyz", &END].concat();
    for (stream, len) in [(literals, 100), (reference, 98), (literals_after, 100)] {
      let exact = decode(&stream, &[], len);
      assert_eq!((exact.errors, exact.output.len(), exact.unread), (0, len, 0));
      let full = decode(&stream, &[], len - 1);
      assert_eq!((full.errors, full.output.len()), (OUTPUT_FULL, len - 1));
      assert_eq!(full.output, exact.output[..len - 1]);
    }
  }

  /// A short stream may ask for a lot; no more than the limit is made.
  #[test]
  fn no_more_than_the_limit_is_made() {
    let stream = [&run(4)[..], &[32], &[0; 1000], &[1, 0, 0], &END].concat();
    let given = decode(&stream, &[], 2048);
    assert_eq!((given.errors, given.output.len()), (OUTPUT_FULL, 2048));
    assert!(given.output.capacity() <= 4096);
    assert_eq!(decoded(&[&stream]).errors, OUTPUT_FULL);
    assert_eq!(decode(&stream, &[], 1000 * 255 + 38).errors, 0);
  }

  #[test]
  fn what_follows_the_end_marker_is_left_unread() {
    let given = decoded(&[&run(5), &END, b"rest"]);
    assert_eq!(
      given,
      Decoded {
        unread: 4,
        ..whole(bytes(5))
      }
    );
  }

  #[test]
  fn a_back_reference_before_the_start() {
    let refused = |stream: &[&[u8]]| {
      let given = decoded(stream);
      assert_eq!(given.errors, INVALID_BACKPTR, "{stream:?}");
      given.output
    };
    // The whole output is the furthest there is.
    assert_eq!(decoded(&[&run(5), &[64 | 4 << 2, 0], &END]).errors, 0);
    assert_eq!(refused(&[&run(5), &[64 | 5 << 2, 0], &END]), bytes(5));
    assert_eq!(refused(&[&run(5), &[33, 5 << 2, 0], &END]), bytes(5));
    assert_eq!(refused(&[&run(5), &[25, 0, 0], &END]), bytes(5));
    assert_eq!(refused(&[&run(5), &[0, 0], &END]), bytes(5));
    assert_eq!(refused(&[&[17, 4, 0], &END]), b"");
  }

  #[test]
  fn other_errors_in_a_stream() {
    // An instruction below 16 after the run at the start.
    let given = decoded(&[&[18, b'x'], &[15], &END]);
    assert_eq!((given.errors, &given.output[..]), (ERROR, &b"x"[..]));
    // An end marker of another length than 3.
    for marker in [[18, 0, 0], [23, 0, 0]] {
      assert_eq!(decoded(&[&run(4), &marker]).errors, ERROR);
    }
    assert_eq!(decoded(&[&run(4), &[16, 1, 0, 0]]).errors, ERROR);
    // The two low bits of the marker's second byte say nothing.
    assert_eq!(decoded(&[&run(4), &[17, 3, 0]]), whole(bytes(4)));
    // A length beyond C's `int`.
    let endless = vec![0; LENGTH_MAX / 255 + 10];
    let given = decode(&endless, &[], LIMIT);
    assert_eq!(given.errors & ERROR, ERROR);
  }

  #[test]
  fn the_debug_form_shows_no_output() {
    let decoded = decoded(&[&[23], b"secret", &END]);
    assert_eq!(decoded.output, b"secret");
    assert_eq!(format!("{decoded:?}"), "Decoded(6 bytes, errors 0, 0 unread)");
  }

  /// A stream cut short anywhere is an error, whatever follows it, but for
  /// an end marker that the bytes after the stream complete.
  #[test]
  fn a_stream_cut_short() {
    let stream = [&run(20)[..], &[64, 0], &[33, 1, 0], b"x", &[0, 0], &END].concat();
    let output = decoded(&[&stream]);
    assert_eq!(output.errors, 0);
    for len in 0..stream.len() {
      let (cut, rest) = stream.split_at(len);
      for after in [&[1, 1, 5][..], &[5, 5, 5], &[0, 5, 0xee], &[], rest] {
        let given = decode(cut, after, LIMIT);
        let end = [rest, &[0; 3]].concat();
        let mut behind = [after, &[0; 3]].concat();
        behind.truncate(3);
        let completed = len >= stream.len() - 3 && behind.starts_with(&end[..stream.len() - len]);
        if completed {
          assert_eq!(given, output, "{len} bytes, then {after:?}");
        } else {
          assert_eq!(
            given.errors & INPUT_DEPLETED,
            INPUT_DEPLETED,
            "{len} bytes, then {after:?}"
          );
          assert_eq!(given.unread, 0);
        }
      }
    }
  }
}
