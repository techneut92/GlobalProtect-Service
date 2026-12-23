//! GPST frames: the 16-byte header that stands before every packet on the TLS
//! tunnel, and before the keepalives beside them.

use std::fmt;

use crate::{Bytes, Line, Packet};

pub const MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
pub const HEADER_LEN: usize = 16;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const DATA_TAIL: [u8; 8] = [1, 0, 0, 0, 0, 0, 0, 0];
const KEEPALIVE_TAIL: [u8; 8] = [0; 8];

/// The DPD and keepalive request: the magic and twelve zero bytes.
pub const KEEPALIVE: [u8; HEADER_LEN] = [0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// The header of a data frame for `packet`: IPv6 when its first nibble is 6,
/// else IPv4.
pub fn header(packet: &[u8]) -> [u8; HEADER_LEN] {
  let ethertype = match packet.first() {
    Some(first) if first >> 4 == 6 => ETHERTYPE_IPV6,
    _ => ETHERTYPE_IPV4,
  };
  // A packet never exceeds the 16-bit length; the tun's MTU bounds it.
  let len = u16::try_from(packet.len()).unwrap_or(u16::MAX);
  let mut header = [0u8; HEADER_LEN];
  let (magic, rest) = header.split_at_mut(4);
  magic.copy_from_slice(&MAGIC);
  let (kind, rest) = rest.split_at_mut(2);
  kind.copy_from_slice(&ethertype.to_be_bytes());
  let (length, tail) = rest.split_at_mut(2);
  length.copy_from_slice(&len.to_be_bytes());
  tail.copy_from_slice(&DATA_TAIL);
  header
}

/// `packet` as a frame, its header in the packet's headroom.
pub fn encode(mut packet: Packet) -> Packet {
  let header = header(packet.data());
  packet.push_front(&header);
  packet
}

/// A frame from the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
  /// The answer to a DPD or keepalive request.
  Keepalive,
  Data(Packet),
}

/// A frame of a type the engine does not know, which ends the session.
#[derive(Clone, PartialEq, Eq)]
pub struct UnknownPacket {
  pub header: [u8; HEADER_LEN],
}

impl fmt::Debug for UnknownPacket {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UnknownPacket").finish_non_exhaustive()
  }
}

impl UnknownPacket {
  /// What the log says of it.
  pub fn lines(&self) -> Vec<Line> {
    let mut lines = vec![Line::error("Unknown packet. Header dump follows:")];
    lines.extend(hex_dump('<', &self.header).into_iter().map(Line::error));
    lines
  }
}

/// `bytes` as a hex dump with an offset and the printable characters, line by
/// line.
pub fn hex_dump(prefix: char, bytes: &[u8]) -> Vec<String> {
  bytes
    .chunks(16)
    .enumerate()
    .map(|(row, chunk)| {
      let mut line = format!("{prefix} {:04x}:", row.saturating_mul(16));
      for column in 0..16 {
        if column % 8 == 0 {
          line.push(' ');
        }
        match chunk.get(column) {
          Some(byte) => line.push_str(&format!(" {byte:02x}")),
          None => line.push_str("   "),
        }
      }
      line.push_str("  |");
      line.extend(chunk.iter().map(|byte| {
        if byte.is_ascii_graphic() || *byte == b' ' {
          char::from(*byte)
        } else {
          '.'
        }
      }));
      line.push('|');
      line
    })
    .collect()
}

/// Splits the byte stream of the TLS tunnel into frames, whatever the reads
/// it arrives in.
#[derive(Debug, Default)]
pub struct FrameDecoder {
  buf: Bytes,
  start: usize,
}

impl FrameDecoder {
  pub fn new() -> FrameDecoder {
    FrameDecoder::default()
  }

  /// Adds bytes the gateway sent.
  pub fn feed(&mut self, data: &[u8]) {
    if self.start > 0 && self.start >= self.buf.len() / 2 {
      self.buf.0.drain(..self.start);
      self.start = 0;
    }
    self.buf.0.extend_from_slice(data);
  }

  /// The bytes fed but not yet decoded.
  pub fn pending(&self) -> usize {
    self.buf.len().saturating_sub(self.start)
  }

  /// The next whole frame, if one is there. Lines for odd header tails go to
  /// `lines`, at debug: the frame counts all the same.
  pub fn next_frame(&mut self, lines: &mut Vec<Line>) -> Result<Option<Frame>, UnknownPacket> {
    let rest = self.buf.get(self.start..).unwrap_or_default();
    let Some(header) = rest.get(..HEADER_LEN) else {
      return Ok(None);
    };
    let mut fixed = [0u8; HEADER_LEN];
    fixed.copy_from_slice(header);
    let ethertype = u16::from_be_bytes([fixed[4], fixed[5]]);
    let len = usize::from(u16::from_be_bytes([fixed[6], fixed[7]]));
    let tail = &fixed[8..];
    if fixed[..4] != MAGIC || !matches!(ethertype, 0 | ETHERTYPE_IPV4 | ETHERTYPE_IPV6) {
      return Err(UnknownPacket { header: fixed });
    }
    let Some(payload) = rest.get(HEADER_LEN..HEADER_LEN.saturating_add(len)) else {
      return Ok(None);
    };
    let frame = if ethertype == 0 {
      lines.push(Line::debug("Got GPST DPD/keepalive response"));
      if tail != KEEPALIVE_TAIL {
        lines.push(Line::debug(
          "Expected 0000000000000000 as last 8 bytes of DPD/keepalive packet header, but got:",
        ));
        lines.extend(hex_dump('<', tail).into_iter().map(Line::debug));
      }
      Frame::Keepalive
    } else {
      if tail != DATA_TAIL {
        lines.push(Line::debug(
          "Expected 0100000000000000 as last 8 bytes of data packet header, but got:",
        ));
        lines.extend(hex_dump('<', tail).into_iter().map(Line::debug));
      }
      Frame::Data(Packet::new(payload))
    };
    self.start = self.start.saturating_add(HEADER_LEN).saturating_add(len);
    Ok(Some(frame))
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  fn ipv4(len: usize) -> Vec<u8> {
    let mut packet = vec![0x45; len];
    packet
      .iter_mut()
      .enumerate()
      .skip(1)
      .for_each(|(at, byte)| *byte = at as u8);
    packet
  }

  fn decode_all(decoder: &mut FrameDecoder) -> Vec<Frame> {
    let mut lines = Vec::new();
    std::iter::from_fn(|| decoder.next_frame(&mut lines).unwrap()).collect()
  }

  #[test]
  fn the_header_has_the_magic_the_type_and_the_length() {
    let packet = ipv4(84);
    assert_eq!(
      header(&packet),
      [0x1a, 0x2b, 0x3c, 0x4d, 0x08, 0x00, 0x00, 84, 1, 0, 0, 0, 0, 0, 0, 0]
    );
    let frame = encode(Packet::new(&packet));
    assert_eq!(&frame.data()[..16], &header(&packet));
    assert_eq!(&frame.data()[16..], &packet[..]);
  }

  #[test]
  fn ipv6_packets_get_ethertype_86dd() {
    assert_eq!(&header(&[0x60, 0, 0, 0])[4..6], &[0x86, 0xdd]);
    assert_eq!(&header(&[0x6f])[4..6], &[0x86, 0xdd]);
    assert_eq!(&header(&[0x70])[4..6], &[0x08, 0x00]);
    assert_eq!(&header(&[])[4..8], &[0x08, 0x00, 0, 0], "an empty packet is IPv4");
  }

  #[test]
  fn the_keepalive_is_the_magic_and_zeros() {
    assert_eq!(&KEEPALIVE[..4], &MAGIC);
    assert!(KEEPALIVE[4..].iter().all(|byte| *byte == 0));
    let mut decoder = FrameDecoder::new();
    decoder.feed(&KEEPALIVE);
    assert_eq!(decode_all(&mut decoder), [Frame::Keepalive]);
  }

  #[test]
  fn frames_split_or_joined_across_reads_decode_the_same() {
    let packets = [ipv4(1), ipv4(56), ipv4(1400), vec![0x60; 40]];
    let mut stream = Vec::new();
    for packet in &packets {
      stream.extend_from_slice(encode(Packet::new(packet)).data());
      stream.extend_from_slice(&KEEPALIVE);
    }
    let expected: Vec<Frame> = packets
      .iter()
      .flat_map(|packet| [Frame::Data(Packet::new(packet)), Frame::Keepalive])
      .collect();
    for split in [1, 3, 15, 16, 17, 100, stream.len()] {
      let mut decoder = FrameDecoder::new();
      let mut frames = Vec::new();
      for chunk in stream.chunks(split) {
        decoder.feed(chunk);
        frames.extend(decode_all(&mut decoder));
      }
      assert_eq!(frames, expected, "reads of {split} bytes");
      assert_eq!(decoder.pending(), 0);
    }
  }

  #[test]
  fn a_bad_magic_or_an_unknown_ethertype_ends_the_session() {
    let mut lines = Vec::new();
    let mut decoder = FrameDecoder::new();
    decoder.feed(&[0x1a, 0x2b, 0x3c, 0x4e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let unknown = decoder.next_frame(&mut lines).unwrap_err();
    assert_eq!(unknown.lines()[0].text, "Unknown packet. Header dump follows:");
    assert_eq!(
      unknown.lines()[1].text,
      "< 0000:  1a 2b 3c 4e 00 00 00 00  00 00 00 00 00 00 00 00  |.+<N............|"
    );

    let mut decoder = FrameDecoder::new();
    decoder.feed(&[0x1a, 0x2b, 0x3c, 0x4d, 0x88, 0x47, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    assert!(decoder.next_frame(&mut lines).is_err());
  }

  #[test]
  fn odd_header_tails_are_accepted_and_logged_at_debug() {
    let mut lines = Vec::new();
    let mut decoder = FrameDecoder::new();
    decoder.feed(&[0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    let mut data = header(&ipv4(4)).to_vec();
    data[12] = 9;
    data.extend(ipv4(4));
    decoder.feed(&data);
    assert_eq!(decoder.next_frame(&mut lines).unwrap(), Some(Frame::Keepalive));
    assert_eq!(
      decoder.next_frame(&mut lines).unwrap(),
      Some(Frame::Data(Packet::new(&ipv4(4))))
    );
    let texts: Vec<&str> = lines.iter().map(|line| line.text.as_str()).collect();
    assert!(texts.contains(&"Expected 0000000000000000 as last 8 bytes of DPD/keepalive packet header, but got:"));
    assert!(texts.contains(&"Expected 0100000000000000 as last 8 bytes of data packet header, but got:"));
    assert!(lines.iter().all(|line| line.level == crate::Level::Debug));
  }

  #[test]
  fn the_debug_forms_show_no_content() {
    let mut decoder = FrameDecoder::new();
    decoder.feed(b"secret");
    assert_eq!(format!("{decoder:?}"), "FrameDecoder { buf: Bytes(6), start: 0 }");
    decoder.feed(b", and no header");
    let unknown = decoder.next_frame(&mut Vec::new());
    assert_eq!(format!("{unknown:?}"), "Err(UnknownPacket { .. })");
  }

  #[test]
  fn a_keepalive_with_a_payload_is_skipped_whole() {
    let mut decoder = FrameDecoder::new();
    decoder.feed(&[0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 7, 7, 7]);
    decoder.feed(&KEEPALIVE);
    assert_eq!(decode_all(&mut decoder), [Frame::Keepalive, Frame::Keepalive]);
  }
}
