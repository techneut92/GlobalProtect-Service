//! GPST frames: the 16-byte header and the packet that carry the tunnel over
//! TLS (`gpst.c:2455-2526`, `:2653-2665`).

/// The magic that starts every frame.
pub const MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
/// The header's length.
pub const HEADER: usize = 16;

/// The keepalive and dead peer detection frame, which the gateway answers
/// with the same bytes.
pub const KEEPALIVE: [u8; HEADER] = [0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// A decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
  /// Ethertype 0, with its header as sent.
  Keepalive([u8; HEADER]),
  /// Ethertype 0x0800 or 0x86DD.
  Data { ethertype: u16, packet: Vec<u8> },
}

/// What ends a tunnel: a frame that is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
  BadMagic([u8; HEADER]),
  UnknownEthertype(u16),
}

/// The frame that carries `packet`, with the ethertype its first nibble
/// gives.
pub fn data(packet: &[u8]) -> Vec<u8> {
  let ethertype: u16 = if packet.first().is_some_and(|byte| byte >> 4 == 6) {
    0x86dd
  } else {
    0x0800
  };
  let mut frame = Vec::with_capacity(HEADER + packet.len());
  frame.extend(MAGIC);
  frame.extend(ethertype.to_be_bytes());
  frame.extend((packet.len() as u16).to_be_bytes());
  frame.extend(1u32.to_le_bytes());
  frame.extend(0u32.to_le_bytes());
  frame.extend(packet);
  frame
}

/// Decodes frames from a byte stream, whatever its reads.
#[derive(Debug, Default)]
pub struct FrameDecoder {
  buffer: Vec<u8>,
}

impl FrameDecoder {
  pub fn push(&mut self, data: &[u8]) {
    self.buffer.extend_from_slice(data);
  }

  /// The next whole frame; `None` until one is there.
  pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
    if self.buffer.len() < HEADER {
      return Ok(None);
    }
    let header: [u8; HEADER] = self.buffer[..HEADER].try_into().unwrap();
    if header[..4] != MAGIC {
      return Err(FrameError::BadMagic(header));
    }
    let ethertype = u16::from_be_bytes([header[4], header[5]]);
    let length = usize::from(u16::from_be_bytes([header[6], header[7]]));
    if self.buffer.len() < HEADER + length {
      return Ok(None);
    }
    let frame = match ethertype {
      0 => Frame::Keepalive(header),
      0x0800 | 0x86dd => Frame::Data {
        ethertype,
        packet: self.buffer[HEADER..HEADER + length].to_vec(),
      },
      other => return Err(FrameError::UnknownEthertype(other)),
    };
    self.buffer.drain(..HEADER + length);
    Ok(Some(frame))
  }

  /// Whether bytes of an unfinished frame wait.
  pub fn is_empty(&self) -> bool {
    self.buffer.is_empty()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn frames_decode_over_any_split_of_the_stream() {
    let mut stream = data(&[0x45, 1, 2, 3]);
    stream.extend(KEEPALIVE);
    stream.extend(data(&[0x60; 40]));
    for split in 1..stream.len() {
      let mut decoder = FrameDecoder::default();
      let mut frames = Vec::new();
      for chunk in stream.chunks(split) {
        decoder.push(chunk);
        while let Some(frame) = decoder.next_frame().unwrap() {
          frames.push(frame);
        }
      }
      assert!(decoder.is_empty());
      assert_eq!(
        frames,
        [
          Frame::Data {
            ethertype: 0x0800,
            packet: vec![0x45, 1, 2, 3]
          },
          Frame::Keepalive(KEEPALIVE),
          Frame::Data {
            ethertype: 0x86dd,
            packet: vec![0x60; 40]
          },
        ],
        "split {split}"
      );
    }
  }

  #[test]
  fn a_data_frame_has_openconnects_header() {
    assert_eq!(
      data(&[0x45, 0])[..HEADER],
      [0x1a, 0x2b, 0x3c, 0x4d, 8, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0]
    );
  }

  #[test]
  fn a_bad_magic_or_ethertype_is_an_error() {
    let mut decoder = FrameDecoder::default();
    decoder.push(&[0; HEADER]);
    assert!(matches!(decoder.next_frame(), Err(FrameError::BadMagic(_))));
    let mut decoder = FrameDecoder::default();
    let mut frame = data(&[0x45]);
    frame[4] = 0x12;
    decoder.push(&frame);
    assert_eq!(decoder.next_frame(), Err(FrameError::UnknownEthertype(0x1200)));
  }
}
