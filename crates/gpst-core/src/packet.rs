use std::{fmt, ops::Deref};

/// A packet with room before it for the GPST or ESP header and after it for
/// the ESP trailer, so that neither costs a copy.
#[derive(Clone, PartialEq, Eq)]
pub struct Packet {
  buf: Vec<u8>,
  start: usize,
}

impl Packet {
  /// Room for the largest header: SPI, sequence number and a CBC IV.
  pub const HEADROOM: usize = 24;
  /// Room for the largest ESP trailer: padding, its length, the next
  /// header and the longest MAC, with a block to spare.
  pub const TAILROOM: usize = 81;

  /// A copy of `data` with head- and tailroom.
  pub fn new(data: &[u8]) -> Packet {
    let mut buf = Vec::with_capacity(Self::HEADROOM.saturating_add(data.len()).saturating_add(Self::TAILROOM));
    buf.resize(Self::HEADROOM, 0);
    buf.extend_from_slice(data);
    Packet {
      buf,
      start: Self::HEADROOM,
    }
  }

  pub fn data(&self) -> &[u8] {
    self.buf.get(self.start..).unwrap_or_default()
  }

  pub fn data_mut(&mut self) -> &mut [u8] {
    self.buf.get_mut(self.start..).unwrap_or_default()
  }

  pub fn len(&self) -> usize {
    self.buf.len().saturating_sub(self.start)
  }

  /// The memory it holds, room included.
  #[cfg(any(test, fuzzing))]
  pub fn capacity(&self) -> usize {
    self.buf.capacity()
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// Puts `header` before the data, in the headroom while it lasts.
  pub fn push_front(&mut self, header: &[u8]) {
    match self.start.checked_sub(header.len()) {
      Some(start) => {
        if let Some(room) = self.buf.get_mut(start..self.start) {
          room.copy_from_slice(header);
        }
        self.start = start;
      }
      None => {
        let mut buf = Vec::with_capacity(header.len().saturating_add(self.buf.len()));
        buf.extend_from_slice(header);
        buf.extend_from_slice(self.data());
        self.buf = buf;
        self.start = 0;
      }
    }
  }

  /// Removes `len` bytes from the front; false if there are fewer.
  pub fn pull_front(&mut self, len: usize) -> bool {
    match self.start.checked_add(len) {
      Some(start) if start <= self.buf.len() => {
        self.start = start;
        true
      }
      _ => false,
    }
  }

  /// Appends `tail` to the data, in the tailroom while it lasts.
  pub fn extend(&mut self, tail: &[u8]) {
    self.buf.extend_from_slice(tail);
  }

  /// Keeps the first `len` bytes of the data.
  pub fn truncate(&mut self, len: usize) {
    self.buf.truncate(self.start.saturating_add(len));
  }

  pub fn to_vec(&self) -> Vec<u8> {
    self.data().to_vec()
  }
}

impl fmt::Debug for Packet {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Packet({} bytes)", self.len())
  }
}

/// Bytes from a connection or a program. Their `Debug` shows only how many
/// there are: they may hold keys or a report.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl From<Vec<u8>> for Bytes {
  fn from(bytes: Vec<u8>) -> Bytes {
    Bytes(bytes)
  }
}

impl Deref for Bytes {
  type Target = [u8];

  fn deref(&self) -> &[u8] {
    &self.0
  }
}

impl fmt::Debug for Bytes {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Bytes({})", self.0.len())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn headers_go_into_the_headroom() {
    let mut packet = Packet::new(b"payload");
    let capacity = packet.buf.capacity();
    packet.push_front(&[1; 16]);
    packet.push_front(&[2; 8]);
    packet.extend(&[3; 20]);
    assert_eq!(packet.buf.capacity(), capacity, "no new allocation");
    assert_eq!(packet.len(), 8 + 16 + 7 + 20);
    assert!(packet.pull_front(24));
    assert_eq!(packet.data().get(..7), Some(&b"payload"[..]));
    packet.truncate(7);
    assert_eq!(packet.data(), b"payload");
    assert!(!packet.pull_front(8));
  }

  #[test]
  fn a_header_beyond_the_headroom_still_fits() {
    let mut packet = Packet::new(b"x");
    packet.push_front(&[7; 30]);
    assert_eq!(packet.len(), 31);
    assert_eq!(packet.data().last(), Some(&b'x'));
  }

  #[test]
  fn the_debug_form_shows_no_content() {
    assert_eq!(format!("{:?}", Packet::new(b"secret")), "Packet(6 bytes)");
    assert_eq!(format!("{:?}", Bytes(b"secret".to_vec())), "Bytes(6)");
  }
}
