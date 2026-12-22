//! The ESP keys a configuration brings (`oc/gpst.c:429-450`, `:676-711`), and
//! whether they are usable (design §3.5).

use std::fmt;

use zeroize::Zeroize;

use super::suite::{Cipher, Mac, Suite};
use crate::Line;

/// openconnect's key buffers hold 64 bytes.
pub const MAX_KEY: usize = 64;

/// A key as the configuration gave it. Its `Debug` hides it, and its memory
/// is cleared on drop.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Key(pub Vec<u8>);

impl Drop for Key {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

impl fmt::Debug for Key {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Key({} bytes)", self.0.len())
  }
}

/// What one `<ipsec>` element gave. A field is None when its element is
/// missing, names something unknown or does not parse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipsec {
  pub udp_port: Option<u16>,
  pub cipher: Option<Cipher>,
  pub mac: Option<Mac>,
  pub spi_out: Option<u32>,
  pub spi_in: Option<u32>,
  pub enc_out: Option<Key>,
  pub enc_in: Option<Key>,
  pub mac_out: Option<Key>,
  pub mac_in: Option<Key>,
}

/// One direction's keys, cut or filled to what the suite takes.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectionKeys {
  pub enc: Vec<u8>,
  pub salt: [u8; 4],
  pub mac: Vec<u8>,
}

impl Drop for DirectionKeys {
  fn drop(&mut self) {
    self.enc.zeroize();
    self.salt.zeroize();
    self.mac.zeroize();
  }
}

impl fmt::Debug for DirectionKeys {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "DirectionKeys(<redacted>)")
  }
}

/// A usable pair of security associations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspKeys {
  pub suite: Suite,
  pub spi_out: u32,
  pub spi_in: u32,
  pub outbound: DirectionKeys,
  pub inbound: DirectionKeys,
}

fn non_empty(key: Option<&Key>) -> Option<&[u8]> {
  key.map(|key| key.0.as_slice()).filter(|key| !key.is_empty())
}

impl EspKeys {
  /// The keys of `ipsec`, when they are usable: a known cipher with both
  /// encryption keys and both SPIs, plus, except for GCM, a known MAC with
  /// both MAC keys. Short keys and a missing GCM salt are logged at debug.
  pub fn from_ipsec(ipsec: &Ipsec, lines: &mut Vec<Line>) -> Option<EspKeys> {
    let cipher = ipsec.cipher?;
    let suite = Suite::new(cipher, ipsec.mac)?;
    let spi_out = ipsec.spi_out?;
    let spi_in = ipsec.spi_in?;
    let enc_out = non_empty(ipsec.enc_out.as_ref())?;
    let enc_in = non_empty(ipsec.enc_in.as_ref())?;
    let (mac_out, mac_in) = if suite.is_gcm() {
      (&[][..], &[][..])
    } else {
      (non_empty(ipsec.mac_out.as_ref())?, non_empty(ipsec.mac_in.as_ref())?)
    };
    let mut short = false;
    let mut unsalted = false;
    let mut direction = |enc: &[u8], mac: &[u8]| {
      let key_len = suite.key_len();
      let mut key = enc.get(..key_len).unwrap_or(enc).to_vec();
      short |= key.len() < key_len;
      key.resize(key_len, 0);
      let mut salt = [0u8; 4];
      if suite.is_gcm() {
        let given = enc.get(key_len..).unwrap_or_default();
        let given = given.get(..4).unwrap_or(given);
        unsalted |= given.len() < 4;
        if let Some(start) = salt.get_mut(..given.len()) {
          start.copy_from_slice(given);
        }
      }
      DirectionKeys {
        enc: key,
        salt,
        mac: mac.to_vec(),
      }
    };
    let outbound = direction(enc_out, mac_out);
    let inbound = direction(enc_in, mac_in);
    if short {
      lines.push(Line::debug(format!(
        "ESP encryption key shorter than the {} bytes {} takes; the rest is zeros",
        suite.key_len(),
        suite.enc_algo()
      )));
    }
    if unsalted {
      lines.push(Line::debug(
        "ESP encryption key without the 4-byte GCM salt; the salt is zeros",
      ));
    }
    Some(EspKeys {
      suite,
      spi_out,
      spi_in,
      outbound,
      inbound,
    })
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  fn key(bytes: &[u8]) -> Option<Key> {
    Some(Key(bytes.to_vec()))
  }

  fn cbc() -> Ipsec {
    Ipsec {
      udp_port: Some(4501),
      cipher: Some(Cipher::Aes128Cbc),
      mac: Some(Mac::Sha1),
      spi_out: Some(0x1a2b3c4d),
      spi_in: Some(0x5e6f7a8b),
      enc_out: key(&[1; 16]),
      enc_in: key(&[2; 16]),
      mac_out: key(&[3; 20]),
      mac_in: key(&[4; 20]),
    }
  }

  #[test]
  fn directions_are_not_mixed_up() {
    let keys = EspKeys::from_ipsec(&cbc(), &mut Vec::new()).unwrap();
    assert_eq!(keys.suite, Suite::Aes128CbcSha1);
    assert_eq!((keys.spi_out, keys.spi_in), (0x1a2b3c4d, 0x5e6f7a8b));
    assert_eq!(keys.outbound.enc, [1; 16]);
    assert_eq!(keys.inbound.enc, [2; 16]);
    assert_eq!(keys.outbound.mac, [3; 20]);
    assert_eq!(keys.inbound.mac, [4; 20]);
  }

  #[test]
  fn any_missing_part_makes_the_keys_unusable() {
    let parts: [fn(&mut Ipsec); 8] = [
      |ipsec| ipsec.cipher = None,
      |ipsec| ipsec.mac = None,
      |ipsec| ipsec.spi_out = None,
      |ipsec| ipsec.spi_in = None,
      |ipsec| ipsec.enc_out = None,
      |ipsec| ipsec.enc_in = key(&[]),
      |ipsec| ipsec.mac_out = None,
      |ipsec| ipsec.mac_in = None,
    ];
    for (part, remove) in parts.iter().enumerate() {
      let mut ipsec = cbc();
      remove(&mut ipsec);
      assert_eq!(EspKeys::from_ipsec(&ipsec, &mut Vec::new()), None, "part {part}");
    }
  }

  #[test]
  fn gcm_needs_no_mac_and_carries_4_salt_bytes() {
    let mut ipsec = cbc();
    ipsec.cipher = Some(Cipher::Aes128Gcm(16));
    ipsec.mac = None;
    ipsec.mac_out = None;
    ipsec.enc_out = key(&[[5; 16].as_slice(), &[0xa1, 0xa2, 0xa3, 0xa4]].concat());
    ipsec.enc_in = key(&[[6; 16].as_slice(), &[0xb1, 0xb2, 0xb3, 0xb4, 0xff]].concat());
    let mut lines = Vec::new();
    let keys = EspKeys::from_ipsec(&ipsec, &mut lines).unwrap();
    assert_eq!(keys.suite, Suite::Aes128Gcm16);
    assert_eq!(keys.outbound.enc, [5; 16]);
    assert_eq!(keys.outbound.salt, [0xa1, 0xa2, 0xa3, 0xa4]);
    assert_eq!(keys.inbound.salt, [0xb1, 0xb2, 0xb3, 0xb4]);
    assert!(keys.outbound.mac.is_empty());
    assert!(lines.is_empty());
  }

  #[test]
  fn a_long_key_is_cut_and_a_short_one_zero_filled_and_logged() {
    let mut ipsec = cbc();
    ipsec.enc_out = key(&[7; 32]);
    ipsec.enc_in = key(&[8; 10]);
    ipsec.mac_out = key(&[9; 64]);
    let mut lines = Vec::new();
    let keys = EspKeys::from_ipsec(&ipsec, &mut lines).unwrap();
    assert_eq!(keys.outbound.enc, [7; 16]);
    assert_eq!(keys.inbound.enc, [[8; 10].as_slice(), &[0; 6]].concat());
    assert_eq!(keys.outbound.mac.len(), 64, "a MAC key keeps its own length");
    assert_eq!(keys.inbound.mac.len(), 20);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].level, crate::Level::Debug);

    let mut gcm = ipsec.clone();
    gcm.cipher = Some(Cipher::Aes256Gcm);
    gcm.enc_out = key(&[1; 34]);
    gcm.enc_in = key(&[1; 36]);
    let mut lines = Vec::new();
    let keys = EspKeys::from_ipsec(&gcm, &mut lines).unwrap();
    assert_eq!(keys.outbound.salt, [1, 1, 0, 0]);
    assert_eq!(lines.len(), 1, "the missing salt, once");
  }

  #[test]
  fn keys_hide_in_debug() {
    let keys = EspKeys::from_ipsec(&cbc(), &mut Vec::new()).unwrap();
    let text = format!("{keys:?} {:?}", cbc());
    assert!(!text.contains("[1, 1"), "{text}");
    assert!(text.contains("Key(16 bytes)"));
  }
}
