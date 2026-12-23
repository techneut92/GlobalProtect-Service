//! ESP as the gateway seals and opens it, on OpenSSL, independent of the
//! engines under test.

use openssl::{
  hash::MessageDigest,
  memcmp,
  pkey::PKey,
  sign::Signer,
  symm::{self, Cipher, Crypter, Mode},
};

use crate::frame;

/// The ESP suites a gateway can choose, as openconnect parses them
/// (`gpst.c:359-392`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
  Aes128CbcMd5,
  Aes128CbcSha1,
  Aes128CbcSha256,
  Aes256CbcMd5,
  Aes256CbcSha1,
  Aes256CbcSha256,
  Aes128Gcm16,
  Aes128Gcm12,
  Aes128Gcm8,
  Aes256Gcm16,
}

/// The length of the GCM salt at the end of the encryption key.
pub const GCM_SALT: usize = 4;

impl Suite {
  pub const ALL: [Suite; 10] = [
    Suite::Aes128CbcMd5,
    Suite::Aes128CbcSha1,
    Suite::Aes128CbcSha256,
    Suite::Aes256CbcMd5,
    Suite::Aes256CbcSha1,
    Suite::Aes256CbcSha256,
    Suite::Aes128Gcm16,
    Suite::Aes128Gcm12,
    Suite::Aes128Gcm8,
    Suite::Aes256Gcm16,
  ];

  /// The value of `<enc-algo>`.
  pub fn enc_algo(self) -> &'static str {
    match self {
      Suite::Aes128CbcMd5 | Suite::Aes128CbcSha1 | Suite::Aes128CbcSha256 => "aes-128-cbc",
      Suite::Aes256CbcMd5 | Suite::Aes256CbcSha1 | Suite::Aes256CbcSha256 => "aes-256-cbc",
      Suite::Aes128Gcm16 => "aes-128-gcm",
      Suite::Aes128Gcm12 => "aes128gcm12",
      Suite::Aes128Gcm8 => "aes128gcm8",
      Suite::Aes256Gcm16 => "aes-256-gcm",
    }
  }

  /// The value of `<hmac-algo>`; none with GCM.
  pub fn hmac_algo(self) -> Option<&'static str> {
    match self {
      Suite::Aes128CbcMd5 | Suite::Aes256CbcMd5 => Some("md5"),
      Suite::Aes128CbcSha1 | Suite::Aes256CbcSha1 => Some("sha1"),
      Suite::Aes128CbcSha256 | Suite::Aes256CbcSha256 => Some("sha256"),
      Suite::Aes128Gcm16 | Suite::Aes128Gcm12 | Suite::Aes128Gcm8 | Suite::Aes256Gcm16 => None,
    }
  }

  pub fn is_gcm(self) -> bool {
    self.hmac_algo().is_none()
  }

  /// The AES key length.
  pub fn cipher_key_len(self) -> usize {
    match self {
      Suite::Aes128CbcMd5
      | Suite::Aes128CbcSha1
      | Suite::Aes128CbcSha256
      | Suite::Aes128Gcm16
      | Suite::Aes128Gcm12
      | Suite::Aes128Gcm8 => 16,
      Suite::Aes256CbcMd5 | Suite::Aes256CbcSha1 | Suite::Aes256CbcSha256 | Suite::Aes256Gcm16 => 32,
    }
  }

  /// The length of `<ekey-*>`: the AES key, and with GCM the salt after it.
  pub fn enc_key_len(self) -> usize {
    self.cipher_key_len() + if self.is_gcm() { GCM_SALT } else { 0 }
  }

  /// The length of `<akey-*>`; 0 with GCM.
  pub fn mac_key_len(self) -> usize {
    match self.hmac_algo() {
      Some("md5") => 16,
      Some("sha1") => 20,
      Some(_) => 32,
      None => 0,
    }
  }

  /// The length of the truncated MAC, or of the GCM tag.
  pub fn icv_len(self) -> usize {
    match self {
      Suite::Aes128CbcMd5 | Suite::Aes128CbcSha1 | Suite::Aes256CbcMd5 | Suite::Aes256CbcSha1 => 12,
      Suite::Aes128CbcSha256 | Suite::Aes256CbcSha256 => 16,
      Suite::Aes128Gcm16 | Suite::Aes256Gcm16 => 16,
      Suite::Aes128Gcm12 => 12,
      Suite::Aes128Gcm8 => 8,
    }
  }

  /// The length of the IV on the wire.
  pub fn iv_len(self) -> usize {
    if self.is_gcm() { 8 } else { 16 }
  }

  /// The SPI, the sequence number and the IV.
  pub fn header_len(self) -> usize {
    8 + self.iv_len()
  }

  fn cipher(self) -> Cipher {
    match (self.cipher_key_len(), self.is_gcm()) {
      (16, false) => Cipher::aes_128_cbc(),
      (_, false) => Cipher::aes_256_cbc(),
      (16, true) => Cipher::aes_128_gcm(),
      (_, true) => Cipher::aes_256_gcm(),
    }
  }

  fn digest(self) -> Option<MessageDigest> {
    match self.hmac_algo()? {
      "md5" => Some(MessageDigest::md5()),
      "sha1" => Some(MessageDigest::sha1()),
      _ => Some(MessageDigest::sha256()),
    }
  }
}

/// One direction of an ESP security association.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sa {
  pub spi: u32,
  pub suite: Suite,
  /// `<ekey-*>`, the GCM salt included.
  pub enc_key: Vec<u8>,
  /// `<akey-*>`; empty with GCM.
  pub mac_key: Vec<u8>,
}

/// Why a datagram did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
  /// Too short for the header and the ICV.
  Short,
  /// The MAC or the tag did not match.
  Forged,
  /// Authentic, but its ciphertext or trailer is malformed.
  Malformed,
}

/// An authentic datagram's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
  pub spi: u32,
  pub seq: u32,
  pub next_header: u8,
  pub inner: Vec<u8>,
}

/// The sequence numbers that came under one SA, in the 64-packet window RFC
/// 4303 prefers (§3.4.3). An SA counts from 1 (§3.3.3), so 0 is never new.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
  highest: u32,
  /// Bit n stands for `highest - n`.
  seen: u64,
}

impl Default for ReplayWindow {
  fn default() -> Self {
    ReplayWindow { highest: 0, seen: 1 }
  }
}

impl ReplayWindow {
  /// Whether `seq`, of an authentic datagram, is new; if so, it is taken.
  pub fn accept(&mut self, seq: u32) -> bool {
    if seq > self.highest {
      self.seen = self.seen.checked_shl(seq - self.highest).unwrap_or(0) | 1;
      self.highest = seq;
      return true;
    }
    let Some(bit) = 1u64.checked_shl(self.highest - seq) else {
      return false;
    };
    let new = self.seen & bit == 0;
    self.seen |= bit;
    new
  }
}

/// Seals and opens ESP for the gateway, and frames its packets over TLS. The
/// gateway's own implementation is [`OpensslEsp`]; a test may plug in another
/// one.
pub trait EspCodec: Send {
  /// The datagram that carries `inner` under `sa` with `seq` and `iv`, whose
  /// length is the suite's IV length.
  fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8>;

  /// `datagram`'s contents, after its SPI was found to be `sa`'s.
  fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError>;

  /// The GPST frame that carries `packet` over TLS.
  fn frame(&mut self, packet: &[u8]) -> Vec<u8> {
    frame::data(packet)
  }
}

/// ESP on OpenSSL: AES-CBC with a truncated HMAC, MAC over the header and
/// the ciphertext, or AES-GCM with the SPI and the sequence number as AAD and
/// the salt and the IV as the nonce (RFC 4106).
#[derive(Debug, Default, Clone, Copy)]
pub struct OpensslEsp;

impl EspCodec for OpensslEsp {
  fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
    let suite = sa.suite;
    assert_eq!(iv.len(), suite.iv_len(), "the IV of {suite:?}");
    let mut packet = Vec::with_capacity(suite.header_len() + inner.len() + 18 + suite.icv_len());
    packet.extend(sa.spi.to_be_bytes());
    packet.extend(seq.to_be_bytes());
    packet.extend(iv);
    let key = &sa.enc_key[..suite.cipher_key_len()];
    if suite.is_gcm() {
      let pad = (4 - (inner.len() + 2) % 4) % 4;
      let plain = trailer(inner, pad, next_header);
      let mut tag = vec![0; suite.icv_len()];
      let sealed = symm::encrypt_aead(
        suite.cipher(),
        key,
        Some(&gcm_nonce(sa, iv)),
        &packet[..8],
        &plain,
        &mut tag,
      )
      .unwrap();
      packet.extend(sealed);
      packet.extend(tag);
    } else {
      let pad = 15 - (inner.len() + 1) % 16;
      let plain = trailer(inner, pad, next_header);
      packet.extend(cbc(suite, Mode::Encrypt, key, iv, &plain));
      let mac = hmac(sa, &packet);
      packet.extend(&mac[..suite.icv_len()]);
    }
    packet
  }

  fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError> {
    let suite = sa.suite;
    let header = suite.header_len();
    let icv = suite.icv_len();
    if datagram.len() <= header + icv {
      return Err(OpenError::Short);
    }
    let (signed, tag) = datagram.split_at(datagram.len() - icv);
    let iv = &signed[8..header];
    let key = &sa.enc_key[..suite.cipher_key_len()];
    let plain = if suite.is_gcm() {
      symm::decrypt_aead(
        suite.cipher(),
        key,
        Some(&gcm_nonce(sa, iv)),
        &signed[..8],
        &signed[header..],
        tag,
      )
      .map_err(|_| OpenError::Forged)?
    } else {
      if !memcmp::eq(&hmac(sa, signed)[..icv], tag) {
        return Err(OpenError::Forged);
      }
      let sealed = &signed[header..];
      if sealed.len() % 16 != 0 {
        return Err(OpenError::Malformed);
      }
      cbc(suite, Mode::Decrypt, key, iv, sealed)
    };
    let [.., pad, next_header] = plain[..] else {
      return Err(OpenError::Malformed);
    };
    let inner_len = plain
      .len()
      .checked_sub(2 + usize::from(pad))
      .ok_or(OpenError::Malformed)?;
    let padding = &plain[inner_len..plain.len() - 2];
    if !suite.is_gcm()
      && !padding
        .iter()
        .zip(1u16..)
        .all(|(byte, expected)| u16::from(*byte) == expected)
    {
      return Err(OpenError::Malformed);
    }
    Ok(Opened {
      spi: u32::from_be_bytes(signed[..4].try_into().unwrap()),
      seq: u32::from_be_bytes(signed[4..8].try_into().unwrap()),
      next_header,
      inner: plain[..inner_len].to_vec(),
    })
  }
}

/// `inner`, the padding bytes `1..=pad`, the pad length and the next header.
fn trailer(inner: &[u8], pad: usize, next_header: u8) -> Vec<u8> {
  let mut plain = Vec::with_capacity(inner.len() + pad + 2);
  plain.extend(inner);
  plain.extend((1..=pad).map(|byte| byte as u8));
  plain.push(pad as u8);
  plain.push(next_header);
  plain
}

fn gcm_nonce(sa: &Sa, iv: &[u8]) -> Vec<u8> {
  let key_len = sa.suite.cipher_key_len();
  let mut salt = [0; GCM_SALT];
  let available = sa.enc_key.len().saturating_sub(key_len).min(GCM_SALT);
  salt[..available].copy_from_slice(&sa.enc_key[key_len..key_len + available]);
  [&salt[..], iv].concat()
}

fn cbc(suite: Suite, mode: Mode, key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
  let mut crypter = Crypter::new(suite.cipher(), mode, key, Some(iv)).unwrap();
  crypter.pad(false);
  let mut out = vec![0; data.len() + 16];
  let mut len = crypter.update(data, &mut out).unwrap();
  len += crypter.finalize(&mut out[len..]).unwrap();
  out.truncate(len);
  out
}

fn hmac(sa: &Sa, data: &[u8]) -> Vec<u8> {
  let digest = sa.suite.digest().expect("a MAC suite");
  let key = PKey::hmac(&sa.mac_key).unwrap();
  let mut signer = Signer::new(digest, &key).unwrap();
  signer.update(data).unwrap();
  signer.sign_to_vec().unwrap()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sa(suite: Suite, fill: u8) -> Sa {
    Sa {
      spi: 0x1234_5678,
      suite,
      enc_key: (0..suite.enc_key_len()).map(|i| fill ^ i as u8).collect(),
      mac_key: (0..suite.mac_key_len()).map(|i| fill.wrapping_add(i as u8)).collect(),
    }
  }

  #[test]
  fn every_suite_opens_what_it_seals_with_the_wire_layout_openconnect_expects() {
    for suite in Suite::ALL {
      let sa = sa(suite, 0x5a);
      let iv: Vec<u8> = (0..suite.iv_len() as u8).collect();
      for len in [0, 1, 13, 14, 15, 16, 17, 84, 1400] {
        let inner: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let packet = OpensslEsp.seal(&sa, 7, &iv, &inner, 4);
        assert_eq!(packet[..4], 0x1234_5678u32.to_be_bytes());
        assert_eq!(packet[4..8], 7u32.to_be_bytes());
        assert_eq!(&packet[8..suite.header_len()], &iv[..]);
        let sealed = packet.len() - suite.header_len() - suite.icv_len();
        let block = if suite.is_gcm() { 4 } else { 16 };
        assert_eq!(sealed % block, 0, "{suite:?} {len}");
        assert!(sealed >= len + 2 && sealed < len + 2 + block, "{suite:?} {len}");
        let opened = OpensslEsp.open(&sa, &packet).unwrap();
        assert_eq!(
          opened,
          Opened {
            spi: 0x1234_5678,
            seq: 7,
            next_header: 4,
            inner
          },
          "{suite:?} {len}"
        );
      }
    }
  }

  #[test]
  fn a_flipped_byte_or_another_key_fails_authentication() {
    for suite in Suite::ALL {
      let sa = sa(suite, 1);
      let iv = vec![9; suite.iv_len()];
      let packet = OpensslEsp.seal(&sa, 1, &iv, b"an inner packet", 41);
      for at in [0, 5, 8, suite.header_len(), packet.len() - 1] {
        let mut flipped = packet.clone();
        flipped[at] ^= 0x80;
        assert_eq!(
          OpensslEsp.open(&sa, &flipped),
          Err(OpenError::Forged),
          "{suite:?} at {at}"
        );
      }
      let other = self::sa(suite, 2);
      assert_eq!(OpensslEsp.open(&other, &packet), Err(OpenError::Forged), "{suite:?}");
      assert_eq!(
        OpensslEsp.open(&sa, &packet[..suite.header_len() + suite.icv_len()]),
        Err(OpenError::Short)
      );
    }
  }

  #[test]
  fn the_cbc_mac_covers_the_header_and_is_truncated() {
    let sa = sa(Suite::Aes128CbcSha1, 3);
    let packet = OpensslEsp.seal(&sa, 2, &[4; 16], b"x", 4);
    let (signed, mac) = packet.split_at(packet.len() - 12);
    assert_eq!(&hmac(&sa, signed)[..12], mac);
    assert_eq!(hmac(&sa, signed).len(), 20);
  }

  #[test]
  fn cbc_padding_is_counted_from_1_and_checked() {
    let sa = sa(Suite::Aes256CbcSha256, 4);
    let iv = [5; 16];
    let packet = OpensslEsp.seal(&sa, 3, &iv, &[0xee; 10], 4);
    let key = &sa.enc_key[..32];
    let plain = cbc(sa.suite, Mode::Decrypt, key, &iv, &packet[24..packet.len() - 16]);
    assert_eq!(plain[10..], [1, 2, 3, 4, 4, 4]);

    let mut bad = plain.clone();
    bad[11] = 7;
    let mut forged = packet[..24].to_vec();
    forged.extend(cbc(sa.suite, Mode::Encrypt, key, &iv, &bad));
    let mac = hmac(&sa, &forged);
    forged.extend(&mac[..16]);
    assert_eq!(OpensslEsp.open(&sa, &forged), Err(OpenError::Malformed));
  }

  #[test]
  fn the_gcm_nonce_is_the_salt_then_the_wire_iv() {
    let sa = sa(Suite::Aes128Gcm16, 6);
    let iv = [1, 2, 3, 4, 5, 6, 7, 8];
    let packet = OpensslEsp.seal(&sa, 9, &iv, b"abcd", 4);
    let nonce = [&sa.enc_key[16..20], &iv[..]].concat();
    let (signed, tag) = packet.split_at(packet.len() - 16);
    let plain = symm::decrypt_aead(
      Cipher::aes_128_gcm(),
      &sa.enc_key[..16],
      Some(&nonce),
      &signed[..8],
      &signed[16..],
      tag,
    )
    .unwrap();
    assert_eq!(plain, [b'a', b'b', b'c', b'd', 1, 2, 2, 4]);
  }
}
