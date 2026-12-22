//! The security associations of one configuration: `Outbound::seal` ports
//! `construct_esp_packet` (`oc/esp.c:153-205`) and `Inbound::open` the
//! receive path in P0018's order (`oc/esp.c:207-221`, `:296-398`), with the
//! cryptography of GnuTLS's build (`oc/gnutls-esp.c`) on RustCrypto.
//! `Inbound::unpack` takes a data packet out of LZO (`:412-430`).

use std::{
  fmt,
  mem::{Discriminant, discriminant},
};

use aes::{
  Aes128, Aes256, Block,
  cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit, array::Array},
};
use aes_gcm::{
  AeadInOut, AesGcm,
  aead::consts::{U8, U12, U16},
};
use hmac::{Hmac, Mac as _};
use md5::Md5;
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{
  keys::{DirectionKeys, EspKeys},
  lzo,
  replay::ReplayWindow,
  suite::{Mac, Suite},
};
use crate::{
  Line, Packet,
  rng::{Rng, RngError},
};

/// From this sequence number on, the core asks for a rekey (design §3.7).
pub const SEQ_REKEY: u64 = (1 << 32) - (1 << 20);
/// The sequence number that is never sent: no ESP goes out from here on.
pub const SEQ_END: u64 = (1 << 32) - 1;

const BLOCK: usize = 16;
/// The padding bytes `seal` adds: `1, 2, ...`, at most a block less one.
const PAD: [u8; 15] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// Blocks decrypted together, which the AES backends do in parallel.
const PARALLEL: usize = 8;

/// The next header of a packet compressed with LZO.
pub const NEXT_HEADER_LZO: u8 = 5;

/// The next header of a tunnelled packet: 41 for IPv6, else 4.
pub fn next_header_of(packet: &[u8]) -> u8 {
  if packet.first().map(|byte| byte >> 4) == Some(6) {
    41
  } else {
    4
  }
}

/// Why a security association could not be set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaError {
  /// A key does not have the length its cipher takes.
  Key,
  /// The random number generator failed to give the first CBC IV.
  Rng,
}

impl fmt::Display for SaError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      SaError::Key => f.write_str("ESP key of the wrong length"),
      SaError::Rng => f.write_str("Failed to generate initial IV for ESP"),
    }
  }
}

impl From<RngError> for SaError {
  fn from(_: RngError) -> SaError {
    SaError::Rng
  }
}

/// Why a packet was not sealed. It does not count as sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
  /// The sequence numbers are used up.
  Exhausted,
  /// The random number generator failed to give the GCM IV.
  Rng,
  /// The cipher refused the packet: an IV of the wrong length, or a packet
  /// beyond the AEAD's limits.
  Cipher,
}

impl fmt::Display for SealError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      SealError::Exhausted => f.write_str("ESP sequence numbers used up"),
      SealError::Rng => f.write_str("Failed to generate ESP GCM IV"),
      SealError::Cipher => f.write_str("Failed to encrypt ESP packet"),
    }
  }
}

/// Why a datagram was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
  /// No longer than the header and the ICV: dropped without a count.
  Short,
  /// Under another SPI than the current inbound one.
  UnknownSpi(u32),
  /// Not authentic.
  Forged,
  /// Authentic, but old or repeated.
  Stale(u32),
  /// Authentic and new, but its trailer or its contents are not what the
  /// engine takes.
  Malformed(Malformed),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
  /// Not IPv4 (4), IPv6 (41) or a packet compressed with LZO (5), at the end
  /// of `len` bytes of payload.
  NextHeader { next_header: u8, len: usize },
  /// GCM: no packet is left before the padding.
  Short,
  /// The same with CBC, and this pad length.
  PadLength(u8),
  /// CBC pad bytes other than `1, 2, ...`.
  PadBytes,
  /// Not one whole LZO stream of a packet within the limit.
  Lzo,
}

impl fmt::Display for Malformed {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Malformed::NextHeader { next_header, len } => write!(
        f,
        "Received ESP packet of {len} bytes with unrecognised payload type {next_header:02x}"
      ),
      Malformed::Short => f.write_str("Short ESP GCM packet"),
      Malformed::PadLength(padlen) => write!(f, "Invalid padding length {padlen:02x} in ESP"),
      Malformed::PadBytes => f.write_str("Invalid padding bytes in ESP"),
      Malformed::Lzo => f.write_str("LZO decompression of ESP packet failed"),
    }
  }
}

/// The datagrams an inbound security association took and dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InboundCounts {
  pub packets: u64,
  pub unknown_spi: u64,
  pub last_unknown_spi: u32,
  pub forged: u64,
  pub stale: u64,
  pub malformed: u64,
}

/// An authentic, new datagram's contents.
#[derive(PartialEq, Eq)]
pub struct Opened {
  pub seq: u32,
  pub next_header: u8,
  /// The inner packet as it came: compressed, if the next header is
  /// [`NEXT_HEADER_LZO`].
  pub packet: Packet,
  /// What followed the inner packet: see [`lzo::decode`].
  after: [u8; lzo::AFTER],
}

/// Without what followed the packet: bytes that the gateway encrypted.
impl fmt::Debug for Opened {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Opened")
      .field("seq", &self.seq)
      .field("next_header", &self.next_header)
      .field("packet", &self.packet)
      .finish_non_exhaustive()
  }
}

enum Aes {
  A128(Aes128),
  A256(Aes256),
}

impl Aes {
  fn new(key: &[u8]) -> Result<Aes, SaError> {
    match key.len() {
      16 => Aes128::new_from_slice(key).map(Aes::A128),
      _ => Aes256::new_from_slice(key).map(Aes::A256),
    }
    .map_err(|_| SaError::Key)
  }

  fn encrypt(&self, block: &mut Block) {
    match self {
      Aes::A128(aes) => aes.encrypt_block(block),
      Aes::A256(aes) => aes.encrypt_block(block),
    }
  }

  fn decrypt_blocks(&self, blocks: &mut [Block]) {
    match self {
      Aes::A128(aes) => aes.decrypt_blocks(blocks),
      Aes::A256(aes) => aes.decrypt_blocks(blocks),
    }
  }
}

/// A keyed HMAC, cloned for each packet.
enum Hmacs {
  Md5(Hmac<Md5>),
  Sha1(Hmac<Sha1>),
  Sha256(Hmac<Sha256>),
}

impl Hmacs {
  fn new(mac: Mac, key: &[u8]) -> Result<Hmacs, SaError> {
    let hmac = match mac {
      Mac::Md5 => Hmac::new_from_slice(key).map(Hmacs::Md5),
      Mac::Sha1 => Hmac::new_from_slice(key).map(Hmacs::Sha1),
      Mac::Sha256 => Hmac::new_from_slice(key).map(Hmacs::Sha256),
    };
    hmac.map_err(|_| SaError::Key)
  }

  /// The whole MAC of `data`, in a buffer of the longest one.
  fn compute(&self, data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut put = |mac: &[u8]| out.iter_mut().zip(mac).for_each(|(out, byte)| *out = *byte);
    match self {
      Hmacs::Md5(hmac) => put(&hmac.clone().chain_update(data).finalize().into_bytes()),
      Hmacs::Sha1(hmac) => put(&hmac.clone().chain_update(data).finalize().into_bytes()),
      Hmacs::Sha256(hmac) => put(&hmac.clone().chain_update(data).finalize().into_bytes()),
    }
    out
  }

  /// Whether `tag` is the start of the MAC of `data`, compared in constant
  /// time.
  fn verify(&self, data: &[u8], tag: &[u8]) -> bool {
    match self {
      Hmacs::Md5(hmac) => hmac.clone().chain_update(data).verify_truncated_left(tag),
      Hmacs::Sha1(hmac) => hmac.clone().chain_update(data).verify_truncated_left(tag),
      Hmacs::Sha256(hmac) => hmac.clone().chain_update(data).verify_truncated_left(tag),
    }
    .is_ok()
  }
}

/// AES-GCM with a 12-byte nonce and the suite's ICV.
enum Gcm {
  A128T16(AesGcm<Aes128, U12, U16>),
  A128T12(AesGcm<Aes128, U12, U12>),
  A128T8(AesGcm<Aes128, U12, U8>),
  A256T16(AesGcm<Aes256, U12, U16>),
}

macro_rules! with_gcm {
  ($gcm:expr, $aead:ident => $body:expr) => {
    match $gcm {
      Gcm::A128T16($aead) => $body,
      Gcm::A128T12($aead) => $body,
      Gcm::A128T8($aead) => $body,
      Gcm::A256T16($aead) => $body,
    }
  };
}

impl Gcm {
  fn new(suite: Suite, key: &[u8]) -> Result<Gcm, SaError> {
    let gcm = match (suite.key_len(), suite.icv_len()) {
      (16, 12) => AesGcm::new_from_slice(key).map(Gcm::A128T12),
      (16, 8) => AesGcm::new_from_slice(key).map(Gcm::A128T8),
      (16, _) => AesGcm::new_from_slice(key).map(Gcm::A128T16),
      _ => AesGcm::new_from_slice(key).map(Gcm::A256T16),
    };
    gcm.map_err(|_| SaError::Key)
  }

  /// Encrypts `data` in place; the tag goes into `tag`, which has the ICV's
  /// length.
  fn seal(&self, nonce: [u8; 12], aad: &[u8], data: &mut [u8], tag: &mut [u8]) -> bool {
    let nonce = Array::from(nonce);
    with_gcm!(self, aead => match aead.encrypt_inout_detached(&nonce, aad, data.into()) {
      Ok(full) if full.len() == tag.len() => {
        tag.copy_from_slice(&full);
        true
      }
      _ => false,
    })
  }

  /// Decrypts `data` in place when `tag` authenticates it, in constant
  /// time; otherwise leaves it.
  fn open(&self, nonce: [u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
    let nonce = Array::from(nonce);
    with_gcm!(self, aead => match Array::try_from(tag) {
      Ok(tag) => aead.decrypt_inout_detached(&nonce, aad, data.into(), &tag).is_ok(),
      Err(_) => false,
    })
  }
}

enum Cipher {
  Cbc { aes: Aes, mac: Hmacs },
  Gcm { gcm: Gcm, salt: Zeroizing<[u8; 4]> },
}

impl Cipher {
  fn new(suite: Suite, keys: &DirectionKeys) -> Result<Cipher, SaError> {
    if keys.enc.len() != suite.key_len() {
      return Err(SaError::Key);
    }
    match suite.mac() {
      Some(mac) => Ok(Cipher::Cbc {
        aes: Aes::new(&keys.enc)?,
        mac: Hmacs::new(mac, &keys.mac)?,
      }),
      None => Ok(Cipher::Gcm {
        gcm: Gcm::new(suite, &keys.enc)?,
        salt: Zeroizing::new(keys.salt),
      }),
    }
  }
}

fn xor(block: &mut Block, with: &Block) {
  block.iter_mut().zip(with.iter()).for_each(|(byte, with)| *byte ^= with);
}

/// CBC from `iv` over whole blocks; gives the last ciphertext block, where
/// the chain goes on.
fn cbc_encrypt(aes: &Aes, iv: [u8; BLOCK], data: &mut [u8]) -> Block {
  let (blocks, _) = Block::slice_as_chunks_mut(data);
  let mut chain = Block::from(iv);
  for block in blocks {
    xor(block, &chain);
    aes.encrypt(block);
    chain = *block;
  }
  chain
}

fn cbc_decrypt(aes: &Aes, iv: [u8; BLOCK], data: &mut [u8]) {
  let (blocks, _) = Block::slice_as_chunks_mut(data);
  let mut chain = Block::from(iv);
  for chunk in blocks.chunks_mut(PARALLEL) {
    let mut sealed = [Block::default(); PARALLEL];
    sealed
      .iter_mut()
      .zip(chunk.iter())
      .for_each(|(sealed, block)| *sealed = *block);
    aes.decrypt_blocks(chunk);
    for (block, sealed) in chunk.iter_mut().zip(sealed.iter()) {
      xor(block, &chain);
      chain = *sealed;
    }
  }
}

/// `N` bytes of `data` from `at`.
fn array<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
  data.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// Appends `padlen` padding bytes, the pad length and the next header.
fn trailer(packet: &mut Packet, padlen: usize, next_header: u8) {
  packet.extend(PAD.get(..padlen).unwrap_or_default());
  packet.extend(&[padlen as u8, next_header]);
}

/// The client-to-gateway security association: it seals tunnel packets for
/// the UDP socket.
pub struct Outbound {
  suite: Suite,
  spi: u32,
  next_seq: u64,
  /// The CBC chain: the IV of the next packet.
  iv: [u8; BLOCK],
  cipher: Cipher,
}

impl fmt::Debug for Outbound {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "Outbound({:?}, spi 0x{:08x}, next seq {})",
      self.suite, self.spi, self.next_seq
    )
  }
}

impl Outbound {
  /// The association for `keys` under `spi`. With CBC, the chain starts at a
  /// random IV from `rng`, as `openconnect_setup_esp_keys` draws one.
  pub fn new(suite: Suite, spi: u32, keys: &DirectionKeys, rng: &mut dyn Rng) -> Result<Outbound, SaError> {
    let cipher = Cipher::new(suite, keys)?;
    let mut iv = [0u8; BLOCK];
    if !suite.is_gcm() {
      rng.fill(&mut iv)?;
    }
    Ok(Outbound {
      suite,
      spi,
      next_seq: 1,
      iv,
      cipher,
    })
  }

  pub fn suite(&self) -> Suite {
    self.suite
  }

  pub fn spi(&self) -> u32 {
    self.spi
  }

  /// The sequence number of the next packet; one more than the packets
  /// sealed so far.
  pub fn next_seq(&self) -> u64 {
    self.next_seq
  }

  #[cfg(test)]
  pub fn set_next_seq(&mut self, next_seq: u64) {
    self.next_seq = next_seq;
  }

  /// Whether the sequence numbers have reached the mark at which the core
  /// asks for a rekey.
  pub fn wants_rekey(&self) -> bool {
    self.next_seq >= SEQ_REKEY
  }

  /// Whether no more packets can be sealed.
  pub fn exhausted(&self) -> bool {
    self.next_seq >= SEQ_END
  }

  /// Seals `packet` in place into the datagram for the UDP socket.
  /// `next_header` is the packet's own unless given, as for probes. With
  /// GCM, each packet takes 8 fresh bytes of `rng` as its IV; when that
  /// fails, the packet is dropped with openconnect's line, its sequence
  /// number spent.
  pub fn seal(
    &mut self,
    mut packet: Packet,
    next_header: Option<u8>,
    rng: &mut dyn Rng,
    lines: &mut Vec<Line>,
  ) -> Result<Packet, SealError> {
    if self.exhausted() {
      return Err(SealError::Exhausted);
    }
    let seq = self.next_seq as u32;
    self.next_seq = self.next_seq.saturating_add(1);
    let next_header = next_header.unwrap_or_else(|| next_header_of(packet.data()));
    self.pad(&mut packet, next_header);
    match &self.cipher {
      Cipher::Cbc { aes, mac } => {
        let (datagram, next_iv) = self.seal_cbc(aes, mac, packet, seq, self.iv);
        self.iv = next_iv;
        Ok(datagram)
      }
      Cipher::Gcm { gcm, salt } => {
        let mut iv = [0u8; 8];
        if rng.fill(&mut iv).is_err() {
          lines.push(Line::error(SealError::Rng.to_string()));
          return Err(SealError::Rng);
        }
        self.seal_gcm(gcm, salt, packet, seq, iv)
      }
    }
  }

  /// The datagram that [`seal`](Self::seal) gives `packet` with `seq` and
  /// `iv`, which has the suite's IV length; the association's own state
  /// stays as it is.
  pub fn seal_with_iv(&self, mut packet: Packet, next_header: u8, seq: u32, iv: &[u8]) -> Result<Packet, SealError> {
    self.pad(&mut packet, next_header);
    self.seal_payload(packet, seq, iv)
  }

  /// The datagram for a whole `payload`, trailer included. The peer holds
  /// the keys too, so it may send one that [`seal`](Self::seal) never builds.
  pub(crate) fn seal_payload(&self, payload: Packet, seq: u32, iv: &[u8]) -> Result<Packet, SealError> {
    match &self.cipher {
      Cipher::Cbc { aes, mac } => {
        let iv = iv.try_into().map_err(|_| SealError::Cipher)?;
        Ok(self.seal_cbc(aes, mac, payload, seq, iv).0)
      }
      Cipher::Gcm { gcm, salt } => {
        let iv = iv.try_into().map_err(|_| SealError::Cipher)?;
        self.seal_gcm(gcm, salt, payload, seq, iv)
      }
    }
  }

  /// openconnect's padding and the trailer: whole blocks, which GCM counts
  /// from its 8-byte IV on.
  fn pad(&self, packet: &mut Packet, next_header: u8) {
    let padlen = if self.suite.is_gcm() {
      let aligned = packet.len().saturating_add(2).saturating_add(self.suite.iv_len()) % BLOCK;
      BLOCK.saturating_sub(aligned) % BLOCK
    } else {
      15usize.saturating_sub(packet.len().saturating_add(1) % BLOCK)
    };
    trailer(packet, padlen, next_header);
  }

  /// Encrypt, then MAC over SPI, sequence number, IV and ciphertext. The
  /// next IV is the AES encryption, in the continuing chain, of the first
  /// block of the whole MAC, as in GnuTLS's build (`oc/gnutls-esp.c:410-416`).
  fn seal_cbc(&self, aes: &Aes, mac: &Hmacs, mut packet: Packet, seq: u32, iv: [u8; BLOCK]) -> (Packet, [u8; BLOCK]) {
    let last = cbc_encrypt(aes, iv, packet.data_mut());
    packet.push_front(&iv);
    packet.push_front(&seq.to_be_bytes());
    packet.push_front(&self.spi.to_be_bytes());
    let full = mac.compute(packet.data());
    packet.extend(full.get(..self.suite.icv_len()).unwrap_or_default());
    let mut next = Block::from(array::<BLOCK>(&full, 0).unwrap_or_default());
    xor(&mut next, &last);
    aes.encrypt(&mut next);
    (packet, next.into())
  }

  /// RFC 4106: the nonce is the salt and the IV, the AAD the SPI and the
  /// sequence number, and the tag is cut to the ICV.
  fn seal_gcm(
    &self,
    gcm: &Gcm,
    salt: &[u8; 4],
    mut packet: Packet,
    seq: u32,
    iv: [u8; 8],
  ) -> Result<Packet, SealError> {
    let mut aad = [0u8; 8];
    aad
      .iter_mut()
      .zip(self.spi.to_be_bytes().into_iter().chain(seq.to_be_bytes()))
      .for_each(|(aad, byte)| *aad = byte);
    let mut tag = [0u8; 16];
    let tag = tag.get_mut(..self.suite.icv_len()).unwrap_or_default();
    if !gcm.seal(nonce(salt, iv), &aad, packet.data_mut(), tag) {
      return Err(SealError::Cipher);
    }
    packet.extend(tag);
    packet.push_front(&iv);
    packet.push_front(&aad);
    Ok(packet)
  }
}

fn nonce(salt: &[u8; 4], iv: [u8; 8]) -> [u8; 12] {
  let mut nonce = [0u8; 12];
  nonce
    .iter_mut()
    .zip(salt.iter().copied().chain(iv))
    .for_each(|(nonce, byte)| *nonce = byte);
  nonce
}

/// The gateway-to-client security association: it opens datagrams from the
/// UDP socket.
pub struct Inbound {
  suite: Suite,
  spi: u32,
  window: ReplayWindow,
  cipher: Cipher,
  counts: InboundCounts,
  /// The kinds of malformed packets that had their line.
  reported: Vec<Discriminant<Malformed>>,
}

impl fmt::Debug for Inbound {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "Inbound({:?}, spi 0x{:08x}, {:?})",
      self.suite, self.spi, self.counts
    )
  }
}

impl Inbound {
  pub fn new(suite: Suite, spi: u32, keys: &DirectionKeys) -> Result<Inbound, SaError> {
    Ok(Inbound {
      suite,
      spi,
      window: ReplayWindow::new(),
      cipher: Cipher::new(suite, keys)?,
      counts: InboundCounts::default(),
      reported: Vec::new(),
    })
  }

  pub fn suite(&self) -> Suite {
    self.suite
  }

  pub fn spi(&self) -> u32 {
    self.spi
  }

  pub fn counts(&self) -> InboundCounts {
    self.counts
  }

  pub fn window(&self) -> &ReplayWindow {
    &self.window
  }

  /// Opens `datagram` in place: its length, its SPI, its authenticity, the
  /// replay window, then its trailer. Only an authentic datagram moves the
  /// window.
  pub fn open(&mut self, datagram: Packet) -> Result<Opened, Dropped> {
    let result = self.open_counted(datagram);
    let counts = &mut self.counts;
    match &result {
      Ok(_) => counts.packets = counts.packets.saturating_add(1),
      Err(Dropped::Short) => {}
      Err(Dropped::UnknownSpi(spi)) => {
        counts.unknown_spi = counts.unknown_spi.saturating_add(1);
        counts.last_unknown_spi = *spi;
      }
      Err(Dropped::Forged) => counts.forged = counts.forged.saturating_add(1),
      Err(Dropped::Stale(_)) => counts.stale = counts.stale.saturating_add(1),
      Err(Dropped::Malformed(_)) => counts.malformed = counts.malformed.saturating_add(1),
    }
    result
  }

  /// The data packet in what [`Inbound::open`] gave, of at most `limit`
  /// bytes (see [`receive_mtu`](super::mtu::receive_mtu)) if it is
  /// compressed. Probe answers and the health come before this: openconnect
  /// looks for them in the packet as it came.
  ///
  /// A packet that does not decompress counts as malformed instead of taken.
  /// So does one that decompresses to nothing.
  pub fn unpack(&mut self, opened: Opened, limit: usize) -> Result<Packet, Dropped> {
    if opened.next_header != NEXT_HEADER_LZO {
      return Ok(opened.packet);
    }
    let decoded = lzo::decode(opened.packet.data(), &opened.after, limit);
    if decoded.errors == 0 && decoded.unread == 0 && !decoded.output.is_empty() {
      return Ok(Packet::new(&decoded.output));
    }
    self.counts.packets = self.counts.packets.saturating_sub(1);
    self.counts.malformed = self.counts.malformed.saturating_add(1);
    Err(Dropped::Malformed(Malformed::Lzo))
  }

  /// openconnect's line for a malformed packet, once for each kind: the
  /// gateway could fill the log with them.
  pub fn report(&mut self, dropped: &Dropped) -> Option<Line> {
    let Dropped::Malformed(malformed) = dropped else {
      return None;
    };
    let kind = discriminant(malformed);
    if self.reported.contains(&kind) {
      return None;
    }
    self.reported.push(kind);
    Some(Line::error(malformed.to_string()))
  }

  fn open_counted(&mut self, mut datagram: Packet) -> Result<Opened, Dropped> {
    let iv_len = self.suite.iv_len();
    let header = iv_len.saturating_add(8);
    let icv = self.suite.icv_len();
    let len = datagram.len();
    let Some(payload_end) = len.checked_sub(icv).filter(|end| *end > header) else {
      return Err(Dropped::Short);
    };
    let data = datagram.data();
    let spi = array::<4>(data, 0).map(u32::from_be_bytes).ok_or(Dropped::Short)?;
    if spi != self.spi {
      return Err(Dropped::UnknownSpi(spi));
    }
    let seq = array::<4>(data, 4).map(u32::from_be_bytes).ok_or(Dropped::Short)?;
    match &self.cipher {
      Cipher::Cbc { aes, mac } => {
        let (signed, tag) = data.split_at_checked(payload_end).ok_or(Dropped::Short)?;
        if !mac.verify(signed, tag) {
          return Err(Dropped::Forged);
        }
        let iv = array::<BLOCK>(data, 8).ok_or(Dropped::Short)?;
        let sealed = datagram.data_mut().get_mut(header..payload_end).ok_or(Dropped::Short)?;
        if !sealed.len().is_multiple_of(BLOCK) {
          return Err(Dropped::Forged);
        }
        cbc_decrypt(aes, iv, sealed);
      }
      Cipher::Gcm { gcm, salt } => {
        let aad = array::<8>(data, 0).ok_or(Dropped::Short)?;
        let iv = array::<8>(data, 8).ok_or(Dropped::Short)?;
        let mut tag = [0u8; 16];
        let tag = tag.get_mut(..icv).ok_or(Dropped::Short)?;
        tag.copy_from_slice(data.get(payload_end..).ok_or(Dropped::Short)?);
        let sealed = datagram.data_mut().get_mut(header..payload_end).ok_or(Dropped::Short)?;
        if !gcm.open(nonce(salt, iv), &aad, sealed, tag) {
          return Err(Dropped::Forged);
        }
      }
    }
    if !self.window.accept(seq) {
      return Err(Dropped::Stale(seq));
    }
    let payload = datagram.data().get(header..payload_end).unwrap_or_default();
    let (inner_len, next_header) = self.trailer(payload)?;
    datagram.pull_front(header);
    let after = array(datagram.data(), inner_len).unwrap_or_default();
    datagram.truncate(inner_len);
    Ok(Opened {
      seq,
      next_header,
      packet: datagram,
      after,
    })
  }

  /// The length of the inner packet and its next header, as
  /// `oc/esp.c:328-398` reads the trailer. GCM's pad bytes are not checked.
  fn trailer(&self, payload: &[u8]) -> Result<(usize, u8), Dropped> {
    let next_header = *payload.last().ok_or(Dropped::Malformed(Malformed::Short))?;
    if ![4, 41, NEXT_HEADER_LZO].contains(&next_header) {
      let len = payload.len();
      return Err(Dropped::Malformed(Malformed::NextHeader { next_header, len }));
    }
    let [.., padlen, _] = *payload else {
      return Err(Dropped::Malformed(Malformed::Short));
    };
    let no_packet = if self.suite.is_gcm() {
      Malformed::Short
    } else {
      Malformed::PadLength(padlen)
    };
    let padlen = usize::from(padlen);
    let Some(inner_len) = payload
      .len()
      .checked_sub(padlen.saturating_add(2))
      .filter(|len| *len > 0)
    else {
      return Err(Dropped::Malformed(no_packet));
    };
    if !self.suite.is_gcm() {
      // A gateway may pad by more than the least that fills a block.
      let pad = payload
        .get(inner_len..inner_len.saturating_add(padlen))
        .unwrap_or_default();
      if pad.iter().zip(1..=u8::MAX).any(|(byte, expected)| *byte != expected) {
        return Err(Dropped::Malformed(Malformed::PadBytes));
      }
    }
    Ok((inner_len, next_header))
  }
}

/// The client's two associations for a configuration's `keys`: outbound
/// under `<c2s-spi>`, inbound under `<s2c-spi>`.
pub fn install(keys: &EspKeys, rng: &mut dyn Rng) -> Result<(Outbound, Inbound), SaError> {
  Ok((
    Outbound::new(keys.suite, keys.spi_out, &keys.outbound, rng)?,
    Inbound::new(keys.suite, keys.spi_in, &keys.inbound)?,
  ))
}

#[cfg(test)]
#[allow(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]
mod tests {
  use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr},
  };

  use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
  use zeroize::ZeroizeOnDrop;

  use super::*;
  use crate::{
    esp::Probe,
    esp::keys::{Ipsec, Key},
    esp::suite::Cipher as SuiteCipher,
    fuzzing::{CountingRng, test_keys},
  };

  const SPI: u32 = 0x6400_0001;

  fn hex(text: &str) -> Vec<u8> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (0..text.len())
      .step_by(2)
      .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
      .collect()
  }

  /// Gives the bytes it holds, then fails.
  struct Queue(VecDeque<u8>);

  impl Queue {
    fn of(bytes: &[u8]) -> Queue {
      Queue(bytes.iter().copied().collect())
    }
  }

  impl Rng for Queue {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
      if self.0.len() < out.len() {
        return Err(RngError);
      }
      out.iter_mut().for_each(|byte| *byte = self.0.pop_front().unwrap());
      Ok(())
    }
  }

  /// Records what it gives.
  struct Recording(CountingRng, Vec<u8>);

  impl Rng for Recording {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
      self.0.fill(out)?;
      self.1.extend_from_slice(out);
      Ok(())
    }
  }

  const FIRST_IV: [u8; 16] = [0x11; 16];

  fn outbound(suite: Suite) -> Outbound {
    Outbound::new(suite, SPI, &test_keys(suite), &mut Queue::of(&FIRST_IV)).unwrap()
  }

  fn inbound(suite: Suite) -> Inbound {
    Inbound::new(suite, SPI, &test_keys(suite)).unwrap()
  }

  /// An IPv4-looking packet of `len` bytes.
  fn inner(len: usize) -> Vec<u8> {
    (0..len).map(|at| if at == 0 { 0x45 } else { at as u8 }).collect()
  }

  fn seal(out: &mut Outbound, packet: &[u8]) -> Vec<u8> {
    out
      .seal(Packet::new(packet), None, &mut CountingRng(7), &mut Vec::new())
      .unwrap()
      .to_vec()
  }

  fn header_len(suite: Suite) -> usize {
    8 + suite.iv_len()
  }

  /// The payload of an authentic datagram, decrypted with the bare
  /// primitives: the inner packet and its trailer.
  fn plaintext(suite: Suite, wire: &[u8]) -> Vec<u8> {
    let keys = test_keys(suite);
    let header = header_len(suite);
    let end = wire.len() - suite.icv_len();
    let mut payload = wire[header..end].to_vec();
    match Cipher::new(suite, &keys).unwrap() {
      Cipher::Cbc { aes, mac } => {
        assert!(mac.verify(&wire[..end], &wire[end..]));
        cbc_decrypt(&aes, wire[8..24].try_into().unwrap(), &mut payload);
      }
      Cipher::Gcm { gcm, salt } => {
        let nonce = nonce(&salt, wire[8..16].try_into().unwrap());
        assert!(gcm.open(nonce, &wire[..8], &mut payload, &wire[end..]));
      }
    }
    payload
  }

  /// An authentic datagram with any `payload`, which ends in the trailer:
  /// one that `seal` would never build.
  fn authentic(suite: Suite, seq: u32, payload: &[u8]) -> Vec<u8> {
    outbound(suite)
      .seal_payload(Packet::new(payload), seq, &FIRST_IV[..suite.iv_len()])
      .unwrap()
      .to_vec()
  }

  #[test]
  fn padding_follows_openconnect_for_cbc_and_gcm() {
    for suite in Suite::ALL {
      for len in 1..=70 {
        let packet = inner(len);
        let wire = seal(&mut outbound(suite), &packet);
        let payload = plaintext(suite, &wire);
        let padlen = if suite.is_gcm() {
          (16 - ((len + 2 + 8) % 16)) % 16
        } else {
          15 - ((len + 1) % 16)
        };
        let mut expected = packet.clone();
        expected.extend((1..=padlen).map(|byte| byte as u8));
        expected.extend([padlen as u8, 4]);
        assert_eq!(payload, expected, "{suite:?}, {len} bytes");
        let aligned = if suite.is_gcm() {
          payload.len() + 8
        } else {
          payload.len()
        };
        assert_eq!(aligned % 16, 0, "{suite:?}, {len} bytes");
      }
    }
  }

  #[test]
  fn the_next_header_is_4_or_41() {
    for suite in Suite::ALL {
      let ipv6 = [0x60, 0, 0, 0, 0, 0, 59, 64];
      for (packet, given, expected) in [
        (&inner(30)[..], None, 4),
        (&ipv6[..], None, 41),
        (&inner(30)[..], Some(41), 41),
        (&ipv6[..], Some(4), 4),
      ] {
        let mut out = outbound(suite);
        let wire = out
          .seal(Packet::new(packet), given, &mut CountingRng(1), &mut Vec::new())
          .unwrap()
          .to_vec();
        assert_eq!(*plaintext(suite, &wire).last().unwrap(), expected, "{suite:?}");
        let opened = inbound(suite).open(Packet::new(&wire)).unwrap();
        assert_eq!((opened.next_header, opened.packet.data()), (expected, packet));
      }
    }
  }

  #[test]
  fn the_first_sequence_number_is_1() {
    for suite in Suite::ALL {
      let mut out = outbound(suite);
      for seq in 1..=3u32 {
        let wire = seal(&mut out, &inner(20));
        assert_eq!(wire[..4], SPI.to_be_bytes());
        assert_eq!(wire[4..8], seq.to_be_bytes());
      }
      assert_eq!(out.next_seq(), 4);
    }
  }

  #[test]
  fn cbc_macs_cover_spi_sequence_iv_and_ciphertext_at_their_lengths() {
    let cbc = Suite::ALL.into_iter().filter(|suite| !suite.is_gcm());
    for suite in cbc {
      let keys = test_keys(suite);
      let wire = seal(&mut outbound(suite), &inner(40));
      let icv = match suite.mac().unwrap() {
        Mac::Md5 | Mac::Sha1 => 12,
        Mac::Sha256 => 16,
      };
      assert_eq!(suite.icv_len(), icv);
      assert_eq!(wire.len(), 24 + 48 + icv, "{suite:?}: header 24, IV in it");
      assert_eq!(wire[8..24], FIRST_IV);
      let signed = &wire[..wire.len() - icv];
      let full = match suite.mac().unwrap() {
        Mac::Md5 => Hmac::<Md5>::new_from_slice(&keys.mac)
          .unwrap()
          .chain_update(signed)
          .finalize()
          .into_bytes()
          .to_vec(),
        Mac::Sha1 => Hmac::<Sha1>::new_from_slice(&keys.mac)
          .unwrap()
          .chain_update(signed)
          .finalize()
          .into_bytes()
          .to_vec(),
        Mac::Sha256 => Hmac::<Sha256>::new_from_slice(&keys.mac)
          .unwrap()
          .chain_update(signed)
          .finalize()
          .into_bytes()
          .to_vec(),
      };
      assert_eq!(wire[wire.len() - icv..], full[..icv], "{suite:?}");
    }
  }

  /// The tag `aes-gcm`'s own 16-byte-tag cipher gives, independently of the
  /// association: the nonce is the salt then the wire IV, the AAD the SPI
  /// then the sequence number, and a shorter ICV is the tag's start.
  #[test]
  fn gcm_nonces_aads_and_icvs_are_rfc_4106s() {
    let gcm = Suite::ALL.into_iter().filter(|suite| suite.is_gcm());
    for suite in gcm {
      let keys = test_keys(suite);
      let packet = inner(40);
      let mut out = outbound(suite);
      seal(&mut out, &inner(3));
      let wire = seal(&mut out, &packet);
      let icv = suite.icv_len();
      let mut payload = packet.clone();
      // 40 bytes, 14 of padding, the trailer and the 8-byte IV make 64.
      let padlen = 14;
      payload.extend((1..=padlen).map(|byte| byte as u8));
      payload.extend([padlen as u8, 4]);
      let sealed = payload.len();
      assert_eq!(
        wire.len(),
        16 + sealed + icv,
        "{suite:?}: header 16, no MAC beside the ICV"
      );
      let mut nonce = keys.salt.to_vec();
      nonce.extend_from_slice(&wire[8..16]);
      let nonce = Nonce::<U12>::try_from(&nonce[..]).unwrap();
      let aad = [SPI.to_be_bytes(), 2u32.to_be_bytes()].concat();
      assert_eq!(wire[..8], aad);
      let tag = match suite.key_len() {
        16 => Aes128Gcm::new_from_slice(&keys.enc).unwrap().encrypt_inout_detached(
          &nonce,
          &aad,
          payload.as_mut_slice().into(),
        ),
        _ => Aes256Gcm::new_from_slice(&keys.enc).unwrap().encrypt_inout_detached(
          &nonce,
          &aad,
          payload.as_mut_slice().into(),
        ),
      }
      .unwrap();
      assert_eq!(wire[16..16 + sealed], payload, "{suite:?}");
      assert_eq!(wire[16 + sealed..], tag[..icv], "{suite:?}");
    }
  }

  /// `oc/gnutls-esp.c:410-416`: the next IV is AES of the first block of
  /// the whole MAC, chained on the last ciphertext block.
  #[test]
  fn cbc_ivs_chain_as_in_the_gnutls_build() {
    let cbc = Suite::ALL.into_iter().filter(|suite| !suite.is_gcm());
    for suite in cbc {
      let keys = test_keys(suite);
      let mut out = outbound(suite);
      let mut wire = seal(&mut out, &inner(33));
      for _ in 0..3 {
        let next = seal(&mut out, &inner(61));
        let icv = suite.icv_len();
        let signed = &wire[..wire.len() - icv];
        let full = Hmacs::new(suite.mac().unwrap(), &keys.mac).unwrap().compute(signed);
        let mut block = Block::default();
        let last = &signed[signed.len() - 16..];
        block
          .iter_mut()
          .enumerate()
          .for_each(|(at, byte)| *byte = full[at] ^ last[at]);
        match suite.key_len() {
          16 => Aes128::new_from_slice(&keys.enc).unwrap().encrypt_block(&mut block),
          _ => Aes256::new_from_slice(&keys.enc).unwrap().encrypt_block(&mut block),
        }
        assert_eq!(next[8..24], block[..], "{suite:?}");
        wire = next;
      }
    }
  }

  #[test]
  fn the_first_cbc_iv_comes_from_the_rng() {
    for suite in Suite::ALL {
      let keys = test_keys(suite);
      let result = Outbound::new(suite, SPI, &keys, &mut Queue::of(&[]));
      if suite.is_gcm() {
        let mut out = result.unwrap();
        let mut lines = Vec::new();
        let sealed = out.seal(Packet::new(&inner(20)), None, &mut Queue::of(&[]), &mut lines);
        assert_eq!(sealed.unwrap_err(), SealError::Rng);
        assert_eq!(lines, [Line::error("Failed to generate ESP GCM IV")]);
        assert_eq!(
          out.next_seq(),
          2,
          "the sequence number is spent, as openconnect spends it"
        );
      } else {
        assert_eq!(result.unwrap_err(), SaError::Rng);
        let mut out = outbound(suite);
        let sealed = out.seal(Packet::new(&inner(20)), None, &mut Queue::of(&[]), &mut Vec::new());
        assert!(sealed.is_ok(), "CBC takes nothing from the generator per packet");
      }
    }
  }

  #[test]
  fn the_gcm_iv_comes_from_the_rng() {
    let gcm = Suite::ALL.into_iter().filter(|suite| suite.is_gcm());
    for suite in gcm {
      let mut out = outbound(suite);
      let mut rng = Recording(CountingRng(u64::from(suite.icv_len() as u8)), Vec::new());
      let mut seen = HashSet::new();
      let packet = inner(28);
      for count in 0..10_000 {
        let wire = out
          .seal(Packet::new(&packet), None, &mut rng, &mut Vec::new())
          .unwrap()
          .to_vec();
        assert_eq!(rng.1.len(), (count + 1) * 8);
        assert_eq!(wire[8..16], rng.1[count * 8..], "{suite:?}, packet {count}");
        assert!(seen.insert(wire[8..16].to_vec()), "{suite:?}: an IV twice");
      }
    }
  }

  #[test]
  fn the_sequence_numbers_end_before_0xffffffff() {
    for suite in [Suite::Aes128CbcSha1, Suite::Aes256Gcm16] {
      let mut out = outbound(suite);
      out.next_seq = SEQ_REKEY - 1;
      assert!(!out.wants_rekey());
      seal(&mut out, &inner(20));
      assert!(out.wants_rekey(), "at 2^32 - 2^20");
      assert!(!out.exhausted());

      out.next_seq = SEQ_END - 1;
      let wire = seal(&mut out, &inner(20));
      assert_eq!(wire[4..8], [0xff, 0xff, 0xff, 0xfe]);
      assert!(out.exhausted());
      let refused = out.seal(Packet::new(&inner(20)), None, &mut CountingRng(1), &mut Vec::new());
      assert_eq!(refused.unwrap_err(), SealError::Exhausted);
      assert_eq!(out.next_seq(), SEQ_END, "0xffffffff is never sent");
    }
  }

  #[test]
  fn a_flipped_byte_fails_without_touching_the_window_or_another_count() {
    for suite in Suite::ALL {
      let mut out = outbound(suite);
      let mut sa = inbound(suite);
      let first = seal(&mut out, &inner(20));
      let wire = seal(&mut out, &inner(37));
      sa.open(Packet::new(&first)).unwrap();
      for at in 0..wire.len() {
        for bit in [0x01, 0x80] {
          let mut flipped = wire.clone();
          flipped[at] ^= bit;
          let (counts, window) = (sa.counts(), *sa.window());
          let mut expected = counts;
          let result = sa.open(Packet::new(&flipped)).unwrap_err();
          if at < 4 {
            let spi = SPI ^ (u32::from(bit) << (8 * (3 - at)));
            assert_eq!(result, Dropped::UnknownSpi(spi));
            expected.unknown_spi += 1;
            expected.last_unknown_spi = spi;
          } else {
            assert_eq!(result, Dropped::Forged, "{suite:?}, byte {at}");
            expected.forged += 1;
          }
          assert_eq!((sa.counts(), *sa.window()), (expected, window), "{suite:?}, byte {at}");
        }
      }
      let opened = sa.open(Packet::new(&wire)).unwrap();
      assert_eq!((opened.seq, opened.packet.data()), (2, &inner(37)[..]));
      assert_eq!(sa.counts().packets, 2);
    }
  }

  #[test]
  fn a_repeated_or_old_packet_is_stale_after_it_authenticates() {
    for suite in Suite::ALL {
      let mut out = outbound(suite);
      let mut sa = inbound(suite);
      let wires: Vec<Vec<u8>> = (0..70).map(|_| seal(&mut out, &inner(20))).collect();
      sa.open(Packet::new(&wires[0])).unwrap();
      assert_eq!(sa.open(Packet::new(&wires[0])).unwrap_err(), Dropped::Stale(1));
      sa.open(Packet::new(&wires[69])).unwrap();
      assert_eq!(
        sa.open(Packet::new(&wires[3])).unwrap_err(),
        Dropped::Stale(4),
        "beyond the window"
      );
      sa.open(Packet::new(&wires[5])).unwrap();
      let counts = sa.counts();
      assert_eq!((counts.packets, counts.stale, counts.forged), (3, 2, 0));
    }
  }

  #[test]
  fn short_datagrams_are_dropped_before_the_spi_and_not_counted() {
    for suite in Suite::ALL {
      let mut sa = inbound(suite);
      let wire = seal(&mut outbound(suite), &inner(20));
      for len in 0..=header_len(suite) + suite.icv_len() {
        assert_eq!(
          sa.open(Packet::new(&wire[..len])).unwrap_err(),
          Dropped::Short,
          "{suite:?}"
        );
        let stray = vec![0xee; len];
        assert_eq!(sa.open(Packet::new(&stray)).unwrap_err(), Dropped::Short);
      }
      assert_eq!(sa.counts(), InboundCounts::default());
      assert_eq!(
        sa.open(Packet::new(&wire[..wire.len() - 1])).unwrap_err(),
        Dropped::Forged
      );
    }
  }

  #[test]
  fn a_cbc_ciphertext_of_partial_blocks_is_forged() {
    let suite = Suite::Aes128CbcSha256;
    let mut sa = inbound(suite);
    let mut wire = authentic(suite, 1, &[0x45; 32]);
    let icv = suite.icv_len();
    // 17 bytes of "ciphertext" under a MAC that is right for them.
    wire.truncate(24 + 17);
    let full = Hmacs::new(Mac::Sha256, &test_keys(suite).mac).unwrap().compute(&wire);
    wire.extend_from_slice(&full[..icv]);
    assert_eq!(sa.open(Packet::new(&wire)).unwrap_err(), Dropped::Forged);
    assert_eq!(sa.window().next(), 0);
  }

  /// A payload of `inner(len)`, then `pad`, the pad length and the next
  /// header.
  fn payload(len: usize, pad: &[u8], padlen: u8, next_header: u8) -> Vec<u8> {
    let mut payload = inner(len);
    payload.extend_from_slice(pad);
    payload.extend([padlen, next_header]);
    payload
  }

  #[test]
  fn the_trailer_must_be_one_openconnect_takes() {
    for suite in Suite::ALL {
      let gcm = suite.is_gcm();
      // Lengths that fit each cipher's block rule.
      let (len, good): (usize, &[u8]) = if gcm { (19, &[1, 2, 3]) } else { (11, &[1, 2, 3]) };
      let long: Vec<u8> = (1..=26).collect();
      let longest: Vec<u8> = (1..=255).collect();
      let mut wrong = long.clone();
      wrong[20] = 0;
      let malformed = |next_header| {
        Err(Dropped::Malformed(Malformed::NextHeader {
          next_header,
          len: len + 5,
        }))
      };
      let no_packet = |padlen| {
        Err(Dropped::Malformed(if gcm {
          Malformed::Short
        } else {
          Malformed::PadLength(padlen)
        }))
      };
      let pad_bytes = Err(Dropped::Malformed(Malformed::PadBytes));
      let cases: Vec<(Vec<u8>, Result<usize, Dropped>)> = vec![
        (payload(len, good, 3, 4), Ok(len)),
        (payload(len, good, 3, 41), Ok(len)),
        (payload(len, good, 3, 5), Ok(len)),
        (payload(len, good, 3, 6), malformed(6)),
        (payload(len, good, 3, 0), malformed(0)),
        (payload(len, good, 3, 17), malformed(17)),
        (payload(len, &[1, 2, 9], 3, 4), if gcm { Ok(len) } else { pad_bytes }),
        (payload(len, &[0, 0, 0], 3, 4), if gcm { Ok(len) } else { pad_bytes }),
        (payload(len, good, (len + 3) as u8, 4), no_packet((len + 3) as u8)),
        (
          payload(len, good, (len + 2) as u8, 4),
          if gcm { Ok(1) } else { pad_bytes },
        ),
        (payload(len, good, 255, 4), no_packet(255)),
        // More padding than a block takes, up to the longest there is.
        (payload(20, &long, 26, 4), Ok(20)),
        (payload(15, &longest, 255, 41), Ok(15)),
        (payload(20, &wrong, 26, 4), if gcm { Ok(20) } else { pad_bytes }),
      ];
      let count = cases.len() as u64;
      let mut sa = inbound(suite);
      for (seq, (payload, expected)) in cases.into_iter().enumerate() {
        let seq = seq as u32 + 1;
        let result = sa
          .open(Packet::new(&authentic(suite, seq, &payload)))
          .map(|opened| opened.packet.len());
        assert_eq!(result, expected, "{suite:?}, case {seq}");
        assert_eq!(
          sa.window().next(),
          u64::from(seq) + 1,
          "an authentic packet moves the window"
        );
      }
      let counts = sa.counts();
      assert_eq!(counts.malformed + counts.packets, count);
    }
  }

  /// `oc/esp.c:362-391`.
  #[test]
  fn each_kind_of_malformed_packet_has_openconnects_line_once() {
    for suite in Suite::ALL {
      let unknown = (
        payload(27, &[1, 2, 3], 3, 0x3c),
        "Received ESP packet of 32 bytes with unrecognised payload type 3c",
      );
      let cases = if suite.is_gcm() {
        vec![unknown, (payload(27, &[1, 2, 3], 30, 4), "Short ESP GCM packet")]
      } else {
        vec![
          unknown,
          (payload(27, &[1, 2, 3], 30, 4), "Invalid padding length 1e in ESP"),
          (payload(27, &[1, 2, 4], 3, 4), "Invalid padding bytes in ESP"),
        ]
      };
      let mut sa = inbound(suite);
      let mut seq = 0;
      for round in 0..2 {
        for (payload, line) in &cases {
          seq += 1;
          let dropped = sa.open(Packet::new(&authentic(suite, seq, payload))).unwrap_err();
          let expected = (round == 0).then(|| Line::error(*line));
          assert_eq!(sa.report(&dropped), expected, "{suite:?}, round {round}");
        }
      }
      // Another value is no other kind.
      let other = sa.open(Packet::new(&authentic(suite, seq + 1, &payload(27, &[1, 2, 3], 3, 0))));
      assert_eq!(sa.report(&other.unwrap_err()), None);
      assert_eq!(sa.counts().malformed, u64::from(seq) + 1);
      for dropped in [
        Dropped::Short,
        Dropped::UnknownSpi(1),
        Dropped::Forged,
        Dropped::Stale(1),
      ] {
        assert_eq!(sa.report(&dropped), None);
      }
      let dropped = Dropped::Malformed(Malformed::Lzo);
      assert_eq!(sa.report(&dropped), Some(Line::error(LZO_FAILED)));
    }
  }

  /// `packet`, of at most 238 bytes, as an LZO stream: a run of literals and
  /// the end marker.
  fn compressed(packet: &[u8]) -> Vec<u8> {
    let mut stream = vec![17 + packet.len() as u8];
    stream.extend_from_slice(packet);
    stream.extend([17, 0, 0]);
    stream
  }

  fn sealed_lzo(out: &mut Outbound, stream: &[u8]) -> Packet {
    let packet = Packet::new(stream);
    out
      .seal(packet, Some(NEXT_HEADER_LZO), &mut CountingRng(7), &mut Vec::new())
      .unwrap()
  }

  const LIMIT: usize = 2048;
  const LZO_FAILED: &str = "LZO decompression of ESP packet failed";

  #[test]
  fn an_lzo_packet_opens_as_it_came_and_unpacks() {
    for suite in Suite::ALL {
      let (mut out, mut sa) = (outbound(suite), inbound(suite));
      for len in 1..=70 {
        let stream = compressed(&inner(len));
        let opened = sa.open(sealed_lzo(&mut out, &stream)).unwrap();
        assert_eq!(
          (opened.next_header, opened.packet.data()),
          (NEXT_HEADER_LZO, &stream[..])
        );
        let packet = sa.unpack(opened, LIMIT).unwrap();
        assert_eq!(packet.data(), inner(len), "{suite:?}");
      }
      let expected = InboundCounts {
        packets: 70,
        ..InboundCounts::default()
      };
      assert_eq!(sa.counts(), expected);
    }
  }

  #[test]
  fn the_debug_form_of_an_opened_packet_shows_no_content() {
    let opened = Opened {
      seq: 7,
      next_header: 4,
      packet: Packet::new(b"secret"),
      after: *b"abc",
    };
    assert_eq!(
      format!("{opened:?}"),
      "Opened { seq: 7, next_header: 4, packet: Packet(6 bytes), .. }"
    );
  }

  #[test]
  fn a_packet_that_is_not_compressed_unpacks_to_itself() {
    let suite = Suite::Aes128Gcm16;
    let (mut out, mut sa) = (outbound(suite), inbound(suite));
    for (packet, next_header) in [(inner(40), 4), (compressed(&inner(40)), 4), (vec![0x60; 40], 41)] {
      let opened = sa.open(Packet::new(&seal(&mut out, &packet))).unwrap();
      assert_eq!(opened.next_header, next_header);
      assert_eq!(sa.unpack(opened, 1).unwrap().data(), packet);
    }
    assert_eq!((sa.counts().packets, sa.counts().malformed), (3, 0));
  }

  #[test]
  fn an_lzo_packet_that_does_not_unpack_is_malformed_with_one_line_per_association() {
    let good = compressed(&inner(30));
    let with_more = [&good[..], &[0]].concat();
    let too_long = compressed(&inner(41));
    let streams: [(&str, &[u8]); 6] = [
      ("a packet as it is", &inner(30)),
      ("a stream cut short", &good[..good.len() - 2]),
      ("a byte after the end marker", &with_more),
      ("a byte beyond the limit", &too_long),
      ("nothing in it", &[17, 0, 0]),
      ("a back reference before the start", &[18, 0x45, 64 | 4, 0, 17, 0, 0]),
    ];
    for suite in Suite::ALL {
      let (mut out, mut sa) = (outbound(suite), inbound(suite));
      let mut lines = Vec::new();
      let opened = sa.open(sealed_lzo(&mut out, &compressed(&inner(40)))).unwrap();
      assert_eq!(sa.unpack(opened, 40).unwrap().data(), inner(40), "at the limit");
      for (number, (name, stream)) in (1..).zip(streams) {
        let opened = sa.open(sealed_lzo(&mut out, stream)).unwrap();
        let dropped = sa.unpack(opened, 40).unwrap_err();
        assert_eq!(dropped, Dropped::Malformed(Malformed::Lzo), "{suite:?}: {name}");
        lines.extend(sa.report(&dropped));
        let expected = InboundCounts {
          packets: 1,
          malformed: number,
          ..InboundCounts::default()
        };
        assert_eq!(sa.counts(), expected, "{suite:?}: {name}");
        assert_eq!(lines, [Line::error(LZO_FAILED)], "{suite:?}: {name}");
      }
      let opened = sa.open(sealed_lzo(&mut out, &good)).unwrap();
      assert!(sa.unpack(opened, 40).is_ok(), "{suite:?}: the next good one");
      assert_eq!((sa.counts().packets, lines.len()), (2, 1));

      let mut next = inbound(suite);
      let opened = next.open(sealed_lzo(&mut out, &with_more)).unwrap();
      let next_dropped = next.unpack(opened, 40).unwrap_err();
      lines.extend(next.report(&next_dropped));
      assert_eq!(lines.len(), 2, "the next association has a line of its own");
    }
  }

  /// openconnect's decoder reads on into the trailer, whose pad length of 0
  /// can stand for the last byte of the end marker.
  #[test]
  fn the_trailer_can_complete_the_end_marker() {
    for suite in Suite::ALL {
      let gcm = suite.is_gcm();
      let whole_blocks = if gcm { 3 } else { 11 };
      for len in 1..=16 {
        let mut stream = compressed(&inner(len));
        stream.pop();
        let mut sa = inbound(suite);
        let opened = sa.open(sealed_lzo(&mut outbound(suite), &stream)).unwrap();
        let packet = sa.unpack(opened, LIMIT);
        if len == whole_blocks {
          assert_eq!(packet.unwrap().data(), inner(len), "{suite:?}");
        } else {
          assert!(packet.is_err(), "{suite:?}, {len} bytes");
        }
      }
      if gcm {
        // The whole marker as pad bytes, which GCM does not check, after a
        // run of 9 literals that is not the first instruction's own form.
        let payload = [&[6][..], &inner(9), &[17, 0, 0], &[3, NEXT_HEADER_LZO]].concat();
        let mut sa = inbound(suite);
        let opened = sa.open(Packet::new(&authentic(suite, 1, &payload))).unwrap();
        assert_eq!(opened.packet.len(), 10);
        let packet = sa.unpack(opened, LIMIT).unwrap();
        assert_eq!(packet.data(), inner(9), "{suite:?}");
      }
    }
  }

  /// `oc/esp.c:394-412`: the probe check comes before the decompression.
  #[test]
  fn a_probe_answer_is_looked_for_in_the_packet_as_it_came() {
    let [device, target] = [[10, 0, 0, 2], [10, 99, 0, 1]].map(|address| IpAddr::V4(Ipv4Addr::from(address)));
    for suite in Suite::ALL {
      let probe = Probe::new(suite, device, target).unwrap();
      let mut answer = probe.packet(1, &mut CountingRng(1)).to_vec();
      answer[12..20].rotate_left(4);
      answer[20] = 0;
      let (mut out, mut sa) = (outbound(suite), inbound(suite));
      let opened = sa.open(sealed_lzo(&mut out, &answer)).unwrap();
      assert!(probe.is_answer(opened.packet.data()), "{suite:?}: labelled as LZO only");
      let opened = sa.open(sealed_lzo(&mut out, &compressed(&answer))).unwrap();
      assert!(!probe.is_answer(opened.packet.data()), "{suite:?}: compressed");
      let packet = sa.unpack(opened, LIMIT).unwrap();
      assert_eq!(packet.data(), answer);
    }
  }

  /// The keys a gateway would send: the inbound SPI and keys of one
  /// configuration, and the gateway's own association to seal with them.
  fn configuration(suite: Suite, spi_in: u32, seed: u8) -> (EspKeys, Outbound) {
    let key = |len: usize, salt: u8| Some(Key((0..len).map(|at| seed ^ salt ^ at as u8).collect()));
    let mac = suite.mac();
    let ipsec = Ipsec {
      udp_port: Some(4501),
      cipher: Some(suite.cipher()),
      mac,
      spi_out: Some(0x0100_0000 | u32::from(seed)),
      spi_in: Some(spi_in),
      enc_out: key(suite.key_len() + suite.salt_len(), 0x10),
      enc_in: key(suite.key_len() + suite.salt_len(), 0x20),
      mac_out: mac.and_then(|_| key(suite.mac_key_len(), 0x30)),
      mac_in: mac.and_then(|_| key(suite.mac_key_len(), 0x40)),
    };
    let keys = EspKeys::from_ipsec(&ipsec, &mut Vec::new()).unwrap();
    let gateway = Outbound::new(suite, spi_in, &keys.inbound, &mut Queue::of(&[0x33; 16])).unwrap();
    (keys, gateway)
  }

  #[test]
  fn no_packet_under_the_old_spi_after_new_keys() {
    for suite in [Suite::Aes128CbcSha1, Suite::Aes128Gcm16] {
      let (old, mut old_gateway) = configuration(suite, 0x1111_1111, 1);
      let (_, mut sa) = install(&old, &mut Queue::of(&[0; 16])).unwrap();
      sa.open(Packet::new(&seal(&mut old_gateway, &inner(20)))).unwrap();
      assert_eq!(sa.counts().packets, 1);

      let (new, mut new_gateway) = configuration(suite, 0x2222_2222, 2);
      let (_, mut sa) = install(&new, &mut Queue::of(&[0; 16])).unwrap();
      assert_eq!(
        sa.counts(),
        InboundCounts::default(),
        "the counts restart with new keys"
      );
      assert_eq!(sa.window().next(), 0);
      let stray = seal(&mut old_gateway, &inner(20));
      assert_eq!(
        sa.open(Packet::new(&stray)).unwrap_err(),
        Dropped::UnknownSpi(0x1111_1111)
      );
      let opened = sa.open(Packet::new(&seal(&mut new_gateway, &inner(20)))).unwrap();
      assert_eq!(opened.seq, 1);
      let counts = sa.counts();
      assert_eq!(
        (counts.packets, counts.unknown_spi, counts.last_unknown_spi),
        (1, 1, 0x1111_1111)
      );
    }
  }

  #[test]
  fn each_mac_key_is_used_at_its_own_length() {
    let suite = Suite::Aes128CbcSha1;
    for (out_len, in_len) in [(20, 20), (16, 32), (64, 1), (32, 20)] {
      let ipsec = Ipsec {
        udp_port: Some(4501),
        cipher: Some(SuiteCipher::Aes128Cbc),
        mac: Some(Mac::Sha1),
        spi_out: Some(1),
        spi_in: Some(2),
        enc_out: Some(Key(vec![1; 16])),
        enc_in: Some(Key(vec![2; 16])),
        mac_out: Some(Key((0..out_len).map(|at| at as u8).collect())),
        mac_in: Some(Key((0..in_len).map(|at| 0x80 | at as u8).collect())),
      };
      let keys = EspKeys::from_ipsec(&ipsec, &mut Vec::new()).unwrap();
      let (mut out, mut sa) = install(&keys, &mut Queue::of(&[0; 16])).unwrap();
      let wire = seal(&mut out, &inner(20));
      let signed = &wire[..wire.len() - 12];
      let full = Hmac::<Sha1>::new_from_slice(&ipsec.mac_out.as_ref().unwrap().0)
        .unwrap()
        .chain_update(signed)
        .finalize()
        .into_bytes();
      assert_eq!(
        wire[wire.len() - 12..],
        full[..12],
        "an outbound key of {out_len} bytes"
      );

      let mut gateway = Outbound::new(suite, 2, &keys.inbound, &mut Queue::of(&[0; 16])).unwrap();
      let from_gateway = seal(&mut gateway, &inner(20));
      let signed = &from_gateway[..from_gateway.len() - 12];
      let full = Hmac::<Sha1>::new_from_slice(&ipsec.mac_in.as_ref().unwrap().0)
        .unwrap()
        .chain_update(signed)
        .finalize()
        .into_bytes();
      assert_eq!(from_gateway[from_gateway.len() - 12..], full[..12]);
      assert!(
        sa.open(Packet::new(&from_gateway)).is_ok(),
        "an inbound key of {in_len} bytes"
      );
    }
  }

  #[test]
  fn keys_of_the_wrong_length_set_up_nothing() {
    let mut keys = test_keys(Suite::Aes256Gcm16);
    keys.enc.truncate(16);
    assert_eq!(Inbound::new(Suite::Aes256Gcm16, SPI, &keys).unwrap_err(), SaError::Key);
    let mut keys = test_keys(Suite::Aes128CbcMd5);
    keys.mac.clear();
    assert!(
      Inbound::new(Suite::Aes128CbcMd5, SPI, &keys).is_ok(),
      "HMAC takes any key length"
    );
  }

  /// Compiles only while each crate behind [`Cipher`] has its `zeroize`
  /// feature: the ciphers and the hashes that hold the keyed HMAC states
  /// clear themselves on drop.
  #[test]
  fn the_cipher_state_is_cleared_on_drop() {
    fn cleared<T: ZeroizeOnDrop>() {}
    cleared::<Aes128>();
    cleared::<Aes256>();
    cleared::<Md5>();
    cleared::<Sha1>();
    cleared::<Sha256>();
    cleared::<AesGcm<Aes128, U12, U16>>();
    cleared::<AesGcm<Aes256, U12, U16>>();
    cleared::<Zeroizing<[u8; 4]>>();
    cleared::<Key>();
  }

  // Known answers.

  /// RFC 3602, cases 1 to 4.
  #[test]
  fn aes_cbc_matches_rfc_3602() {
    let cases = [
      (
        "06a9214036b8a15b512e03d534120006",
        "3dafba429d9eb430b422da802c9fac41",
        b"Single block msg".to_vec(),
        "e353779c1079aeb82708942dbe77181a",
      ),
      (
        "c286696d887c9aa0611bbb3e2025a45a",
        "562e17996d093d28ddb3ba695a2e6f58",
        (0u8..32).collect(),
        "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1",
      ),
      (
        "6c3ea0477630ce21a2ce334aa746c2cd",
        "c782dc4c098c66cbd9cd27d825682c81",
        b"This is a 48-byte message (exactly 3 AES blocks)".to_vec(),
        "d0a02b3836451753d493665d33f0e8862dea54cdb293abc7506939276772f8d5021c19216bad525c8579695d83ba2684",
      ),
      (
        "56e47a38c5598974bc46903dba290349",
        "8ce82eefbea0da3c44699ed7db51b7d9",
        (0xa0u8..=0xdf).collect(),
        "c30e32ffedc0774e6aff6af0869f71aa0f3af07a9a31a9c684db207eb0ef8e4e\
         35907aa632c3ffdf868bb7b29d3d46ad83ce9f9a102ee99d49a53e87f4c3da55",
      ),
    ];
    for (key, iv, plain, cipher) in cases {
      let aes = Aes::new(&hex(key)).unwrap();
      let iv: [u8; 16] = hex(iv).try_into().unwrap();
      let mut data = plain.clone();
      cbc_encrypt(&aes, iv, &mut data);
      assert_eq!(data, hex(cipher));
      cbc_decrypt(&aes, iv, &mut data);
      assert_eq!(data, plain);
    }
  }

  /// Decryption in chunks of eight blocks equals block by block.
  #[test]
  fn cbc_decryption_chains_across_chunks() {
    for key in [vec![7u8; 16], vec![9u8; 32]] {
      let aes = Aes::new(&key).unwrap();
      for blocks in [1, 7, 8, 9, 16, 17, 90] {
        let plain: Vec<u8> = (0..blocks * 16).map(|at| (at * 7) as u8).collect();
        let mut data = plain.clone();
        let iv = [0x5a; 16];
        cbc_encrypt(&aes, iv, &mut data);
        let mut chain = iv;
        let mut serial = Vec::new();
        for block in data.chunks(16) {
          let mut out = Block::try_from(block).unwrap();
          match &aes {
            Aes::A128(aes) => aes.decrypt_block(&mut out),
            Aes::A256(aes) => aes.decrypt_block(&mut out),
          }
          serial.extend(out.iter().zip(chain).map(|(byte, chain)| byte ^ chain));
          chain = block.try_into().unwrap();
        }
        assert_eq!(serial, plain);
        cbc_decrypt(&aes, iv, &mut data);
        assert_eq!(data, plain, "{blocks} blocks");
      }
    }
  }

  /// RFC 3602, cases 7 and 8: tunnel-mode ESP with openconnect's padding.
  #[test]
  fn esp_cbc_matches_rfc_3602_cases_7_and_8() {
    let cases = [
      (
        2,
        "f4e765244f6407adf13dc1380f673f37",
        "4500005409040000 4001f988c0a87b03 c0a87bc808009f76 a90a0100b49c083d 02a2040008090a0b 0c0d0e0f10111213
         1415161718191a1b 1c1d1e1f20212223 2425262728292a2b 2c2d2e2f30313233 34353637",
        "773b5241a4c449225e4f3ce5ed611b0c 237ca96cf74a93013c1b0ea1a0cf70f8 e4ecaec78ac53aad7a0f022b859243c6
         47752e94a859352b8a4d4d2decd136e5 c177f132ad3fbfb2201ac9904c74ee0a 109e0ca1e4dfe9d5a100b842f1c22f0d",
      ),
      (
        5,
        "85d47224b5f3dd5d2101d4ea8dffab22",
        "45000044090c0000 4001f990c0a87b03 c0a87bc80800d63c aa0a0200c69c083d a3de0300ffffffff ffffffffffffffff
         ffffffffffffffff ffffffffffffffff ffffffff",
        "15b92683819596a8047232cc00f7048f e45318e11f8a0f62ede3c3fc61203bb5 0f980a08c9843fd3a1b06d5c07ff9639
         b7eb7dfb3512e5de435e7207ed971ef3 d2726d9b5ef6affc6d17a0decbb13892",
      ),
    ];
    let keys = DirectionKeys {
      enc: hex("0123456789abcdef0123456789abcdef"),
      salt: [0; 4],
      mac: vec![0; 16],
    };
    let out = Outbound::new(Suite::Aes128CbcMd5, 0x8765, &keys, &mut Queue::of(&[0; 16])).unwrap();
    for (seq, iv, inner, encrypted) in cases {
      let wire = out
        .seal_with_iv(Packet::new(&hex(inner)), 4, seq, &hex(iv))
        .unwrap()
        .to_vec();
      let encrypted = hex(encrypted);
      assert_eq!(wire[..8], [0, 0, 0x87, 0x65, 0, 0, 0, seq as u8]);
      assert_eq!(wire[8..24], hex(iv));
      assert_eq!(
        wire[24..24 + encrypted.len()],
        encrypted,
        "case of sequence number {seq}"
      );
      assert_eq!(wire.len(), 24 + encrypted.len() + 12);
    }
  }

  /// RFC 2202 and RFC 4231, cases 2 and 5, whole and truncated.
  #[test]
  fn hmac_matches_rfc_2202_and_4231() {
    let jefe = (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec());
    let case5 = |len| (vec![0x0c; len], b"Test With Truncation".to_vec());
    let cases = [
      (Mac::Md5, jefe.clone(), "750c783e6ab0b503eaa86e310a5db738"),
      (Mac::Md5, case5(16), "56461ef2342edc00f9bab995690efd4c"),
      (Mac::Sha1, jefe.clone(), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
      (Mac::Sha1, case5(20), "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"),
      (
        Mac::Sha256,
        jefe,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
      ),
    ];
    for (mac, (key, data), expected) in cases {
      let hmac = Hmacs::new(mac, &key).unwrap();
      let expected = hex(expected);
      assert_eq!(hmac.compute(&data)[..expected.len()], expected, "{mac:?}");
      assert!(hmac.verify(&data, &expected[..12]));
      assert!(!hmac.verify(&data, &expected[1..13]));
      assert!(!hmac.verify(&data, &[]), "an empty tag proves nothing");
    }
    let hmac = Hmacs::new(Mac::Sha256, &[0x0c; 20]).unwrap();
    assert!(hmac.verify(b"Test With Truncation", &hex("a3b6167473100ee06e0c796c2955552b")));
  }

  /// draft-mcgrew-gcm-test-01, ESP test cases with 4-byte sequence
  /// numbers: the packets authenticate and decrypt, and as the vectors carry
  /// next header 1, they then count as malformed.
  #[test]
  fn gcm_matches_the_esp_test_vectors() {
    let cases = [
      (
        Suite::Aes128Gcm16,
        "feffe9928665731c6d6a8f9467308308 cafebabe",
        "4500003e698f000080114dccc0a80102c0a801010a980035002a2343b2d00100
         00010000000000000373697009637962 65726369747902646b00000100010001",
        "0000a5f80000000afacedbaddecaf888 deb22cd9b07c72c16e3a65beeb8df304 a5a5897d33ae530f1ba76d5d114d2a5c
         3de81827c10e9a4f51330d0eec416642 cfbb85a5b47e48a4ec3b9ba95d918bd1 83b70d3aa8bc6ee4c309e9d85a41ad4a",
      ),
      (
        Suite::Aes256Gcm16,
        "abbccddef00112233445566778899aababbccddef00112233445566778899aab 11223344",
        "4500003069a6400080062690c0a80102 9389155e0a9e008b2dc57ee000000000 7002400020bf0000020405b401010402
         01020201",
        "4a2cbfe3000000020102030405060708 ff425c9b724599df7a3bcd510194e00d 6a78107f1b0b1cbf06efae9d65a5d763
         748a637985771d347f0545659f14e99d ef842d8eb335f4eecfdbf831824b4c49 15956c96",
      ),
      (
        Suite::Aes128Gcm16,
        "00000000000000000000000000000000 00000000",
        "4500003c99c500008001cb7a40679318 010101010800075c0200440061626364 65666768696a6b6c6d6e6f7071727374
         75767761626364656667686901020201",
        "00000000000000010000000000000000 4688daf2f973a392732909c331d56d60 f694abaa414b5e7ff5fdcdfff5e9a284
         456476492719ffb64de7d9dca1e1d894 bc3bd57873ed4d181d19d4d5c8c18af3 f821d496eeb096e98ad2b69e4799c71d",
      ),
      (
        Suite::Aes128Gcm16,
        "7d773d00c144c525ac619d18c84a3f47 d9664267",
        "01020201",
        "335467aeffffffff43457e9182443bc6 437f866bcb3f699fe9b0822bac961c45 04bef270",
      ),
    ];
    for (suite, key, plain, packet) in cases {
      let key = hex(key);
      let (plain, packet) = (hex(plain), hex(packet));
      let (enc, salt) = key.split_at(key.len() - 4);
      let keys = DirectionKeys {
        enc: enc.to_vec(),
        salt: salt.try_into().unwrap(),
        mac: Vec::new(),
      };
      let Cipher::Gcm { gcm, salt } = Cipher::new(suite, &keys).unwrap() else {
        panic!("not GCM");
      };
      let nonce = nonce(&salt, packet[8..16].try_into().unwrap());
      let mut data = plain.clone();
      let mut tag = [0u8; 16];
      assert!(gcm.seal(nonce, &packet[..8], &mut data, &mut tag));
      assert_eq!([&packet[..16], &data, &tag].concat(), packet);
      for (truncated, icv) in [(Suite::Aes128Gcm12, 12), (Suite::Aes128Gcm8, 8)] {
        if suite.key_len() == 16 {
          let Cipher::Gcm { gcm, .. } = Cipher::new(truncated, &keys).unwrap() else {
            panic!("not GCM");
          };
          let mut short = vec![0; icv];
          let mut data = plain.clone();
          assert!(gcm.seal(nonce, &packet[..8], &mut data, &mut short));
          assert_eq!(short, tag[..icv], "a {icv}-byte ICV is the tag's start");
        }
      }

      let spi = u32::from_be_bytes(packet[..4].try_into().unwrap());
      let seq = u32::from_be_bytes(packet[4..8].try_into().unwrap());
      let mut sa = Inbound::new(suite, spi, &keys).unwrap();
      assert_eq!(
        sa.open(Packet::new(&packet)).unwrap_err(),
        Dropped::Malformed(Malformed::NextHeader {
          next_header: 1,
          len: plain.len(),
        })
      );
      assert_eq!(sa.window().next(), u64::from(seq) + 1);
      assert_eq!(sa.counts().malformed, 1);
    }
  }
}
