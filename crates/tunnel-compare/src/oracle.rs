//! openconnect's own C for the replay window, the MTUs, LZO and NLB, built
//! against its patched tree, so that the Rust engine can be held against it.

pub mod nlb;

use std::ffi::{c_int, c_void};

use gp_testgw::Suite;

#[repr(C)]
struct CSuite {
  enc: c_int,
  hmac: c_int,
  enc_key_len: c_int,
  hmac_key_len: c_int,
  gcm_icv: c_int,
}

unsafe extern "C" {
  fn tc_verify_seqno(next: *mut u64, backlog: *mut u64, seq: u32) -> c_int;
  fn tc_esp_mtu(suite: *const CSuite, family: c_int, path_mtu: c_int, user_mtu: c_int) -> c_int;
  fn tc_tls_mtu(family: c_int, path_mtu: c_int, user_mtu: c_int) -> c_int;
  fn tc_esp_wire_size(suite: *const CSuite, family: c_int, inner_len: c_int) -> c_int;
  fn tc_lzo1x_decode(out: *mut c_void, outlen: *mut c_int, input: *const c_void, inlen: *mut c_int) -> c_int;
}

/// openconnect's constants (`openconnect-internal.h`).
const ENC_AES_128_CBC: c_int = 2;
const ENC_AES_256_CBC: c_int = 5;
const ENC_AES_128_GCM: c_int = 20;
const ENC_AES_256_GCM: c_int = 22;
const HMAC_NONE: c_int = 0;
const HMAC_MD5: c_int = 1;
const HMAC_SHA1: c_int = 2;
const HMAC_SHA256: c_int = 3;

impl From<Suite> for CSuite {
  fn from(suite: Suite) -> CSuite {
    let enc = match (suite.cipher_key_len(), suite.is_gcm()) {
      (16, false) => ENC_AES_128_CBC,
      (_, false) => ENC_AES_256_CBC,
      (16, true) => ENC_AES_128_GCM,
      (_, true) => ENC_AES_256_GCM,
    };
    let hmac = match suite.hmac_algo() {
      None => HMAC_NONE,
      Some("md5") => HMAC_MD5,
      Some("sha1") => HMAC_SHA1,
      Some(_) => HMAC_SHA256,
    };
    CSuite {
      enc,
      hmac,
      enc_key_len: suite.enc_key_len() as c_int,
      hmac_key_len: suite.mac_key_len() as c_int,
      gcm_icv: if suite.is_gcm() { suite.icv_len() as c_int } else { 0 },
    }
  }
}

/// The address family of the gateway, which decides the size of the outer
/// IP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
  V4,
  V6,
}

impl Family {
  fn c(self) -> c_int {
    match self {
      Family::V4 => 4,
      Family::V6 => 6,
    }
  }
}

/// openconnect's replay window (`esp-seqno.c`) with replay protection on:
/// the next sequence number it expects and the bitmap of the 64 before it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayWindow {
  pub next: u64,
  pub backlog: u64,
}

impl ReplayWindow {
  /// Whether openconnect accepts `seq`; the window moves as openconnect's
  /// does.
  pub fn check(&mut self, seq: u32) -> bool {
    // SAFETY: both pointers are to live u64s of self.
    unsafe { tc_verify_seqno(&mut self.next, &mut self.backlog, seq) == 0 }
  }
}

/// The ESP MTU openconnect computes (`esp_calculate_mtu`) on a path of
/// `path_mtu` bytes, or with the user's MTU; an error is a negative errno.
pub fn esp_mtu(suite: Suite, family: Family, path_mtu: u32, user_mtu: Option<u32>) -> Result<u32, i32> {
  let suite = CSuite::from(suite);
  // SAFETY: suite lives through the call, which only reads it.
  let mtu = unsafe { tc_esp_mtu(&suite, family.c(), c(path_mtu), c(user_mtu.unwrap_or(0))) };
  u32::try_from(mtu).map_err(|_| mtu)
}

/// The MTU of the TLS tunnel openconnect computes without ESP.
pub fn tls_mtu(family: Family, path_mtu: u32, user_mtu: Option<u32>) -> Result<u32, i32> {
  // SAFETY: plain values.
  let mtu = unsafe { tc_tls_mtu(family.c(), c(path_mtu), c(user_mtu.unwrap_or(0))) };
  u32::try_from(mtu).map_err(|_| mtu)
}

/// The bytes a packet of `inner_len` bytes takes on the path once
/// openconnect sealed it in ESP, IP and UDP headers included.
pub fn esp_wire_size(suite: Suite, family: Family, inner_len: u32) -> Result<u32, i32> {
  let suite = CSuite::from(suite);
  // SAFETY: suite lives through the call, which only reads it.
  let size = unsafe { tc_esp_wire_size(&suite, family.c(), c(inner_len)) };
  u32::try_from(size).map_err(|_| size)
}

/// `AV_LZO_INPUT_PADDING` and `AV_LZO_OUTPUT_PADDING` (`lzo.h`): what the
/// decoder may read and write beyond its buffers.
const LZO_INPUT_PADDING: usize = 8;
const LZO_OUTPUT_PADDING: usize = 12;

/// What openconnect's LZO decoder makes of a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzoDecoded {
  /// 0, or `AV_LZO_INPUT_DEPLETED` 1, `AV_LZO_OUTPUT_FULL` 2,
  /// `AV_LZO_INVALID_BACKPTR` 4 and `AV_LZO_ERROR` 8, or-ed.
  pub errors: c_int,
  pub output: Vec<u8>,
  /// The bytes of the stream it did not read.
  pub unread: usize,
}

/// Decodes `stream` into at most `limit` bytes, with `after`, and zeros
/// where it ends, behind the stream in memory.
pub fn lzo_decode(stream: &[u8], after: &[u8], limit: usize) -> LzoDecoded {
  let size = |len: usize| c_int::try_from(len).expect("a size that fits a C int");
  let mut input = [stream, after].concat();
  input.resize(input.len().max(stream.len() + LZO_INPUT_PADDING), 0);
  let mut output = vec![0; limit + LZO_OUTPUT_PADDING];
  let (mut unread, mut room) = (size(stream.len()), size(limit));
  // SAFETY: both buffers have the padding the decoder asks for beyond the
  // sizes it is given, and it writes no more than the two sizes otherwise.
  let errors = unsafe {
    tc_lzo1x_decode(
      output.as_mut_ptr().cast(),
      &mut room,
      input.as_ptr().cast(),
      &mut unread,
    )
  };
  let left = |len: c_int| usize::try_from(len).expect("a length the decoder leaves is not negative");
  output.truncate(limit - left(room));
  LzoDecoded {
    errors,
    output,
    unread: left(unread),
  }
}

fn c(value: u32) -> c_int {
  c_int::try_from(value).expect("a size that fits a C int")
}

#[cfg(test)]
mod tests {
  use super::*;

  /// `oc/tests/seqtest.c`, check by check: the sequence number and whether
  /// openconnect accepts it.
  const SEQTEST: [(u32, bool); 41] = [
    (0, true),
    (2, true),
    (1, true),
    (0, false),
    (64, true),
    (65, true),
    (65, false),
    (66, true),
    (67, true),
    (68, true),
    (68, false),
    (2, false),
    (3, false),
    (4, true),
    (164, true),
    (99, false),
    (100, true),
    (200, true),
    (264, true),
    (199, false),
    (200, false),
    (265, true),
    (210, true),
    (201, true),
    (270, true),
    (206, true),
    (210, false),
    (333, true),
    (268, false),
    (269, true),
    (270, false),
    (0xffff_fffd, true),
    (1, false),
    (0xffff_ffc1, true),
    (0xffff_fffc, true),
    (0xffff_ffff, true),
    (0, false),
    (0xffff_ffbe, false),
    (0xffff_ffbf, true),
    (0xffff_ffc1, false),
    (0xffff_ffc0, true),
  ];

  #[test]
  fn the_sequence_oracle_reproduces_seqtest() {
    let mut window = ReplayWindow::default();
    for (check, (seq, accepted)) in SEQTEST.into_iter().enumerate() {
      assert_eq!(window.check(seq), accepted, "check {check}: sequence number {seq:#x}");
    }
  }

  /// `oc/tests/gp-esp-mtu.c`: on a 1500-byte IPv4 path, AES-128-GCM with a
  /// 16-byte tag fills the path exactly, and one byte more does not fit.
  #[test]
  fn the_mtu_oracle_reproduces_gp_esp_mtu() {
    let path = 1500;
    let mtu = esp_mtu(Suite::Aes128Gcm16, Family::V4, path, None).unwrap();
    let full = esp_wire_size(Suite::Aes128Gcm16, Family::V4, mtu).unwrap();
    let next = esp_wire_size(Suite::Aes128Gcm16, Family::V4, mtu + 1).unwrap();
    assert!(
      full <= path && next > path,
      "MTU {mtu} takes {full} bytes, MTU+1 {next}"
    );
    assert_eq!(mtu, 1430);
  }

  #[test]
  fn every_suite_fits_the_path_in_both_families() {
    for suite in Suite::ALL {
      for family in [Family::V4, Family::V6] {
        let mtu = esp_mtu(suite, family, 1500, None).unwrap();
        let full = esp_wire_size(suite, family, mtu).unwrap();
        assert!(full <= 1500, "{suite:?} over {family:?}: MTU {mtu} takes {full} bytes");
      }
    }
  }

  #[test]
  fn the_tls_mtu_takes_the_tcp_ip_and_record_headers_off_the_path() {
    assert_eq!(tls_mtu(Family::V4, 1500, None), Ok(1455));
    assert_eq!(tls_mtu(Family::V6, 1500, None), Ok(1435));
    assert_eq!(tls_mtu(Family::V4, 1000, None), Ok(1235));
    assert_eq!(tls_mtu(Family::V4, 1500, Some(1300)), Ok(1295));
  }

  #[test]
  fn the_lzo_oracle_decodes_and_names_its_errors() {
    let decoded = |stream: &[u8], limit| {
      let decoded = lzo_decode(stream, &[], limit);
      (decoded.errors, decoded.output, decoded.unread)
    };
    // "abc", 5 bytes from 3 back, "xy" and the end marker.
    let stream = b"\x14abc\x23\x0a\0xy\x11\0\0";
    assert_eq!(decoded(stream, 10), (0, b"abcabcabxy".to_vec(), 0));
    assert_eq!(decoded(&[stream, &b"more"[..]].concat(), 10).2, 4);
    assert_eq!(decoded(stream, 9), (2, b"abcabcabx".to_vec(), 3));
    assert_eq!(decoded(&stream[..7], 10).0, 1);
    assert_eq!(decoded(b"\x14abc\x23\x0c\0\x11\0\0", 10).0, 4);
    assert_eq!(decoded(b"\x12a\x0f", 10).0, 8);
    assert_eq!(decoded(b"", 0), (3, Vec::new(), 0));
    let cut = lzo_decode(b"\x01abcd\x11", &[0, 0], 10);
    assert_eq!(
      (cut.errors, cut.output),
      (0, b"abcd".to_vec()),
      "the bytes behind count"
    );
  }
}
