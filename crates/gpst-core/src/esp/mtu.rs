//! The tunnel MTU, as openconnect's `calculate_mtu` computes it
//! (`oc/mtucalc.c:42-120`, `oc/esp.c:36-44`), and the packets taken beyond it.

use super::suite::Suite;

/// What the main connection's `TCP_INFO` tells of the path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PathInfo {
  /// The path MTU; None or 0 when unknown.
  pub path_mtu: Option<u32>,
  /// The largest MSS of the connection; None or 0 when unknown.
  pub mss: Option<u32>,
}

/// The transport overhead `calculate_mtu` subtracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Overhead {
  udp: bool,
  unpadded: i64,
  padded: i64,
  block: i64,
}

const TLS_OVERHEAD: i64 = 5;
const ESP_FOOTER: i64 = 2;
const ESP_BLOCK: i64 = 16;

fn calculate(overhead: Overhead, peer_v6: bool, user_mtu: Option<u32>, path: PathInfo) -> i32 {
  let positive = |value: Option<u32>| value.filter(|value| *value > 0).map(i64::from);
  let mtu = match positive(user_mtu) {
    Some(mtu) => mtu,
    None => {
      let base = positive(path.path_mtu).unwrap_or(1406).max(1280);
      match positive(path.mss) {
        Some(mss) if !overhead.udp => mss,
        _ => {
          let transport = if overhead.udp { 8 } else { 20 };
          let ip = if peer_v6 { 40 } else { 20 };
          base.saturating_sub(transport).saturating_sub(ip)
        }
      }
    }
  };
  let mtu = mtu.saturating_sub(overhead.unpadded);
  let mtu = mtu.saturating_sub(mtu.checked_rem(overhead.block).unwrap_or(0));
  let mtu = mtu.saturating_sub(overhead.padded);
  i32::try_from(mtu).unwrap_or(if mtu < 0 { i32::MIN } else { i32::MAX })
}

/// The MTU of the ESP tunnel for `suite`, with the gateway at an IPv6
/// address or not.
pub fn esp_mtu(suite: Suite, peer_v6: bool, user_mtu: Option<u32>, path: PathInfo) -> i32 {
  let header = 8i64.saturating_add(suite.iv_len() as i64);
  let wire = header.saturating_add(suite.icv_len() as i64);
  // GCM aligns its IV with the payload and the footer.
  let padded_iv = if suite.is_gcm() { suite.iv_len() as i64 } else { 0 };
  let overhead = Overhead {
    udp: true,
    unpadded: wire.saturating_sub(padded_iv),
    padded: ESP_FOOTER.saturating_add(padded_iv),
    block: ESP_BLOCK,
  };
  calculate(overhead, peer_v6, user_mtu, path)
}

/// The MTU of the TLS tunnel.
pub fn tls_mtu(peer_v6: bool, user_mtu: Option<u32>, path: PathInfo) -> i32 {
  let overhead = Overhead {
    udp: false,
    unpadded: TLS_OVERHEAD,
    padded: 0,
    block: 1,
  };
  calculate(overhead, peer_v6, user_mtu, path)
}

/// The largest IP packet, and more than any UDP datagram holds.
pub const PACKET_MAX: usize = 65_535;

/// The largest inner packet to take from the gateway, which may send more
/// than the tunnel's `mtu` (`oc/esp.c:234`), but no more than IP allows,
/// whatever MTU it names.
pub fn receive_mtu(mtu: i32) -> usize {
  let taken = usize::try_from(mtu.saturating_add(256)).unwrap_or_default();
  taken.clamp(2048, PACKET_MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  fn path(mtu: u32) -> PathInfo {
    PathInfo {
      path_mtu: Some(mtu),
      mss: None,
    }
  }

  /// The bytes a packet of `len` takes on the path once sealed: outer IP,
  /// UDP, ESP header and IV, the padded payload with its footer, the ICV.
  fn wire_size(suite: Suite, peer_v6: bool, len: u32) -> u32 {
    let ip = if peer_v6 { 40 } else { 20 };
    let block = 16;
    let (aligned, iv) = if suite.is_gcm() {
      (len + 2 + 8, 0)
    } else {
      (len + 2, 16)
    };
    let padded = aligned.div_ceil(block) * block;
    ip + 8 + 8 + iv + padded + suite.icv_len() as u32
  }

  #[test]
  fn an_mtu_packet_fits_the_path_and_one_byte_more_does_not() {
    for suite in Suite::ALL {
      for peer_v6 in [false, true] {
        for path_mtu in 1280..=9000 {
          let mtu = esp_mtu(suite, peer_v6, None, path(path_mtu)) as u32;
          assert!(wire_size(suite, peer_v6, mtu) <= path_mtu, "{suite:?} {path_mtu}");
          assert!(wire_size(suite, peer_v6, mtu + 1) > path_mtu, "{suite:?} {path_mtu}");
        }
      }
    }
    assert_eq!(esp_mtu(Suite::Aes128Gcm16, false, None, path(1500)), 1430);
  }

  #[test]
  fn a_path_below_1280_counts_as_1280() {
    for suite in Suite::ALL {
      assert_eq!(
        esp_mtu(suite, false, None, path(576)),
        esp_mtu(suite, false, None, path(1280))
      );
    }
    assert_eq!(
      esp_mtu(Suite::Aes128CbcSha1, false, None, PathInfo::default()),
      esp_mtu(Suite::Aes128CbcSha1, false, None, path(1406)),
      "an unknown path counts as 1406"
    );
  }

  #[test]
  fn a_user_mtu_is_a_payload_budget() {
    // 1400 - 24 - 12 = 1364, down to 1360, less the footer.
    assert_eq!(esp_mtu(Suite::Aes128CbcSha1, false, Some(1400), path(9000)), 1358);
    assert_eq!(tls_mtu(false, Some(1400), path(9000)), 1395);
    assert_eq!(tls_mtu(false, Some(1300), PathInfo::default()), 1295);
  }

  #[test]
  fn the_tls_mtu_is_the_mss_less_5_or_the_path_less_headers() {
    assert_eq!(tls_mtu(false, None, path(1500)), 1455);
    assert_eq!(tls_mtu(true, None, path(1500)), 1435);
    assert_eq!(tls_mtu(false, None, path(1000)), 1235);
    let with_mss = PathInfo {
      path_mtu: Some(1500),
      mss: Some(1448),
    };
    assert_eq!(tls_mtu(false, None, with_mss), 1443);
    assert_eq!(
      esp_mtu(Suite::Aes128Gcm16, false, None, with_mss),
      1430,
      "ESP never takes the MSS"
    );
  }
  #[test]
  fn packets_beyond_the_mtu_are_taken() {
    for (mtu, taken) in [
      (1400, 2048),
      (1792, 2048),
      (1793, 2049),
      (9000, 9256),
      (65_279, 65_535),
      (65_280, 65_535),
      (i32::MAX, 65_535),
      (0, 2048),
      (-5, 2048),
      (i32::MIN, 2048),
    ] {
      assert_eq!(receive_mtu(mtu), taken, "{mtu}");
    }
  }
}
