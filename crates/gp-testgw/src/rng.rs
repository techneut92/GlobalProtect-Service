//! Seeded randomness: the gateway's keys and IVs, and loss keyed on a
//! packet's content.

/// splitmix64.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
  pub fn new(seed: u64) -> Rng {
    Rng(seed)
  }

  pub fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    mix(self.0)
  }

  pub fn fill(&mut self, out: &mut [u8]) {
    for chunk in out.chunks_mut(8) {
      let bytes = self.next_u64().to_le_bytes();
      chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
  }

  pub fn bytes(&mut self, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    self.fill(&mut out);
    out
  }
}

fn mix(mut z: u64) -> u64 {
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
  z ^ (z >> 31)
}

/// A number in `[0, 1)` that depends only on its arguments, so that two
/// clients sending the same packets lose the same ones, whatever else they
/// send and when.
pub fn keyed(seed: u64, direction: u8, id: u64, seq: u64) -> f64 {
  let mut z = mix(seed ^ 0x6a09_e667_f3bc_c908);
  for part in [u64::from(direction), id, seq] {
    z = mix(z ^ part.wrapping_mul(0x9e37_79b9_7f4a_7c15));
  }
  (z >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_same_seed_gives_the_same_bytes() {
    assert_eq!(Rng::new(7).bytes(37), Rng::new(7).bytes(37));
    assert_ne!(Rng::new(7).bytes(16), Rng::new(8).bytes(16));
  }

  #[test]
  fn keyed_loss_has_the_rate_it_is_given() {
    let lost = (0..10_000).filter(|seq| keyed(3, 0, 7, *seq) < 0.6).count();
    assert!((5_700..6_300).contains(&lost), "{lost}");
    assert_eq!(keyed(3, 0, 7, 11), keyed(3, 0, 7, 11));
    assert_ne!(keyed(3, 0, 7, 11), keyed(3, 1, 7, 11));
  }
}
