//! openconnect's replay window: `verify_packet_seqno` (`oc/esp-seqno.c:32-141`)
//! with replay protection on, as GlobalProtect always has it
//! (`oc/gpst.c:540`).

const ALL_MISSING: u64 = u64::MAX;

/// The inbound sequence numbers seen under one security association.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayWindow {
  /// The number after the highest one accepted. It reaches 2^32 after
  /// 0xffffffff, and then no later number exists.
  next: u64,
  /// The 64 numbers before `next - 1`: bit 0 stands for `next - 2`, and a
  /// set bit for one not seen yet.
  backlog: u64,
}

impl ReplayWindow {
  pub fn new() -> ReplayWindow {
    ReplayWindow::default()
  }

  /// Whether `seq` is new; an accepted number moves the window.
  pub fn accept(&mut self, seq: u32) -> bool {
    let seq = u64::from(seq);
    if seq == self.next {
      self.backlog = self.backlog.unbounded_shl(1);
      self.next = seq.saturating_add(1);
      return true;
    }
    if seq > self.next {
      // Both fit 32 bits here, as `next` is at most `seq`.
      let delta = seq.saturating_sub(self.next) as u32;
      self.backlog = match delta {
        64.. => ALL_MISSING,
        63 => ALL_MISSING >> 1,
        _ => self.backlog.unbounded_shl(delta.saturating_add(1)) | 1u64.unbounded_shl(delta).wrapping_sub(1),
      };
      self.next = seq.saturating_add(1);
      return true;
    }
    // openconnect takes the difference in 32 bits, so 0 after 0xffffffff
    // gives 0 and is refused.
    let delta = self.next.wrapping_sub(seq) as u32;
    if delta == 0 || delta == 1 || delta > 65 {
      return false;
    }
    let mask = 1u64.unbounded_shl(delta.saturating_sub(2));
    if self.backlog & mask == 0 {
      return false;
    }
    self.backlog &= !mask;
    true
  }

  /// The number after the highest one accepted, as openconnect's `esp->seq`.
  pub fn next(&self) -> u64 {
    self.next
  }

  /// openconnect's `esp->seq_backlog`.
  pub fn backlog(&self) -> u64 {
    self.backlog
  }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;
  use crate::fuzzing::ReplayReference;

  /// `oc/tests/seqtest.c:45-85`, check by check: the sequence number and
  /// whether openconnect accepts it.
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
  fn the_window_passes_seqtest() {
    let mut window = ReplayWindow::new();
    for (check, (seq, accepted)) in SEQTEST.into_iter().enumerate() {
      assert_eq!(window.accept(seq), accepted, "check {check}: sequence number {seq:#x}");
    }
  }

  #[test]
  fn nothing_comes_after_0xffffffff() {
    let mut window = ReplayWindow::new();
    assert!(window.accept(0xffff_fff0));
    assert!(window.accept(0xffff_ffff));
    assert_eq!(window.next(), 1 << 32);
    for seq in [0, 1, 2, 0xffff_ffff, 0xffff_ffbe] {
      assert!(!window.accept(seq), "{seq:#x}");
    }
    assert!(window.accept(0xffff_fffe), "unseen within the window");
    assert!(window.accept(0xffff_ffbf), "the oldest in the window");
    assert!(!window.accept(0xffff_fffe));
  }

  #[test]
  fn a_late_packet_is_accepted_once() {
    let mut window = ReplayWindow::new();
    assert!(window.accept(1));
    assert!(window.accept(5));
    // Bit 0 stands for 4, and 0, 2, 3 and 4 are missing.
    assert_eq!((window.next(), window.backlog()), (6, 0b10111));
    assert!(window.accept(3));
    assert!(!window.accept(3));
    assert!(!window.accept(5));
    assert!(window.accept(4));
    assert!(window.accept(2));
    assert_eq!(window.backlog(), 0b10000);
    assert!(window.accept(0));
    assert!(!window.accept(0));
  }

  #[test]
  fn the_window_equals_its_reference() {
    let mut state = 0x86u64;
    let mut next = || {
      state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
      (state >> 32) as u32
    };
    for run in 0..200 {
      let mut window = ReplayWindow::new();
      let mut reference = ReplayReference::default();
      let mut base = if run % 4 == 0 { 0xffff_ff00 } else { next() % 1000 };
      for _ in 0..500 {
        let roll = next();
        let seq = match roll % 16 {
          0..5 => base.wrapping_add(roll % 3),
          5..10 => base.wrapping_sub(roll % 80),
          10..15 => base.wrapping_add(roll % 130),
          _ => next(),
        };
        base = base.max(seq);
        assert_eq!(window.accept(seq), reference.accept(seq), "run {run}, {seq:#x}");
      }
    }
  }
}
