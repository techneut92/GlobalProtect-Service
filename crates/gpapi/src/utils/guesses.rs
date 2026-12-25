//! The limit on guesses of a PIN that no card sees. A token that has a login looks at
//! no PIN, so another one is refused without the card. That counts nothing then, so
//! this counts in its place.

use std::collections::HashMap;

use log::warn;

/// A usual card locks after as many.
const LIMIT: u8 = 3;

/// How many other PINs each user gave than the one that the card took. A guess is
/// compared, counted and answered under one lock, which the caller holds.
#[derive(Default)]
pub(super) struct Guesses(HashMap<u32, u8>);

impl Guesses {
  /// Whether `user` may go on. `same`: it gave the PIN that the card took. After
  /// [`LIMIT`] others that one is refused as well, just as they are.
  pub(super) fn allow(&mut self, user: u32, same: bool) -> bool {
    let others = self.0.entry(user).or_default();
    if *others >= LIMIT {
      return false;
    }
    if !same {
      *others += 1;
      if *others == LIMIT {
        warn!("A user gave {LIMIT} other PINs than the one that the smart card took; no PIN of that user is good now");
      }
    }
    same
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn three_other_pins_are_the_limit_for_one_user() {
    let mut guesses = Guesses::default();
    assert!(!guesses.allow(1, false));
    assert!(!guesses.allow(1, false));
    assert!(guesses.allow(1, true), "the right one counts for nothing");
    assert!(!guesses.allow(1, false));
    assert!(!guesses.allow(1, true));
    assert!(guesses.allow(2, true));
  }
}
