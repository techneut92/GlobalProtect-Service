//! Looks for a secret in the memory of this process, to show that it was wiped.

use secrecy::zeroize::Zeroizing;
use windows_sys::Win32::System::{
  Diagnostics::Debug::ReadProcessMemory,
  Memory::{MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQuery},
  Threading::GetCurrentProcess,
};

const MASK: u8 = 0xa5;
const BLOCK: usize = 1 << 20;

/// A secret that this search does not find in itself.
pub struct Masked(Vec<u8>);

impl Masked {
  pub fn new(secret: &str) -> Self {
    Self(secret.bytes().map(|byte| byte ^ MASK).collect())
  }

  /// How often the secret is in memory, as bytes and as the wide text that the
  /// calls of Windows take.
  pub fn found(&self) -> usize {
    let mut found = 0;
    let mut block = Zeroizing::new(vec![0; BLOCK]);
    let own = block.as_ptr() as usize..block.as_ptr() as usize + BLOCK;
    let longest = 2 * self.0.len();
    for (start, length) in regions() {
      let mut at = start;
      while at < start + length {
        let read = read(at, &mut block[..BLOCK.min(start + length - at)]);
        // The last bytes of a full block are looked at with the next one.
        let step = if read == BLOCK { BLOCK - longest } else { BLOCK };
        let places = self.in_block(&block[..read]);
        // What the search itself has copied does not count.
        found += places
          .filter(|place| *place < step && !own.contains(&(at + place)))
          .count();
        at += step;
      }
    }
    found
  }

  fn in_block(&self, block: &[u8]) -> impl Iterator<Item = usize> {
    let is_at = move |at: usize, width: usize| {
      let end = at + width * self.0.len();
      end <= block.len()
        && self.0.iter().enumerate().all(|(index, masked)| {
          let at = at + width * index;
          block[at] == masked ^ MASK && block[at + 1..at + width].iter().all(|byte| *byte == 0)
        })
    };
    (0..block.len()).filter(move |at| is_at(*at, 1) || is_at(*at, 2))
  }
}

/// The parts of the memory that can be read, each with its length.
#[expect(unsafe_code, reason = "asks for the map of the memory")]
fn regions() -> Vec<(usize, usize)> {
  let mut regions = Vec::new();
  let mut at = 0usize;
  loop {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: it fills the structure, whose size it gets, and touches nothing.
    if unsafe { VirtualQuery(at as _, &raw mut info, size_of_val(&info)) } == 0 {
      return regions;
    }
    if info.State == MEM_COMMIT && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0 {
      regions.push((at, info.RegionSize));
    }
    at = info.BaseAddress as usize + info.RegionSize;
  }
}

/// How much could be read at `at`: another thread can give it back meanwhile.
#[expect(unsafe_code, reason = "reads the memory of this process")]
fn read(at: usize, block: &mut [u8]) -> usize {
  let mut read = 0;
  // SAFETY: the block has the length that it says, and the call fails where
  // there is nothing to read.
  unsafe {
    ReadProcessMemory(
      GetCurrentProcess(),
      at as _,
      block.as_mut_ptr().cast(),
      block.len(),
      &raw mut read,
    )
  };
  read
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_secret_is_found_until_it_is_wiped() {
    // Made here, so that it is not in the program itself.
    let make = || Zeroizing::new((0..12).map(|n| char::from(b'a' + n * 7 % 26)).collect::<String>());
    let masked = Masked::new(&make());
    let (text, wide) = (make(), Zeroizing::new(make().encode_utf16().collect::<Vec<_>>()));
    assert!(masked.found() >= 2);
    drop((text, wide));
    assert_eq!(masked.found(), 0);
  }
}
