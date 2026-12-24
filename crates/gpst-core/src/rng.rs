//! The core's random source, which the driver provides: the first CBC IV of
//! each security association, the GCM IV of each packet, the id of IPv6 probes
//! and the IV of an NLB control request.

use std::fmt;

/// A source of random bytes.
pub trait Rng {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError>;
}

/// The source failed to give bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngError;

impl fmt::Display for RngError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("the random number generator failed")
  }
}

impl std::error::Error for RngError {}

impl<R: Rng + ?Sized> Rng for &mut R {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    (**self).fill(out)
  }
}

impl<R: Rng + ?Sized> Rng for Box<R> {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    (**self).fill(out)
  }
}
