use std::time::Duration;

/// A point in time since an arbitrary origin, on the boot clock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(pub Duration);

impl Time {
  pub const ZERO: Time = Time(Duration::ZERO);

  pub fn from_millis(millis: u64) -> Time {
    Time(Duration::from_millis(millis))
  }

  pub fn from_secs(secs: u64) -> Time {
    Time(Duration::from_secs(secs))
  }

  /// The time since the origin.
  pub fn elapsed(self) -> Duration {
    self.0
  }

  /// `self + duration`, held at the largest time instead of overflowing.
  pub fn after(self, duration: Duration) -> Time {
    Time(self.0.saturating_add(duration))
  }

  /// The time from `earlier` to `self`, or zero if `earlier` is later.
  pub fn since(self, earlier: Time) -> Duration {
    self.0.saturating_sub(earlier.0)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn time_never_overflows() {
    let late = Time(Duration::MAX);
    assert_eq!(late.after(Duration::from_secs(1)), late);
    assert_eq!(Time::from_secs(1).since(Time::from_secs(2)), Duration::ZERO);
    assert_eq!(
      Time::from_secs(3).since(Time::from_millis(1500)),
      Duration::from_millis(1500)
    );
  }
}
