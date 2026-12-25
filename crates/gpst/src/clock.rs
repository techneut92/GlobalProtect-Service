//! The boot clock, which also counts while the machine sleeps, and its
//! conversion to tokio's deadlines (design §3.1).

use std::{
  future::pending,
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use gpst_core::Time;

/// The time on `CLOCK_BOOTTIME`.
#[cfg(unix)]
pub fn now() -> Time {
  let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
  // SAFETY: `now` is a valid timespec for the call to fill.
  let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut now) };
  assert_eq!(result, 0, "Linux has had the boot clock since 2.6.39");
  let seconds = u64::try_from(now.tv_sec).unwrap_or_default();
  let nanos = u32::try_from(now.tv_nsec).unwrap_or_default();
  Time(Duration::new(seconds, nanos))
}

/// The interrupt time, which counts from the start of the system.
#[cfg(windows)]
pub fn now() -> Time {
  let mut ticks = 0u64;
  // SAFETY: it fills the number, in units of 100 ns.
  unsafe { windows_sys::Win32::System::WindowsProgramming::QueryInterruptTimePrecise(&raw mut ticks) };
  Time(Duration::from_nanos(ticks * 100))
}

/// Seconds since the epoch.
pub fn unix() -> u64 {
  let since = SystemTime::now().duration_since(UNIX_EPOCH);
  since.map_or(0, |since| since.as_secs())
}

/// Waits until `deadline`, or for ever without one. tokio's timers stand
/// still while the machine sleeps, so the caller judges by [`now`] again.
pub async fn sleep_until(deadline: Option<Time>) {
  match deadline {
    Some(deadline) => tokio::time::sleep(deadline.since(now())).await,
    None => pending().await,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_boot_clock_goes_forward() {
    let start = now();
    std::thread::sleep(Duration::from_millis(5));
    let passed = now().since(start);
    assert!(
      passed >= Duration::from_millis(5) && passed < Duration::from_secs(60),
      "{passed:?}"
    );
  }

  #[test]
  fn a_deadline_in_the_past_is_over_at_once() {
    let runtime = tokio::runtime::Builder::new_current_thread()
      .enable_time()
      .build()
      .unwrap();
    runtime.block_on(sleep_until(Some(Time::ZERO)));
  }
}
