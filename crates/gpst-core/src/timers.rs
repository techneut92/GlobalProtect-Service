//! openconnect's timers on the core's clock: dead peer detection with the
//! keepalive, and the waits between reconnect tries.

use std::time::Duration;

use crate::{Limits, Time};

/// What [`Keepalive::poll`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
  Nothing,
  /// Nothing came for the DPD interval: ask the gateway for a sign of life.
  Dpd,
  /// Nothing came for two intervals: the gateway is gone.
  DeadPeer,
  /// Nothing went out for the keepalive interval.
  Keepalive,
}

/// openconnect's `keepalive_info` and `keepalive_action`
/// (`oc/mainloop.c:476-520`) for one transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
  /// Whole seconds, as `dpd / 2` is openconnect's integer division.
  dpd: u32,
  keepalive: u32,
  last_rx: Time,
  last_tx: Time,
  last_dpd: Time,
}

/// The time just after `time`, for a rule that applies from later than it.
fn just_after(time: Time) -> Time {
  time.after(Duration::from_nanos(1))
}

fn secs(seconds: u32) -> Duration {
  Duration::from_secs(u64::from(seconds))
}

impl Keepalive {
  /// The timers of a transport that came up at `now`. An interval of 0
  /// turns its timer off.
  pub fn new(dpd: u32, keepalive: u32, now: Time) -> Keepalive {
    Keepalive {
      dpd,
      keepalive,
      last_rx: now,
      last_tx: now,
      last_dpd: Time::ZERO,
    }
  }

  pub fn received(&mut self, now: Time) {
    self.last_rx = now;
  }

  pub fn sent(&mut self, now: Time) {
    self.last_tx = now;
  }

  pub fn last_rx(&self) -> Time {
    self.last_rx
  }

  /// When the peer counts as dead, unless something comes: later than two
  /// intervals after the last packet, so not at that very time.
  fn dead(&self) -> Option<Time> {
    (self.dpd > 0).then(|| just_after(self.last_rx.after(secs(self.dpd).saturating_mul(2))))
  }

  /// When the next question goes out: an interval after the last packet, and
  /// half an interval, at least 1 s, after a question without an answer.
  fn question(&self) -> Option<Time> {
    (self.dpd > 0).then(|| {
      if self.last_dpd > self.last_rx {
        self.last_dpd.after(secs((self.dpd / 2).max(1)))
      } else {
        self.last_rx.after(secs(self.dpd))
      }
    })
  }

  fn keepalive(&self) -> Option<Time> {
    (self.keepalive > 0).then(|| self.last_tx.after(secs(self.keepalive)))
  }

  /// What is due at `now`. With `data_waits`, data goes out in this step
  /// anyway, so no keepalive is due. The caller tells of what it sent.
  pub fn poll(&mut self, now: Time, data_waits: bool) -> Due {
    let due = |time: Option<Time>| time.is_some_and(|time| now >= time);
    if due(self.dead()) {
      return Due::DeadPeer;
    }
    if due(self.question()) {
      self.last_dpd = now;
      return Due::Dpd;
    }
    if due(self.keepalive()) && !data_waits {
      return Due::Keepalive;
    }
    Due::Nothing
  }

  /// When [`Keepalive::poll`] next has something to do.
  pub fn deadline(&self) -> Option<Time> {
    [self.dead(), self.question(), self.keepalive()]
      .into_iter()
      .flatten()
      .min()
  }
}

/// The waits between the tries of one reconnect (`oc/ssl.c:1328-1357`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
  budget: Duration,
  interval: Duration,
  step: Duration,
  max: Duration,
}

/// A wait before the next try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
  pub interval: Duration,
  /// What was left of the budget before this wait.
  pub budget: Duration,
}

impl Backoff {
  pub fn new(budget: Duration, limits: &Limits) -> Backoff {
    Backoff {
      budget,
      interval: limits.reconnect_first,
      step: limits.reconnect_step,
      max: limits.reconnect_max,
    }
  }

  /// Whether a try that failed now was the last one.
  pub fn spent(&self) -> bool {
    self.budget.is_zero()
  }

  /// The wait after a failed try, taken from the budget. The time of the try
  /// itself is not.
  pub fn wait(&mut self) -> Wait {
    let wait = Wait {
      interval: self.interval,
      budget: self.budget,
    };
    self.budget = self.budget.saturating_sub(self.interval);
    self.interval = self.interval.saturating_add(self.step).min(self.max);
    wait
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
  use super::*;

  const START: Time = Time(Duration::from_secs(1000));

  fn at(millis: u64) -> Time {
    START.after(Duration::from_millis(millis))
  }

  /// Every deadline up to the dead peer, with what it brought.
  fn silence(dpd: u32) -> Vec<(u64, Due)> {
    let mut timers = Keepalive::new(dpd, 0, START);
    let mut seen = Vec::new();
    loop {
      let now = timers.deadline().unwrap();
      let due = timers.poll(now, false);
      seen.push((u64::try_from(now.since(START).as_millis()).unwrap(), due));
      if due == Due::DeadPeer {
        assert_eq!(
          now.since(START),
          secs(dpd) * 2 + Duration::from_nanos(1),
          "later than two intervals"
        );
        return seen;
      }
      assert!(timers.deadline().unwrap() > now, "the timer moved on");
    }
  }

  #[test]
  fn a_silent_peer_is_asked_after_an_interval_and_then_each_half_in_whole_seconds() {
    assert_eq!(
      silence(10),
      [
        (10_000, Due::Dpd),
        (15_000, Due::Dpd),
        (20_000, Due::Dpd),
        (20_000, Due::DeadPeer),
      ]
    );
    assert_eq!(
      silence(3),
      [
        (3_000, Due::Dpd),
        (4_000, Due::Dpd),
        (5_000, Due::Dpd),
        (6_000, Due::Dpd),
        (6_000, Due::DeadPeer),
      ],
      "3 / 2 is 1"
    );
    assert_eq!(
      silence(2),
      [
        (2_000, Due::Dpd),
        (3_000, Due::Dpd),
        (4_000, Due::Dpd),
        (4_000, Due::DeadPeer),
      ]
    );
  }

  #[test]
  fn an_answer_restarts_dead_peer_detection() {
    let mut timers = Keepalive::new(10, 0, START);
    assert_eq!(timers.poll(at(9_999), false), Due::Nothing);
    assert_eq!(timers.poll(at(10_000), false), Due::Dpd);
    timers.received(at(10_040));
    assert_eq!(timers.deadline(), Some(at(20_040)));
    assert_eq!(timers.poll(at(20_039), false), Due::Nothing);
    assert_eq!(timers.poll(at(20_040), false), Due::Dpd);
    assert_eq!(timers.poll(at(30_040), false), Due::Dpd, "not dead at two intervals");
    assert_eq!(timers.poll(at(30_041), false), Due::DeadPeer);
  }

  #[test]
  fn a_keepalive_follows_silence_on_this_side_unless_data_waits() {
    let mut timers = Keepalive::new(0, 10, START);
    assert_eq!(timers.deadline(), Some(at(10_000)));
    assert_eq!(timers.poll(at(9_999), false), Due::Nothing);
    assert_eq!(timers.poll(at(10_000), true), Due::Nothing);
    assert_eq!(timers.poll(at(10_000), false), Due::Keepalive);
    timers.sent(at(10_000));
    assert_eq!(timers.deadline(), Some(at(20_000)));
    timers.received(at(12_000));
    assert_eq!(timers.deadline(), Some(at(20_000)), "what comes in does not count");
  }

  #[test]
  fn the_deadline_is_the_earliest_timer_and_none_without_intervals() {
    let mut timers = Keepalive::new(10, 10, START);
    timers.sent(at(4_000));
    assert_eq!(timers.deadline(), Some(at(10_000)));
    timers.received(at(9_000));
    assert_eq!(timers.deadline(), Some(at(14_000)));
    let mut off = Keepalive::new(0, 0, START);
    assert_eq!(off.deadline(), None);
    assert_eq!(off.poll(at(1_000_000), false), Due::Nothing);
  }

  /// The waits until the budget is spent.
  fn waits(budget: u64) -> Vec<(u64, u64)> {
    let mut backoff = Backoff::new(Duration::from_secs(budget), &Limits::OPENCONNECT);
    let mut waits = Vec::new();
    while !backoff.spent() {
      let wait = backoff.wait();
      waits.push((wait.interval.as_secs(), wait.budget.as_secs()));
    }
    waits
  }

  #[test]
  fn the_waits_grow_by_10_s_up_to_100_s_and_come_from_the_budget() {
    assert_eq!(waits(0), []);
    assert_eq!(waits(60), [(10, 60), (20, 50), (30, 30)]);
    assert_eq!(
      waits(300),
      [
        (10, 300),
        (20, 290),
        (30, 270),
        (40, 240),
        (50, 200),
        (60, 150),
        (70, 90),
        (80, 20)
      ]
    );
    let long = waits(1000);
    assert_eq!(long.get(9), Some(&(100, 550)));
    assert_eq!(
      long.get(10..),
      Some(&[(100, 450), (100, 350), (100, 250), (100, 150), (100, 50)][..])
    );
  }

  #[test]
  fn extreme_times_do_not_overflow() {
    let mut timers = Keepalive::new(u32::MAX, u32::MAX, Time(Duration::MAX));
    assert_eq!(timers.deadline(), Some(Time(Duration::MAX)));
    assert_eq!(timers.poll(Time(Duration::MAX), false), Due::DeadPeer);
    let mut backoff = Backoff::new(Duration::MAX, &Limits::OPENCONNECT);
    assert_eq!(backoff.wait().budget, Duration::MAX);
  }
}
