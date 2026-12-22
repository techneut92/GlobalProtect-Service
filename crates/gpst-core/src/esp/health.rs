//! ESP health (P0020): leave ESP when it loses most packets while it still
//! seems up, and stay on TLS after early failures that follow a rekey. A
//! port of `struct gp_esp_health` and its functions (`oc/gpst.c:2149-2351`).

use std::time::Duration;

use super::sa::Dropped;
use crate::{Line, Time, config::HealthLimits};

/// What [`EspHealth::poll`] asks of the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
  None,
  /// Send a probe and report with [`EspHealth::probe_left`] whether it left
  /// the machine.
  Probe,
  /// ESP loses most packets: log "ESP loses most packets", record the
  /// failure with `failed(true)` and fall back to TLS.
  Lossy,
}

/// The health of the ESP tunnel across the configurations of one attempt.
#[derive(Debug, Clone)]
pub struct EspHealth {
  limits: HealthLimits,
  /// When ESP came up with these keys.
  started: Option<Time>,
  /// The gateway's last packet.
  last_rx: Time,
  /// All packets since ESP came up.
  received: u32,
  /// When the first send of this window went out.
  window: Time,
  window_sent: u32,
  window_received: u32,
  /// The gateway answers probes on a tunnel that is up.
  answers_probes: bool,
  /// When the gateway was last probed, but for a failure.
  probed: Option<Time>,
  healthy_logged: Option<Time>,

  /// Set while probing.
  next_probe: Option<Time>,
  /// A packet came in while probing; the counts start there.
  heard: bool,
  /// They started again after a silence, once.
  silence: bool,
  probes: u32,
  answers: u32,
  /// Other packets of the gateway.
  others: u32,
  unknown_spi: u32,
  forged: u32,
  stale: u32,
  last_unknown_spi: u32,

  /// When a rekey, not a new connection, brought these keys.
  rekeyed: Option<Time>,
  /// ESP carried the tunnel with these keys until it failed.
  stopped: bool,
  /// It lost most packets: do not wait for it to come back.
  lossy: bool,
  /// How often it failed soon after a rekey.
  failed_rekeys: u32,
}

impl EspHealth {
  pub fn new(limits: HealthLimits) -> EspHealth {
    EspHealth {
      limits,
      started: None,
      last_rx: Time::ZERO,
      received: 0,
      window: Time::ZERO,
      window_sent: 0,
      window_received: 0,
      answers_probes: false,
      probed: None,
      healthy_logged: None,
      next_probe: None,
      heard: false,
      silence: false,
      probes: 0,
      answers: 0,
      others: 0,
      unknown_spi: 0,
      forged: 0,
      stale: 0,
      last_unknown_spi: 0,
      rekeyed: None,
      stopped: false,
      lossy: false,
      failed_rekeys: 0,
    }
  }

  fn reset_counts(&mut self) {
    self.probes = 0;
    self.answers = 0;
    self.others = 0;
    self.unknown_spi = 0;
    self.forged = 0;
    self.stale = 0;
  }

  /// A probe answer established ESP (`gpst_esp_started`).
  pub fn started(&mut self, now: Time) {
    self.started = Some(now);
    self.last_rx = now;
    self.received = 0;
    self.window_sent = 0;
    self.window_received = 0;
    self.next_probe = None;
    self.probed = None;
    self.stopped = false;
    self.lossy = false;
    self.reset_counts();
  }

  /// A data packet left over ESP; probes do not count (`gpst_esp_sent`).
  pub fn sent(&mut self, now: Time) {
    if self.window_sent == 0 {
      self.window = now;
      self.window_received = 0;
    }
    self.window_sent = self.window_sent.wrapping_add(1);
  }

  /// A send counted at seal time did not leave after all.
  pub fn unsent(&mut self) {
    self.window_sent = self.window_sent.saturating_sub(1);
  }

  /// The gateway sent an authentic packet; `answer` when it answers a probe
  /// and `established` when ESP carries the tunnel (`gpst_esp_received`).
  pub fn received(&mut self, now: Time, answer: bool, established: bool) {
    let silence = now.since(self.last_rx) >= self.limits.silence;
    self.last_rx = now;
    self.received = self.received.wrapping_add(1);
    self.window_received = self.window_received.wrapping_add(1);
    // The first ones answer the probes that brought ESP up.
    if answer && established && now.since(self.started.unwrap_or(Time::ZERO)) > self.limits.starting {
      self.answers_probes = true;
    }
    if self.next_probe.is_none() {
      return;
    }
    if !self.heard || (silence && !self.silence) {
      // One silence is no loss, and it is over.
      self.silence |= silence;
      self.heard = true;
      self.probes = 0;
      self.answers = 0;
      self.others = 0;
    } else if answer {
      self.answers = self.answers.saturating_add(1);
    } else {
      self.others = self.others.saturating_add(1);
    }
  }

  /// The inbound association dropped a datagram, as `oc/esp.c:207-221` and
  /// `:318-324` count them.
  pub fn dropped(&mut self, dropped: &Dropped) {
    match dropped {
      Dropped::UnknownSpi(spi) => {
        self.unknown_spi = self.unknown_spi.wrapping_add(1);
        self.last_unknown_spi = *spi;
      }
      Dropped::Forged => self.forged = self.forged.wrapping_add(1),
      Dropped::Stale(_) => self.stale = self.stale.wrapping_add(1),
      Dropped::Short | Dropped::Malformed(_) => {}
    }
  }

  /// Whether ESP, which still seems up, must make way for TLS
  /// (`gpst_esp_lossy`). It runs in `Esp`, after the dead peer check.
  pub fn poll(&mut self, now: Time, lines: &mut Vec<Line>) -> Verdict {
    if self.next_probe.is_none() {
      if self.window_sent == 0 || now < self.window.after(self.limits.window) {
        return Verdict::None;
      }
      let few = self.window_sent >= self.limits.min_sent
        && self.window_received.saturating_mul(self.limits.ratio) < self.window_sent;
      self.window_sent = 0;
      let paused = self.probed.is_some_and(|probed| now.since(probed) < self.limits.pause);
      if !few || paused {
        return Verdict::None;
      }
      self.reset_counts();
      self.heard = false;
      self.silence = false;
      self.next_probe = Some(now);
    }

    if self.answers >= self.limits.answers_enough {
      let log = self
        .healthy_logged
        .is_none_or(|logged| now.since(logged) >= self.limits.healthy_log);
      if log {
        lines.push(Line::info(format!(
          "Few ESP packets came in, but the gateway answered {} of {} probes",
          self.answers, self.probes
        )));
        self.healthy_logged = Some(now);
      }
      return self.probed(now);
    }

    if self.next_probe.is_some_and(|due| now >= due) {
      if self.heard
        && now.since(self.last_rx) < self.limits.silence
        && self.probes.saturating_sub(self.answers) >= self.limits.lost
      {
        if self.answers_probes {
          return Verdict::Lossy;
        }
        // This gateway may only answer while ESP comes up.
        return self.probed(now);
      }
      self.next_probe = Some(now.after(self.limits.probe_every));
      return Verdict::Probe;
    }
    Verdict::None
  }

  fn probed(&mut self, now: Time) -> Verdict {
    self.probed = Some(now);
    self.next_probe = None;
    Verdict::None
  }

  /// The probe that [`poll`](Self::poll) asked for left the machine; one
  /// that did not tells nothing.
  pub fn probe_left(&mut self) {
    self.probes = self.probes.saturating_add(1);
  }

  /// When the core must poll again: the next probe while probing, otherwise
  /// the end of a window that holds enough sends to be judged. It counts
  /// only in `Esp`, like [`poll`](Self::poll): a rekey, a pause or a receive
  /// error leaves `Esp` without telling the health.
  pub fn deadline(&self) -> Option<Time> {
    if let Some(due) = self.next_probe {
      return Some(due);
    }
    (self.window_sent >= self.limits.min_sent).then(|| self.window.after(self.limits.window))
  }

  /// ESP that outlived the trial does not fail with every rekey.
  fn outlived_trial(&mut self, now: Time) {
    if self
      .started
      .is_some_and(|started| now.since(started) >= self.limits.rekey_trial)
    {
      self.failed_rekeys = 0;
    }
  }

  /// ESP failed: at its dead peer detection, or `lossy` at a lossy verdict
  /// (`gpst_esp_failed`). The lines are what a report of the failure needs.
  pub fn failed(&mut self, now: Time, lossy: bool, lines: &mut Vec<Line>) {
    self.outlived_trial(now);
    self.stopped = true;
    self.lossy = lossy;
    let carried = now.since(self.started.unwrap_or(Time::ZERO)).as_secs();
    let ago = now.since(self.last_rx).as_millis();
    lines.push(Line::info(format!(
      "ESP carried the tunnel for {carried} s and received {} packets, the last {ago} ms ago",
      self.received
    )));
    if self.next_probe.is_some() {
      lines.push(Line::info(format!(
        "Since few packets came in: {} of {} probes answered, {} other packets; dropped {} with an unknown SPI \
         (last 0x{:08x}), {} not authentic, {} old or repeated",
        self.answers, self.probes, self.others, self.unknown_spi, self.last_unknown_spi, self.forged, self.stale
      )));
    }
    self.next_probe = None;
    self.window_sent = 0;
  }

  /// The gateway handed out new keys, for a rekey or for a new connection
  /// (`gpst_esp_new_keys`).
  pub fn new_keys(&mut self, now: Time, rekeyed: bool) {
    if !self.stopped {
      self.outlived_trial(now);
    }
    self.rekeyed = rekeyed.then_some(now);
    self.started = None;
    self.stopped = false;
    self.lossy = false;
  }

  /// TLS carries the tunnel now, because ESP failed or did not come up
  /// (`gpst_esp_replaced`). True when ESP must stay off until the next
  /// login.
  pub fn replaced(&mut self, now: Time, lines: &mut Vec<Line>) -> bool {
    let soon = self
      .rekeyed
      .is_some_and(|rekeyed| now.since(rekeyed) < self.limits.rekey_trial);
    let mut disable = false;
    if self.stopped && soon {
      self.failed_rekeys = self.failed_rekeys.saturating_add(1);
      if self.failed_rekeys > 1 || self.lossy {
        lines.push(Line::info(
          "ESP failed soon after a rekey, while HTTPS works; using HTTPS until the next login",
        ));
        disable = true;
      }
    }
    self.lossy = false;
    disable
  }

  /// ESP lost most packets: the fallback does not wait for it.
  pub fn lossy(&self) -> bool {
    self.lossy
  }

  /// The time since ESP came up with these keys.
  pub fn up_for(&self, now: Time) -> Option<Duration> {
    self.started.map(|started| now.since(started))
  }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
  use super::*;
  use crate::Limits;

  const LIMITS: HealthLimits = Limits::OPENCONNECT.health;

  fn ms(millis: u64) -> Time {
    Time::from_millis(millis)
  }

  /// ESP up at 100 s, past the bring-up's 5 s, with the gateway's answers
  /// to probes seen, as on a tunnel that has run for a while.
  fn running() -> EspHealth {
    let mut health = EspHealth::new(LIMITS);
    health.started(ms(100_000));
    health.received(ms(106_000), true, true);
    assert!(health.answers_probes);
    health
  }

  /// `count` sends 10 ms apart from `from`.
  fn send(health: &mut EspHealth, from: u64, count: u64) {
    for at in 0..count {
      health.sent(ms(from + at * 10));
    }
  }

  /// Polls at `at` and, on a probe, has it leave.
  fn poll(health: &mut EspHealth, at: u64) -> Verdict {
    let verdict = health.poll(ms(at), &mut Vec::new());
    if verdict == Verdict::Probe {
      health.probe_left();
    }
    verdict
  }

  /// A window of few receptions at `from`, judged 2 s later: probing starts.
  fn start_probing(health: &mut EspHealth, from: u64) -> u64 {
    send(health, from, 10);
    health.received(ms(from + 100), false, true);
    assert_eq!(poll(health, from + 1999), Verdict::None, "the window still runs");
    assert_eq!(poll(health, from + 2000), Verdict::Probe);
    from + 2000
  }

  #[test]
  fn a_window_is_two_seconds_of_at_least_five_sends_with_ratio_two() {
    let mut health = running();
    send(&mut health, 110_000, 4);
    assert_eq!(health.deadline(), None, "no timer below 5 sends");
    assert_eq!(
      poll(&mut health, 112_000),
      Verdict::None,
      "4 sends are too few to judge"
    );
    assert_eq!(health.deadline(), None);

    send(&mut health, 120_000, 10);
    for _ in 0..5 {
      health.received(ms(120_500), false, true);
    }
    assert_eq!(health.deadline(), Some(ms(122_000)));
    assert_eq!(
      poll(&mut health, 122_000),
      Verdict::None,
      "5 received for 10 sent is enough"
    );

    send(&mut health, 130_000, 10);
    for _ in 0..4 {
      health.received(ms(130_500), false, true);
    }
    assert_eq!(
      poll(&mut health, 132_000),
      Verdict::Probe,
      "4 received for 10 sent is few"
    );
    assert_eq!(health.deadline(), Some(ms(133_000)));
  }

  #[test]
  fn receptions_before_the_first_send_do_not_count_in_the_window() {
    let mut health = running();
    for _ in 0..20 {
      health.received(ms(109_000), false, true);
    }
    send(&mut health, 110_000, 10);
    assert_eq!(poll(&mut health, 112_000), Verdict::Probe);
  }

  #[test]
  fn sends_after_the_windows_end_count_until_it_is_judged() {
    let mut health = running();
    send(&mut health, 110_000, 2);
    health.received(ms(110_100), false, true);
    send(&mut health, 112_500, 3);
    assert_eq!(poll(&mut health, 112_600), Verdict::Probe, "1 received for 5 sent");
    // A send taken back leaves four, too few to judge.
    let mut health = running();
    send(&mut health, 110_000, 2);
    health.received(ms(110_100), false, true);
    send(&mut health, 112_500, 3);
    health.unsent();
    assert_eq!(poll(&mut health, 112_600), Verdict::None, "4 sends are too few");
  }

  #[test]
  fn five_answers_end_probing_for_ten_seconds() {
    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    health.received(ms(at + 100), true, true);
    assert!(health.heard, "the first packet starts the counts");
    let mut now = at;
    for _ in 0..5 {
      now += 1000;
      assert_eq!(poll(&mut health, now), Verdict::Probe);
      health.received(ms(now + 50), true, true);
    }
    let mut lines = Vec::new();
    assert_eq!(health.poll(ms(now + 100), &mut lines), Verdict::None);
    assert_eq!(
      lines,
      [Line::info(
        "Few ESP packets came in, but the gateway answered 5 of 5 probes"
      )]
    );
    assert_eq!(health.deadline(), None, "probing ended");
    let probed = now + 100;

    let mut later = health.clone();
    send(&mut health, probed + 7999, 10);
    assert_eq!(poll(&mut health, probed + 9999), Verdict::None, "within the pause");
    send(&mut later, probed + 8000, 10);
    assert_eq!(poll(&mut later, probed + 10_000), Verdict::Probe, "the pause is over");
  }

  #[test]
  fn the_healthy_line_comes_once_in_ten_minutes() {
    let mut health = running();
    let mut lines = Vec::new();
    let mut from = 110_000;
    for round in 0..3 {
      let at = start_probing(&mut health, from);
      health.received(ms(at + 10), true, true);
      for probe in 1..=5 {
        health.poll(ms(at + probe * 1000), &mut lines);
        health.probe_left();
        health.received(ms(at + probe * 1000 + 10), true, true);
      }
      health.poll(ms(at + 5100), &mut lines);
      assert_eq!(lines.len(), 1, "round {round}");
      from = at + 20_000;
    }
    let at = start_probing(&mut health, 110_000 + 600_000);
    health.received(ms(at + 10), true, true);
    for probe in 1..=5 {
      health.poll(ms(at + probe * 1000), &mut lines);
      health.probe_left();
      health.received(ms(at + probe * 1000 + 10), true, true);
    }
    health.poll(ms(at + 5100), &mut lines);
    assert_eq!(lines.len(), 2);
  }

  /// Probing from `at`, with a first packet heard and then `count` probes
  /// unanswered while other packets keep coming.
  fn unanswered(health: &mut EspHealth, at: u64, count: u64) -> u64 {
    health.received(ms(at + 10), false, true);
    let mut now = at;
    for _ in 0..count {
      now += 1000;
      assert_eq!(poll(health, now), Verdict::Probe);
      health.received(ms(now + 500), false, true);
    }
    now + 1000
  }

  #[test]
  fn six_unanswered_probes_leave_esp_only_with_answers_probes() {
    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    let now = unanswered(&mut health, at, 5);
    assert_eq!(poll(&mut health, now), Verdict::Probe, "five lost are not enough");
    health.received(ms(now + 500), false, true);
    assert_eq!(poll(&mut health, now + 1000), Verdict::Lossy);

    let mut health = EspHealth::new(LIMITS);
    health.started(ms(100_000));
    health.received(ms(101_000), true, true);
    assert!(
      !health.answers_probes,
      "an answer within 5 s of the start is the bring-up's"
    );
    let at = start_probing(&mut health, 110_000);
    let now = unanswered(&mut health, at, 6);
    assert_eq!(poll(&mut health, now), Verdict::None, "left to dead peer detection");
    assert_eq!(health.deadline(), None);
    assert_eq!(health.probed, Some(ms(now)));
  }

  #[test]
  fn answers_probes_needs_an_established_tunnel_after_five_seconds() {
    let mut health = EspHealth::new(LIMITS);
    health.started(ms(100_000));
    health.received(ms(105_000), true, true);
    assert!(!health.answers_probes, "5 s is not more than 5 s");
    health.received(ms(106_000), true, false);
    assert!(!health.answers_probes, "not established");
    health.received(ms(106_000), false, true);
    assert!(!health.answers_probes, "not an answer");
    health.received(ms(105_001), true, true);
    assert!(health.answers_probes, "after 5 s");
  }

  #[test]
  fn a_five_second_silence_is_left_to_dead_peer_detection() {
    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    let now = unanswered(&mut health, at, 6);
    // The last packet came at now - 500; five seconds later nothing more.
    assert_eq!(poll(&mut health, now + 4499), Verdict::Lossy);

    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    let now = unanswered(&mut health, at, 6);
    assert_eq!(poll(&mut health, now + 4500), Verdict::Probe, "silent: probing goes on");
  }

  #[test]
  fn one_silence_is_forgiven() {
    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    let now = unanswered(&mut health, at, 5);
    // Five seconds of silence, then packets again: the counts start over.
    let back = now + 5000;
    assert_eq!(poll(&mut health, now), Verdict::Probe);
    health.received(ms(back), false, true);
    assert_eq!((health.probes, health.answers, health.others), (0, 0, 0));
    assert!(health.silence);
    let now = unanswered(&mut health, back, 5);
    assert_eq!(poll(&mut health, now), Verdict::Probe, "five lost since the silence");
    // A second silence is not forgiven.
    let back = now + 5000;
    health.received(ms(back), false, true);
    assert_eq!(health.probes, 6);
    assert_eq!(poll(&mut health, back + 100), Verdict::Lossy);
  }

  #[test]
  fn a_probe_that_did_not_leave_does_not_count() {
    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    health.received(ms(at + 10), false, true);
    let mut now = at;
    for _ in 0..10 {
      now += 1000;
      assert_eq!(health.poll(ms(now), &mut Vec::new()), Verdict::Probe);
      health.received(ms(now + 500), false, true);
    }
    assert_eq!(health.probes, 0);
    assert_eq!(health.poll(ms(now + 1000), &mut Vec::new()), Verdict::Probe);
  }

  fn rekeyed_and_up(health: &mut EspHealth, at: u64) {
    health.new_keys(ms(at), true);
    health.started(ms(at + 1000));
  }

  #[test]
  fn lossy_within_ten_minutes_of_a_rekey_keeps_tls_until_the_next_login() {
    let mut health = running();
    rekeyed_and_up(&mut health, 200_000);
    let mut lines = Vec::new();
    health.failed(ms(500_000), true, &mut lines);
    assert!(health.lossy());
    lines.clear();
    assert!(health.replaced(ms(500_100), &mut lines));
    assert_eq!(
      lines,
      [Line::info(
        "ESP failed soon after a rekey, while HTTPS works; using HTTPS until the next login"
      )]
    );
    assert!(!health.lossy());

    let mut health = running();
    rekeyed_and_up(&mut health, 200_000);
    health.failed(ms(800_000), true, &mut Vec::new());
    assert!(
      !health.replaced(ms(800_100), &mut Vec::new()),
      "ten minutes after the rekey"
    );

    let mut health = running();
    health.new_keys(ms(200_000), false);
    health.started(ms(201_000));
    health.failed(ms(202_000), true, &mut Vec::new());
    assert!(
      !health.replaced(ms(202_100), &mut Vec::new()),
      "a new connection is no rekey"
    );
  }

  #[test]
  fn a_silent_failure_after_a_rekey_counts_only_the_second_time() {
    let mut health = running();
    rekeyed_and_up(&mut health, 200_000);
    health.failed(ms(300_000), false, &mut Vec::new());
    assert!(!health.replaced(ms(300_100), &mut Vec::new()));
    rekeyed_and_up(&mut health, 400_000);
    health.failed(ms(500_000), false, &mut Vec::new());
    assert!(health.replaced(ms(500_100), &mut Vec::new()));

    let mut health = running();
    rekeyed_and_up(&mut health, 200_000);
    assert!(!health.replaced(ms(200_500), &mut Vec::new()), "ESP that never failed");
    assert_eq!(health.failed_rekeys, 0);
  }

  #[test]
  fn esp_that_lived_ten_minutes_forgets_failed_rekeys() {
    let mut health = running();
    rekeyed_and_up(&mut health, 200_000);
    health.failed(ms(300_000), false, &mut Vec::new());
    assert!(!health.replaced(ms(300_100), &mut Vec::new()));
    assert_eq!(health.failed_rekeys, 1);
    health.new_keys(ms(310_000), false);
    health.started(ms(311_000));
    rekeyed_and_up(&mut health, 911_000);
    assert_eq!(
      health.failed_rekeys, 0,
      "the keys before this rekey carried ESP for 10 min"
    );
    health.failed(ms(1_000_000), false, &mut Vec::new());
    assert!(!health.replaced(ms(1_000_100), &mut Vec::new()));

    let mut health = running();
    rekeyed_and_up(&mut health, 200_000);
    health.failed(ms(300_000), false, &mut Vec::new());
    assert!(!health.replaced(ms(300_100), &mut Vec::new()));
    rekeyed_and_up(&mut health, 400_000);
    health.failed(ms(1_001_000), false, &mut Vec::new());
    assert_eq!(health.failed_rekeys, 0, "a failure after 10 min forgets them too");
  }

  #[test]
  fn answers_probes_survives_a_rekey() {
    let mut health = running();
    rekeyed_and_up(&mut health, 200_000);
    assert!(health.answers_probes);
    let at = start_probing(&mut health, 210_000);
    let now = unanswered(&mut health, at, 6);
    assert_eq!(poll(&mut health, now), Verdict::Lossy);
  }

  #[test]
  fn the_failure_report_names_what_came_in_and_what_was_dropped() {
    let mut health = running();
    let mut lines = Vec::new();
    health.failed(ms(130_000), false, &mut lines);
    assert_eq!(
      lines,
      [Line::info(
        "ESP carried the tunnel for 30 s and received 1 packets, the last 24000 ms ago"
      )]
    );

    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    health.received(ms(at + 10), false, true);
    for _ in 0..3 {
      health.dropped(&Dropped::Forged);
    }
    health.dropped(&Dropped::UnknownSpi(0x1234));
    health.dropped(&Dropped::UnknownSpi(0xdead_beef));
    health.dropped(&Dropped::Stale(7));
    health.dropped(&Dropped::Short);
    assert_eq!(poll(&mut health, at + 1000), Verdict::Probe);
    health.received(ms(at + 1100), true, true);
    assert_eq!(poll(&mut health, at + 2000), Verdict::Probe);
    health.received(ms(at + 2100), false, true);
    health.received(ms(at + 2200), false, true);
    let mut lines = Vec::new();
    health.failed(ms(at + 2500), true, &mut lines);
    assert_eq!(
      lines,
      [
        Line::info("ESP carried the tunnel for 14 s and received 6 packets, the last 300 ms ago"),
        Line::info(
          "Since few packets came in: 1 of 2 probes answered, 2 other packets; dropped 2 with an unknown SPI \
           (last 0xdeadbeef), 3 not authentic, 1 old or repeated"
        ),
      ]
    );
    assert_eq!(health.deadline(), None);
  }

  /// ESP that failed is not polled again before it comes back, so a window
  /// it left behind must not ask for that.
  #[test]
  fn a_failure_leaves_no_deadline() {
    for lossy in [false, true] {
      let mut health = running();
      send(&mut health, 110_000, 10);
      assert_eq!(health.deadline(), Some(ms(112_000)));
      health.failed(ms(111_000), lossy, &mut Vec::new());
      assert_eq!(health.deadline(), None);
    }
  }

  #[test]
  fn a_window_that_spans_a_suspend_is_judged_at_the_first_poll_after_it() {
    let mut health = running();
    send(&mut health, 110_000, 10);
    assert_eq!(health.deadline(), Some(ms(112_000)));
    // The machine sleeps for an hour; the boot clock counts it.
    let resumed = 110_000 + 3_600_000;
    assert_eq!(poll(&mut health, resumed), Verdict::Probe);
    // The silence of the suspend: the first packet after it starts the counts.
    health.received(ms(resumed + 100), false, true);
    assert!(health.heard);
    assert_eq!(poll(&mut health, resumed + 1000), Verdict::Probe);
  }

  #[test]
  fn started_clears_probing_and_counts() {
    let mut health = running();
    let at = start_probing(&mut health, 110_000);
    health.dropped(&Dropped::Forged);
    health.failed(ms(at + 10), true, &mut Vec::new());
    health.new_keys(ms(at + 20), false);
    health.started(ms(at + 30));
    assert_eq!(health.deadline(), None);
    assert_eq!((health.probes, health.forged, health.received), (0, 0, 0));
    assert!(!health.lossy());
    assert_eq!(health.up_for(ms(at + 1030)), Some(Duration::from_secs(1)));
  }
}
