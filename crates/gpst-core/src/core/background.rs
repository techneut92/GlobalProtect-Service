//! The HIP check and the preparation of a rekey beside the tunnel, which goes
//! on meanwhile, and what makes them due (design §3.9 to §3.11). A gateway can
//! take seconds over the first answer on a new connection, so a rekey starts
//! with a HIP check on one, and goes on there once the gateway answers at
//! once.

use std::{fmt, time::Duration};

use tunnel_types::RekeyPolicy;

use super::{
  Core, Violation,
  conn::{Cx, Link, Outcome, Site},
  data::Plane,
  hip::{self, HipStep},
  io::{HipError, ScriptReason},
  reconnect,
};
use crate::{
  Bytes, ConnId, Failure, Line, TaskId, Time, VerifyPolicy,
  settings::Settings,
  timers::{self, Schedule},
};

/// Why a rekey is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reason {
  Timer,
  SequenceNumbers,
  /// The tunnel runs over TLS since then.
  EspLost,
}

impl fmt::Display for Reason {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Reason::Timer => "timer",
      Reason::SequenceNumbers => "ESP sequence numbers used up",
      Reason::EspLost => "ESP was lost",
    })
  }
}

/// After so many rekeys in a row that were in vain, a lost ESP is left to the
/// next reconnect.
const MOST_IN_VAIN: u32 = 2;

enum Step {
  Hip(HipStep),
  /// The check ended; the next look at the background takes the result.
  Ended(Result<(), Failure>),
  /// A rekey is prepared. The attempt-reconnect script runs, or waits for
  /// the one before it; then the tunnel moves to this connection, or sooner
  /// if what carries it fails.
  Script(TaskId),
}

/// One run beside the tunnel.
pub(super) struct Background {
  link: Link,
  /// The session as the run sees it. What the gateway changes here, a
  /// redirect included, goes with the run.
  site: Site,
  verify: VerifyPolicy,
  /// None for a HIP check alone.
  rekey: Option<Reason>,
  step: Step,
}

/// The work beside the tunnel, and its times.
#[derive(Default)]
pub(super) struct Beside {
  run: Option<Background>,
  hip: Schedule,
  /// The HIP check failed, though the gateway was there; once more ends the
  /// session.
  hip_failed: bool,
  rekey: Schedule,
  /// A rekey was due when its preparation was stopped, so it is due still.
  stopped: Option<Reason>,
  rekeys: u64,
  last_rekey: Option<Time>,
  /// How many rekeys in a row did not help a lost ESP.
  in_vain: u32,
}

impl Beside {
  pub fn conn(&self) -> Option<ConnId> {
    self.run.as_ref().and_then(|run| run.link.conn())
  }

  pub fn lookup(&self) -> Option<TaskId> {
    self.run.as_ref().and_then(|run| run.link.lookup())
  }
}

impl Core {
  /// A configuration came, from which the next rekey counts.
  pub(super) fn schedule_rekey(&mut self, settings: &Settings) {
    let policy = self.config.rekey;
    let mut lines = Vec::new();
    let every = timers::rekey_after(
      policy,
      settings.timeout,
      settings.lifetime_secs(),
      self.config.limits.rekey_floor,
      &mut lines,
    );
    let lifetime = settings.lifetime_secs().map_or("not given".to_owned(), |lifetime| {
      format!("{} minutes", lifetime.wrapping_div(60))
    });
    let next = match every {
      Some(every) => format!("next rekey in {} s", every.as_secs()),
      None if policy == RekeyPolicy::OnLoss => "no timed rekey, but new keys when ESP is lost".to_owned(),
      None => "no timed rekey".to_owned(),
    };
    lines.push(Line::info(format!(
      "Session lifetime is {lifetime}; rekey policy {policy}: {next}"
    )));
    self.out.lines(lines);
    self.beside.rekey = Schedule::start(every, self.now);
    self.beside.stopped = None;
  }

  /// TLS carries the tunnel in the place of ESP. If ESP came up with these
  /// keys, new ones can bring it back.
  pub(super) fn esp_replaced(&mut self) {
    let lost = self.health.up_for(self.now).is_some() && !self.attempt.esp_off;
    if !lost || self.config.rekey != RekeyPolicy::OnLoss || self.beside.stopped.is_some() {
      return;
    }
    if self.health.on_trial(self.now) {
      self.rekey_in_vain();
    } else {
      self.beside.in_vain = 0;
      self.rekey_after_loss();
    }
  }

  /// ESP was lost soon after a rekey, whatever the cause, or the gateway closed
  /// the connection that the tunnel was to move to.
  fn rekey_in_vain(&mut self) {
    self.beside.in_vain = self.beside.in_vain.saturating_add(1);
    if self.beside.in_vain < MOST_IN_VAIN {
      return self.rekey_after_loss();
    }
    self.out.line(Line::info(
      "ESP was lost, and two tries to bring it back were in vain; using HTTPS until the next reconnect",
    ));
  }

  fn rekey_after_loss(&mut self) {
    let wait = self.config.limits.rekey_after_loss;
    self.out.line(Line::info(format!(
      "ESP was lost; fetching new keys in {} seconds",
      wait.as_secs()
    )));
    self.beside.rekey.again(self.now, wait);
  }

  /// A setup has checked HIP, from which the next check counts. Without a
  /// wrapper the check goes out too.
  pub(super) fn schedule_hip(&mut self) {
    let given = self.config.hip.map(|hip| hip.interval);
    let every = given.filter(|every| !every.is_zero());
    let every = every.unwrap_or(self.config.limits.hip_interval);
    self.beside.hip = Schedule::start(Some(every), self.now);
    self.beside.hip_failed = false;
  }

  fn beside(&mut self) -> Option<(&mut Step, &mut Link, Cx<'_>, &Settings)> {
    let Background {
      link,
      site,
      verify,
      rekey: _,
      step,
    } = self.beside.run.as_mut()?;
    let cx = Cx {
      now: self.now,
      config: &self.config,
      csd_token: &self.csd_token,
      verify,
      site,
      out: &mut self.out,
    };
    Some((step, link, cx, self.attempt.previous.as_ref()?))
  }

  pub(super) fn on_background(&mut self, act: impl FnOnce(&mut Link, &mut Cx<'_>) -> Option<Outcome>) {
    let Some((step, link, mut cx, settings)) = self.beside() else {
      return;
    };
    let outcome = act(link, &mut cx);
    let (Some(outcome), &mut Step::Hip(waits)) = (outcome, &mut *step) else {
      return;
    };
    let next = match outcome {
      Outcome::Body(body) => hip::answered(waits, body.as_deref(), false, &mut cx, settings),
      Outcome::Tunnel(_) => Err(Failure::Invalid),
      Outcome::Failed(failure) => Err(failure),
    };
    *step = match next {
      Ok(Some(next)) => Step::Hip(next),
      Ok(None) => Step::Ended(Ok(())),
      Err(failure) => Step::Ended(Err(failure)),
    };
  }

  pub(super) fn background_wrapper_done(&mut self, result: Result<Bytes, HipError>) {
    if let Some((step, link, mut cx, settings)) = self.beside() {
      *step = match hip::submit(result, link, &mut cx, settings) {
        Ok(next) => Step::Hip(next),
        Err(failure) => Step::Ended(Err(failure)),
      };
    }
  }

  pub(super) fn background_ended(&mut self, result: Result<(), Failure>) {
    if let Some(run) = &mut self.beside.run {
      run.step = Step::Ended(result);
    }
  }

  /// What the HIP check beside the tunnel waits for.
  pub(super) fn hip_step_beside(&self) -> Option<HipStep> {
    match &self.beside.run.as_ref()?.step {
      Step::Hip(step) => Some(*step),
      Step::Ended(_) | Step::Script(_) => None,
    }
  }

  /// When a rekey or a HIP check is due, or the run beside the tunnel out of
  /// time. While ESP comes up there is no tunnel to run anything beside.
  pub(super) fn background_deadline(&self) -> Option<Time> {
    if !self.carries() {
      return None;
    }
    let work = match &self.beside.run {
      Some(run) => run.link.deadline(),
      None => self.beside.hip.due(),
    };
    let stopped = self.beside.stopped.map(|_| self.now);
    [work, stopped, self.beside.rekey.due()].into_iter().flatten().min()
  }

  /// Looks at the background behind the packets that wait: over ESP behind
  /// everything else that ESP does, over TLS ahead of the dead peer detection,
  /// and first without the rekey.
  pub(super) fn background_on_time(&mut self) {
    self.flush();
    match &self.plane {
      Plane::Esp(esp) if esp.is_up() => {
        let rekey = self.rekey_due();
        self.look_beside(rekey);
      }
      Plane::Tls(_) => {
        self.look_beside(None);
        let rekey = self.rekey_due();
        if rekey.is_some() {
          self.look_beside(rekey);
        }
      }
      Plane::Off | Plane::Esp(_) | Plane::Fallback(_) => {}
    }
  }

  fn rekey_due(&mut self) -> Option<Reason> {
    if !self.carries() {
      return None;
    }
    // Under that policy only a loss sets the schedule.
    let scheduled = match self.config.rekey {
      RekeyPolicy::OnLoss => Reason::EspLost,
      _ => Reason::Timer,
    };
    let timer = self.beside.rekey.poll(self.now).then_some(scheduled);
    let used_up = matches!(&self.plane, Plane::Esp(esp) if esp.wants_rekey());
    let used_up = used_up.then_some(Reason::SequenceNumbers);
    self.beside.stopped.take().or(used_up).or(timer)
  }

  /// Starts what is due, and takes the result of the run that ended.
  fn look_beside(&mut self, rekey: Option<Reason>) {
    if !self.carries() {
      return;
    }
    let Some(run) = &mut self.beside.run else {
      if rekey.is_some() || self.beside.hip.poll(self.now) {
        self.start_background(rekey);
      }
      return;
    };
    // A HIP check that a rekey finds under way prepares it.
    run.rekey = run.rekey.or(rekey);
    let Step::Ended(result) = &run.step else {
      return;
    };
    let (result, open) = (result.clone(), run.link.is_open());
    match run.rekey {
      None => self.hip_check_ended(result),
      Some(Reason::EspLost) if result.is_err() || !open => self.put_off_rekey(result),
      Some(_) if result.is_ok() && self.scripts.brought_up() => {
        let task = self.run_script(ScriptReason::AttemptReconnect);
        if let Some(run) = &mut self.beside.run {
          run.step = Step::Script(task);
        }
      }
      Some(reason) => self.start_rekey(reason, None),
    }
  }

  fn start_background(&mut self, rekey: Option<Reason>) {
    let Some(gateway) = self.site.gateway else {
      return;
    };
    self.out.line(Line::info(if rekey.is_some() {
      "GlobalProtect rekey due; preparing it beside the tunnel"
    } else {
      "GlobalProtect HIP check due; doing it beside the tunnel"
    }));
    self.beside.run = Some(Background {
      link: Link::default(),
      site: self.site.clone(),
      verify: VerifyPolicy::KnownKey(gateway.spki),
      rekey,
      step: Step::Hip(HipStep::Check),
    });
    if let Some((step, link, mut cx, settings)) = self.beside() {
      *step = Step::Hip(hip::start(link, &mut cx, settings));
    }
  }

  /// The run ended, and its connection with it.
  fn end_background(&mut self) {
    if let Some(mut run) = self.beside.run.take() {
      run.link.abort(&mut self.out);
    }
  }

  fn hip_check_ended(&mut self, result: Result<(), Failure>) {
    if let Err(failure) = result {
      return self.hip_check_failed(failure);
    }
    self.out.line(Line::info("GlobalProtect HIP check done"));
    self.beside.hip_failed = false;
    self.end_background();
  }

  /// A rekey for a lost ESP moves the tunnel only to a connection that is open.
  /// Without one the tunnel stays on TLS, which works, and the run was a HIP
  /// check that ended with `check`.
  fn put_off_rekey(&mut self, check: Result<(), Failure>) {
    let closed = check.is_ok();
    self.hip_check_ended(check);
    if !self.carries() {
      return;
    }
    if closed {
      self.rekey_in_vain();
    } else {
      self.rekey_after_loss();
    }
  }

  /// The tunnel works, so the check is tried again: as long as the gateway is
  /// out of reach, and once after any other failure.
  fn hip_check_failed(&mut self, failure: Failure) {
    let last = match failure {
      Failure::Refused | Failure::BadCredentials => true,
      // Without its token or PIN the session goes on until it needs a
      // signature.
      Failure::OutOfReach | Failure::TokenGone | Failure::PinRefused => {
        self.beside.hip_failed = false;
        false
      }
      _ => std::mem::replace(&mut self.beside.hip_failed, true),
    };
    if last {
      let line = "HIP check or report failed";
      self.out.line(Line::error(line));
      return self.quit(line, Some(failure));
    }
    self.end_background();
    let wait = self.config.limits.background_retry;
    self.out.line(Line::info(format!(
      "GlobalProtect HIP check failed; trying again in {} seconds",
      wait.as_secs()
    )));
    self.beside.hip.again(self.now, wait);
    // A rekey for a lost ESP begins with such a check too, so it joins that one.
    let sooner = self.beside.rekey.due().is_some_and(|due| due < self.now.after(wait));
    if sooner && self.config.rekey == RekeyPolicy::OnLoss {
      self.beside.rekey.again(self.now, wait);
    }
  }

  /// The prepared rekey that waits for its attempt-reconnect script.
  fn prepared(&self) -> Option<(Reason, TaskId)> {
    let run = self.beside.run.as_ref()?;
    match (run.rekey, &run.step) {
      (Some(reason), Step::Script(task)) => Some((reason, *task)),
      _ => None,
    }
  }

  /// The attempt-reconnect script of a prepared rekey is done.
  pub(super) fn rekey_script_done(&mut self, task: TaskId) {
    let Some((reason, _)) = self.prepared().filter(|(_, waits)| *waits == task) else {
      return;
    };
    let open = self.beside.run.as_ref().is_some_and(|run| run.link.is_open());
    if reason == Reason::EspLost && !open {
      self.put_off_rekey(Ok(()));
    } else {
      self.start_rekey(reason, Some(reconnect::Step::Setup));
    }
  }

  /// What carries the tunnel failed. A prepared rekey goes on all the same,
  /// since it needs nothing of the old transport (design §3.17, row 36). False
  /// without one.
  pub(super) fn rekey_goes_on(&mut self) -> bool {
    let Some((reason, task)) = self.prepared() else {
      return false;
    };
    self.start_rekey(reason, Some(reconnect::Step::Script(task)));
    true
  }

  /// The tunnel makes way for the rekey, on the connection of the run beside
  /// it if that is open, or else on a new one. `begun` is how far the first
  /// try is, if its script began beside the tunnel.
  fn start_rekey(&mut self, reason: Reason, begun: Option<reconnect::Step>) {
    let Some(mut run) = self.beside.run.take() else {
      return;
    };
    self.beside.rekeys = self.beside.rekeys.saturating_add(1);
    let last = self.beside.last_rekey.replace(self.now);
    let before = last.map_or(String::new(), |last| {
      format!(", {} s after the one before", self.now.since(last).as_secs())
    });
    self.out.line(Line::info(format!(
      "Rekey {} by policy {} ({reason}): {} s after the start{before}",
      self.beside.rekeys,
      self.config.rekey,
      self.now.since(self.started).as_secs(),
    )));
    self.out.line(Line::info("GlobalProtect rekey due"));
    let prepared = match run.step {
      Step::Ended(Err(_)) => {
        run.link.abort(&mut self.out);
        None
      }
      _ => run
        .site
        .gateway
        .filter(|_| run.link.is_open())
        .map(|gateway| (run.link, gateway)),
    };
    self.reconnect_for_a_rekey(prepared, begun);
  }

  /// Stops the run beside the tunnel, if there is one, and makes its work due
  /// again.
  pub(super) fn stop_background(&mut self) {
    let Some(mut run) = self.beside.run.take() else {
      return;
    };
    run.link.abort(&mut self.out);
    match run.step {
      Step::Hip(step) => step.stop(&mut self.out),
      Step::Script(task) => self.scripts.drop_run(task),
      Step::Ended(_) => {}
    }
    match run.rekey {
      Some(reason) => self.beside.stopped = Some(reason),
      None => self.beside.hip.again(self.now, Duration::ZERO),
    }
  }

  /// A run is beside a tunnel that carries packets, and waits for one thing.
  pub(super) fn check_background(&self) -> Result<(), Violation> {
    let broken = |what: &str| Err(Violation(what.into()));
    let after_loss = self.config.rekey == RekeyPolicy::OnLoss && self.beside.rekey.due().is_some();
    if after_loss && matches!(self.plane, Plane::Esp(_)) {
      return broken("a rekey for a lost ESP while ESP has new keys");
    }
    let Some(run) = &self.beside.run else {
      return Ok(());
    };
    if !self.carries() {
      return broken("work beside a tunnel that carries nothing");
    }
    let asks = match &run.step {
      Step::Hip(step) => !matches!(step, HipStep::Wrapper { .. }),
      Step::Ended(_) => return broken("a run beside the tunnel whose end nobody took"),
      Step::Script(_) if run.rekey.is_none() => return broken("a HIP check that moves the tunnel"),
      Step::Script(_) => false,
    };
    if run.link.exchanging() != asks {
      return broken("a run beside the tunnel that waits for nothing or for two");
    }
    Ok(())
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
  use super::*;
  use crate::{Cookie, CoreConfig, core::Phase, fuzzing::CountingRng};

  #[test]
  fn each_rule_has_a_run_that_breaks_it() {
    const TASK: TaskId = TaskId(1);
    let timer = Some(Reason::Timer);
    let runs = [
      (
        false,
        timer,
        Step::Script(TASK),
        "work beside a tunnel that carries nothing",
      ),
      (
        true,
        timer,
        Step::Ended(Ok(())),
        "a run beside the tunnel whose end nobody took",
      ),
      (true, None, Step::Script(TASK), "a HIP check that moves the tunnel"),
      (
        true,
        None,
        Step::Hip(HipStep::Check),
        "a run beside the tunnel that waits for nothing or for two",
      ),
      (true, timer, Step::Script(TASK), ""),
    ];
    for (carries, rekey, step, broken) in runs {
      let config = CoreConfig::new("gw.example.com", Cookie::new("authcookie=x"));
      let mut core = Core::new(config, Box::new(CountingRng(1)));
      if carries {
        core.phase = Phase::Running;
        core.start_tls(&Settings::default(), None);
      }
      assert!(core.check_background().is_ok());
      core.beside.run = Some(Background {
        link: Link::default(),
        site: core.site.clone(),
        verify: VerifyPolicy::default(),
        rekey,
        step,
      });
      let found = core
        .check_background()
        .err()
        .map_or(String::new(), |violation| violation.0);
      assert_eq!(found, broken);
    }
  }
}
