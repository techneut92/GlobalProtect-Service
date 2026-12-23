//! The reconnect loop, a port of `ssl_reconnect` (`oc/ssl.c:1308-1369`,
//! design §3.12), and the pause that starts one (§3.13).

use super::{
  Core, Phase,
  conn::{Gateway, Link},
  io::{Action, Event, ScriptReason},
};
use crate::{Failure, Line, TaskId, Time, timers::Backoff};

pub(super) struct Reconnect {
  /// Read once, as the reconnect begins: only then do the script and the
  /// event tell of its success (`oc/ssl.c:1313`, `:1360-1366`).
  tun_up: bool,
  /// A rekey began it, for every try until it succeeds.
  rekeyed: bool,
  backoff: Backoff,
  pub step: Step,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
  /// The attempt-reconnect script runs, or waits for the script before it.
  Script(TaskId),
  Setup,
  /// Until the next try.
  Wait(Time),
}

impl Core {
  /// The tunnel is gone. The tun stays, and its packets wait in the queue.
  pub(super) fn start_reconnect(&mut self) {
    if self.rekey_goes_on() {
      return;
    }
    self.leave_tunnel("a reconnect", false);
    self.begin_try();
  }

  /// The tunnel makes way for a rekey, on the connection that is prepared for
  /// it. The first try goes on from `begun`, if it has.
  pub(super) fn reconnect_for_a_rekey(&mut self, prepared: Option<(Link, Gateway)>, begun: Option<Step>) {
    self.leave_tunnel("a rekey", true);
    if let Some((link, gateway)) = prepared {
      self.main = link;
      self.site.gateway = Some(gateway);
    }
    match begun {
      None => self.begin_try(),
      Some(Step::Setup) => self.next_try(),
      Some(step) => self.set_step(step),
    }
  }

  fn leave_tunnel(&mut self, why: &'static str, rekeyed: bool) {
    self.stop_setup();
    self.main.abort(&mut self.out);
    self.leave_plane(why);
    if let Phase::Reconnecting(Reconnect {
      step: Step::Script(task),
      ..
    }) = self.phase
    {
      self.scripts.drop_run(task);
    }
    self.phase = Phase::Reconnecting(Reconnect {
      tun_up: self.scripts.brought_up(),
      rekeyed,
      backoff: Backoff::new(self.config.reconnect_timeout, &self.config.limits),
      step: Step::Setup,
    });
  }

  fn begin_try(&mut self) {
    if matches!(&self.phase, Phase::Reconnecting(reconnect) if reconnect.tun_up) {
      let task = self.run_script(ScriptReason::AttemptReconnect);
      self.set_step(Step::Script(task));
    } else {
      self.next_try();
    }
  }

  pub(super) fn next_try(&mut self) {
    self.set_step(Step::Setup);
    self.start_setup();
  }

  fn set_step(&mut self, step: Step) {
    if let Phase::Reconnecting(reconnect) = &mut self.phase {
      reconnect.step = step;
    }
  }

  /// A setup succeeded, the first or that of a reconnect.
  pub(super) fn setup_succeeded(&mut self) {
    let before = std::mem::replace(&mut self.phase, Phase::Running);
    self.set_up = true;
    self.report_transport();
    if let Phase::Reconnecting(reconnect) = before {
      if reconnect.tun_up {
        self.run_script(ScriptReason::Reconnect);
      }
      self.health.new_keys(self.now, reconnect.rekeyed);
    }
  }

  pub(super) fn try_failed(&mut self, failure: Failure) {
    let Phase::Reconnecting(reconnect) = &mut self.phase else {
      return;
    };
    // openconnect goes on without the token; the engine cannot sign again,
    // and must not after a refused PIN (design §3.17, rows 13 and 45).
    if failure.blames_token() || reconnect.backoff.spent() {
      return self.give_up(failure);
    }
    if failure == Failure::Refused {
      self.out.line(Line::error("Cookie is no longer valid, ending session"));
      return self.give_up(failure);
    }
    let wait = reconnect.backoff.wait();
    reconnect.step = Step::Wait(self.now.after(wait.interval));
    self.out.line(Line::info(format!(
      "sleep {}s, remaining timeout {}s",
      wait.interval.as_secs(),
      wait.budget.as_secs()
    )));
  }

  fn give_up(&mut self, failure: Failure) {
    let cause = !failure.blames_token();
    self.out.line(Line {
      cause,
      ..Line::error("Reconnect failed")
    });
    self.quit("GPST connect failed", Some(failure));
  }

  /// When the next try starts.
  pub(super) fn try_deadline(&self) -> Option<Time> {
    match &self.phase {
      Phase::Reconnecting(Reconnect {
        tun_up: _,
        rekeyed: _,
        backoff: _,
        step: Step::Wait(until),
      }) => Some(*until),
      _ => None,
    }
  }

  pub(super) fn try_on_time(&mut self) {
    if self.try_deadline().is_some_and(|until| self.now >= until) {
      self.begin_try();
    }
  }

  /// gpservice pauses the tunnel after a resume from sleep.
  pub(super) fn pause(&mut self) {
    match self.phase {
      Phase::Idle | Phase::Quitting(_) | Phase::Ended => {}
      Phase::FirstSetup => {
        self.out.line(Line::paused_first());
        self.first_setup_failed(Failure::Interrupted);
      }
      Phase::Running | Phase::Reconnecting(_) => {
        self.stop_setup();
        self.main.abort(&mut self.out);
        let esp = self.pause_esp();
        self.report_transport();
        self.out.line(Line::info("Caller paused the connection"));
        self.out.line(Line::info("Resuming after a pause; reconnecting"));
        self.out.push(Action::Event(Event::Reconnected));
        // With keys, the probes go on in this step.
        if !esp {
          self.start_reconnect();
        }
      }
    }
  }
}
