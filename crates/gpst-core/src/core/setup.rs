//! One `gpst_setup` (`oc/gpst.c:2100-2142`): the configuration, the HIP
//! check and the tunnel (design §3.3). It serves the first connect and each
//! try of a reconnect.

use super::{
  Core, Phase, TunConfiguration, Violation,
  conn::{Gateway, Outcome, Request},
  data::Plane,
  esp::Association,
  hip,
  io::{Action, End, HipError},
};
use crate::{
  Bytes, Failure, Line, TaskId, Time,
  codec::xml::{self, Context},
  form,
  settings::{self, Applied, Inputs},
};

pub(super) enum Step {
  Getconfig,
  HipCheck(Applied),
  HipRun {
    applied: Applied,
    task: TaskId,
    until: Time,
  },
  HipReport(Applied),
  Tunnel(Applied),
}

impl Core {
  /// Starts a setup. The configuration it fetches ends the keys and the
  /// tunnel of the one before.
  pub(super) fn start_setup(&mut self) {
    self.leave_plane("a new configuration");
    self.setup = Some(Step::Getconfig);
    self.out.line(Line::debug(format!(
      "Using GlobalProtect app version: {}",
      self.config.app_version
    )));
    let previous = self.attempt.previous.as_ref();
    let addresses = previous.map(|settings| (settings.addr.as_deref(), settings.addr6.as_deref()));
    let body = form::getconfig(&self.config, addresses);
    self.request(Request::Getconfig, body);
  }

  fn request(&mut self, request: Request, body: Vec<u8>) {
    let limit = self.config.limits.exchange;
    let (main, mut cx) = self.main();
    main.post(&mut cx, request, body, limit);
  }

  /// The main connection's exchange ended.
  pub(super) fn setup_answered(&mut self, outcome: Outcome) {
    let Some(step) = self.setup.take() else {
      return self.fallback_answered(outcome);
    };
    let result = match (step, outcome) {
      (_, Outcome::Failed(failure)) => Err(failure),
      (Step::Getconfig, Outcome::Body(body)) => self.configured(body.as_deref()),
      (Step::HipCheck(applied), Outcome::Body(body)) => self.hip_checked(applied, body.as_deref()),
      (Step::HipReport(applied), Outcome::Body(body)) => self.hip_submitted(applied, body.as_deref()),
      (Step::Tunnel(applied), Outcome::Tunnel(first)) => {
        self.start_tls(&applied.settings);
        self.setup_succeeded();
        self.tunnel_data(&first);
        Ok(())
      }
      // A step gets the answer of its own request.
      (Step::Getconfig | Step::HipCheck(_) | Step::HipReport(_), Outcome::Tunnel(_))
      | (Step::Tunnel(_), Outcome::Body(_))
      | (Step::HipRun { .. }, Outcome::Body(_) | Outcome::Tunnel(_)) => Err(Failure::Invalid),
    };
    if let Err(failure) = result {
      self.setup_failed(failure);
    }
  }

  fn configured(&mut self, body: Option<&[u8]>) -> Result<(), Failure> {
    let Some(Gateway { addr, local: _, path }) = self.site.gateway else {
      return Err(Failure::Invalid);
    };
    let inputs = Inputs {
      peer: addr,
      esp: self.config.esp,
      user_mtu: self.config.mtu,
      path,
      dpd: self.config.dpd,
    };
    let peer = addr.to_string();
    let context = Context {
      ipv6: self.config.ipv6,
      esp: self.attempt.esp(&inputs),
      peer: Some(&peer),
    };
    let mut lines = Vec::new();
    let applied = xml::getconfig_answer(body, context, &mut lines)
      .and_then(|config| settings::apply(&mut self.attempt, config, &inputs, &mut lines));
    self.out.lines(lines);
    let applied = applied?;
    self.configured = self.now;
    if !self.scripts.brought_up() {
      self.for_tun = Some(TunConfiguration {
        settings: applied.settings.clone(),
        gateway: peer,
        at: self.now,
      });
    }
    let settings = &applied.settings;
    let body = form::hip_check(
      &self.config.cookie,
      &self.csd_token,
      settings.addr.as_deref(),
      settings.addr6.as_deref(),
    );
    self.setup = Some(Step::HipCheck(applied));
    self.request(Request::HipCheck, body);
    Ok(())
  }

  fn hip_checked(&mut self, applied: Applied, body: Option<&[u8]>) -> Result<(), Failure> {
    let mut lines = Vec::new();
    let needed = xml::hip_check(body, &mut lines);
    self.out.lines(lines);
    if !needed? {
      self
        .out
        .line(Line::debug("Gateway says no HIP report submission is needed."));
      self.ask_for_the_tunnel(applied);
      return Ok(());
    }
    self
      .out
      .line(Line::debug("Gateway says HIP report submission is needed."));
    if self.config.hip.is_none() {
      if !self.set_up {
        self.out.line(Line::error(
          "Gateway requested a HIP report, but HIP reporting is not configured. \
           VPN connectivity may be disabled or limited without HIP report submission.",
        ));
      }
      self.ask_for_the_tunnel(applied);
      return Ok(());
    }
    let task = self.out.task();
    self.out.push(Action::RunHip {
      task,
      args: hip::args(&self.config, &self.csd_token, &applied.settings),
      app_version: self.config.app_version.clone(),
    });
    self.setup = Some(Step::HipRun {
      applied,
      task,
      until: self.now.after(self.config.limits.hip_run),
    });
    Ok(())
  }

  /// The HIP wrapper's run ended; its task is known to have run.
  pub(super) fn hip_done(&mut self, task: TaskId, result: Result<Bytes, HipError>) {
    match self.setup.take() {
      Some(Step::HipRun {
        applied,
        task: running,
        until: _,
      }) if running == task => {
        let submitted = self.submit(applied, result);
        if let Err(failure) = submitted {
          self.setup_failed(failure);
        }
      }
      other => self.setup = other,
    }
  }

  fn submit(&mut self, applied: Applied, result: Result<Bytes, HipError>) -> Result<(), Failure> {
    let mut lines = Vec::new();
    let report = hip::report(result, self.config.limits.hip_output, &mut lines);
    self.out.lines(lines);
    let settings = &applied.settings;
    let body = form::hip_report(
      &self.config.cookie,
      &report?.0,
      settings.addr.as_deref(),
      settings.addr6.as_deref(),
    )?;
    self.setup = Some(Step::HipReport(applied));
    self.request(Request::HipReport, body);
    Ok(())
  }

  fn hip_submitted(&mut self, applied: Applied, body: Option<&[u8]>) -> Result<(), Failure> {
    let mut lines = Vec::new();
    let submitted = xml::any_document(body, &mut lines);
    self.out.lines(lines);
    submitted?;
    self.out.line(Line::info("HIP report submitted successfully."));
    self.ask_for_the_tunnel(applied);
    Ok(())
  }

  /// ESP is to carry the tunnel if the configuration has keys; else the main
  /// connection becomes the tunnel.
  fn ask_for_the_tunnel(&mut self, applied: Applied) {
    if let Some(esp) = &applied.esp {
      match Association::new(&applied, esp, self.configured, &mut *self.rng) {
        Ok(association) => return self.start_esp(association),
        Err(error) => {
          self.out.line(Line::error(error.to_string()));
          self.out.line(Line::error("Failed to setup ESP keys."));
          // As a first configuration without keys.
          self.attempt.esp_off |= !self.set_up;
        }
      }
    }
    let path = applied.tunnel_path.clone();
    let limit = self.config.limits.exchange;
    self.setup = Some(Step::Tunnel(applied));
    let (main, mut cx) = self.main();
    main.tunnel(&mut cx, path, limit);
  }

  /// When the HIP wrapper runs out of time.
  pub(super) fn hip_deadline(&self) -> Option<Time> {
    match &self.setup {
      Some(Step::HipRun { until, .. }) => Some(*until),
      _ => None,
    }
  }

  pub(super) fn hip_on_time(&mut self) {
    if self.hip_deadline().is_some_and(|until| self.now >= until) {
      self.stop_setup();
      let limit = self.config.limits.hip_run.as_secs();
      self
        .out
        .line(Line::error(format!("HIP script timed out after {limit} s")));
      self.setup_failed(Failure::Invalid);
    }
  }

  /// Gives up the setup that runs, its HIP wrapper included. Its exchange
  /// is the main connection's.
  pub(super) fn stop_setup(&mut self) {
    if let Some(Step::HipRun { task, .. }) = self.setup.take() {
      self.out.push(Action::Abandon { task });
    }
  }

  fn setup_failed(&mut self, failure: Failure) {
    match self.phase {
      Phase::FirstSetup => self.first_setup_failed(failure),
      Phase::Reconnecting(_) => self.try_failed(failure),
      Phase::Idle | Phase::Running | Phase::Quitting(_) | Phase::Ended => {}
    }
  }

  /// Ends the attempt without a logout: gpservice still owns the session.
  pub(super) fn first_setup_failed(&mut self, failure: Failure) {
    self.stop_setup();
    self.main.abort(&mut self.out);
    let unsupported = self.site.unsupported.take();
    let rejected = self.site.rejected.take();
    if let Some(reason) = &unsupported {
      self.out.line(Line::error(format!(
        "The native tunnel engine cannot serve this gateway: {reason}. To connect, choose the openconnect engine \
         (engine = openconnect in /etc/gpservice/tunnel.conf)"
      )));
    }
    self
      .out
      .line(Line::warning(format!("Connecting the tunnel failed: {failure}")));
    self.end(End {
      failure: Some(failure),
      never_up: true,
      unsupported,
      rejected,
      ..End::default()
    });
  }

  /// The HIP wrapper's run.
  pub(super) fn hip_task(&self) -> Option<TaskId> {
    match &self.setup {
      Some(Step::HipRun { task, .. }) => Some(*task),
      _ => None,
    }
  }

  /// A setup waits either for the gateway or for the HIP wrapper, and
  /// without one only a fallback waits for the gateway.
  pub(super) fn check_setup(&self) -> Result<(), Violation> {
    let waits = matches!(self.setup, Some(Step::HipRun { .. }));
    let falls_back = matches!(self.plane, Plane::Fallback(_));
    match (&self.setup, self.main.exchanging()) {
      (Some(_), exchanging) if exchanging == waits => Err(Violation("a setup waits for nothing or for two".into())),
      (None, true) if !falls_back => Err(Violation("an exchange that nobody waits for".into())),
      (None, false) if falls_back => Err(Violation("a fallback that waits for nothing".into())),
      _ => Ok(()),
    }
  }
}
