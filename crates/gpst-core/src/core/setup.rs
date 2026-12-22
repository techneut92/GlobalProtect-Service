//! One `gpst_setup` (`oc/gpst.c:2100-2142`): the configuration, the HIP
//! check and the tunnel (design §3.3). It serves the first connect and each
//! try of a reconnect.

use super::{
  Core, Phase, TunConfiguration, Violation,
  conn::{Gateway, Outcome, Request},
  data::Plane,
  esp::Association,
  hip::{self, HipStep},
  io::{End, HipError},
};
use crate::{
  Bytes, Failure, Line,
  codec::xml::{self, Context},
  form,
  settings::{self, Applied, Inputs},
};

pub(super) enum Step {
  Getconfig,
  Hip(Applied, HipStep),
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
    let limit = self.config.limits.exchange;
    let (main, mut cx) = self.main();
    main.post(&mut cx, Request::Getconfig, body, limit);
  }

  /// The main connection's exchange ended.
  pub(super) fn setup_answered(&mut self, outcome: Outcome) {
    let Some(step) = self.setup.take() else {
      return self.fallback_answered(outcome);
    };
    let result = match (step, outcome) {
      (_, Outcome::Failed(failure)) => Err(failure),
      (Step::Getconfig, Outcome::Body(body)) => self.configured(body.as_deref()),
      (Step::Hip(applied, step), Outcome::Body(body)) => self.hip_answered(applied, step, body.as_deref()),
      (Step::Tunnel(applied), Outcome::Tunnel(first)) => {
        self.start_tls(&applied.settings);
        self.setup_succeeded();
        self.tunnel_data(&first);
        Ok(())
      }
      // A step gets the answer of its own request.
      (Step::Getconfig | Step::Hip(..), Outcome::Tunnel(_)) | (Step::Tunnel(_), Outcome::Body(_)) => {
        Err(Failure::Invalid)
      }
    };
    if let Err(failure) = result {
      self.setup_failed(failure);
    }
  }

  fn configured(&mut self, body: Option<&[u8]>) -> Result<(), Failure> {
    let Some(Gateway {
      addr,
      local: _,
      path,
      spki: _,
    }) = self.site.gateway
    else {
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
    // For the device, if this setup brings it up: once that began, no setup
    // starts before it is up.
    self.for_tun = Some(TunConfiguration {
      settings: applied.settings.clone(),
      gateway: peer,
      at: self.now,
    });
    self.schedule_rekey(&applied.settings);
    let (main, mut cx) = self.main();
    let step = hip::start(main, &mut cx, &applied.settings);
    self.setup = Some(Step::Hip(applied, step));
    Ok(())
  }

  fn hip_answered(&mut self, applied: Applied, step: HipStep, body: Option<&[u8]>) -> Result<(), Failure> {
    let first = !self.set_up;
    let (_, mut cx) = self.main();
    match hip::answered(step, body, first, &mut cx, &applied.settings)? {
      Some(step) => self.setup = Some(Step::Hip(applied, step)),
      None => {
        self.schedule_hip();
        self.ask_for_the_tunnel(applied);
      }
    }
    Ok(())
  }

  pub(super) fn setup_wrapper_done(&mut self, result: Result<Bytes, HipError>) {
    let Some(Step::Hip(applied, _)) = self.setup.take() else {
      return;
    };
    let (main, mut cx) = self.main();
    match hip::submit(result, main, &mut cx, &applied.settings) {
      Ok(step) => self.setup = Some(Step::Hip(applied, step)),
      Err(failure) => self.setup_failed(failure),
    }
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

  /// Gives up the setup that runs, its HIP wrapper included. Its exchange
  /// is the main connection's.
  pub(super) fn stop_setup(&mut self) {
    if let Some(Step::Hip(_, step)) = self.setup.take() {
      step.stop(&mut self.out);
    }
  }

  pub(super) fn setup_failed(&mut self, failure: Failure) {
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

  /// A setup waits either for the gateway or for the HIP wrapper, and
  /// without one only a fallback waits for the gateway.
  pub(super) fn check_setup(&self) -> Result<(), Violation> {
    let waits = matches!(self.setup, Some(Step::Hip(_, HipStep::Wrapper { .. })));
    let falls_back = matches!(self.plane, Plane::Fallback(_));
    match (&self.setup, self.main.exchanging()) {
      (Some(_), exchanging) if exchanging == waits => Err(Violation("a setup waits for nothing or for two".into())),
      (None, true) if !falls_back => Err(Violation("an exchange that nobody waits for".into())),
      (None, false) if falls_back => Err(Violation("a fallback that waits for nothing".into())),
      _ => Ok(()),
    }
  }
}
