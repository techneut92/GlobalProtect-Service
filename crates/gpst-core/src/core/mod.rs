//! The state machine of one attempt: the first setup, the tunnel, its
//! reconnects and its end (design §3).
//!
//! The driver tells it what happened with [`Core::handle`], then carries out
//! what [`Core::poll_action`] asks, in order, and comes back at the latest at
//! [`Core::poll_deadline`]. A result nobody waits for any more is dropped by
//! its identifier.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

mod background;
mod conn;
mod data;
mod end;
mod esp;
mod hip;
mod io;
mod nlb;
mod out;
mod reconnect;
mod setup;
#[cfg(test)]
mod tests;
mod tun;

use std::{collections::VecDeque, fmt, net::IpAddr};

pub use data::Counters;
pub use esp::EspCounts;
pub use io::{Action, ConnError, End, Event, HipError, Input, NetError, ScriptReason, ScriptStatus};
use tunnel_types::{Proxy, Transport};

use self::{
  background::Beside,
  conn::{Cx, Gateway, Link, Outcome, Site},
  data::{Held, Plane},
  end::Quit,
  out::{Out, Work},
  reconnect::Reconnect,
  tun::Scripts,
};
use crate::{
  ConnId, CoreConfig, Line, Packet, Rng, TaskId, Time,
  esp::EspHealth,
  settings::{Attempt, Settings},
};

/// A broken rule of design §2.7, for the tests and the fuzzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation(pub String);

impl fmt::Display for Violation {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

enum Phase {
  Idle,
  FirstSetup,
  Running,
  Reconnecting(Reconnect),
  Quitting(Quit),
  Ended,
}

/// The last configuration, with what an NLB gateway gave since. The device
/// comes up with it, and keeps that one: a later one may differ in routes and
/// DNS, which nothing applies again.
struct TunConfiguration {
  settings: Settings,
  /// The gateway's address, for the script's `VPNGATEWAY`.
  gateway: String,
  /// This machine's address on the connection to it.
  local: IpAddr,
  at: Time,
}

/// One attempt, from its start to its end.
pub struct Core {
  config: CoreConfig,
  /// For ESP and its probes.
  rng: Box<dyn Rng + Send>,
  csd_token: String,
  now: Time,
  started: Time,
  /// The wall clock at `started`.
  unix: u64,
  phase: Phase,
  /// A setup succeeded.
  set_up: bool,
  cancelled: bool,
  site: Site,
  main: Link,
  logout: Link,
  setup: Option<setup::Step>,
  beside: Beside,
  attempt: Attempt,
  /// When the last configuration came.
  configured: Time,
  for_tun: Option<TunConfiguration>,
  plane: Plane,
  health: EspHealth,
  /// Packets from the tun that nothing carries yet.
  queue: VecDeque<Packet>,
  /// Packets for the device, which is not up yet.
  held: Held,
  reported: Option<Transport>,
  scripts: Scripts,
  counters: Counters,
  out: Out,
}

impl fmt::Debug for Core {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Core")
      .field("config", &self.config)
      .field("now", &self.now)
      .finish_non_exhaustive()
  }
}

impl Core {
  pub fn new(mut config: CoreConfig, rng: Box<dyn Rng + Send>) -> Core {
    config.esp &= config.proxy.is_none();
    Core {
      csd_token: config.cookie.csd_token(),
      site: Site::new(&config.host, config.port),
      health: EspHealth::new(config.limits.health),
      out: Out::new(config.proxy.as_ref().map(Proxy::host)),
      config,
      rng,
      now: Time::ZERO,
      started: Time::ZERO,
      unix: 0,
      phase: Phase::Idle,
      set_up: false,
      cancelled: false,
      main: Link::default(),
      logout: Link::default(),
      setup: None,
      beside: Beside::default(),
      attempt: Attempt::default(),
      configured: Time::ZERO,
      for_tun: None,
      plane: Plane::Off,
      queue: VecDeque::new(),
      held: Held::default(),
      reported: None,
      scripts: Scripts::default(),
      counters: Counters::default(),
    }
  }

  /// Takes one input and does what is due by `now`, which never goes back.
  pub fn handle(&mut self, now: Time, input: Input) {
    if !matches!(input, Input::UdpSendFailed { .. }) {
      self.datagram_left();
    }
    self.now = self.now.max(now);
    if matches!(self.phase, Phase::Ended) {
      return;
    }
    self.end_rest();
    self.on_input(input);
    // In every step: the health judges by the packets of this one.
    self.esp_on_time();
    self.background_on_time();
    // Each round does what the earliest timer asked for, or moves it.
    while self.poll_deadline().is_some_and(|deadline| deadline <= self.now) {
      self.on_time();
      self.flush();
    }
    self.flush();
    // Not during a reconnect: its setup reports the transport once it
    // succeeds, and a pause does so at once.
    if matches!(self.phase, Phase::Running) {
      self.report_transport();
    }
    self.bring_up();
  }

  /// What to do next, to be done in order until None.
  pub fn poll_action(&mut self) -> Option<Action> {
    self.datagram_left();
    self.out.pop()
  }

  /// When [`Core::handle`] is due at the latest, with [`Input::Tick`] if
  /// nothing else came.
  pub fn poll_deadline(&self) -> Option<Time> {
    [
      self.main.deadline(),
      self.logout.deadline(),
      self.hip_wrapper().map(|(_, until)| until),
      self.background_deadline(),
      self.try_deadline(),
      self.tunnel_deadline(),
      self.esp_deadline(),
    ]
    .into_iter()
    .flatten()
    .min()
  }

  /// The connection that carries the tunnel, if TLS does.
  pub fn tunnel_conn(&self) -> Option<ConnId> {
    self.main.conn().filter(|_| self.over_tls())
  }

  /// What carries the tunnel, or is to, as it was reported last; None until a
  /// setup succeeded.
  pub fn transport(&self) -> Option<Transport> {
    self.reported
  }

  pub fn counters(&self) -> Counters {
    Counters {
      esp: self.esp_totals(),
      ..self.counters
    }
  }

  fn on_input(&mut self, input: Input) {
    match input {
      Input::Start { unix } => {
        if matches!(self.phase, Phase::Idle) {
          self.started = self.now;
          self.unix = unix;
          self.phase = Phase::FirstSetup;
          if self.config.proxy.is_some() {
            let line = "A proxy is set, so ESP is off and the tunnel runs over TLS";
            self.out.line(Line::info(line));
          }
          self.start_setup();
        }
      }
      Input::Cancel => self.cancel(),
      Input::Pause => self.pause(),
      Input::Tick => {}
      Input::Resolved { task, addrs } => self.looked_up(task, addrs),
      Input::ResolveFailed { task } => self.looked_up(task, Vec::new()),
      Input::TcpConnected { conn } => self.on_conn(conn, |link, cx| {
        link.tcp_connected(cx);
        None
      }),
      Input::ProxyConnected { conn } => self.on_conn(conn, |link, cx| {
        link.proxy_connected(cx);
        None
      }),
      Input::Connected {
        conn,
        spki,
        local,
        peer,
        path,
        accepted,
      } => self.on_conn(conn, |link, cx| {
        let gateway = Gateway {
          addr: peer.ip(),
          local: local.ip(),
          path,
          spki,
        };
        link.connected(cx, gateway, &accepted);
        None
      }),
      Input::ConnectFailed { conn, error } => {
        if self.tunnel_conn() == Some(conn) {
          self.tunnel_lost(&error.to_string());
        } else {
          self.on_conn(conn, |link, cx| link.connect_failed(cx, error));
        }
      }
      Input::TlsData { conn, data } => {
        if self.tunnel_conn() == Some(conn) {
          self.tunnel_data(&data.0);
        } else {
          self.on_conn(conn, |link, cx| link.data(cx, &data.0));
        }
      }
      Input::TlsClosed { conn, error } => {
        if self.tunnel_conn() == Some(conn) {
          let why = error.map_or_else(|| "the gateway closed the connection".to_owned(), |error| error.0);
          self.tunnel_lost(&why);
        } else {
          self.on_conn(conn, |link, cx| link.closed(cx, error));
        }
      }
      Input::UdpOpened { socket: _ } => {}
      Input::UdpOpenFailed { socket, error } => self.udp_not_opened(socket, &error),
      Input::Udp { socket, datagram } => self.datagram(socket, datagram),
      Input::UdpError { socket, error } => self.udp_failed(socket, &error),
      Input::UdpSendFailed { socket, error } => self.send_failed(socket, &error),
      Input::Tun(packet) => self.tun_packet(packet),
      Input::TunUp { name } => self.tun_up(name),
      Input::TunFailed { error } => self.tun_failed(&error),
      Input::TunProgramExited => self.tun_program_exited(),
      Input::ScriptDone { task, status } => {
        if self.out.finished(task, Work::Script) {
          self.script_done(task, &status);
        }
      }
      Input::HipDone { task, result } => {
        if self.out.finished(task, Work::Hip) {
          self.hip_done(task, result);
        }
      }
    }
  }

  fn looked_up(&mut self, task: TaskId, addrs: Vec<std::net::SocketAddr>) {
    if !self.out.finished(task, Work::Lookup) {
      return;
    }
    if self.main.lookup() == Some(task) {
      self.on_main(|link, cx| link.resolved(cx, addrs));
    } else if self.beside.lookup() == Some(task) {
      self.on_background(|link, cx| link.resolved(cx, addrs));
    } else if self.logout.lookup() == Some(task) {
      self.on_logout(|link, cx| link.resolved(cx, addrs));
    }
  }

  fn on_conn(&mut self, conn: ConnId, act: impl FnOnce(&mut Link, &mut Cx<'_>) -> Option<Outcome>) {
    if self.main.has(conn) {
      self.on_main(act);
    } else if self.beside.conn() == Some(conn) {
      self.on_background(act);
    } else if self.logout.has(conn) {
      self.on_logout(act);
    }
  }

  fn on_main(&mut self, act: impl FnOnce(&mut Link, &mut Cx<'_>) -> Option<Outcome>) {
    let (main, mut cx) = self.main();
    if let Some(outcome) = act(main, &mut cx) {
      self.setup_answered(outcome);
    }
  }

  fn on_logout(&mut self, act: impl FnOnce(&mut Link, &mut Cx<'_>) -> Option<Outcome>) {
    let (logout, mut cx) = self.logout();
    if let Some(outcome) = act(logout, &mut cx) {
      self.logged_out(outcome);
    }
  }

  fn main(&mut self) -> (&mut Link, Cx<'_>) {
    let (main, _, cx) = self.links();
    (main, cx)
  }

  fn logout(&mut self) -> (&mut Link, Cx<'_>) {
    let (_, logout, cx) = self.links();
    (logout, cx)
  }

  /// The links of the session itself.
  fn links(&mut self) -> (&mut Link, &mut Link, Cx<'_>) {
    let cx = Cx {
      now: self.now,
      config: &self.config,
      csd_token: &self.csd_token,
      verify: &self.config.verify,
      site: &mut self.site,
      out: &mut self.out,
    };
    (&mut self.main, &mut self.logout, cx)
  }

  fn on_time(&mut self) {
    self.on_main(|link, cx| link.on_time(cx));
    self.on_logout(|link, cx| link.on_time(cx));
    self.on_background(|link, cx| link.on_time(cx));
    self.hip_on_time();
    self.try_on_time();
    self.esp_on_time();
    self.background_on_time();
    self.tunnel_on_time();
  }

  /// The rules of design §2.7 that a caller cannot see in the actions alone.
  pub fn check_invariants(&self) -> Result<(), Violation> {
    let rule = |holds: bool, what: &str| {
      if holds { Ok(()) } else { Err(Violation(what.to_owned())) }
    };
    rule(
      self.poll_deadline().is_none_or(|deadline| deadline > self.now),
      "a deadline that is not later than now",
    )?;
    let conns: Vec<ConnId> = [self.main.conn(), self.beside.conn(), self.logout.conn()]
      .into_iter()
      .flatten()
      .collect();
    let tasks: Vec<TaskId> = [
      self.main.lookup(),
      self.beside.lookup(),
      self.logout.lookup(),
      self.hip_wrapper().map(|(task, _)| task),
      self.scripts.running(),
    ]
    .into_iter()
    .flatten()
    .collect();
    let socket = match &self.plane {
      Plane::Esp(esp) => esp.socket(),
      _ => None,
    };
    self.out.check(&conns, &tasks, socket)?;
    self.check_setup()?;
    self.check_esp()?;
    self.check_background()?;
    rule(
      !self.over_tls() || (self.main.is_open() && !self.main.exchanging()),
      "a tunnel without a connection of its own",
    )?;
    rule(
      matches!(self.plane, Plane::Off) != matches!(self.phase, Phase::Running),
      "a tunnel that nothing is to carry, or one beside a setup or the end",
    )?;
    rule(
      self.setup.is_none() || matches!(self.phase, Phase::FirstSetup | Phase::Reconnecting(_)),
      "a setup outside a connect",
    )?;
    rule(
      self.setup.is_none() || !self.scripts.brought_up() || self.scripts.is_up(),
      "a setup while the device comes up with the configuration before it",
    )?;
    rule(
      self.logout.exchanging() == matches!(&self.phase, Phase::Quitting(quit) if quit.logging_out()),
      "a logout outside the end, or an end that waits for none",
    )?;
    rule(
      self.queue.is_empty() || (matches!(self.phase, Phase::Running | Phase::Reconnecting(_)) && !self.carries()),
      "packets that wait while something carries them, or for nothing",
    )?;
    rule(
      self.queue.len() <= self.config.limits.queue,
      "more packets than the queue holds",
    )?;
    rule(
      self.held.is_empty() || (self.scripts.brought_up() && !self.scripts.is_up()),
      "packets that wait for a device that does not come up, or that is up",
    )?;
    if matches!(self.phase, Phase::Ended) {
      rule(
        conns.is_empty() && tasks.is_empty() && self.poll_deadline().is_none(),
        "something is left after the end",
      )?;
    }
    Ok(())
  }
}
