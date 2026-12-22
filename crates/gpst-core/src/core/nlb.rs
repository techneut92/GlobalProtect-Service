//! The control exchange with a gateway behind a network load balancer (NLB):
//! ahead of the probes, which it lets through once the client has its address
//! in the tunnel, and again after the UDP socket closed
//! (`oc/gpst_nlb.c:297-425`, design §3.18).

use std::net::IpAddr;

use super::{
  Core,
  data::Plane,
  esp::source,
  io::NetError,
  out::{Cargo, Keepalive},
};
use crate::{
  Bytes, Line, Packet, Time, UdpGen,
  codec::{
    nlb::{self, Exchange, Families, RequestError},
    tunnel_get::{START_TUNNEL, Started},
  },
  esp::Probe,
  settings::Applied,
};

/// The keepalives that open an association.
const BURST: u32 = 3;
/// How many refused responses of an exchange get their lines: anybody can
/// send them.
const TOLD: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
  /// A request is due.
  Pending,
  /// The last request left at this time.
  Waiting(Time),
  /// The client has its address.
  Ready {
    /// The burst of keepalives left.
    activated: bool,
  },
  /// The socket closed after `Ready`. One keepalive is due, or left at this
  /// time.
  Restoring(Option<Time>),
  /// No request was answered, or none can leave.
  Failed,
}

pub(super) struct NlbControl {
  exchange: Exchange,
  state: State,
  /// The requests of this exchange that left.
  requests: u32,
  /// The keepalives' own sequence number.
  sequence: u32,
  /// Something is on its way to the driver, which has not told yet whether it
  /// left.
  sending: bool,
  /// The gateway answered a request of this association.
  answered: bool,
  /// What the log tells of this exchange's other datagrams, which stays
  /// bounded.
  stray_told: bool,
  refusals_told: u32,
}

impl NlbControl {
  pub fn new(exchange: Exchange) -> NlbControl {
    NlbControl {
      exchange,
      state: State::Pending,
      requests: 0,
      sequence: 0,
      sending: false,
      answered: false,
      stray_told: false,
      refusals_told: 0,
    }
  }

  /// Whether the client has, or had, an address in the tunnel, so that an
  /// echo reply can be the answer to a probe.
  pub fn answered(&self) -> bool {
    self.answered
  }

  /// The exchange begins again.
  fn restart(&mut self) {
    self.state = State::Pending;
    self.requests = 0;
    self.stray_told = false;
    self.refusals_told = 0;
  }

  /// openconnect's line for `datagram` if it is no response and ESP takes it
  /// for none of its packets either, for the first one of an exchange.
  pub fn stray(&self, datagram: &[u8]) -> Option<Line> {
    (matches!(self.state, State::Waiting(_)) && !self.stray_told).then(|| nlb::stray(datagram))
  }

  pub fn told_of_stray(&mut self) {
    self.stray_told = true;
  }

  /// The socket did not open, so nothing left.
  pub fn not_opened(&mut self) {
    self.sending = false;
  }

  /// A probe is answered, so the gateway still knows the client
  /// (`gpst_nlb_restore_complete`).
  pub fn restored(&mut self) -> Option<Line> {
    if matches!(self.state, State::Ready { .. }) {
      return None;
    }
    self.state = State::Ready { activated: true };
    Some(Line::info(
      "NLB tunnel restored by ESP keepalive; tunnel-control exchange not required",
    ))
  }

  /// Why ESP makes way for TLS (`gpst_nlb_report_timeout`).
  pub fn timeout(&self) -> Line {
    match self.state {
      State::Ready { .. } => {
        Line::error("NLB tunnel control succeeded, but no valid ESP keepalive response was received")
      }
      State::Restoring(_) => Line::error("NLB tunnel restoration did not receive a valid ESP response"),
      State::Pending | State::Waiting(_) | State::Failed => Line::error(format!(
        "NLB tunnel control did not complete after {} request(s)",
        self.requests
      )),
    }
  }
}

/// openconnect's line for a keepalive of `len` bytes. It has the address only
/// for IPv4.
pub(super) fn keepalive_line(target: IpAddr, len: usize) -> Line {
  let target = match target {
    IpAddr::V4(target) => target.to_string(),
    IpAddr::V6(_) => "ESP magic".to_owned(),
  };
  Line::debug(format!("Send NLB ESP keepalive packet to {target}: wire_len={len}"))
}

impl Core {
  fn nlb(&mut self) -> Option<&mut NlbControl> {
    match &mut self.plane {
      Plane::Esp(esp) => esp.nlb.as_mut(),
      _ => None,
    }
  }

  /// What a probe call does ahead of its probe (`oc/gpst.c:2930-2966`), and
  /// whether that goes out.
  pub(super) fn nlb_lets_probe(&mut self) -> bool {
    let (now, limits) = (self.now, self.config.limits.nlb);
    let Some(nlb) = self.nlb() else {
      return true;
    };
    if nlb.sending {
      return false;
    }
    match nlb.state {
      State::Ready { activated: true } => return true,
      State::Ready { activated: false } => self.send_keepalive(Keepalive::Activation(1)),
      State::Restoring(None) => self.send_keepalive(Keepalive::Restoration),
      State::Restoring(Some(sent)) if now >= sent.after(limits.restore) => {
        nlb.restart();
        self.out.line(Line::info(
          "NLB restoration keepalive timed out; restarting tunnel control",
        ));
        self.send_request();
      }
      State::Pending => self.send_request(),
      State::Waiting(sent) if now >= sent.after(limits.request_every) => {
        if nlb.requests < limits.requests {
          self.send_request();
        } else {
          nlb.state = State::Failed;
          let line = format!(
            "NLB tunnel-control failed: no valid response after {} requests",
            nlb.requests
          );
          self.out.line(Line::error(line));
        }
      }
      State::Waiting(_) | State::Restoring(Some(_)) | State::Failed => {}
    }
    false
  }

  pub(super) fn send_request(&mut self) {
    // openconnect cuts the wall clock to 32 bits too.
    let time = self.unix.saturating_add(self.now.since(self.started).as_secs()) as u32;
    let limit = self.config.limits.nlb.request;
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    let (Some(nlb), Some(socket)) = (&mut esp.nlb, esp.socket) else {
      return;
    };
    let addresses = esp.applied.settings.addresses();
    match nlb.exchange.request(addresses, time, &mut *self.rng, limit) {
      Ok(request) => {
        nlb.sending = true;
        self.out.asking = matches!(nlb.state, State::Pending | State::Waiting(_));
        let cargo = Cargo::Request(request.len());
        self.out.send(socket, Packet::new(&request), cargo);
      }
      Err(error) => {
        if error == RequestError::TooLong {
          nlb.state = State::Failed;
        }
        self.request_not_sent(&error.to_string());
      }
    }
  }

  fn request_not_sent(&mut self, error: &str) {
    self.out.line(Line::error(format!(
      "Failed to send NLB tunnel-control request: {error}"
    )));
  }

  fn send_keepalive(&mut self, keepalive: Keepalive) {
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    let Some(nlb) = &mut esp.nlb else {
      return;
    };
    let packet = esp.probe.packet(nlb.sequence, &mut *self.rng);
    let next_header = esp.probe.next_header();
    nlb.sequence = nlb.sequence.wrapping_add(1);
    nlb.sending = true;
    if !self.seal(packet, Some(next_header), Cargo::Keepalive(keepalive)) {
      self.keepalive_not_sent(keepalive);
    }
  }

  fn keepalive_not_sent(&mut self, keepalive: Keepalive) {
    let Some(nlb) = self.nlb() else {
      return;
    };
    nlb.sending = false;
    match keepalive {
      // The next call sends all of the burst.
      Keepalive::Activation(number) => self.out.line(Line::error(format!(
        "Failed to send NLB ESP activation keepalive {number} of {BURST}"
      ))),
      Keepalive::Restoration => {
        nlb.restart();
        self.out.line(Line::debug(
          "NLB restoration keepalive failed; restarting tunnel control",
        ));
        self.send_request();
      }
    }
  }

  /// The exchange, now that the driver told of its datagram for `socket`, and
  /// the time that the last datagram left; None if that socket is closed since.
  fn sent_on(&mut self, socket: UdpGen) -> Option<(&mut NlbControl, &mut Time)> {
    let Plane::Esp(esp) = &mut self.plane else {
      return None;
    };
    let nlb = esp.nlb.as_mut().filter(|_| esp.socket == Some(socket))?;
    nlb.sending = false;
    Some((nlb, &mut esp.last_tx))
  }

  /// A request or keepalive left this machine.
  pub(super) fn nlb_left(&mut self, socket: UdpGen, cargo: Cargo) {
    let (now, limits) = (self.now, self.config.limits.nlb);
    let Some((nlb, last_tx)) = self.sent_on(socket) else {
      return;
    };
    *last_tx = now;
    let line = match cargo {
      Cargo::Request(len) => {
        nlb.state = State::Waiting(now);
        nlb.requests = nlb.requests.saturating_add(1);
        format!("Sent NLB tunnel-control request {} ({len} bytes)", nlb.requests)
      }
      Cargo::Keepalive(Keepalive::Activation(number)) if number < BURST => {
        return self.send_keepalive(Keepalive::Activation(number.saturating_add(1)));
      }
      Cargo::Keepalive(Keepalive::Activation(_)) => {
        nlb.state = State::Ready { activated: true };
        format!("Sent NLB ESP activation burst ({BURST} keepalives)")
      }
      Cargo::Keepalive(Keepalive::Restoration) => {
        nlb.state = State::Restoring(Some(now));
        format!(
          "Sent NLB restoration keepalive; waiting {} seconds for ESP response",
          limits.restore.as_secs()
        )
      }
      Cargo::Data | Cargo::Probe | Cargo::HealthProbe => return,
    };
    self.out.line(Line::debug(line));
  }

  /// It did not.
  pub(super) fn nlb_not_left(&mut self, socket: UdpGen, cargo: Cargo, error: &NetError) {
    let current = self.sent_on(socket).is_some();
    match cargo {
      Cargo::Request(_) => self.request_not_sent(&error.0),
      Cargo::Keepalive(keepalive) => {
        self
          .out
          .line(Line::debug(format!("Failed to send NLB ESP keepalive: {error}")));
        if current {
          self.keepalive_not_sent(keepalive);
        }
      }
      Cargo::Data | Cargo::Probe | Cargo::HealthProbe => {}
    }
  }

  /// The socket of an association that goes on closed
  /// (`gpst_nlb_udp_closed`).
  pub(super) fn nlb_udp_closed(&mut self) {
    let Some(nlb) = self.nlb() else {
      return;
    };
    let state = nlb.state;
    nlb.sending = false;
    nlb.restart();
    if matches!(state, State::Ready { .. } | State::Restoring(_)) {
      nlb.state = State::Restoring(None);
    }
    if matches!(state, State::Ready { .. }) {
      self.out.line(Line::debug(
        "NLB UDP socket closed; restoration will try ESP before tunnel control",
      ));
    }
  }

  /// Takes `datagram` if it is a response that the exchange waits for. A valid
  /// one gives the client its address, and a probe call follows at once
  /// (`oc/esp.c:277-293`).
  pub(super) fn nlb_response(&mut self, datagram: &[u8]) -> bool {
    let Plane::Esp(esp) = &mut self.plane else {
      return false;
    };
    let Some(nlb) = &mut esp.nlb else {
      return false;
    };
    if !matches!(nlb.state, State::Waiting(_)) || !nlb::is_response(datagram) {
      return false;
    }
    let settings = &mut esp.applied.settings;
    let client = Families {
      ipv4: settings.addr.is_some(),
      ipv6: settings.addr6.is_some(),
    };
    let mut lines = Vec::new();
    let assigned = nlb
      .exchange
      .response(datagram, client, &mut lines)
      .and_then(|assigned| {
        let target = assigned.target(client)?;
        Some((assigned, target))
      });
    let Some((assigned, target)) = assigned else {
      if nlb.refusals_told < TOLD {
        nlb.refusals_told = nlb.refusals_told.saturating_add(1);
        self.out.lines(lines);
        self.out.line(Line::info("Dropped invalid NLB tunnel-control response"));
      }
      return true;
    };
    self.attempt.assign(settings, &assigned, &mut lines);
    lines.push(Line::info(format!(
      "NLB tunnel-control established: {}",
      assigned.shown()
    )));
    if let Some(probe) = Probe::nlb(source(target, settings), target) {
      esp.probe = probe;
    }
    nlb.state = State::Ready { activated: false };
    nlb.answered = true;
    self.out.lines(lines);
    self.client_moved();
    self.probe(0, Cargo::Probe);
    true
  }

  /// The gateway answered a tunnel GET (`gpst_nlb_handle_ssl_connect_response`):
  /// the main connection is the tunnel, of a client with the addresses of the
  /// answer if that has any. The first bytes of the tunnel.
  pub(super) fn tunnel_started(&mut self, applied: &mut Applied, started: Started) -> Bytes {
    let Started { first, assigned, text } = started;
    let mut lines = Vec::new();
    if let Some(assigned) = assigned {
      lines.push(assigned.line(applied.cert_checksum));
      self.attempt.assign(&mut applied.settings, &assigned, &mut lines);
    } else if applied.nlb {
      lines.push(Line::info(format!(
        "NLB SSL tunnel response: START_TUNNEL len={}",
        START_TUNNEL.len().saturating_add(first.len())
      )));
    }
    self.out.lines(lines);
    self.client_moved();
    self.start_tls(&applied.settings, text);
    first
  }

  /// The gateway may have given the client other addresses. The device takes
  /// them if it is yet to come up; else it keeps its own, as openconnect's
  /// does.
  fn client_moved(&mut self) {
    let (Some(configured), Some(settings)) = (&mut self.for_tun, &self.attempt.previous) else {
      return;
    };
    if !self.scripts.brought_up() {
      configured.settings = settings.clone();
      return;
    }
    let has = configured.settings.addresses();
    let gets = settings.addresses();
    for (has, gets) in [(has.0, gets.0), (has.1, gets.1)] {
      if let (Some(has), Some(gets)) = (has, gets)
        && has != gets
      {
        self.out.line(Line::warning(format!(
          "The gateway gives the client the address {gets} in the tunnel, but the interface keeps {has}"
        )));
      }
    }
  }
}
