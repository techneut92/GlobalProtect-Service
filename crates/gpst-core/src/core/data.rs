//! The tunnel's packets: the TLS tunnel with its timers, and the short queue
//! while nothing carries them (design §3.6).

use super::{
  Core, Phase,
  io::{Action, Event},
};
use crate::{
  Failure, Line, Packet,
  codec::gpst::{self, Frame, FrameDecoder},
  settings::Applied,
  timers::{Due, Keepalive},
};
use tunnel_types::Transport;

/// What carries the tunnel's packets.
pub(super) enum Plane {
  /// Nothing: a setup or a reconnect is under way.
  Off,
  /// The main connection, after its `START_TUNNEL`.
  Tls(Tunnel),
}

pub(super) struct Tunnel {
  decoder: FrameDecoder,
  pub(super) timers: Keepalive,
}

/// The tunnel's traffic, as openconnect counts it (`oc/mainloop.c:72-73`,
/// `:98-99`): what came from the tun and what went into it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
  pub tx_packets: u64,
  pub tx_bytes: u64,
  pub rx_packets: u64,
  pub rx_bytes: u64,
}

fn count(packets: &mut u64, bytes: &mut u64, packet: &Packet) {
  *packets = packets.saturating_add(1);
  *bytes = bytes.saturating_add(u64::try_from(packet.len()).unwrap_or(u64::MAX));
}

impl Core {
  /// `START_TUNNEL` came; `first` is what came after it.
  pub(super) fn tunnel_started(&mut self, applied: &Applied, first: &[u8]) {
    let settings = &applied.settings;
    self.plane = Plane::Tls(Tunnel {
      decoder: FrameDecoder::new(),
      timers: Keepalive::new(settings.dpd, settings.keepalive, self.now),
    });
    self.setup_succeeded();
    self.tunnel_data(first);
  }

  /// What the reported transport is, by openconnect's UDP state: without an
  /// association it is TLS, also while nothing carries a packet.
  pub(super) fn current_transport(&self) -> Option<Transport> {
    let transport = match self.plane {
      Plane::Off | Plane::Tls(_) => Transport::Tls,
    };
    self.set_up.then_some(transport)
  }

  /// Reports the transport if it changed.
  pub(super) fn report_transport(&mut self) {
    let transport = self.current_transport();
    if transport != self.reported
      && let Some(changed) = transport
    {
      self.reported = transport;
      self.out.push(Action::Event(Event::Transport(changed)));
    }
  }

  pub(super) fn tunnel_data(&mut self, data: &[u8]) {
    if let Plane::Tls(tunnel) = &mut self.plane {
      tunnel.decoder.feed(data);
    }
    let mut lines = Vec::new();
    while let Plane::Tls(tunnel) = &mut self.plane {
      let frame = tunnel.decoder.next_frame(&mut lines);
      self.out.lines(std::mem::take(&mut lines));
      match frame {
        Ok(None) => return,
        Ok(Some(frame)) => {
          tunnel.timers.received(self.now);
          if let Frame::Data(packet) = frame {
            self.deliver(packet);
          }
        }
        Err(unknown) => {
          self.out.lines(unknown.lines());
          // openconnect's main loop makes -EIO of an end without a code.
          self.quit("Unknown packet received", Some(Failure::OutOfReach));
        }
      }
    }
  }

  /// The tunnel's connection is gone.
  pub(super) fn tunnel_lost(&mut self, why: &str) {
    self.out.line(Line::error(format!("Read error on SSL session: {why}")));
    self.start_reconnect();
  }

  fn deliver(&mut self, packet: Packet) {
    if self.scripts.device().is_some() && !packet.is_empty() {
      count(&mut self.counters.rx_packets, &mut self.counters.rx_bytes, &packet);
      self.out.push(Action::WriteTun(packet));
    }
  }

  /// A packet from the tun. The driver reads none while
  /// [`Core::accepts_tun`] is false, so nothing is lost beyond the queue.
  pub(super) fn tun_packet(&mut self, packet: Packet) {
    if self.scripts.device().is_none() || packet.is_empty() {
      return;
    }
    count(&mut self.counters.tx_packets, &mut self.counters.tx_bytes, &packet);
    if self.accepts_tun() {
      self.queue.push_back(packet);
    }
  }

  /// Whether the driver may read the tun: the queue has room.
  pub fn accepts_tun(&self) -> bool {
    let carries = matches!(self.phase, Phase::Running | Phase::Reconnecting(_));
    carries && self.scripts.device().is_some() && self.queue.len() < self.config.limits.queue
  }

  /// Sends what waits, if anything carries it now.
  pub(super) fn flush(&mut self) {
    let (Plane::Tls(tunnel), Some(conn)) = (&mut self.plane, self.main.conn()) else {
      return;
    };
    for packet in self.queue.drain(..) {
      tunnel.timers.sent(self.now);
      self.out.push(Action::SendTls {
        conn,
        data: gpst::encode(packet),
      });
    }
  }

  /// Dead peer detection and the keepalive (`oc/gpst.c:2609-2650`).
  pub(super) fn tunnel_on_time(&mut self) {
    let (Plane::Tls(tunnel), Some(conn)) = (&mut self.plane, self.main.conn()) else {
      return;
    };
    match tunnel.timers.poll(self.now, !self.queue.is_empty()) {
      Due::Nothing => {}
      Due::DeadPeer => {
        self
          .out
          .line(Line::error("GPST Dead Peer Detection detected dead peer!"));
        self.start_reconnect();
      }
      Due::Dpd | Due::Keepalive => {
        tunnel.timers.sent(self.now);
        self.out.line(Line::debug("Send GPST DPD/keepalive request"));
        self.out.push(Action::SendTls {
          conn,
          data: Packet::new(&gpst::KEEPALIVE),
        });
      }
    }
  }

  /// Whether the main connection is the tunnel.
  pub(super) fn tunnelling(&self) -> bool {
    matches!(self.plane, Plane::Tls(_))
  }
}
