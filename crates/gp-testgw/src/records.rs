//! What the gateway saw, for the tests and the measures.

use std::time::Duration;

use crate::{esp::Sa, http::HttpRequest};

/// The requests of a GlobalProtect tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestKind {
  Getconfig,
  HipCheck,
  HipReport,
  Logout,
  /// The GET that opens the tunnel over TLS, the only GET of a tunnel. The
  /// model takes any GET for one, and records a violation when it does not
  /// ask for the tunnel path of the latest configuration.
  TunnelGet,
  Other,
}

impl RequestKind {
  pub fn of(request: &HttpRequest) -> RequestKind {
    match (request.method.as_str(), request.path()) {
      ("POST", "/ssl-vpn/getconfig.esp") => RequestKind::Getconfig,
      ("POST", "/ssl-vpn/hipreportcheck.esp") => RequestKind::HipCheck,
      ("POST", "/ssl-vpn/hipreport.esp") => RequestKind::HipReport,
      ("POST", "/ssl-vpn/logout.esp") => RequestKind::Logout,
      ("GET", _) => RequestKind::TunnelGet,
      _ => RequestKind::Other,
    }
  }
}

/// What carried a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Carrier {
  Esp,
  Tls,
}

/// A request, as it came.
#[derive(Debug, Clone)]
pub struct Request {
  pub at: Duration,
  pub kind: RequestKind,
  pub http: HttpRequest,
}

/// A TCP connection, numbered from 0 in the order the gateway accepted it on
/// either listener.
#[derive(Debug, Clone, Default)]
pub struct Connection {
  /// 0 for the gateway's listener, 1 for the second one.
  pub listener: usize,
  pub accepted: Duration,
  /// When the header of the ClientHello came, on a connection whose handshake
  /// the gateway leaves unanswered.
  pub client_hello: Option<Duration>,
  pub handshake: Option<Duration>,
  pub requests: Vec<Request>,
  /// When the tunnel GET was answered with `START_TUNNEL`, or with the
  /// `110 ` line.
  pub tunnel: Option<Duration>,
  /// Whether that was the `110 ` line.
  pub nlb_line: bool,
  /// Since when the gateway leaves the client waiting here: at the
  /// handshake, or at a request it does not answer.
  pub silent: Option<Duration>,
  pub closed_by_client: Option<Duration>,
  pub closed_by_gateway: Option<Duration>,
  /// After the gateway refused a renegotiation: whether the client closed
  /// the connection within 1 s.
  pub renegotiation: Option<bool>,
  pub keepalives: usize,
  /// What the client sent after the tunnel GET, when the setup captures it.
  pub tunnel_bytes: Vec<u8>,
}

/// A packet from the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrival {
  pub at: Duration,
  pub carrier: Carrier,
  /// The connection of a packet over TLS.
  pub conn: Option<usize>,
  pub spi: Option<u32>,
  pub seq: Option<u32>,
  /// An ESP probe: an echo request to the probe address.
  pub probe: bool,
  /// The ICMP id and sequence number of an echo request.
  pub echo: Option<(u16, u16)>,
  pub len: usize,
}

/// A packet to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Departure {
  pub at: Duration,
  pub carrier: Carrier,
  pub spi: Option<u32>,
  pub seq: Option<u32>,
  pub probe: bool,
  pub echo: Option<(u16, u16)>,
}

/// A configuration the gateway handed out.
#[derive(Debug, Clone)]
pub struct ConfigRecord {
  /// Counted from 1.
  pub n: u32,
  pub at: Duration,
  pub conn: usize,
  /// The client's outbound and inbound keys, when the configuration had ESP.
  pub c2s: Option<Sa>,
  pub s2c: Option<Sa>,
  /// When the configuration had elements for a load balancer.
  pub nlb: Option<NlbSecrets>,
}

/// What a client of a gateway behind a load balancer must not tell anyone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NlbSecrets {
  pub hs_key: Vec<u8>,
  /// The two texts, before they were escaped for XML.
  pub enc_hs_key: String,
  pub tunnel_opaque: String,
  /// The plaintext of each response.
  pub tunnel_info: Vec<Vec<u8>>,
}

/// A control request that the control side of a gateway behind a load
/// balancer took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlRequest {
  pub at: Duration,
  /// The configuration whose elements it carries, counted from 1.
  pub config: u32,
  /// Its time, in seconds of the client's wall clock.
  pub time: u32,
  pub answered: bool,
}

/// The ESP datagrams the gateway did not take.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EspDrops {
  pub unknown_spi: u64,
  pub last_unknown_spi: Option<u32>,
  pub forged: u64,
  pub malformed: u64,
  /// Authentic, with a sequence number that came before or is too old for
  /// the replay window.
  pub replayed: u64,
  /// Not looked at: during an outage, or once ESP is ignored.
  pub ignored: u64,
  /// Lost to a loss fault.
  pub lost: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Records {
  pub connections: Vec<Connection>,
  pub configs: Vec<ConfigRecord>,
  pub arrivals: Vec<Arrival>,
  pub departures: Vec<Departure>,
  /// How many of the oldest arrivals and departures are no longer there, with
  /// [`Setup::packets_kept`](crate::scenario::Setup).
  pub forgotten_arrivals: usize,
  pub forgotten_departures: usize,
  pub control_requests: Vec<ControlRequest>,
  pub esp: EspDrops,
  /// When the gateway first answered a probe.
  pub esp_up: Option<Duration>,
  /// Breaks of strict mode, and anything else the gateway could not read.
  pub violations: Vec<String>,
}

/// Leaves the last `kept` of `packets` once there are more than twice as many,
/// as each time moves the rest, and tells how many went.
fn drop_oldest<T>(packets: &mut Vec<T>, kept: usize) -> usize {
  if packets.len() <= kept.saturating_mul(2) {
    return 0;
  }
  packets.drain(..packets.len() - kept).len()
}

impl Records {
  /// Forgets all but the last `kept` packets each way.
  pub(crate) fn keep_last(&mut self, kept: usize) {
    self.forgotten_arrivals += drop_oldest(&mut self.arrivals, kept);
    self.forgotten_departures += drop_oldest(&mut self.departures, kept);
  }

  /// The requests of connection `conn`, in order.
  pub fn requests_on(&self, conn: usize) -> Vec<RequestKind> {
    self
      .connections
      .get(conn)
      .map(|connection| connection.requests.iter().map(|request| request.kind).collect())
      .unwrap_or_default()
  }

  pub fn requests_per_connection(&self) -> Vec<Vec<RequestKind>> {
    (0..self.connections.len()).map(|conn| self.requests_on(conn)).collect()
  }

  /// How many requests of `kind` came.
  pub fn count(&self, kind: RequestKind) -> usize {
    self
      .connections
      .iter()
      .flat_map(|connection| &connection.requests)
      .filter(|request| request.kind == kind)
      .count()
  }

  /// Whether connection `conn` has seen `kind` as its request number `index`.
  pub fn saw(&self, conn: usize, index: usize, kind: RequestKind) -> bool {
    self.requests_on(conn).get(index) == Some(&kind)
  }

  /// The packets from the device: every arrival but the probes.
  pub fn data(&self) -> impl Iterator<Item = &Arrival> {
    self.arrivals.iter().filter(|arrival| !arrival.probe)
  }
}
