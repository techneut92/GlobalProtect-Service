//! What a gateway does in a scenario: its configuration, its faults on a
//! timeline, and the knobs of the client and the device that run against
//! it.

use std::time::Duration;

use tunnel_types::RekeyPolicy;

use crate::{
  certs::CertKind,
  esp::Suite,
  nlb::{Framing, Line, ResponseFault},
  proxy::{Credentials, ProxySetup},
  records::{Records, RequestKind},
};

/// A point on a scenario's timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
  /// This long after the gateway started.
  Start(Duration),
  /// This long after the n-th configuration the gateway handed out, counted
  /// from 1.
  Config(u32, Duration),
  /// This long after each configuration, from the n-th one on. The point moves
  /// with every configuration, so the first `after` of each one stays free of
  /// the fault.
  EachConfig { from: u32, after: Duration },
  /// This long after the gateway first answered a probe.
  EspUp(Duration),
}

impl At {
  pub const START: At = At::Start(Duration::ZERO);

  pub fn secs(seconds: u64) -> At {
    At::Start(Duration::from_secs(seconds))
  }

  /// When this point is, by what the gateway has recorded so far; `None`
  /// until it knows.
  pub fn time(self, records: &Records) -> Option<Duration> {
    match self {
      At::Start(after) => Some(after),
      At::Config(n, after) => {
        let index = usize::try_from(n).ok()?.checked_sub(1)?;
        records.configs.get(index).map(|config| config.at + after)
      }
      At::EachConfig { from, after } => (records.configs.len() >= from as usize)
        .then(|| records.configs.last().map(|config| config.at + after))
        .flatten(),
      At::EspUp(after) => records.esp_up.map(|up| up + after),
    }
  }
}

/// The connections a fault applies to, counted from 0 in the order the
/// gateway accepted them on either listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conns {
  All,
  From(usize),
  Only(usize),
}

impl Conns {
  /// Every connection but the first.
  pub const LATER: Conns = Conns::From(1);

  pub fn contains(self, conn: usize) -> bool {
    match self {
      Conns::All => true,
      Conns::From(first) => conn >= first,
      Conns::Only(only) => conn == only,
    }
  }
}

/// Where a redirect points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
  /// This value, as it is.
  Verbatim(String),
  /// `https://<host>:<the gateway's port><path>`.
  ThisPort { host: String, path: String },
  /// `https://127.0.0.1:<the second listener's port><path>`.
  SecondListener { path: String },
}

/// What the gateway answers a request with instead of its usual answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
  /// Close the connection without an answer.
  Drop,
  /// Never answer, and keep the connection.
  Silent,
  /// This status without a body; for the tunnel GET the status line, as a
  /// gateway that refuses the cookie answers 502.
  Status(u16),
  /// 302 with this `Location`.
  Redirect(Location),
  /// `<response status="error"><error>text</error></response>`.
  Error(String),
  /// `<prelogin-response><status>Error</status><msg>text</msg></prelogin-response>`.
  PreloginError(String),
  /// 200 with this body.
  Body(String),
}

/// An element of a gateway behind GlobalProtect's network load balancing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NlbElement {
  HsKey,
  EncHsKey,
  TunnelOpaque,
}

impl NlbElement {
  pub const ALL: [NlbElement; 3] = [NlbElement::HsKey, NlbElement::EncHsKey, NlbElement::TunnelOpaque];
}

/// The control side on the UDP socket of a gateway behind a load balancer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlSide {
  /// The first control request of each configuration that gets a response,
  /// counted from 1, as do the ones after it; `None` for a silent side.
  pub answers_from: Option<u32>,
  pub framing: Framing,
  pub fault: Option<ResponseFault>,
}

/// A gateway behind GlobalProtect's network load balancing. It gives the
/// client its address in the tunnel with a control response, or with the
/// `110 ` line on a tunnel over TLS (design §3.18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nlb {
  /// What every configuration from the `from_config`-th on carries, counted
  /// from 1.
  pub elements: Vec<NlbElement>,
  pub from_config: u32,
  /// The size of the `hs-key`; the exchange takes 256.
  pub hs_key_bits: usize,
  pub control: ControlSide,
  /// The answer to a tunnel GET; `None` for `START_TUNNEL`.
  pub line: Option<Line>,
  /// Whether every configuration names the address of the first one. The
  /// others name the one the client has by then, as not every client takes
  /// another.
  pub repeats_the_first_address: bool,
}

impl Default for Nlb {
  /// All elements, and a response to every request.
  fn default() -> Self {
    Nlb {
      elements: NlbElement::ALL.to_vec(),
      from_config: 1,
      hs_key_bits: 256,
      control: ControlSide {
        answers_from: Some(1),
        framing: Framing::ZeroPrefix,
        fault: None,
      },
      line: Some(Line::Ipv4),
      repeats_the_first_address: false,
    }
  }
}

impl Nlb {
  /// A gateway whose control side answers the n-th request of each
  /// configuration, or none.
  pub fn answers_from(request: Option<u32>) -> Nlb {
    let mut nlb = Nlb::default();
    nlb.control.answers_from = request;
    nlb
  }

  pub fn line(self, line: Option<Line>) -> Nlb {
    Nlb { line, ..self }
  }

  /// Whether configuration `n` carries NLB elements.
  pub fn is_on(&self, n: u32) -> bool {
    n >= self.from_config && !self.elements.is_empty()
  }
}

/// A fault on the scenario's timeline.
#[derive(Debug, Clone, PartialEq)]
pub enum Fault {
  /// The first answer on each connection from `from_connection` on waits
  /// this long, and the answers after it on that connection with it.
  FirstAnswerDelay { from_connection: usize, delay: Duration },
  /// A network outage: no new connection is taken, open connections freeze
  /// (what comes in waits for the end, and so does every answer), and ESP is
  /// lost both ways.
  Outage { from: At, until: At },
  /// From `from` on, an ESP packet from the client is lost with this
  /// probability, keyed on its content: the ICMP id and sequence number of
  /// an echo. With `bad_spi`, it is answered on that SPI instead of lost.
  EspLoss { from: At, rate: f64, bad_spi: Option<u32> },
  /// From `from` on, probes go unanswered. With `first_answered`, the first
  /// probe of each configuration still is, so that ESP comes up.
  ProbesUnanswered { from: At, first_answered: bool },
  /// From `from` on, only echoes whose sequence number is a multiple of `k`
  /// are answered over ESP.
  DataAnsweredOneIn { from: At, k: u16 },
  /// From `from` on, no echo but a probe is answered over ESP.
  DataUnanswered { from: At },
  /// After a rekey, every `every`-th answer over ESP goes out under the
  /// previous configuration's inbound SA, which the client no longer takes.
  StraysOnOldSpi { every: u32 },
  /// From `from` on, every ESP packet from the client is ignored.
  EspIgnored { from: At },
  /// `answer` instead of the usual answer to a `request` on `connections`,
  /// the first `times` times; with `opening_only`, only when it is the first
  /// request on its connection.
  Answer {
    request: RequestKind,
    connections: Conns,
    opening_only: bool,
    times: Option<u32>,
    answer: Answer,
  },
  /// From `from` on the gateway no longer takes the cookie: it refuses each
  /// configuration and each tunnel. What runs goes on.
  SessionEnded { from: At },
  /// The HIP check asks for a report.
  HipReportNeeded,
  /// The listener refuses every connection after the first.
  ListenerGoneAfterFirstConnection,
  /// The listener refuses connections from `from` until `until`, or from
  /// then on.
  ListenerRefuses { from: At, until: Option<At> },
  /// Nothing listens on the gateway's port.
  NoListener,
  /// The listener's backlog is full, so a SYN goes unanswered.
  BacklogFull,
  /// The listener takes these connections and closes them at once, before
  /// the handshake.
  ClosedAtAccept { connections: Conns },
  /// The TLS handshake of these connections is never answered.
  SilentHandshake { connections: Conns },
  /// The gateway closes its UDP socket at `at`, so the client's datagrams
  /// get an ICMP port unreachable.
  UdpClosed { at: At },
  /// From `at` on, the gateway no longer reads a tunnel connection, on which
  /// the shell sets a small receive buffer.
  TunnelNotRead { at: At },
  /// The gateway closes every tunnel connection at `at`.
  CloseTunnel { at: At },
  /// The listener takes TLS 1.2 only, allows a client's renegotiation and
  /// refuses it with a fatal `handshake_failure` alert.
  RefuseRenegotiation,
}

impl Fault {
  /// The HIP check, when it opens a connection after the first, answered so.
  pub fn hip_check_on_later_connections(answer: Answer) -> Fault {
    Fault::Answer {
      request: RequestKind::HipCheck,
      connections: Conns::LATER,
      opening_only: true,
      times: None,
      answer,
    }
  }

  /// `request` on connections after the first answered so, the first
  /// `times` times or always.
  pub fn on_later_connections(request: RequestKind, answer: Answer, times: Option<u32>) -> Fault {
    Fault::Answer {
      request,
      connections: Conns::LATER,
      opening_only: false,
      times,
      answer,
    }
  }

  /// `request` never answered, on every connection.
  pub fn silent_at(request: RequestKind) -> Fault {
    Fault::Answer {
      request,
      connections: Conns::All,
      opening_only: false,
      times: None,
      answer: Answer::Silent,
    }
  }
}

/// The settings of every configuration the gateway hands out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigTemplate {
  /// The path of the tunnel GET, which every gateway names.
  pub ssl_tunnel_url: Option<String>,
  pub ip_address: Option<String>,
  pub netmask: Option<String>,
  pub ip_address_v6: Option<String>,
  /// The probe address over IPv4.
  pub gw_address: Option<String>,
  pub gw_address_v6: Option<String>,
  pub timeout: Option<String>,
  pub lifetime: Option<String>,
  pub mtu: Option<String>,
  pub dns: Vec<String>,
  pub access_routes: Vec<String>,
  /// More elements, as they are, after the ones above.
  pub extra: String,
}

impl Default for ConfigTemplate {
  fn default() -> Self {
    ConfigTemplate {
      ssl_tunnel_url: Some("/ssl-tunnel-connect.sslvpn".into()),
      ip_address: Some("10.0.0.2".into()),
      netmask: Some("255.255.255.255".into()),
      ip_address_v6: None,
      gw_address: Some("10.99.0.1".into()),
      gw_address_v6: None,
      timeout: None,
      lifetime: None,
      mtu: None,
      dns: Vec::new(),
      access_routes: Vec::new(),
      extra: String::new(),
    }
  }
}

impl ConfigTemplate {
  /// For a client with an adapter on this machine: all of it is in
  /// 198.18.0.0/15, which is for tests of network devices (RFC 2544) and has no
  /// real host. The default names no route, and then a client sends everything
  /// into the tunnel.
  pub fn on_an_adapter() -> Self {
    ConfigTemplate {
      ip_address: Some("198.18.0.2".into()),
      gw_address: Some("198.18.255.1".into()),
      mtu: Some("1400".into()),
      access_routes: vec!["198.18.0.0/15".into()],
      ..ConfigTemplate::default()
    }
  }

  /// A client rekeys a minute before the `<timeout>`, so this gives a rekey
  /// every `interval`.
  pub fn rekey_every(mut self, interval: Duration) -> Self {
    self.timeout = Some((interval.as_secs() + 60).to_string());
    self
  }

  /// An address of each family for the client.
  pub fn dual_stack(mut self) -> Self {
    self.ip_address_v6 = Some("fd00::2".into());
    self.gw_address_v6 = Some("fd00:99::1".into());
    self
  }
}

/// The gateway's side of a scenario.
#[derive(Debug, Clone, PartialEq)]
pub struct Setup {
  pub config: ConfigTemplate,
  /// The ESP suite of every configuration; `None` for a tunnel over TLS only.
  pub esp: Option<Suite>,
  pub nlb: Option<Nlb>,
  pub faults: Vec<Fault>,
  /// Record as a violation what neither engine does: a request or a frame that
  /// does not come in a TLS record of its own, an ESP sequence number the
  /// replay window refuses, and an ESP next header or a GPST ethertype that
  /// does not match the IP version of the packet.
  pub strict: bool,
  pub seed: u64,
  /// What the listener presents.
  pub certificate: CertKind,
  /// A second listener with a certificate of its own, for redirects.
  pub second_listener: bool,
  /// Keep what the client sends on each tunnel connection, byte for byte,
  /// in [`Connection::tunnel_bytes`](crate::records::Connection), for golden
  /// vectors.
  pub capture_tunnel: bool,
  /// Keep only the last arrivals and the last departures in the records, at
  /// least this many of each and at most twice as many; `None` for all. For a
  /// gateway that runs for hours.
  pub packets_kept: Option<usize>,
}

impl Default for Setup {
  fn default() -> Self {
    Setup {
      config: ConfigTemplate::default(),
      esp: Some(Suite::Aes128CbcSha1),
      nlb: None,
      faults: Vec::new(),
      strict: false,
      seed: 7,
      certificate: CertKind::Valid,
      second_listener: false,
      capture_tunnel: false,
      packets_kept: None,
    }
  }
}

impl Setup {
  /// A tunnel over ESP with `suite`.
  pub fn esp(suite: Suite) -> Setup {
    Setup {
      esp: Some(suite),
      ..Setup::default()
    }
  }

  /// A tunnel over TLS only: no `<ipsec>` in the configurations.
  pub fn tls_only() -> Setup {
    Setup {
      esp: None,
      ..Setup::default()
    }
  }

  pub fn nlb(mut self, nlb: Nlb) -> Setup {
    self.nlb = Some(nlb);
    self
  }

  pub fn fault(mut self, fault: Fault) -> Setup {
    self.faults.push(fault);
    self
  }

  pub fn strict(mut self) -> Setup {
    self.strict = true;
    self
  }

  pub fn seed(mut self, seed: u64) -> Setup {
    self.seed = seed;
    self
  }

  pub fn config(mut self, change: impl FnOnce(ConfigTemplate) -> ConfigTemplate) -> Setup {
    self.config = change(self.config);
    self
  }

  pub fn certificate(mut self, certificate: CertKind) -> Setup {
    self.certificate = certificate;
    self
  }

  pub fn second_listener(mut self) -> Setup {
    self.second_listener = true;
    self
  }

  pub fn capture_tunnel(mut self) -> Setup {
    self.capture_tunnel = true;
    self
  }
}

/// What the client does at a time of the scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAction {
  Pause,
  Disconnect,
}

/// The client's settings in a scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientKnobs {
  /// The forced dead peer detection interval, in seconds.
  pub dpd: u32,
  /// The HIP interval, in seconds; `None` for the client's default.
  pub hip_interval: Option<u32>,
  pub reconnect_timeout: u32,
  pub no_esp: bool,
  /// The native engine alone has another one than `Gateway`.
  pub rekey: RekeyPolicy,
  /// The shortest timed rekey of the other policies, in seconds; `None` for
  /// the client's own.
  pub rekey_floor: Option<u32>,
  /// How long the client stays on TLS before the rekey for a lost ESP, in
  /// seconds; `None` for the client's own.
  pub rekey_after_loss: Option<u32>,
  /// The cookie the client starts from; `None` for the runner's own.
  pub cookie: Option<String>,
  /// The host in the gateway's URL; `None` for its address. The proxy of the
  /// scenario knows the gateway by any of them.
  pub host: Option<String>,
  /// What the client has for the proxy.
  pub proxy_login: Option<Credentials>,
}

impl Default for ClientKnobs {
  fn default() -> Self {
    ClientKnobs {
      dpd: 3,
      hip_interval: None,
      reconnect_timeout: 300,
      no_esp: false,
      rekey: RekeyPolicy::Gateway,
      rekey_floor: None,
      rekey_after_loss: None,
      cookie: None,
      host: None,
      proxy_login: None,
    }
  }
}

/// The device's settings in a scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKnobs {
  pub interval: Duration,
  /// Times of the scenario, from and until, in which the device sends no
  /// ping.
  pub quiet: Vec<(Duration, Duration)>,
  /// How much longer each ping's payload is than the last, up to about 1100
  /// bytes and then from the start again; 0 for pings of one size.
  pub growth: usize,
}

impl Default for DeviceKnobs {
  fn default() -> Self {
    DeviceKnobs {
      interval: Duration::from_millis(50),
      quiet: Vec::new(),
      growth: 0,
    }
  }
}

/// One scenario, which both engines run against the same gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Scenario {
  pub name: String,
  pub duration: Duration,
  pub gateway: Setup,
  pub client: ClientKnobs,
  pub device: DeviceKnobs,
  pub actions: Vec<(Duration, ClientAction)>,
  pub seeds: Vec<u64>,
  /// The fault window the measures count from and to: `time_to_tls` from
  /// its start, `time_back_to_esp` from its end.
  pub window: Option<(At, Option<At>)>,
  /// The proxy between the client and the gateway.
  pub proxy: Option<ProxySetup>,
}

impl Scenario {
  pub fn new(name: &str, duration: Duration, gateway: Setup) -> Scenario {
    Scenario {
      name: name.to_owned(),
      duration,
      gateway,
      client: ClientKnobs::default(),
      device: DeviceKnobs::default(),
      actions: Vec::new(),
      seeds: vec![7],
      window: None,
      proxy: None,
    }
  }

  /// The gateway's setup for one of the seeds.
  pub fn gateway_for(&self, seed: u64) -> Setup {
    self.gateway.clone().seed(seed)
  }
}
