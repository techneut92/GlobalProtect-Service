//! What a run is compared in, beside its numbers. A live run and the text of a
//! recorded one give the same.

use std::{
  collections::BTreeMap,
  ffi::OsString,
  fmt::Write as _,
  os::unix::ffi::{OsStrExt, OsStringExt},
  time::{Duration, UNIX_EPOCH},
};

use gp_testgw::RequestKind;
use tunnel_types::{Configuration, InterfaceAddress, Transport, VpnSessionInfo, VpnSessionWarning};

use crate::{
  run::Run,
  vectors::{Block, escape_line, unescape},
  watch,
};

/// Times are in seconds from the gateway's start, to the microsecond.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Observed {
  pub scenario: String,
  pub seed: u64,
  /// The end of the device's log.
  pub until: f64,
  /// How the client ended within the run.
  pub end: Option<End>,
  /// How it ended at the disconnect after the run.
  pub end_after_run: Option<End>,
  pub connections: Vec<Connection>,
  /// What the watch script reports (design §6.5).
  pub events: Vec<(f64, String)>,
  pub transports: Vec<(f64, Transport)>,
  pub reconnects: Vec<f64>,
  pub configuration: Option<Configuration>,
  /// Without `user_expires`, which is `login_end`.
  pub session: Option<VpnSessionInfo>,
  pub login_end: Option<LoginEnd>,
  /// The variables the tun program got from its client.
  pub environment: Option<BTreeMap<String, OsString>>,
  pub counters: Option<Counters>,
  /// The line for the user.
  pub last_error_line: Option<String>,
  /// The exchange with a load balancer, for a reader; nothing compares it.
  pub nlb: Option<String>,
}

/// The `ConnectEnd` by its name, and when.
#[derive(Debug, Clone, PartialEq)]
pub struct End {
  pub code: String,
  pub at: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Connection {
  pub accepted: f64,
  pub handshake: Option<f64>,
  pub closed_by_client: Option<f64>,
  pub requests: Vec<Request>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
  pub at: f64,
  pub kind: RequestKind,
  /// All of it, with a name for the gateway's port.
  pub text: String,
}

/// When the gateway ends the login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginEnd {
  /// Seconds since the epoch.
  pub at: u32,
  /// Seconds after the run's start.
  pub after: i64,
}

/// The client's counters, and what the device sent and got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
  pub rx_bytes: u64,
  pub rx_packets: u64,
  pub tx_bytes: u64,
  pub tx_packets: u64,
  pub answers: u64,
  pub sent: u64,
}

impl Counters {
  fn of(run: &Run) -> Option<Counters> {
    let statistics = run.statistics?;
    Some(Counters {
      rx_bytes: statistics.rx_bytes,
      rx_packets: statistics.rx_packets,
      tx_bytes: statistics.tx_bytes,
      tx_packets: statistics.tx_packets,
      answers: run.device.answers.len() as u64,
      sent: run.device.sent.len() as u64,
    })
  }

  /// The bytes of a packet, and whether the client counted the device's
  /// packets, but for those on their way.
  pub fn summary(self) -> String {
    let way = |bytes: u64, packets: u64, device: u64| {
      let size = bytes as f64 / packets.max(1) as f64;
      let right = packets.abs_diff(device) <= 2;
      format!("{size:.1} bytes a packet, the device's: {right}")
    };
    format!(
      "in: {}; out: {}",
      way(self.rx_bytes, self.rx_packets, self.answers),
      way(self.tx_bytes, self.tx_packets, self.sent),
    )
  }
}

fn seconds(duration: Duration) -> f64 {
  duration.as_micros() as f64 / 1e6
}

/// The variables a tun program got from its client. Without `VPNFD`, a number
/// that each process gives as it likes.
pub fn given(environment: &[(OsString, OsString)]) -> BTreeMap<String, OsString> {
  let variables = environment.iter();
  variables
    .filter(|(name, value)| std::env::var_os(name).as_ref() != Some(value))
    .map(|(name, value)| (name.to_string_lossy().into_owned(), value.clone()))
    .filter(|(name, _)| !matches!(name.as_str(), "VPNFD" | "PWD" | "OLDPWD" | "SHLVL" | "_"))
    .collect()
}

/// [`given`] with a name for this process, which `VPNPID` has to be.
fn given_without_the_process(environment: &[(OsString, OsString)]) -> BTreeMap<String, OsString> {
  let mut given = given(environment);
  let process = std::process::id().to_string();
  if let Some(value) = given.get_mut("VPNPID").filter(|value| **value == *process) {
    *value = "<pid>".into();
  }
  given
}

/// The line for the user. In every run openconnect complains that its tun is
/// a socket, which no device is; the error before it stands in its place.
fn last_error_line(run: &Run) -> Option<&str> {
  const NO_DEVICE: &str = "Failed to set vring #0 RX backend";
  let last = run.last_error_line.as_deref()?;
  if !last.starts_with(NO_DEVICE) {
    return Some(last);
  }
  // openconnect's errors are warnings in the log.
  let errors = run.log.iter().filter_map(|line| line.split_once(" WARN  "));
  let before = errors.take_while(|(_, error)| !error.starts_with(NO_DEVICE));
  before.last().map(|(_, error)| error.trim_end())
}

impl Observed {
  pub fn of(run: &Run) -> Observed {
    let port = format!(":{}", run.gateway_port);
    let without_port = |text: &str| text.replace(&port, ":<port>");
    let connections = run.records.connections.iter().map(|connection| Connection {
      accepted: seconds(connection.accepted),
      handshake: connection.handshake.map(seconds),
      closed_by_client: connection.closed_by_client.map(seconds),
      requests: connection
        .requests
        .iter()
        .map(|request| Request {
          at: seconds(request.at),
          kind: request.kind,
          text: without_port(&String::from_utf8_lossy(&request.http.raw)),
        })
        .collect(),
    });
    let started = run.started.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let login_end = run.session.as_ref().and_then(|session| session.user_expires);
    Observed {
      scenario: run.scenario.clone(),
      seed: run.seed,
      until: seconds(run.device.until),
      end: run.measures.end.as_ref().map(|(code, at)| End {
        code: code.clone(),
        at: seconds(*at),
      }),
      end_after_run: run.end_after_run.as_ref().map(|(code, at)| End {
        code: format!("{code:?}"),
        at: seconds(*at),
      }),
      connections: connections.collect(),
      events: watch::events(run),
      transports: run.transports.iter().map(|(at, to)| (seconds(*at), *to)).collect(),
      reconnects: run.reconnects.iter().copied().map(seconds).collect(),
      configuration: run.configuration.clone(),
      session: run.session.clone().map(|session| VpnSessionInfo {
        user_expires: None,
        ..session
      }),
      login_end: login_end.map(|at| LoginEnd {
        at,
        after: i64::from(at) - started as i64,
      }),
      environment: run.environment.as_deref().map(given_without_the_process),
      counters: Counters::of(run),
      last_error_line: last_error_line(run).map(str::to_owned),
      nlb: run.nlb.then(|| run.nlb_summary()),
    }
  }
}

/// `value` on one line, from which [`text`] has it back. A space at the end
/// would not show.
fn escaped(value: &[u8]) -> String {
  let mut line = escape_line(value);
  if line.ends_with(' ') {
    line.pop();
    line.push_str("\\x20");
  }
  line
}

fn bytes(value: &str) -> Vec<u8> {
  unescape(value).unwrap_or_else(|| panic!("no escaped text: {value}"))
}

fn text(value: &str) -> String {
  String::from_utf8(bytes(value)).unwrap_or_else(|_| panic!("no UTF-8: {value}"))
}

fn number<T: std::str::FromStr>(value: &str) -> T {
  value.parse().unwrap_or_else(|_| panic!("no number: {value}"))
}

/// `value` with `of`, or `none`.
fn or_none<T>(value: &Option<T>, of: impl FnOnce(&T) -> String) -> String {
  value.as_ref().map_or_else(|| "none".to_owned(), of)
}

fn unless_none<T>(value: &str, of: impl FnOnce(&str) -> T) -> Option<T> {
  (value != "none").then(|| of(value))
}

fn address_text(address: &InterfaceAddress) -> String {
  format!("{}/{}", escaped(address.address.as_bytes()), address.prefix_length)
}

fn address(value: &str) -> InterfaceAddress {
  let (address, length) = value.rsplit_once('/').unwrap_or_else(|| panic!("no address: {value}"));
  InterfaceAddress {
    address: text(address),
    prefix_length: number(length),
  }
}

/// The lines of the settings in a recording.
pub fn configuration_lines(configuration: &Configuration) -> String {
  let Configuration {
    interface,
    ipv4,
    ipv6,
    gateway_ip,
    mtu,
    dns,
    search_domains,
    split_dns,
    included_routes,
    excluded_routes,
    truncated,
  } = configuration;
  let mut lines = String::new();
  let mut line = |name: &str, value: &str| {
    let _ = writeln!(lines, "{}", format!("{name} {value}").trim_end());
  };
  line("interface", &escaped(interface.as_bytes()));
  line("ipv4", &or_none(ipv4, address_text));
  line("ipv6", &or_none(ipv6, address_text));
  line("gateway-ip", &or_none(gateway_ip, |ip| escaped(ip.as_bytes())));
  line("mtu", &or_none(mtu, u32::to_string));
  for (name, list) in [
    ("dns", dns),
    ("search-domain", search_domains),
    ("split-dns", split_dns),
    ("included-route", included_routes),
    ("excluded-route", excluded_routes),
  ] {
    for item in list {
      line(name, &escaped(item.as_bytes()));
    }
  }
  line("truncated", &truncated.to_string());
  lines
}

/// Puts a line of [`configuration_lines`] back; `false` for another line.
fn configure(configuration: &mut Configuration, name: &str, value: &str) -> bool {
  match name {
    "interface" => configuration.interface = text(value),
    "ipv4" => configuration.ipv4 = unless_none(value, address),
    "ipv6" => configuration.ipv6 = unless_none(value, address),
    "gateway-ip" => configuration.gateway_ip = unless_none(value, text),
    "mtu" => configuration.mtu = unless_none(value, number),
    "dns" => configuration.dns.push(text(value)),
    "search-domain" => configuration.search_domains.push(text(value)),
    "split-dns" => configuration.split_dns.push(text(value)),
    "included-route" => configuration.included_routes.push(text(value)),
    "excluded-route" => configuration.excluded_routes.push(text(value)),
    "truncated" => configuration.truncated = number(value),
    _ => return false,
  }
  true
}

const REQUEST_KINDS: [RequestKind; 6] = [
  RequestKind::Getconfig,
  RequestKind::HipCheck,
  RequestKind::HipReport,
  RequestKind::Logout,
  RequestKind::TunnelGet,
  RequestKind::Other,
];
const TRANSPORTS: [Transport; 3] = [Transport::Negotiating, Transport::Esp, Transport::Tls];

/// The one of `all` that has `name`.
fn named<T: std::fmt::Debug + Copy>(all: &[T], name: &str) -> T {
  let found = all.iter().find(|item| format!("{item:?}") == name);
  *found.unwrap_or_else(|| panic!("{name} is none of {all:?}"))
}

/// The words of `value`, `count` of them; the last one is all that is left.
fn words<const COUNT: usize>(value: &str) -> [&str; COUNT] {
  let words: Vec<&str> = value.splitn(COUNT, ' ').collect();
  words
    .try_into()
    .unwrap_or_else(|_| panic!("not {COUNT} words: {value}"))
}

fn end_text(end: &End) -> String {
  format!("{:.6} {}", end.at, end.code)
}

fn end(value: &str) -> End {
  let [at, code] = words(value);
  End {
    code: code.to_owned(),
    at: number(at),
  }
}

impl Observed {
  /// The lines of the run in a recording. `request_number` gives the number
  /// under which the recording has the text of a request.
  pub fn lines(&self, mut request_number: impl FnMut(&str) -> usize) -> String {
    let mut lines = String::new();
    let mut line = |name: &str, value: &str| {
      let _ = writeln!(lines, "{}", format!("{name} {value}").trim_end());
    };
    let time = |at: &Option<f64>| or_none(at, |at| format!("{at:.6}"));
    line("run", &format!("{} seed {}", self.scenario, self.seed));
    line("until", &format!("{:.6}", self.until));
    line("ended", &or_none(&self.end, end_text));
    line("ended-after-the-run", &or_none(&self.end_after_run, end_text));
    for connection in &self.connections {
      let (handshake, closed) = (time(&connection.handshake), time(&connection.closed_by_client));
      let accepted = connection.accepted;
      line(
        "connection",
        &format!("{accepted:.6} handshake {handshake} closed-by-client {closed}"),
      );
      for Request { at, kind, text } in &connection.requests {
        line("request", &format!("{at:.6} {kind:?} text {}", request_number(text)));
      }
    }
    for (at, event) in &self.events {
      line("reported", &format!("{at:.6} {}", escaped(event.as_bytes())));
    }
    for (at, transport) in &self.transports {
      line("transport", &format!("{at:.6} {transport:?}"));
    }
    for at in &self.reconnects {
      line("reconnected", &format!("{at:.6}"));
    }
    let given = |given: bool| if given { "given" } else { "none" };
    line("session", given(self.session.is_some()));
    if let Some(session) = &self.session {
      let VpnSessionInfo {
        lifetime_secs,
        user_expires: _,
        lifetime_warning,
        tun_iface,
        ipv4,
        ipv6,
      } = session;
      let string = |value: &Option<String>| or_none(value, |value| escaped(value.as_bytes()));
      let warning = |warning: &VpnSessionWarning| {
        let message = escaped(warning.message.as_bytes());
        format!("{} {message}", warning.prior_secs)
      };
      line("session-lifetime", &or_none(lifetime_secs, u32::to_string));
      line("session-warning", &or_none(lifetime_warning, warning));
      line("session-interface", &string(tun_iface));
      line("session-ipv4", &string(ipv4));
      line("session-ipv6", &string(ipv6));
      let login_end = |end: &LoginEnd| format!("{} after {}", end.at, end.after);
      line("session-login-end", &or_none(&self.login_end, login_end));
    }
    line("settings", given(self.configuration.is_some()));
    if let Some(configuration) = &self.configuration {
      for settings in configuration_lines(configuration).lines() {
        let (name, value) = settings.split_once(' ').unwrap_or((settings, ""));
        line(name, value);
      }
    }
    line("tun-program", given(self.environment.is_some()));
    for (name, value) in self.environment.iter().flatten() {
      line("env", &format!("{name}={}", escaped(value.as_bytes())));
    }
    let counters = |counters: &Counters| {
      let Counters {
        rx_bytes,
        rx_packets,
        tx_bytes,
        tx_packets,
        answers,
        sent,
      } = counters;
      format!("in {rx_bytes} {rx_packets} out {tx_bytes} {tx_packets} device {answers} {sent}")
    };
    line("counters", &or_none(&self.counters, counters));
    line(
      "last-error",
      &or_none(&self.last_error_line, |error| escaped(error.as_bytes())),
    );
    if let Some(nlb) = &self.nlb {
      line("nlb", nlb);
    }
    lines
  }

  /// The run whose [`lines`](Observed::lines) are the end of `block`, with the
  /// texts of the requests by their numbers. What comes before `run` is not of
  /// the run.
  pub fn read(block: &Block, request_text: impl Fn(usize) -> String) -> Observed {
    let mut run = Observed::default();
    let lines = block.iter().skip_while(|(name, _)| name != "run");
    for (name, value) in lines {
      let value = value.as_str();
      match name.as_str() {
        "run" => {
          let [scenario, _, seed] = words(value);
          (run.scenario, run.seed) = (scenario.to_owned(), number(seed));
        }
        "until" => run.until = number(value),
        "ended" => run.end = unless_none(value, end),
        "ended-after-the-run" => run.end_after_run = unless_none(value, end),
        "connection" => {
          let [accepted, _, handshake, _, closed] = words(value);
          run.connections.push(Connection {
            accepted: number(accepted),
            handshake: unless_none(handshake, number),
            closed_by_client: unless_none(closed, number),
            requests: Vec::new(),
          });
        }
        "request" => {
          let [at, kind, _, text] = words(value);
          let connection = run.connections.last_mut().expect("a request before its connection");
          connection.requests.push(Request {
            at: number(at),
            kind: named(&REQUEST_KINDS, kind),
            text: request_text(number(text)),
          });
        }
        "reported" => {
          let [at, event] = words(value);
          run.events.push((number(at), text(event)));
        }
        "transport" => {
          let [at, transport] = words(value);
          run.transports.push((number(at), named(&TRANSPORTS, transport)));
        }
        "reconnected" => run.reconnects.push(number(value)),
        "session" => run.session = unless_none(value, |_| VpnSessionInfo::default()),
        "session-login-end" => {
          run.login_end = unless_none(value, |value| {
            let [at, _, after] = words(value);
            LoginEnd {
              at: number(at),
              after: number(after),
            }
          });
        }
        "settings" => run.configuration = unless_none(value, |_| Configuration::default()),
        "tun-program" => run.environment = unless_none(value, |_| BTreeMap::new()),
        "env" => {
          let (name, value) = value.split_once('=').expect("a variable");
          let environment = run.environment.as_mut().expect("a variable before the tun program");
          environment.insert(name.to_owned(), OsString::from_vec(bytes(value)));
        }
        "counters" => {
          run.counters = unless_none(value, |value| {
            let [_, rx_bytes, rx_packets, _, tx_bytes, tx_packets, _, answers, sent] = words(value);
            Counters {
              rx_bytes: number(rx_bytes),
              rx_packets: number(rx_packets),
              tx_bytes: number(tx_bytes),
              tx_packets: number(tx_packets),
              answers: number(answers),
              sent: number(sent),
            }
          });
        }
        "last-error" => run.last_error_line = unless_none(value, text),
        "nlb" => run.nlb = Some(value.to_owned()),
        name => {
          let known = match (name.strip_prefix("session-"), &mut run.session, &mut run.configuration) {
            (Some(name), Some(session), _) => read_session(session, name, value),
            (None, _, Some(configuration)) => configure(configuration, name, value),
            _ => false,
          };
          assert!(known, "{}: a line that nothing reads: {name} {value}", run.scenario);
        }
      }
    }
    assert!(!run.scenario.is_empty(), "no run in {block:?}");
    run
  }
}

fn read_session(session: &mut VpnSessionInfo, name: &str, value: &str) -> bool {
  match name {
    "lifetime" => session.lifetime_secs = unless_none(value, number),
    "warning" => {
      session.lifetime_warning = unless_none(value, |value| {
        let (prior, message) = value.split_once(' ').unwrap_or((value, ""));
        VpnSessionWarning {
          prior_secs: number(prior),
          message: text(message),
        }
      });
    }
    "interface" => session.tun_iface = unless_none(value, text),
    "ipv4" => session.ipv4 = unless_none(value, text),
    "ipv6" => session.ipv6 = unless_none(value, text),
    _ => return false,
  }
  true
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{compare::tests::a_run, run::Client};

  #[test]
  fn the_error_about_the_tun_gives_way_to_the_one_before_it() {
    let mut run = a_run(Client::Openconnect);
    run.log.extend([
      "    0.400 WARN  Failed to connect ESP tunnel; using HTTPS instead.".to_owned(),
      "    0.500 WARN  Failed to set vring #0 RX backend: Bad file".to_owned(),
    ]);
    run.last_error_line = Some("Failed to set vring #0 RX backend: Bad file".to_owned());
    let before = "Failed to connect ESP tunnel; using HTTPS instead.";
    assert_eq!(Observed::of(&run).last_error_line.as_deref(), Some(before));
  }

  #[test]
  fn the_port_and_the_process_have_names() {
    let mut run = a_run(Client::Engine);
    let environment = |process: u32| Some(vec![("VPNPID".into(), process.to_string().into())]);
    run.environment = environment(std::process::id());
    let observed = Observed::of(&run);
    let request = &observed.connections[0].requests[0].text;
    assert!(request.contains("Host: 127.0.0.1:<port>\r\n"), "{request}");
    let process = |observed: Observed| observed.environment.unwrap()["VPNPID"].clone();
    assert_eq!(process(observed), "<pid>");
    run.environment = environment(0);
    assert_eq!(process(Observed::of(&run)), "0", "another process than ours shows");
  }
}
