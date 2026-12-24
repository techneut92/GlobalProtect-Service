//! What differs between openconnect's run and the engine's run of the same
//! scenario and seed, beside the numbers that [`rules`](crate::rules) judges.

use std::{
  collections::{BTreeMap, BTreeSet},
  ffi::OsString,
  fmt,
  time::{Duration, UNIX_EPOCH},
};

use gp_testgw::RequestKind;
use tunnel_types::{Configuration, Transport, VpnSessionInfo};

use crate::{run::Run, watch};

/// What two runs are compared in, beside the numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
  /// The requests on each connection, and each request byte for byte.
  Requests,
  /// What the watch script reports (design §6.5).
  Events,
  /// The transports and the reconnects that the client reported.
  Callbacks,
  /// The settings the client gave, and the environment of its script.
  Settings,
  /// The traffic counters.
  Statistics,
  LastErrorLine,
  /// How the client ended at the disconnect after the run.
  End,
}

/// One thing in which two runs differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
  pub part: Part,
  /// Its name: a field of the settings, a variable of the environment, a
  /// request, ...
  pub what: String,
  pub theirs: String,
  pub ours: String,
}

impl fmt::Display for Difference {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let Difference {
      part,
      what,
      theirs,
      ours,
    } = self;
    write!(f, "{part:?}: {what}:\n    openconnect {theirs}\n    engine      {ours}")
  }
}

/// Where the runs differ, and how.
pub fn differences(theirs: &Run, ours: &Run) -> Vec<Difference> {
  let mut found = Vec::new();
  let mut differ = |part, what: &str, theirs: String, ours: String| {
    if theirs != ours {
      found.push(Difference {
        part,
        what: what.to_owned(),
        theirs,
        ours,
      });
    }
  };
  let (mut their_requests, our_requests) = agreed(theirs, ours, sequences);
  if their_requests.len() > our_requests.len() && gave_up_at_once(theirs) {
    their_requests.pop();
  }
  differ(
    Part::Requests,
    "requests",
    format!("{their_requests:?}"),
    format!("{our_requests:?}"),
  );
  for kind in KINDS {
    let pairs = requests(theirs, kind).into_iter().zip(requests(ours, kind));
    for (index, (theirs, ours)) in pairs.enumerate() {
      differ(
        Part::Requests,
        &format!("{kind:?} number {index}"),
        format!("{theirs:?}"),
        format!("{ours:?}"),
      );
    }
  }
  let (their_events, our_events) = agreed(theirs, ours, events);
  differ(
    Part::Events,
    "events",
    format!("{their_events:?}"),
    format!("{our_events:?}"),
  );
  let (their_transports, our_transports) = agreed(theirs, ours, transports);
  differ(
    Part::Callbacks,
    "transports",
    format!("{their_transports:?}"),
    format!("{our_transports:?}"),
  );
  let (their_reconnects, our_reconnects) = agreed(theirs, ours, reconnects);
  differ(
    Part::Callbacks,
    "reconnects",
    their_reconnects.len().to_string(),
    our_reconnects.len().to_string(),
  );
  match (&theirs.configuration, &ours.configuration) {
    (Some(theirs), Some(ours)) => {
      for ((name, theirs), (_, ours)) in fields(theirs).into_iter().zip(fields(ours)) {
        differ(Part::Settings, name, theirs, ours);
      }
    }
    (theirs, ours) => {
      let given = |given: bool| format!("given: {given}");
      differ(
        Part::Settings,
        "settings",
        given(theirs.is_some()),
        given(ours.is_some()),
      );
    }
  }
  let session = |run: &Run| {
    let info = run.session.clone();
    info.map(|info| VpnSessionInfo {
      user_expires: None,
      ..info
    })
  };
  differ(
    Part::Settings,
    "session",
    format!("{:?}", session(theirs)),
    format!("{:?}", session(ours)),
  );
  let (their_end, our_end) = (login_ends(theirs), login_ends(ours));
  let same = match (their_end, our_end) {
    // One of the gateway's, or one from its lifetime, in whole seconds.
    (Some(theirs), Some(ours)) => theirs.at == ours.at || theirs.after.abs_diff(ours.after) <= 2,
    (None, None) => true,
    _ => false,
  };
  if !same {
    let (theirs, ours) = (format!("{their_end:?}"), format!("{our_end:?}"));
    differ(Part::Settings, "end of the login", theirs, ours);
  }
  for (name, theirs, ours) in environments(theirs, ours) {
    differ(Part::Settings, &name, theirs, ours);
  }
  // A client that ended by itself has none.
  let ran_on = theirs.measures.end.is_none() && ours.measures.end.is_none();
  if ran_on {
    let shown = |run: &Run| counted(run).unwrap_or_else(|| "none".to_owned());
    differ(Part::Statistics, "counters", shown(theirs), shown(ours));
  }
  differ(
    Part::LastErrorLine,
    "last error line",
    // The engine has spaces for the gateway's control characters (design
    // §3.17, row 29).
    format!("{:?}", last_error_line(theirs).map(on_one_line)),
    format!("{:?}", last_error_line(ours)),
  );
  let end = |run: &Run| format!("{:?}", run.end_after_run.as_ref().map(|(code, _)| code));
  if ran_on {
    differ(Part::End, "end after the run", end(theirs), end(ours));
  }
  found
}

/// The events that come or not by a few milliseconds in a scenario, so that the
/// same client has them in one run and not in the next (design §8.6). The row
/// asserts by itself when they are due.
pub const BY_CHANCE: [(&str, &str); 1] = [("loss_60_percent_after_a_rekey", "event Few ESP packets")];

fn events(run: &Run) -> Vec<(f64, String)> {
  let mut events = watch::events(run);
  events.retain(|(_, event)| !BY_CHANCE.contains(&(run.scenario.as_str(), event)));
  events
}

/// When the gateway ends the login.
#[derive(Debug, Clone, Copy)]
struct LoginEnd {
  /// Seconds since the epoch.
  at: u32,
  /// Seconds after the run's start.
  after: i64,
}

fn login_ends(run: &Run) -> Option<LoginEnd> {
  let at = run.session.as_ref()?.user_expires?;
  let started = run.started.duration_since(UNIX_EPOCH).unwrap().as_secs();
  Some(LoginEnd {
    at,
    after: i64::from(at) - started as i64,
  })
}

/// Every field of the settings by its name.
fn fields(configuration: &Configuration) -> [(&'static str, String); 11] {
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
  [
    ("interface", format!("{interface:?}")),
    ("ipv4", format!("{ipv4:?}")),
    ("ipv6", format!("{ipv6:?}")),
    ("gateway_ip", format!("{gateway_ip:?}")),
    ("mtu", format!("{mtu:?}")),
    ("dns", format!("{dns:?}")),
    ("search_domains", format!("{search_domains:?}")),
    ("split_dns", format!("{split_dns:?}")),
    ("included_routes", format!("{included_routes:?}")),
    ("excluded_routes", format!("{excluded_routes:?}")),
    ("truncated", format!("{truncated:?}")),
  ]
}

/// The requests on each connection, and when it was made, in seconds.
fn sequences(run: &Run) -> Vec<(f64, Vec<RequestKind>)> {
  let connections = run.records.connections.iter();
  let accepted = connections.map(|connection| connection.accepted.as_secs_f64());
  accepted.zip(run.records.requests_per_connection()).collect()
}

/// Whether the last connection is one that the client closed as it opened it,
/// for want of time, and ended. openconnect does that after a request that got
/// no answer, and the gateway sees such a connection only now and then.
fn gave_up_at_once(run: &Run) -> bool {
  const AT_ONCE: Duration = Duration::from_millis(50);
  let (Some(connection), Some((_, end))) = (run.records.connections.last(), &run.measures.end) else {
    return false;
  };
  let closed = connection.closed_by_client;
  connection.requests.is_empty()
    && connection.handshake.is_none()
    && closed.is_some_and(|closed| closed <= connection.accepted + AT_ONCE)
    && *end <= connection.accepted + AT_ONCE
}

fn transports(run: &Run) -> Vec<(f64, Transport)> {
  let reported = run.transports.iter();
  reported.map(|(at, transport)| (at.as_secs_f64(), *transport)).collect()
}

fn reconnects(run: &Run) -> Vec<(f64, ())> {
  run.reconnects.iter().map(|at| (at.as_secs_f64(), ())).collect()
}

/// What `of` gives of both runs, without the times. A thing that one client
/// did in the last second before the disconnect, and the other had yet to do,
/// is left out: openconnect counts in whole seconds, so its timers are up to a
/// second early (design §8.6). Where a client ended by itself, its last
/// second is how it ended, and stays.
fn agreed<T: PartialEq + Clone>(theirs: &Run, ours: &Run, of: fn(&Run) -> Vec<(f64, T)>) -> (Vec<T>, Vec<T>) {
  let last = |run: &Run| run.device.until.as_secs_f64() - 1.0..run.device.until.as_secs_f64();
  let bare = |items: &[(f64, T)]| items.iter().map(|(_, item)| item.clone()).collect::<Vec<T>>();
  let (mut theirs_all, mut ours_all) = (of(theirs), of(ours));
  let stopped = [theirs, ours].iter().all(|run| run.measures.end.is_none());
  while stopped && theirs_all.len() != ours_all.len() {
    let (longer, run) = if theirs_all.len() > ours_all.len() {
      (&mut theirs_all, theirs)
    } else {
      (&mut ours_all, ours)
    };
    match longer.iter().rposition(|(at, _)| last(run).contains(at)) {
      Some(late) => drop(longer.remove(late)),
      None => break,
    }
  }
  (bare(&theirs_all), bare(&ours_all))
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

fn on_one_line(text: &str) -> String {
  text.replace(|letter: char| letter.is_control() && letter != '\t', " ")
}

const KINDS: [RequestKind; 5] = [
  RequestKind::Getconfig,
  RequestKind::HipCheck,
  RequestKind::HipReport,
  RequestKind::TunnelGet,
  RequestKind::Logout,
];

/// The requests of a kind in the order of the connections, with a name for the
/// port of the run's gateway. So the bytes are compared also where the
/// sequences differ.
fn requests(run: &Run, kind: RequestKind) -> Vec<String> {
  let requests = run
    .records
    .connections
    .iter()
    .flat_map(|connection| &connection.requests);
  let port = format!(":{}", run.gateway_port);
  requests
    .filter(|request| request.kind == kind)
    .map(|request| String::from_utf8_lossy(&request.http.raw).replace(&port, ":<port>"))
    .collect()
}

/// The traffic counters beside what the device sent and got: the bytes of a
/// packet, and whether they count its packets, but for those on their way.
/// Nothing of a client whose tunnel did not run at the end.
pub fn counted(run: &Run) -> Option<String> {
  let statistics = run.statistics?;
  let way = |bytes: u64, packets: u64, device: usize| {
    let size = bytes as f64 / packets.max(1) as f64;
    let right = packets.abs_diff(device as u64) <= 2;
    format!("{size:.1} bytes a packet, the device's: {right}")
  };
  Some(format!(
    "in: {}; out: {}",
    way(statistics.rx_bytes, statistics.rx_packets, run.device.answers.len()),
    way(statistics.tx_bytes, statistics.tx_packets, run.device.sent.len()),
  ))
}

/// The variables of the tun programs that differ, with both values.
fn environments(theirs: &Run, ours: &Run) -> Vec<(String, String, String)> {
  let (theirs, ours) = match (&theirs.environment, &ours.environment) {
    (Some(theirs), Some(ours)) => (given(theirs), given(ours)),
    (theirs, ours) => {
      let ran = |environment: bool| format!("ran: {environment}");
      return vec![("tun program".to_owned(), ran(theirs.is_some()), ran(ours.is_some()))];
    }
  };
  let names: BTreeSet<&String> = theirs.keys().chain(ours.keys()).collect();
  let shown = |value: Option<&OsString>| format!("{value:?}");
  names
    .into_iter()
    .map(|name| (name.clone(), shown(theirs.get(name)), shown(ours.get(name))))
    .collect()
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

#[cfg(test)]
mod tests {
  use std::time::Instant;

  use gp_testgw::{
    device::Answer,
    http::HttpRequest,
    records::{Connection, Request},
  };
  use tunnel_types::{ConnectEnd, Statistics};

  use super::*;
  use crate::run::{Client, tests::empty};

  fn secs(seconds: f64) -> Duration {
    Duration::from_secs_f64(seconds)
  }

  fn request(at: f64, kind: RequestKind, port: u16) -> Request {
    Request {
      at: secs(at),
      kind,
      http: HttpRequest {
        method: "POST".to_owned(),
        target: "/".to_owned(),
        headers: Vec::new(),
        body: b"user=jdoe".to_vec(),
        raw: format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\nuser=jdoe").into_bytes(),
      },
    }
  }

  fn ending(user_expires: Option<u32>) -> VpnSessionInfo {
    VpnSessionInfo {
      user_expires,
      ..VpnSessionInfo::default()
    }
  }

  /// Ten seconds of a tunnel, as either client gives it.
  fn a_run(client: Client) -> Run {
    let port = if client == Client::Engine { 4001 } else { 4002 };
    let mut run = empty("a_run", client);
    run.gateway_port = port;
    run.device.until = secs(10.0);
    run.device.sent = vec![secs(1.0); 3];
    run.device.answers = vec![
      Answer {
        ping: 0,
        sent: secs(1.0),
        received: secs(1.0)
      };
      3
    ];
    run.records.connections = vec![Connection {
      accepted: secs(0.1),
      requests: vec![
        request(0.1, RequestKind::Getconfig, port),
        request(0.2, RequestKind::HipCheck, port),
      ],
      ..Connection::default()
    }];
    run.statistics = Some(Statistics {
      rx_bytes: 252,
      tx_bytes: 252,
      rx_packets: 3,
      tx_packets: 3,
      sampled_at: Instant::now(),
    });
    run.transports = vec![(secs(0.2), Transport::Negotiating), (secs(0.3), Transport::Esp)];
    run.reconnects = vec![secs(5.0)];
    run.environment = Some(vec![("INTERNAL_IP4_ADDRESS".into(), "10.0.0.2".into())]);
    run.configuration = Some(Configuration {
      mtu: Some(1400),
      ..Configuration::default()
    });
    run.session = Some(ending(Some(1000)));
    run.log = vec!["    0.300 INFO  ESP tunnel connected; exiting HTTPS mainloop.".to_owned()];
    run.last_error_line = Some("No MTU received.".to_owned());
    run.end_after_run = Some((ConnectEnd::Cancelled, secs(10.0)));
    run
  }

  /// The parts in which openconnect's run and `ours` differ.
  fn parts(ours: &Run) -> Vec<Part> {
    let found = differences(&a_run(Client::Openconnect), ours);
    found.into_iter().map(|difference| difference.part).collect()
  }

  #[test]
  fn equal_runs_on_other_ports_do_not_differ() {
    assert_eq!(parts(&a_run(Client::Engine)), []);
  }

  #[test]
  fn each_part_that_differs_shows() {
    type Change = fn(&mut Run);
    let changes: [(Change, Part); 20] = [
      (|run| run.session = Some(ending(None)), Part::Settings),
      (|run| run.session = Some(ending(Some(1003))), Part::Settings),
      (|run| run.configuration = None, Part::Settings),
      (
        |run| run.configuration.as_mut().unwrap().mtu = Some(1399),
        Part::Settings,
      ),
      (|run| run.records.connections[0].requests.truncate(1), Part::Requests),
      (
        |run| run.records.connections[0].requests[1].http.raw.push(b'&'),
        Part::Requests,
      ),
      (|run| run.log.clear(), Part::Events),
      (
        |run| {
          run
            .log
            .push("    4.000 WARN  GPST Dead Peer Detection detected dead peer!".to_owned())
        },
        Part::Events,
      ),
      (
        |run| run.session.as_mut().unwrap().lifetime_secs = Some(5),
        Part::Settings,
      ),
      (|run| run.environment = None, Part::Settings),
      (
        |run| run.environment = Some(vec![("INTERNAL_IP4_ADDRESS".into(), "10.0.0.3".into())]),
        Part::Settings,
      ),
      (
        |run| {
          run
            .environment
            .as_mut()
            .unwrap()
            .push(("CISCO_SPLIT_INC".into(), "0".into()))
        },
        Part::Settings,
      ),
      (|run| run.statistics.as_mut().unwrap().rx_bytes += 60, Part::Statistics),
      (
        |run| {
          let statistics = run.statistics.as_mut().unwrap();
          statistics.tx_packets *= 2;
          statistics.tx_bytes *= 2;
        },
        Part::Statistics,
      ),
      (|run| run.statistics = None, Part::Statistics),
      (|run| run.transports.clear(), Part::Callbacks),
      (|run| run.transports[1].1 = Transport::Tls, Part::Callbacks),
      (|run| run.reconnects.clear(), Part::Callbacks),
      (|run| run.last_error_line = None, Part::LastErrorLine),
      (
        |run| run.end_after_run = Some((ConnectEnd::Exited(-5), secs(10.0))),
        Part::End,
      ),
    ];
    for (index, (change, part)) in changes.into_iter().enumerate() {
      let mut run = a_run(Client::Engine);
      change(&mut run);
      assert_eq!(parts(&run), [part], "change {index}");
    }
  }

  /// What one client did in the last second, the other may have had yet to do;
  /// what it did before that, it may not.
  #[test]
  fn only_the_last_second_may_differ() {
    let mut run = a_run(Client::Engine);
    let check = Connection {
      accepted: secs(9.5),
      requests: vec![request(9.5, RequestKind::HipCheck, 4001)],
      ..Connection::default()
    };
    run.records.connections.push(check);
    assert_eq!(parts(&run), []);
    run.records.connections[1].accepted = secs(8.9);
    assert_eq!(parts(&run), [Part::Requests]);
    run.records.connections[1].accepted = secs(9.5);
    run.reconnects.push(secs(9.5));
    run.transports.push((secs(9.6), Transport::Negotiating));
    assert_eq!(parts(&run), []);
    run.reconnects[1] = secs(8.9);
    run.transports[2].0 = secs(8.9);
    assert_eq!(parts(&run), [Part::Callbacks; 2]);
    run.reconnects.pop();
    run.transports.pop();
    run.measures.end = Some(("Exited(-22)".to_owned(), secs(10.0)));
    assert_eq!(parts(&run), [Part::Requests], "how a client ends is compared");
  }

  /// Either client may have it, in that scenario alone. It does not count for
  /// the last second either.
  #[test]
  fn an_event_by_chance_may_be_missing() {
    let [(scenario, _)] = BY_CHANCE;
    let run = |client, scenario: &str, lines: &[&str]| {
      let mut run = a_run(client);
      run.scenario = scenario.to_owned();
      run.log.extend(lines.iter().map(|line| (*line).to_owned()));
      run
    };
    let few = "    4.000 INFO  Few ESP packets came in, but the gateway answered 5 of 8 probes";
    let rekey = "    9.500 INFO  GlobalProtect rekey due";
    let lossy = "    4.000 WARN  ESP loses most packets";
    let found = |scenario, theirs: &[&str], ours: &[&str]| {
      let theirs = run(Client::Openconnect, scenario, theirs);
      let found = differences(&theirs, &run(Client::Engine, scenario, ours));
      found
        .into_iter()
        .map(|difference| difference.part)
        .collect::<Vec<Part>>()
    };
    for (one, other) in [(&[few][..], &[][..]), (&[few], &[rekey]), (&[few, rekey], &[rekey])] {
      assert_eq!(found(scenario, one, other), [], "{one:?} {other:?}");
      assert_eq!(found(scenario, other, one), [], "{other:?} {one:?}");
      assert_eq!(found("loss_60_percent", one, other), [Part::Events]);
    }
    assert_eq!(found(scenario, &[], &[lossy]), [Part::Events]);
    assert_eq!(found(scenario, &[few], &[few, lossy]), [Part::Events]);
  }

  /// Only openconnect's, only the last one, and only if it is that short.
  #[test]
  fn a_connection_given_up_at_the_end_may_be_missing() {
    let ended = |client, more: Option<Connection>| {
      let mut run = a_run(client);
      run.measures.end = Some(("Exited(-5)".to_owned(), secs(9.51)));
      run.records.connections.extend(more);
      run
    };
    let short = Connection {
      accepted: secs(9.5),
      closed_by_client: Some(secs(9.5)),
      ..Connection::default()
    };
    let ours = ended(Client::Engine, None);
    let theirs = |connection: &Connection| ended(Client::Openconnect, Some(connection.clone()));
    assert_eq!(differences(&theirs(&short), &ours), []);
    let found = |theirs: &Run, ours: &Run| -> Vec<Part> {
      let found = differences(theirs, ours);
      found.into_iter().map(|difference| difference.part).collect()
    };
    let openconnect = ended(Client::Openconnect, None);
    let engine = ended(Client::Engine, Some(short.clone()));
    assert_eq!(found(&openconnect, &engine), [Part::Requests], "the engine's own");
    assert_eq!(found(&theirs(&short), &engine), [], "both");
    let others: [fn(&mut Connection); 5] = [
      |connection| connection.closed_by_client = None,
      |connection| connection.closed_by_client = Some(secs(9.6)),
      |connection| connection.handshake = Some(secs(9.5)),
      |connection| connection.requests = vec![request(9.5, RequestKind::Logout, 4000)],
      |connection| (connection.accepted, connection.closed_by_client) = (secs(9.4), Some(secs(9.4))),
    ];
    for (index, change) in others.into_iter().enumerate() {
      let mut other = short.clone();
      change(&mut other);
      assert_eq!(found(&theirs(&other), &ours), [Part::Requests], "change {index}");
    }
  }

  /// The end of the login counts from the start of each run.
  #[test]
  fn a_login_ends_as_long_after_the_start() {
    let mut run = a_run(Client::Engine);
    run.started += secs(600.0);
    run.session = Some(ending(Some(1602)));
    assert_eq!(parts(&run), []);
    run.session = Some(ending(Some(1603)));
    assert_eq!(parts(&run), [Part::Settings]);
    // The gateway's own end is the same whenever the run started.
    run.session = Some(ending(Some(1000)));
    assert_eq!(parts(&run), []);
  }

  #[test]
  fn the_gateways_control_characters_are_spaces_in_our_line() {
    let (mut theirs, mut ours) = (a_run(Client::Openconnect), a_run(Client::Engine));
    theirs.last_error_line = Some("Bad: \"\n x\"".to_owned());
    ours.last_error_line = Some("Bad: \"  x\"".to_owned());
    assert_eq!(differences(&theirs, &ours), []);
    ours.last_error_line.clone_from(&theirs.last_error_line);
    assert_eq!(differences(&theirs, &ours).len(), 1);
  }

  #[test]
  fn the_error_about_the_tun_gives_way_to_the_one_before_it() {
    let mut run = a_run(Client::Openconnect);
    run.log.extend([
      "    0.400 WARN  Failed to connect ESP tunnel; using HTTPS instead.".to_owned(),
      "    0.500 WARN  Failed to set vring #0 RX backend: Bad file".to_owned(),
    ]);
    run.last_error_line = Some("Failed to set vring #0 RX backend: Bad file".to_owned());
    let before = "Failed to connect ESP tunnel; using HTTPS instead.";
    assert_eq!(last_error_line(&run), Some(before));
  }
}
