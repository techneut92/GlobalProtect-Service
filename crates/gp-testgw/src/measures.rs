//! The measures of a run (design §8.6), from the device's log, the gateway's
//! records and what the client reported.

use std::time::Duration;

use crate::{
  device::{DeviceLog, ECHO_ID},
  records::{Carrier, EspDrops, Records, RequestKind},
};

/// A ping sent within this time before the end of the device's log is not
/// counted as lost: its answer may still be on the way.
pub const ANSWER_GRACE: Duration = Duration::from_secs(1);
/// How long a ping and its answer can be on their way. A ping sent within
/// this time before the fault window, a reconnect or the gateway's close of
/// the tunnel may be cut off by it, also in a client that loses nothing. So
/// may one sent within this time after the close, which is on its way too.
pub const IN_FLIGHT: Duration = Duration::from_millis(10);

/// The requests and connections a client cost the gateway.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GatewayLoad {
  pub connections: usize,
  pub getconfigs: usize,
  pub hip_checks: usize,
  pub hip_reports: usize,
  pub logouts: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Measures {
  /// The longest time between two answers at the device, after the first,
  /// or from the last answer to the end of the device's log.
  pub longest_gap_rtt: Option<Duration>,
  /// The longest time between two pings arriving at the gateway, or from
  /// the last one to the end of the device's log.
  pub longest_gap_up: Option<Duration>,
  pub first_answer: Option<Duration>,
  /// From the start of the fault window to the first ping over TLS.
  pub time_to_tls: Option<Duration>,
  /// From the end of the fault window to the first ping over ESP.
  pub time_back_to_esp: Option<Duration>,
  /// Pings sent and not answered, but for those sent within
  /// [`ANSWER_GRACE`] of the end of the device's log.
  pub lost: usize,
  /// The lost pings sent outside the fault window, but for those cut off on
  /// their way ([`IN_FLIGHT`]).
  pub lost_outside_window: usize,
  pub answers: usize,
  pub rtt_p50: Option<Duration>,
  pub rtt_p99: Option<Duration>,
  pub switches: usize,
  /// How the client ended, and when; `None` while it runs.
  pub end: Option<(String, Duration)>,
  pub gateway_load: GatewayLoad,
  pub requests_per_connection: Vec<Vec<RequestKind>>,
  /// The ESP datagrams the client dropped.
  pub esp_drops: ClientEspDrops,
  /// The ESP datagrams the gateway dropped.
  pub gateway_esp_drops: EspDrops,
}

/// The ESP datagrams a client dropped, by the reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientEspDrops {
  pub unknown_spi: u64,
  /// Not authentic: the MAC or the ICV did not match.
  pub forged: u64,
  /// Old or repeated, by the replay window.
  pub replayed: u64,
  pub malformed: u64,
}

/// What the client reported in a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientReport {
  /// When it reported a change of transport.
  pub switches: Vec<Duration>,
  /// When it reported a reconnect: a rekey or a pause that replaced the
  /// transport, or the return after a failure.
  pub reconnects: Vec<Duration>,
  /// How it ended, and when.
  pub end: Option<(String, Duration)>,
  pub esp_drops: ClientEspDrops,
}

impl Measures {
  /// The measures of a run; `window` is the fault window, from and until,
  /// in the gateway's time. The run ends with the device's log: stop the
  /// device before the client, or the pings sent while the client shuts down
  /// count as lost.
  pub fn of(
    device: &DeviceLog,
    records: &Records,
    client: &ClientReport,
    window: Option<(Duration, Option<Duration>)>,
  ) -> Measures {
    let mut answered: Vec<_> = device.answers.clone();
    answered.sort_by_key(|answer| answer.ping);
    answered.dedup_by_key(|answer| answer.ping);
    let mut received: Vec<Duration> = answered.iter().map(|answer| answer.received).collect();
    received.sort();
    let mut rtts: Vec<Duration> = answered.iter().map(|answer| answer.rtt()).collect();
    rtts.sort();

    let pings: Vec<_> = records
      .data()
      .filter(|arrival| arrival.echo.is_some_and(|(id, _)| id == ECHO_ID))
      .collect();
    let arrivals: Vec<Duration> = pings.iter().map(|arrival| arrival.at).collect();
    let first_on = |carrier: Carrier, from: Duration| {
      pings
        .iter()
        .find(|arrival| arrival.carrier == carrier && arrival.at >= from)
        .map(|arrival| arrival.at - from)
    };

    let in_window =
      |at: Duration| window.is_some_and(|(from, until)| at >= from && until.is_none_or(|until| at < until));
    let tunnels = records
      .connections
      .iter()
      .filter(|connection| connection.tunnel.is_some());
    let closes: Vec<Duration> = tunnels.filter_map(|connection| connection.closed_by_gateway).collect();
    let cuts: Vec<Duration> = window
      .iter()
      .map(|(from, _)| *from)
      .chain(client.reconnects.iter().copied())
      .chain(closes.iter().copied())
      .collect();
    let cut_off = |at: Duration| {
      cuts.iter().any(|cut| (at..at + IN_FLIGHT).contains(cut))
        || closes.iter().any(|close| (*close..*close + IN_FLIGHT).contains(&at))
    };
    let mut answered_pings = answered.iter().map(|answer| answer.ping as usize).peekable();
    let (mut lost, mut lost_outside_window) = (0, 0);
    for (ping, sent) in device.sent.iter().enumerate() {
      if answered_pings.next_if_eq(&ping).is_some() || *sent + ANSWER_GRACE > device.until {
        continue;
      }
      lost += 1;
      if !in_window(*sent) && !cut_off(*sent) {
        lost_outside_window += 1;
      }
    }

    let connections = &records.connections;
    Measures {
      longest_gap_rtt: longest_silence(&received, device.until),
      longest_gap_up: longest_silence(&arrivals, device.until),
      first_answer: received.first().copied(),
      time_to_tls: window.and_then(|(from, _)| first_on(Carrier::Tls, from)),
      time_back_to_esp: window
        .and_then(|(_, until)| until)
        .and_then(|until| first_on(Carrier::Esp, until)),
      lost,
      lost_outside_window,
      answers: answered.len(),
      rtt_p50: percentile(&rtts, 50),
      rtt_p99: percentile(&rtts, 99),
      switches: client.switches.len(),
      end: client.end.clone(),
      gateway_load: GatewayLoad {
        connections: connections
          .iter()
          .filter(|connection| connection.handshake.is_some())
          .count(),
        getconfigs: records.count(RequestKind::Getconfig),
        hip_checks: records.count(RequestKind::HipCheck),
        hip_reports: records.count(RequestKind::HipReport),
        logouts: records.count(RequestKind::Logout),
      },
      requests_per_connection: records.requests_per_connection(),
      esp_drops: client.esp_drops,
      gateway_esp_drops: records.esp.clone(),
    }
  }
}

/// The longest time between two of `times`, in order.
pub fn longest_gap(times: &[Duration]) -> Option<Duration> {
  times.windows(2).map(|pair| pair[1].saturating_sub(pair[0])).max()
}

/// The longest time between two of `times`, in order, or from the last of
/// them to `end`.
fn longest_silence(times: &[Duration], end: Duration) -> Option<Duration> {
  let last = times.last()?;
  longest_gap(times).max(Some(end.saturating_sub(*last)))
}

/// The `percent`th percentile of `sorted`, by the nearest rank.
fn percentile(sorted: &[Duration], percent: usize) -> Option<Duration> {
  let rank = (sorted.len() * percent).div_ceil(100).max(1);
  sorted.get(rank - 1).copied()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    device::Answer,
    records::{Arrival, Connection, Request},
  };

  fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
  }

  fn arrival(at: u64, carrier: Carrier, seq: u16) -> Arrival {
    Arrival {
      at: ms(at),
      carrier,
      conn: None,
      spi: None,
      seq: None,
      probe: false,
      echo: Some((ECHO_ID, seq)),
      len: 84,
    }
  }

  /// A ping every 100 ms, `count` of them; those in `answered` come back
  /// after `10 + ping` ms.
  fn device(count: u64, answered: impl IntoIterator<Item = u64>, until: u64) -> DeviceLog {
    let sent: Vec<Duration> = (0..count).map(|n| ms(n * 100)).collect();
    let answers = answered
      .into_iter()
      .map(|ping| Answer {
        ping,
        sent: sent[ping as usize],
        received: sent[ping as usize] + ms(10 + ping),
      })
      .collect();
    DeviceLog {
      sent,
      answers,
      other: 0,
      until: ms(until),
    }
  }

  #[test]
  fn the_measures_of_a_run_with_a_fault_window() {
    let device = device(20, (0..19).filter(|ping| !(3..6).contains(ping)), 1950);
    let mut arrivals = vec![
      arrival(5, Carrier::Esp, 0),
      arrival(105, Carrier::Esp, 1),
      arrival(205, Carrier::Esp, 2),
      arrival(450, Carrier::Tls, 4),
      arrival(605, Carrier::Tls, 6),
    ];
    arrivals.extend((7..20).map(|ping| arrival(ping * 100 + 5, Carrier::Esp, ping as u16)));
    let mut records = Records {
      arrivals,
      ..Records::default()
    };
    records.esp.forged = 1;
    let request = |kind| Request {
      at: Duration::ZERO,
      kind,
      http: crate::http::parse(b"GET / HTTP/1.1\r\n\r\n").unwrap().unwrap().0,
    };
    records.connections.push(Connection {
      handshake: Some(Duration::ZERO),
      requests: vec![request(RequestKind::Getconfig), request(RequestKind::HipCheck)],
      ..Connection::default()
    });
    let client = ClientReport {
      switches: vec![ms(450), ms(705)],
      reconnects: Vec::new(),
      end: None,
      esp_drops: ClientEspDrops {
        unknown_spi: 2,
        replayed: 1,
        ..ClientEspDrops::default()
      },
    };
    let measures = Measures::of(&device, &records, &client, Some((ms(250), Some(ms(650)))));
    assert_eq!(measures.longest_gap_rtt, Some(ms(600 + 16 - 212)));
    assert_eq!(measures.longest_gap_up, Some(ms(245)));
    assert_eq!(measures.first_answer, Some(ms(10)));
    assert_eq!(measures.time_to_tls, Some(ms(200)));
    assert_eq!(measures.time_back_to_esp, Some(ms(55)));
    // Ping 19 is unanswered, but within the grace before the end.
    assert_eq!((measures.lost, measures.lost_outside_window), (3, 0));
    assert_eq!(measures.answers, 16);
    assert_eq!(measures.rtt_p50, Some(ms(20)));
    assert_eq!(measures.rtt_p99, Some(ms(28)));
    assert_eq!(measures.switches, 2);
    assert_eq!(
      measures.gateway_load,
      GatewayLoad {
        connections: 1,
        getconfigs: 1,
        hip_checks: 1,
        hip_reports: 0,
        logouts: 0,
      }
    );
    assert_eq!(measures.esp_drops, client.esp_drops);
    assert_eq!(measures.gateway_esp_drops, records.esp);

    let measures = Measures::of(&device, &records, &client, None);
    assert_eq!((measures.lost, measures.lost_outside_window), (3, 3));
    assert_eq!(measures.time_to_tls, None);
  }

  /// Pings 3, 6 and 9 are on their way as the fault window starts, the
  /// client reconnects and the gateway closes the tunnel. Pings 12 and 15
  /// are not: one is 50 ms ahead of a reconnect, and the connection that
  /// closes just after the other is not the tunnel's. Ping 18 goes out as the
  /// gateway's close is on its way, ping 21 only when that is known, and ping
  /// 24 just after a reconnect.
  #[test]
  fn a_ping_cut_off_on_its_way_is_not_lost_outside_the_window() {
    let lost = [3, 6, 9, 12, 15, 18, 21, 24];
    let device = device(40, (0..40).filter(|ping| !lost.contains(ping)), 5000);
    let closed = |tunnel: Option<Duration>, at: u64| Connection {
      tunnel,
      closed_by_gateway: Some(ms(at)),
      ..Connection::default()
    };
    let records = Records {
      connections: vec![
        closed(Some(Duration::ZERO), 905),
        closed(None, 1502),
        closed(Some(ms(950)), 1798),
        closed(Some(ms(1900)), 2085),
      ],
      ..Records::default()
    };
    let client = ClientReport {
      reconnects: vec![ms(601), ms(1250), ms(2399)],
      ..ClientReport::default()
    };
    let measures = Measures::of(&device, &records, &client, Some((ms(302), Some(ms(350)))));
    assert_eq!((measures.lost, measures.lost_outside_window), (8, 4));
  }

  /// The tunnel carries 4 s of a 6 s run and then never again.
  #[test]
  fn a_tunnel_that_dies_before_the_end_loses_the_pings_after_it() {
    let device = device(60, 0..40, 6000);
    let records = Records {
      arrivals: (0..40)
        .map(|ping| arrival(ping * 100 + 5, Carrier::Esp, ping as u16))
        .collect(),
      ..Records::default()
    };
    let measures = Measures::of(&device, &records, &ClientReport::default(), None);
    assert_eq!((measures.lost, measures.lost_outside_window), (11, 11));
    assert_eq!(measures.longest_gap_rtt, Some(ms(6000 - 3949)));
    assert_eq!(measures.longest_gap_up, Some(ms(6000 - 3905)));
  }
}
