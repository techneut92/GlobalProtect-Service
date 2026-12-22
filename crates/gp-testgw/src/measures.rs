//! The measures of a run (design §8.6), from the device's log, the gateway's
//! records and what the client reported.

use std::time::Duration;

use crate::{
  device::{DeviceLog, ECHO_ID},
  records::{Carrier, EspDrops, Records, RequestKind},
};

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
  /// The longest time between two answers at the device, after the first.
  pub longest_gap_rtt: Option<Duration>,
  /// The longest time between two pings arriving at the gateway.
  pub longest_gap_up: Option<Duration>,
  pub first_answer: Option<Duration>,
  /// From the start of the fault window to the first ping over TLS.
  pub time_to_tls: Option<Duration>,
  /// From the end of the fault window to the first ping over ESP.
  pub time_back_to_esp: Option<Duration>,
  /// Pings sent and not answered. Pings after the last answered one are
  /// left out, as their answers may still be on their way.
  pub lost: usize,
  /// The lost pings sent outside the fault window.
  pub lost_outside_window: usize,
  pub answers: usize,
  pub rtt_p50: Option<Duration>,
  pub rtt_p99: Option<Duration>,
  pub switches: usize,
  /// How the client ended, and when; `None` while it runs.
  pub end: Option<(String, Duration)>,
  pub gateway_load: GatewayLoad,
  pub requests_per_connection: Vec<Vec<RequestKind>>,
  pub esp_drops: EspDrops,
}

/// What the client reported in a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientReport {
  /// When it reported a change of transport.
  pub switches: Vec<Duration>,
  /// How it ended, and when.
  pub end: Option<(String, Duration)>,
}

impl Measures {
  /// The measures of a run; `window` is the fault window, from and until,
  /// in the gateway's time.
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
    let last_answered = answered.last().map_or(0, |answer| answer.ping as usize + 1);
    let mut answered_pings = answered.iter().map(|answer| answer.ping as usize).peekable();
    let (mut lost, mut lost_outside_window) = (0, 0);
    for (ping, sent) in device.sent.iter().enumerate().take(last_answered) {
      if answered_pings.next_if_eq(&ping).is_some() {
        continue;
      }
      lost += 1;
      if !in_window(*sent) {
        lost_outside_window += 1;
      }
    }

    let connections = &records.connections;
    Measures {
      longest_gap_rtt: longest_gap(&received),
      longest_gap_up: longest_gap(&arrivals),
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
      esp_drops: records.esp.clone(),
    }
  }
}

/// The longest time between two of `times`, in order.
pub fn longest_gap(times: &[Duration]) -> Option<Duration> {
  times.windows(2).map(|pair| pair[1].saturating_sub(pair[0])).max()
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

  #[test]
  fn the_measures_of_a_run_with_a_fault_window() {
    let sent: Vec<Duration> = (0..10).map(|n| ms(n * 100)).collect();
    let answers = [0, 1, 2, 6, 7, 8]
      .map(|ping| Answer {
        ping,
        sent: sent[ping as usize],
        received: sent[ping as usize] + ms(10 + ping),
      })
      .to_vec();
    let device = DeviceLog {
      sent,
      answers,
      other: 0,
    };
    let mut records = Records {
      arrivals: vec![
        arrival(5, Carrier::Esp, 0),
        arrival(105, Carrier::Esp, 1),
        arrival(205, Carrier::Esp, 2),
        arrival(450, Carrier::Tls, 4),
        arrival(605, Carrier::Tls, 6),
        arrival(705, Carrier::Esp, 7),
        arrival(805, Carrier::Esp, 8),
      ],
      ..Records::default()
    };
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
      end: None,
    };
    let measures = Measures::of(&device, &records, &client, Some((ms(250), Some(ms(650)))));
    assert_eq!(measures.longest_gap_rtt, Some(ms(600 + 16 - 212)));
    assert_eq!(measures.longest_gap_up, Some(ms(245)));
    assert_eq!(measures.first_answer, Some(ms(10)));
    assert_eq!(measures.time_to_tls, Some(ms(200)));
    assert_eq!(measures.time_back_to_esp, Some(ms(55)));
    assert_eq!((measures.lost, measures.lost_outside_window), (3, 0));
    assert_eq!(measures.answers, 6);
    assert_eq!(measures.rtt_p50, Some(ms(12)));
    assert_eq!(measures.rtt_p99, Some(ms(18)));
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

    let measures = Measures::of(&device, &records, &client, None);
    assert_eq!((measures.lost, measures.lost_outside_window), (3, 3));
    assert_eq!(measures.time_to_tls, None);
  }
}
