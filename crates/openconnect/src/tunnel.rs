use std::{
  sync::{Condvar, Mutex, MutexGuard},
  time::Duration,
};

use tunnel_types::{Configuration, PeerCertRejection, Statistics, Transport};

/// The longest error line kept, in bytes.
const MAX_ERROR_LINE: usize = 1024;

/// What a [`Vpn`](crate::Vpn)'s latest attempt observed of its tunnel.
#[derive(Default)]
pub(crate) struct TunnelState {
  observed: Mutex<Observed>,
  sampled: Condvar,
}

#[derive(Default)]
struct Observed {
  configuration: Option<Configuration>,
  transport: Option<Transport>,
  statistics: Option<Statistics>,
  samples: u64,
  sample_requested: bool,
  last_error_line: Option<String>,
  peer_cert_rejection: Option<PeerCertRejection>,
}

impl TunnelState {
  fn lock(&self) -> MutexGuard<'_, Observed> {
    self.observed.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// Forget the previous attempt.
  pub(crate) fn reset(&self) {
    *self.lock() = Observed::default();
  }

  pub(crate) fn observe(&self, configuration: Configuration) {
    self.lock().configuration = Some(configuration);
  }

  pub(crate) fn set_transport(&self, transport: Transport) {
    self.lock().transport = Some(transport);
  }

  pub(crate) fn sample(&self, statistics: Statistics) {
    let mut observed = self.lock();
    observed.statistics = Some(statistics);
    observed.samples += 1;
    observed.sample_requested = false;
    self.sampled.notify_all();
  }

  pub(crate) fn record_error_line(&self, line: &str) {
    let mut end = line.len().min(MAX_ERROR_LINE);
    while !line.is_char_boundary(end) {
      end -= 1;
    }
    self.lock().last_error_line = Some(line[..end].to_owned());
  }

  pub(crate) fn reject_peer_cert(&self, rejection: PeerCertRejection) {
    self.lock().peer_cert_rejection = Some(rejection);
  }

  pub(crate) fn configuration(&self) -> Option<Configuration> {
    self.lock().configuration.clone()
  }

  pub(crate) fn transport(&self) -> Option<Transport> {
    self.lock().transport
  }

  pub(crate) fn last_error_line(&self) -> Option<String> {
    self.lock().last_error_line.clone()
  }

  pub(crate) fn peer_cert_rejection(&self) -> Option<PeerCertRejection> {
    self.lock().peer_cert_rejection.clone()
  }

  pub(crate) fn last_statistics(&self) -> Option<Statistics> {
    self.lock().statistics
  }

  /// A fresh sample: `request` asks the attempt for one, unless a request is
  /// on its way already, and is false when no attempt runs. Waits at most
  /// `wait`, then gives the latest sample.
  pub(crate) fn statistics(&self, request: impl FnOnce() -> bool, wait: Duration) -> Option<Statistics> {
    let mut observed = self.lock();
    let seen = observed.samples;
    if !observed.sample_requested {
      if !request() {
        return None;
      }
      observed.sample_requested = true;
    }
    let (mut observed, waited) = self
      .sampled
      .wait_timeout_while(observed, wait, |observed| observed.samples == seen)
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    if waited.timed_out() {
      observed.sample_requested = false;
    }
    observed.statistics
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::Arc;
  use std::thread;
  use std::time::Instant;
  use tunnel_types::CertificateProblem;

  fn counters(rx_bytes: u64) -> Statistics {
    Statistics {
      rx_bytes,
      tx_bytes: 2,
      rx_packets: 3,
      tx_packets: 4,
      sampled_at: Instant::now(),
    }
  }

  #[test]
  fn statistics_wait_for_the_requested_sample() {
    let state = Arc::new(TunnelState::default());
    state.sample(counters(1));
    let sampler = Arc::clone(&state);
    let statistics = state.statistics(
      move || {
        thread::spawn(move || {
          thread::sleep(Duration::from_millis(20));
          sampler.sample(counters(9));
        });
        true
      },
      Duration::from_secs(5),
    );
    assert_eq!(statistics.map(|s| s.rx_bytes), Some(9));
  }

  #[test]
  fn statistics_need_a_running_attempt_and_give_the_latest_sample_on_timeout() {
    let state = TunnelState::default();
    assert_eq!(state.statistics(|| false, Duration::from_millis(1)), None);
    state.sample(counters(5));
    let mut requests = 0;
    let latest = state.statistics(
      || {
        requests += 1;
        true
      },
      Duration::from_millis(10),
    );
    assert_eq!(latest.map(|s| s.rx_bytes), Some(5));
    state.statistics(
      || {
        requests += 1;
        true
      },
      Duration::from_millis(10),
    );
    assert_eq!(requests, 2, "a request that timed out does not block the next one");
  }

  #[test]
  fn concurrent_requests_share_one_sample() {
    let state = Arc::new(TunnelState::default());
    let waiter = {
      let state = Arc::clone(&state);
      thread::spawn(move || state.statistics(|| true, Duration::from_secs(5)))
    };
    while !state.lock().sample_requested {
      thread::yield_now();
    }
    assert_eq!(
      state.statistics(|| panic!("a second request"), Duration::from_millis(1)),
      None
    );
    state.sample(counters(7));
    assert_eq!(waiter.join().unwrap().map(|s| s.rx_bytes), Some(7));
  }

  #[test]
  fn a_new_attempt_forgets_what_the_previous_one_observed() {
    let state = TunnelState::default();
    state.observe(Configuration {
      interface: "tun0".to_string(),
      ..Default::default()
    });
    state.set_transport(Transport::Esp);
    state.record_error_line("Reconnect failed");
    state.reject_peer_cert(PeerCertRejection {
      pin: String::new(),
      reason: "certificate expired".to_string(),
    });
    state.reset();
    assert_eq!(state.configuration(), None);
    assert_eq!(state.transport(), None);
    assert_eq!(state.last_error_line(), None);
    assert_eq!(state.peer_cert_rejection(), None);
  }

  #[test]
  fn certificate_problems_are_named_from_openconnects_reasons() {
    let problem = |reason: &str| {
      PeerCertRejection {
        pin: String::new(),
        reason: reason.to_string(),
      }
      .problem()
    };
    let named = [
      ("signer not found", CertificateProblem::Untrusted),
      ("signer not a CA certificate", CertificateProblem::Untrusted),
      ("certificate expired", CertificateProblem::Expired),
      ("certificate not yet activated", CertificateProblem::NotYetValid),
      (
        "certificate does not match hostname",
        CertificateProblem::HostnameMismatch,
      ),
      ("certificate does not match SNI", CertificateProblem::HostnameMismatch),
    ];
    let gnutls_c = include_str!("../deps/openconnect/gnutls.c");
    for (reason, expected) in named {
      assert_eq!(problem(reason), expected, "{reason}");
      assert!(
        gnutls_c.contains(&format!("_(\"{reason}\")")),
        "openconnect no longer says {reason}"
      );
    }
    for reason in [
      "certificate revoked",
      "insecure algorithm",
      "signature verification failed",
      "",
    ] {
      assert_eq!(problem(reason), CertificateProblem::Invalid, "{reason}");
    }
  }

  #[test]
  fn error_lines_are_capped_on_a_character_boundary() {
    let state = TunnelState::default();
    state.record_error_line(&"é".repeat(MAX_ERROR_LINE));
    let line = state.last_error_line().unwrap();
    assert_eq!(line.len(), MAX_ERROR_LINE);
    assert!(line.chars().all(|c| c == 'é'));
  }
}
