use std::time::Duration;

use tunnel_types::{Proxy, RekeyPolicy};

use crate::cookie::Cookie;

/// The operating system the client reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientOs {
  #[default]
  Linux,
  Windows,
  Mac,
}

impl ClientOs {
  /// The value of `clientos`.
  pub fn name(self) -> &'static str {
    match self {
      ClientOs::Linux => "Linux",
      ClientOs::Windows => "Windows",
      ClientOs::Mac => "Mac",
    }
  }
}

/// The address family tried first for the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpFamily {
  /// The order the resolver gives.
  #[default]
  System,
  V4,
  V6,
}

/// How a server certificate that failed WebPKI verification may still pass
/// (design §3.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyPolicy {
  /// The main and logout connections.
  Main { ignore_errors: bool, pin: Option<String> },
  /// Background connections: only the key of the session's main connection.
  KnownKey([u8; 32]),
}

impl Default for VerifyPolicy {
  fn default() -> VerifyPolicy {
    VerifyPolicy::Main {
      ignore_errors: false,
      pin: None,
    }
  }
}

/// The HIP check, when a wrapper is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HipConfig {
  pub interval: Duration,
}

impl Default for HipConfig {
  fn default() -> HipConfig {
    HipConfig {
      interval: Duration::from_secs(3600),
    }
  }
}

/// The numbers of ESP's health rules (design §3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthLimits {
  pub window: Duration,
  pub min_sent: u32,
  pub ratio: u32,
  pub probe_every: Duration,
  pub answers_enough: u32,
  pub lost: u32,
  pub pause: Duration,
  pub silence: Duration,
  pub rekey_trial: Duration,
  pub starting: Duration,
  pub healthy_log: Duration,
}

/// The numbers of the control exchange with an NLB gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlbLimits {
  pub requests: u32,
  /// The least time from one request to the next.
  pub request_every: Duration,
  /// The most bytes of a request.
  pub request: usize,
  /// How long a restoration keepalive waits for its answer.
  pub restore: Duration,
}

/// The numbers an attempt runs with. Tests shrink them; nothing else does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
  pub connect: Duration,
  pub exchange: Duration,
  pub logout: Duration,
  pub hip_run: Duration,
  pub hip_output: usize,
  pub esp_wait: Duration,
  pub esp_attempt: Duration,
  pub background_retry: Duration,
  pub reconnect_first: Duration,
  pub reconnect_step: Duration,
  pub reconnect_max: Duration,
  pub hip_interval: Duration,
  pub dpd: Duration,
  pub queue: usize,
  pub health: HealthLimits,
  pub nlb: NlbLimits,
  pub rekey_floor: Duration,
  /// How long the tunnel runs over TLS before a rekey is to bring ESP back.
  pub rekey_after_loss: Duration,
}

impl Limits {
  pub const DEFAULT: Limits = Limits {
    connect: Duration::from_secs(10),
    exchange: Duration::from_secs(30),
    logout: Duration::from_secs(5),
    hip_run: Duration::from_secs(60),
    hip_output: 1024 * 1024,
    esp_wait: Duration::from_secs(5),
    esp_attempt: Duration::from_secs(60),
    background_retry: Duration::from_secs(60),
    reconnect_first: Duration::from_secs(10),
    reconnect_step: Duration::from_secs(10),
    reconnect_max: Duration::from_secs(100),
    hip_interval: Duration::from_secs(3600),
    dpd: Duration::from_secs(10),
    queue: 32,
    health: HealthLimits {
      window: Duration::from_secs(2),
      min_sent: 5,
      ratio: 2,
      probe_every: Duration::from_secs(1),
      answers_enough: 5,
      lost: 6,
      pause: Duration::from_secs(10),
      silence: Duration::from_secs(5),
      rekey_trial: Duration::from_secs(600),
      starting: Duration::from_secs(5),
      healthy_log: Duration::from_secs(600),
    },
    nlb: NlbLimits {
      requests: 3,
      request_every: Duration::from_secs(1),
      request: 2048,
      restore: Duration::from_secs(2),
    },
    rekey_floor: Duration::from_secs(60),
    rekey_after_loss: Duration::from_secs(120),
  };
}

impl Default for Limits {
  fn default() -> Limits {
    Limits::DEFAULT
  }
}

/// What one attempt runs with.
#[derive(Debug, Clone)]
pub struct CoreConfig {
  pub host: String,
  pub port: u16,
  pub cookie: Cookie,
  pub user_agent: String,
  pub client_os: ClientOs,
  pub os_version: String,
  pub app_version: String,
  pub host_id: Option<String>,
  pub ipv6: bool,
  /// The proxy between this machine and the gateway, for every connection.
  /// None of them carries UDP, so there is no ESP with one.
  pub proxy: Option<Proxy>,
  /// False for TLS alone: decided before the first getconfig.
  pub esp: bool,
  /// The user's MTU, at least 576.
  pub mtu: Option<u32>,
  /// The forced DPD interval, in seconds.
  pub dpd: Option<u32>,
  pub reconnect_timeout: Duration,
  pub ip_family: IpFamily,
  pub hip: Option<HipConfig>,
  /// `GP_DNS_DOMAINS` for the vpnc-script.
  pub dns_domains: Option<String>,
  /// `VPNPID` for the vpnc-script: the pid of the process that holds the
  /// tunnel.
  pub pid: u32,
  pub rekey: RekeyPolicy,
  pub verify: VerifyPolicy,
  pub limits: Limits,
}

impl CoreConfig {
  /// The settings gpservice starts from, for `host` and `cookie`.
  pub fn new(host: impl Into<String>, cookie: Cookie) -> CoreConfig {
    CoreConfig {
      host: host.into(),
      port: 443,
      cookie,
      user_agent: "PAN GlobalProtect".into(),
      client_os: ClientOs::Linux,
      os_version: String::new(),
      app_version: String::new(),
      host_id: None,
      ipv6: true,
      proxy: None,
      esp: true,
      mtu: None,
      dpd: None,
      reconnect_timeout: Duration::from_secs(300),
      ip_family: IpFamily::System,
      hip: None,
      dns_domains: None,
      pid: 0,
      rekey: RekeyPolicy::default(),
      verify: VerifyPolicy::default(),
      limits: Limits::DEFAULT,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_limits_outside_tests() {
    let limits = Limits::default();
    assert_eq!(limits.exchange, Duration::from_secs(30));
    assert_eq!(limits.connect, Duration::from_secs(10));
    assert_eq!(limits.logout, Duration::from_secs(5));
    assert_eq!(limits.hip_output, 1 << 20);
    assert_eq!(limits.queue, 32);
    assert_eq!(limits.reconnect_max, Duration::from_secs(100));
    assert_eq!((limits.nlb.requests, limits.nlb.request), (3, 2048));
    assert_eq!(limits.nlb.request_every, Duration::from_secs(1));
    assert_eq!(limits.nlb.restore, Duration::from_secs(2));
    assert_eq!(limits.rekey_floor, Duration::from_secs(60));
    assert_eq!(limits.rekey_after_loss, Duration::from_secs(120));
  }

  #[test]
  fn each_client_os_has_its_name() {
    assert_eq!(ClientOs::Linux.name(), "Linux");
    assert_eq!(ClientOs::Windows.name(), "Windows");
    assert_eq!(ClientOs::Mac.name(), "Mac");
  }
}
