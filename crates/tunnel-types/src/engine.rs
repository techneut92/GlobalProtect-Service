use std::{fmt, ops::RangeInclusive, time::Duration};

/// The tunnel engine an attempt runs on. The default is the native one where
/// it exists, on Linux and Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Engine {
  #[cfg_attr(not(any(target_os = "linux", windows)), default)]
  Openconnect,
  #[cfg_attr(any(target_os = "linux", windows), default)]
  Native,
}

/// When the native engine fetches new keys while the tunnel runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RekeyPolicy {
  /// Once ESP, which carried the tunnel, was lost and the tunnel has run over
  /// TLS for a while.
  #[default]
  OnLoss,
  /// At the interval the gateway gives: its `<timeout>` minus 60 s.
  Gateway,
  /// The gateway's `<lifetime>` minus 60 s.
  Lifetime,
  /// A fixed interval, whatever the gateway says.
  Interval(Duration),
  /// Never; only a reconnect fetches new keys.
  Off,
}

impl RekeyPolicy {
  /// The seconds a fixed interval can have.
  pub const SECONDS: RangeInclusive<u64> = 60..=86_400;

  /// A fixed interval; None for one that is too short or too long.
  pub fn every(seconds: u64) -> Option<RekeyPolicy> {
    Self::SECONDS
      .contains(&seconds)
      .then(|| RekeyPolicy::Interval(Duration::from_secs(seconds)))
  }
}

/// As `tunnel.conf` writes it.
impl fmt::Display for Engine {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Engine::Openconnect => "openconnect",
      Engine::Native => "native",
    })
  }
}

/// As `tunnel.conf` writes it.
impl fmt::Display for RekeyPolicy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      RekeyPolicy::OnLoss => f.write_str("on-loss"),
      RekeyPolicy::Gateway => f.write_str("gateway"),
      RekeyPolicy::Lifetime => f.write_str("lifetime"),
      RekeyPolicy::Interval(every) => write!(f, "{}", every.as_secs()),
      RekeyPolicy::Off => f.write_str("off"),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_default_is_the_engine_that_the_system_has() {
    let native = cfg!(any(target_os = "linux", windows));
    let expected = if native { Engine::Native } else { Engine::Openconnect };
    assert_eq!(Engine::default(), expected);
  }

  #[test]
  fn a_policy_reads_as_in_tunnel_conf() {
    let policies = [
      (RekeyPolicy::default(), "on-loss"),
      (RekeyPolicy::Gateway, "gateway"),
      (RekeyPolicy::Lifetime, "lifetime"),
      (RekeyPolicy::Interval(Duration::from_secs(7200)), "7200"),
      (RekeyPolicy::Off, "off"),
    ];
    for (policy, text) in policies {
      assert_eq!(policy.to_string(), text);
    }
  }

  #[test]
  fn an_interval_is_a_minute_to_a_day() {
    for (seconds, fits) in [
      (0, false),
      (59, false),
      (60, true),
      (7200, true),
      (86_400, true),
      (86_401, false),
      (u64::MAX, false),
    ] {
      let interval = fits.then(|| RekeyPolicy::Interval(Duration::from_secs(seconds)));
      assert_eq!(RekeyPolicy::every(seconds), interval, "{seconds}");
    }
  }
}
