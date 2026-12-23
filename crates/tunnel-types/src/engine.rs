use std::{fmt, time::Duration};

/// The tunnel engine an attempt runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Engine {
  #[default]
  Openconnect,
  Native,
}

/// When the native engine fetches new keys while the tunnel runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RekeyPolicy {
  /// The gateway's `<timeout>` minus 60 s, as openconnect.
  #[default]
  Openconnect,
  /// The gateway's `<lifetime>` minus 60 s.
  Lifetime,
  /// A fixed interval, whatever the gateway says.
  Interval(Duration),
  /// Never; only a reconnect fetches new keys.
  Off,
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
      RekeyPolicy::Openconnect => f.write_str("openconnect"),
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
  fn a_policy_reads_as_in_tunnel_conf() {
    let policies = [
      (RekeyPolicy::default(), "openconnect"),
      (RekeyPolicy::Lifetime, "lifetime"),
      (RekeyPolicy::Interval(Duration::from_secs(7200)), "7200"),
      (RekeyPolicy::Off, "off"),
    ];
    for (policy, text) in policies {
      assert_eq!(policy.to_string(), text);
    }
  }
}
