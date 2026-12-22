use std::time::Duration;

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
