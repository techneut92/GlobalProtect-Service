//! The types that the tunnel engine shares with gpservice and gpclient.

mod address;
pub mod configuration;
pub mod cparse;
mod proxy;
pub mod proxy_credentials;
mod rekey;
mod session;
pub mod settings_file;
#[cfg_attr(windows, path = "windows/trusted_file.rs")]
mod trusted_file;
mod tunnel;

pub use address::host_port;
pub use proxy::{InvalidProxy, Proxy, ProxyKind, ProxyLogin, WITHOUT_A_PIN};
pub use rekey::RekeyPolicy;
pub use session::{ConnectEnd, LOGOUT_TIMEOUT, VpnSessionInfo, VpnSessionWarning};
pub use tunnel::{CertificateProblem, Configuration, InterfaceAddress, PeerCertRejection, Statistics, Transport};

/// Where to report what the engine cannot do.
pub const ISSUES: &str = "https://github.com/techneut92/GlobalProtect-Service/issues";

/// What the user reads about `gateway`, an address or "this gateway", which the
/// engine cannot serve for `reason`.
pub fn cannot_serve(gateway: &str, reason: &str) -> String {
  format!("The tunnel engine cannot serve {gateway}: {reason}. Report it at {ISSUES}, without the name of your gateway")
}
