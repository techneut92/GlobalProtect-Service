//! The types a tunnel engine reports and gpservice consumes, whichever engine runs.

mod address;
pub mod configuration;
pub mod cparse;
mod engine;
mod proxy;
pub mod proxy_credentials;
mod session;
pub mod settings_file;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
mod trusted_file;
mod tunnel;

pub use address::host_port;
pub use engine::{Engine, RekeyPolicy};
pub use proxy::{InvalidProxy, Proxy, ProxyKind, ProxyLogin};
pub use session::{ConnectEnd, LOGOUT_TIMEOUT, VpnSessionInfo, VpnSessionWarning};
pub use tunnel::{CertificateProblem, Configuration, InterfaceAddress, PeerCertRejection, Statistics, Transport};
