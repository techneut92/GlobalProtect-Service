//! The types a tunnel engine reports and gpservice consumes, whichever engine runs.

mod session;
mod tunnel;

pub use session::{ConnectEnd, LOGOUT_TIMEOUT, VpnSessionInfo, VpnSessionWarning};
pub use tunnel::{CertificateProblem, Configuration, InterfaceAddress, PeerCertRejection, Statistics, Transport};
