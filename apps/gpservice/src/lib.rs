//! gpservice, the root service GP Client and `gpclient` connect through.
//! The binary runs [`run`]; `compat_v5` is public for the protocol 5 tests.

mod api;
mod attempt;
mod auth_flow;
mod backoff;
mod caller;
mod cli;
mod client_identity;
#[cfg(unix)]
pub mod compat_v5;
#[cfg(unix)]
mod dbus;
mod failure;
#[cfg(windows)]
#[path = "windows/folder.rs"]
mod folder;
#[cfg(unix)]
mod gateway_pin;
mod gateway_sessions;
mod guard;
#[cfg(windows)]
#[path = "windows/identity.rs"]
mod identity;
#[cfg(windows)]
#[path = "windows/log_file.rs"]
mod log_file;
mod native;
#[cfg(windows)]
#[path = "windows/network.rs"]
mod network;
#[cfg(windows)]
#[path = "windows/other_vpn.rs"]
mod other_vpn;
#[cfg(windows)]
#[path = "windows/pipe.rs"]
mod pipe;
mod proxy;
#[cfg(windows)]
#[path = "windows/service.rs"]
mod service;
mod session_runtime;
#[cfg(unix)]
mod sleep_monitor;
#[cfg(any(windows, test))]
#[path = "windows/update.rs"]
mod update;
#[cfg(unix)]
mod upgrade;
mod vpn_task;

pub use cli::run;
#[cfg(windows)]
pub use service::load_only_dlls_of_windows;
#[cfg(unix)]
pub use {
  attempt::AttemptFlags,
  guard::{Credential, Vetted},
};
