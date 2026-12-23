//! gpservice, the root service GP Client and `gpclient` connect through.
//! The binary runs [`run`]; `compat_v5` is public for the protocol 5 tests.

#![cfg_attr(windows, expect(dead_code, reason = "nothing can call the service on Windows yet"))]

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
#[cfg_attr(windows, path = "windows/gateway_pin.rs")]
mod gateway_pin;
mod gateway_sessions;
mod guard;
#[cfg(windows)]
#[path = "windows/identity.rs"]
mod identity;
#[cfg(unix)]
mod library;
mod native;
mod proxy;
mod session_runtime;
#[cfg(unix)]
mod sleep_monitor;
#[cfg(unix)]
mod upgrade;
mod vpn_task;

pub use cli::run;
#[cfg(unix)]
pub use {
  attempt::AttemptFlags,
  guard::{Credential, Vetted},
};
