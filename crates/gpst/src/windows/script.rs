//! What sets up the network for the tunnel. Windows runs no vpnc-script and no
//! program in place of a device, so for now each run ends without a start.

use std::{convert::Infallible, ffi::OsStr, io, time::Duration};

use gpst_core::core::{ScriptReason, ScriptStatus};

use crate::tun::Tun;

/// When a run that still goes on gets a line.
pub const SLOW: Duration = Duration::from_secs(10);

/// The names and values that say what to set up.
pub type Env = Vec<(String, Option<String>)>;

pub async fn run(_script: &OsStr, _reason: ScriptReason, _env: Env, _slow: Duration) -> ScriptStatus {
  ScriptStatus::NotStarted("this version cannot set up the network of Windows".to_owned())
}

/// There is none: a program gets its packets on a socket it inherits.
pub struct Program(Infallible);

impl Program {
  pub fn start(_program: &str, _env: Env) -> io::Result<(Program, Tun)> {
    Err(io::Error::new(
      io::ErrorKind::Unsupported,
      "Windows runs no program in place of a tunnel device",
    ))
  }

  pub async fn ended(&self) {
    match self.0 {}
  }

  pub async fn stop(self) {
    match self.0 {}
  }
}
