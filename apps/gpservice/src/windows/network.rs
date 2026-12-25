//! The network that each tunnel gets on Windows.
//!
//! Who starts the service chooses it, before there is a pipe. A request says
//! nothing about it.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::anyhow;
use gpst::Setup;
use gpst_windows::folder::Folder;
use gpst_windows::machine::{Machine, Reach, TestNetwork, WholeMachine};
use gpst_windows::wintun;
use log::warn;

use crate::service::Installation;
use crate::{folder, other_vpn};

/// What the service itself asks of a [`Machine`], beside the engine.
pub(crate) trait Network: Setup {
  fn repair(&self) -> bool;
  fn revert_dns(&self) -> bool;
}

impl<R: Reach> Network for Machine<R> {
  fn repair(&self) -> bool {
    Machine::repair(self)
  }

  fn revert_dns(&self) -> bool {
    Machine::revert_dns(self)
  }
}

#[derive(Clone)]
pub(crate) struct TunnelNetwork {
  adapter: &'static str,
  machine: Arc<dyn Network>,
  refusal: fn() -> Option<String>,
}

impl TunnelNetwork {
  /// That of a service. It takes back what an earlier one left.
  pub(crate) fn of(installation: &Installation) -> anyhow::Result<Self> {
    let folders = folder::of_the_service(installation.folder)?;
    folders.warn();
    if installation.for_tests {
      return Self::in_the_range(&folders.state);
    }
    // All of this computer.
    Self::start(&folders.state, WholeMachine, wintun::PRODUCT, why_not_now)
  }

  /// An adapter of its own with addresses and routes in 198.18.0.0/15, and
  /// nothing else: no default route, no DNS and no route on another adapter. So
  /// nothing is deleted that a file in `folder` names, whoever can write there.
  /// The driver of the adapter is the one of all programs with Wintun: what the
  /// module `wintun` says of their adapters holds here too.
  pub(crate) fn for_tests(folder: &Path) -> anyhow::Result<Self> {
    let made = fs::create_dir_all(folder).and_then(|()| Folder::at(folder));
    Self::in_the_range(&made.map_err(|err| anyhow!("the folder {}: {err}", folder.display()))?)
  }

  fn in_the_range(folder: &Folder) -> anyhow::Result<Self> {
    let reach = TestNetwork { cards: Vec::new() };
    // It takes no route or name of another VPN, so it can be up beside one.
    Self::start(folder, reach, wintun::TEST, || None)
  }

  fn start<R: Reach + 'static>(
    folder: &Folder,
    reach: R,
    adapter: &'static str,
    refusal: fn() -> Option<String>,
  ) -> anyhow::Result<Self> {
    let machine = Machine::start(folder, reach)
      .map_err(|err| anyhow!("the journal of routes in {}: {err}", folder.path().display()))?;
    Ok(Self {
      adapter,
      machine: Arc::new(machine),
      refusal,
    })
  }

  #[cfg(test)]
  pub(crate) fn fake(machine: Arc<dyn Network>, refusal: fn() -> Option<String>) -> Self {
    Self {
      adapter: "tun0",
      machine,
      refusal,
    }
  }

  pub(crate) fn adapter(&self) -> &'static str {
    self.adapter
  }

  /// Whether the adapter is there, of whatever program.
  pub(crate) fn has_adapter(&self) -> bool {
    wintun::find(self.adapter).is_some()
  }

  pub(crate) fn setup(&self) -> Arc<dyn Setup> {
    Arc::clone(&self.machine) as _
  }

  /// See [`Machine::repair`].
  pub(crate) fn repair(&self) -> bool {
    self.machine.repair()
  }

  /// See [`Machine::revert_dns`].
  pub(crate) fn revert_dns(&self) {
    self.machine.revert_dns();
  }

  /// Why no tunnel can start now, whatever the gateway.
  pub(crate) fn refusal(&self) -> Option<String> {
    (self.refusal)()
  }
}

fn why_not_now() -> Option<String> {
  if let Err(err) = wintun::check() {
    return Some(err.to_string());
  }
  let other = other_vpn::find(wintun::find(wintun::PRODUCT)).unwrap_or_else(|err| {
    warn!("Windows does not tell whether another VPN is up: {err}");
    None
  })?;
  // Refused here and nowhere else: to let the user go on, log it in place of this.
  Some(format!("Another VPN is up on the adapter {other}. Disconnect it first"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_computer_without_the_dll_is_told_so_before_a_sign_in() {
    let dll = std::env::current_exe().unwrap().with_file_name("wintun.dll");
    if dll.exists() {
      println!("{} is there, so this shows nothing", dll.display());
      return;
    }
    let why = why_not_now().unwrap();
    assert!(why.starts_with(&format!("Cannot load {}: ", dll.display())), "{why}");
  }
}

#[cfg(test)]
pub(crate) mod fake {
  use std::sync::Mutex;

  use gpst::{Env, ScriptReason, ScriptStatus};

  use super::*;

  /// Stands for the network of the machine, and keeps what it is asked.
  #[derive(Default)]
  pub(crate) struct FakeNetwork {
    asked: Mutex<Vec<String>>,
    /// Who holds it keeps a repair waiting, as a network that is not back yet does.
    pub(crate) gone: Mutex<()>,
    /// What it answers at one reason, in place of a success.
    pub(crate) fails: Mutex<Option<(ScriptReason, ScriptStatus)>>,
  }

  impl FakeNetwork {
    pub(crate) fn asked(&self) -> Vec<String> {
      self.asked.lock().unwrap().clone()
    }

    /// The same, and then it forgets that.
    pub(crate) fn take(&self) -> Vec<String> {
      std::mem::take(&mut self.asked.lock().unwrap())
    }

    fn note(&self, what: &str) {
      self.asked.lock().unwrap().push(what.to_owned());
    }
  }

  impl Setup for FakeNetwork {
    fn run(&self, reason: ScriptReason, _env: &Env) -> ScriptStatus {
      self.note(reason.name());
      match &*self.fails.lock().unwrap() {
        Some((at, status)) if *at == reason => status.clone(),
        _ => ScriptStatus::Exited(0),
      }
    }
  }

  impl Network for FakeNetwork {
    fn repair(&self) -> bool {
      self.note("repair");
      drop(self.gone.lock().unwrap());
      true
    }

    fn revert_dns(&self) -> bool {
      self.note("revert DNS");
      true
    }
  }
}
