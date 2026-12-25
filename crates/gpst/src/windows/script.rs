//! What sets up the network for the tunnel: on Windows code of this process,
//! where Linux runs a vpnc-script. No program takes the place of a device
//! there.

use std::{convert::Infallible, io, sync::Arc, time::Duration};

use gpst_core::core::{ScriptReason, ScriptStatus};
use gpst_windows::machine::{Machine, Reach};
use log::warn;
use tokio::{task::spawn_blocking, time::timeout};

use crate::tun::Tun;

/// When a run that still goes on gets a line.
pub const SLOW: Duration = Duration::from_secs(10);

/// What a vpnc-script would find in its environment, without the reason. A
/// name without a value is not set.
pub type Env = Vec<(String, Option<String>)>;

/// Sets up the network for a tunnel, and takes it back.
pub trait Setup: Send + Sync {
  /// Does what `reason` asks for, and returns once it is done. The runs of an
  /// attempt come one after another, each on a thread that may block, and
  /// nothing stops one.
  ///
  /// `NotStarted` at `PreInit` or `Connect` ends the attempt. Any other status
  /// than `Exited(0)` is only logged. A `Disconnect` comes once the device was
  /// made, also after a `Connect` that answered `NotStarted`, and takes back
  /// what was done. An attempt can end between `PreInit` and the device, so
  /// `PreInit` leaves nothing that needs a `Disconnect`, whatever it answers.
  ///
  /// It must not panic. A release build ends the process there, without a
  /// `Disconnect`: what stays behind then is for the next start to clean up.
  fn run(&self, reason: ScriptReason, env: &Env) -> ScriptStatus;
}

impl<R: Reach> Setup for Machine<R> {
  fn run(&self, reason: ScriptReason, env: &Env) -> ScriptStatus {
    Machine::run(self, reason, env)
  }
}

/// Runs `setup` until it is done.
pub async fn run(setup: &Arc<dyn Setup>, reason: ScriptReason, env: Env, slow: Duration) -> ScriptStatus {
  let setup = Arc::clone(setup);
  let mut run = spawn_blocking(move || setup.run(reason, &env));
  let done = match timeout(slow, &mut run).await {
    Ok(done) => done,
    Err(_) => {
      warn!(
        target: "gpst",
        "The setup of the network still runs (reason {}) after {} s",
        reason.name(),
        slow.as_secs()
      );
      run.await
    }
  };
  // It panicked, in a build that goes on after that, and nobody knows how far
  // it came.
  done.unwrap_or_else(|error| ScriptStatus::NotStarted(error.to_string()))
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

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../tests/l3/logs.rs"]
mod logs;

#[cfg(test)]
pub mod tests {
  use std::{
    net::SocketAddr,
    sync::{Mutex, mpsc},
    thread,
  };

  use gp_testgw::{Gateway, certs::HOST};
  use gpst_windows::{folder::Folder, machine::TestNetwork};
  use rustls::pki_types::CertificateDer;
  use tunnel_types::ConnectEnd;

  use super::*;
  use crate::{Network, Spec, TestHooks, Tunnel};

  /// Longer than anything here takes.
  const LONG: Duration = Duration::from_secs(20);

  struct Does<F>(F);

  impl<F: Fn(ScriptReason, &Env) -> ScriptStatus + Send + Sync> Setup for Does<F> {
    fn run(&self, reason: ScriptReason, env: &Env) -> ScriptStatus {
      self.0(reason, env)
    }
  }

  /// A setup that does what `run` does.
  pub fn setup(run: impl Fn(ScriptReason, &Env) -> ScriptStatus + Send + Sync + 'static) -> Arc<dyn Setup> {
    Arc::new(Does(run))
  }

  fn run_one(setup: &Arc<dyn Setup>, env: Env, slow: Duration) -> ScriptStatus {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.unwrap().block_on(run(setup, ScriptReason::Connect, env, slow))
  }

  #[test]
  fn a_run_gets_its_reason_and_environment_and_its_status_passes() {
    let env = vec![
      ("INTERNAL_IP4_ADDRESS".to_owned(), Some("10.0.0.1".to_owned())),
      ("TUNDEV".to_owned(), None),
    ];
    for status in [
      ScriptStatus::Exited(0),
      ScriptStatus::Exited(1),
      ScriptStatus::NotStarted("no address".to_owned()),
    ] {
      let (expected, gives) = (env.clone(), status.clone());
      let setup = setup(move |reason, env| {
        assert_eq!((reason, env), (ScriptReason::Connect, &expected));
        gives.clone()
      });
      assert_eq!(run_one(&setup, env.clone(), SLOW), status);
    }
  }

  /// In a debug build; a release build ends there.
  #[test]
  fn the_network_of_the_machine_is_a_setup() {
    let folder = tempfile::tempdir().unwrap();
    let machine = Machine::start(&Folder::at(folder.path()).unwrap(), TestNetwork { cards: Vec::new() }).unwrap();
    let env = [
      ("VPNGATEWAY", "127.0.0.1"),
      ("INTERNAL_IP4_ADDRESS", "198.18.0.2"),
      ("INTERNAL_IP4_MTU", "1400"),
    ];
    let env = env.map(|(name, value)| (name.to_owned(), Some(value.to_owned())));
    // Without a route the gateway asks for all traffic.
    let status = run_one(&(Arc::new(machine) as _), env.to_vec(), SLOW);
    assert!(
      matches!(&status, ScriptStatus::NotStarted(why) if why.contains("the default route of IPv4")),
      "{status:?}"
    );
  }

  #[test]
  fn a_run_that_panics_counts_as_not_started() {
    let setup = setup(|_, _| panic!("a test"));
    let status = run_one(&setup, Env::new(), SLOW);
    assert!(
      matches!(&status, ScriptStatus::NotStarted(error) if error.contains("a test")),
      "{status:?}"
    );
  }

  #[test]
  fn a_slow_run_gets_one_line_and_is_waited_for() {
    let name = thread::current().name().unwrap().to_owned();
    logs::keep(&name);
    let slow = Duration::from_millis(20);
    let quick = setup(|_, _| ScriptStatus::Exited(0));
    assert_eq!(run_one(&quick, Env::new(), LONG), ScriptStatus::Exited(0));
    assert_eq!(logs::of(&name), []);
    let sleeps = setup(move |_, _| {
      thread::sleep(slow * 20);
      ScriptStatus::Exited(3)
    });
    assert_eq!(run_one(&sleeps, Env::new(), slow), ScriptStatus::Exited(3));
    let lines = logs::take(&name);
    let texts: Vec<_> = lines.iter().map(|line| line.text.as_str()).collect();
    assert_eq!(
      texts,
      ["The setup of the network still runs (reason connect) after 0 s"]
    );
  }

  #[test]
  fn a_run_begins_when_the_one_before_it_is_done() {
    let (tell, told) = mpsc::channel();
    let (go, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let setup = setup(move |reason, _| {
      tell.send(("begins", reason)).unwrap();
      if reason == ScriptReason::Connect {
        wait.lock().unwrap().recv_timeout(LONG).unwrap();
      }
      tell.send(("ends", reason)).unwrap();
      ScriptStatus::Exited(0)
    });
    let gateway = Gateway::start(gp_testgw::Setup::tls_only());
    let (ours, _theirs) = gp_testgw::device::pair().unwrap();
    let network = Network::Injected {
      fd: ours.into(),
      script: Some(setup),
    };
    let mut spec = Spec::new(format!("{HOST}:{}", gateway.port()), "authcookie=test", network);
    spec.mtu = 1400;
    let hooks = TestHooks {
      roots: Some(vec![CertificateDer::from(gateway.certificates().ca_der())]),
      resolve: Some(Arc::new(|_, port| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]))),
      ..TestHooks::default()
    };
    let tunnel = Arc::new(Tunnel::with_test_hooks(spec, hooks).unwrap());
    let attempt = {
      let tunnel = Arc::clone(&tunnel);
      thread::spawn(move || tunnel.connect(|_| ()))
    };
    let next = || told.recv_timeout(LONG).unwrap();
    for step in ["begins", "ends"] {
      assert_eq!(next(), (step, ScriptReason::PreInit));
    }
    assert_eq!(next(), ("begins", ScriptReason::Connect));
    // The end of the attempt wants the next run at once.
    tunnel.disconnect();
    let early = told.recv_timeout(Duration::from_millis(300));
    assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
    go.send(()).unwrap();
    assert_eq!(next(), ("ends", ScriptReason::Connect));
    for step in ["begins", "ends"] {
      assert_eq!(next(), (step, ScriptReason::Disconnect));
    }
    assert_eq!(attempt.join().unwrap(), ConnectEnd::Cancelled);
  }
}
