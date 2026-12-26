//! An attempt against gp-testgw on loopback, with one end of a pair of sockets
//! for its tun device.

#[cfg(windows)]
use std::collections::{BTreeMap, HashMap};
#[cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt as _, path::PathBuf};
use std::{
  net::SocketAddr,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  thread::{self, JoinHandle},
  time::{Duration, Instant},
};

use gp_testgw::{
  Device, Gateway, RequestKind,
  certs::HOST,
  device::{TunSocket, pair},
  scenario::DeviceKnobs,
};
use gpst::{ConnectEnd, HipWrapper, Limits, Network, Spec, TestHooks, Transport, Tunnel, VpnSessionInfo};
#[cfg(windows)]
use gpst::{Env, ScriptReason, ScriptStatus, Setup};
use log::Level;
use rustls::pki_types::CertificateDer;

use crate::logs::{self, Line};

/// Longer than anything here takes, on a machine that is busy too.
pub const LONG: Duration = Duration::from_secs(30);

pub const CODE_IO: ConnectEnd = ConnectEnd::Exited(-libc::EIO);
pub const CODE_INVALID: ConnectEnd = ConnectEnd::Exited(-libc::EINVAL);
/// These two are numbers of Linux on every system: Windows has another one for
/// the first, and none for the second.
pub const CODE_NOT_SUPPORTED: ConnectEnd = ConnectEnd::Exited(-95);
pub const CODE_PIN_REFUSED: ConnectEnd = ConnectEnd::Exited(-129);

/// A cookie as gpapi builds it, no secret of anyone.
pub const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=\
                          fedcba9876543210fedcba9876543210&portal=portal.example.com&user=jdoe&domain=EXAMPLE&\
                          preferred-ip=10.0.0.7&preferred-ipv6=fd00%3A%3A7&computer=host";

#[derive(Debug, Clone, PartialEq)]
pub enum Seen {
  Up(VpnSessionInfo),
  Reconnected,
  Transport(Transport),
}

/// An attempt that runs, or has run.
pub struct Run {
  pub tunnel: Arc<Tunnel>,
  /// The other end of the tun device.
  pub device: TunSocket,
  name: String,
  thread: Option<JoinHandle<ConnectEnd>>,
  seen: Arc<Mutex<Vec<Seen>>>,
}

/// How an attempt went.
#[derive(Debug)]
pub struct Ended {
  pub end: ConnectEnd,
  pub seen: Vec<Seen>,
  pub lines: Vec<Line>,
  pub tunnel: Arc<Tunnel>,
}

/// Waits until `found` gives something.
pub fn wait<T>(what: &str, mut found: impl FnMut() -> Option<T>) -> T {
  let deadline = Instant::now() + LONG;
  loop {
    if let Some(value) = found() {
      return value;
    }
    assert!(Instant::now() < deadline, "waited too long for {what}");
    thread::sleep(Duration::from_millis(1));
  }
}

/// A client of the gateway that listens on `port`, by its name, which only
/// trusts the CA of `gateway`. A script is run only when `change` gives one.
pub fn client(gateway: &Gateway, port: u16) -> (Spec, TestHooks, TunSocket) {
  let (ours, theirs) = pair().unwrap();
  let network = Network::Injected {
    fd: ours.into(),
    script: None,
  };
  let mut spec = Spec::new(format!("{HOST}:{port}"), COOKIE, network);
  if cfg!(windows) {
    // Loopback there names an MTU beyond any packet.
    spec.mtu = 1400;
  }
  let hooks = TestHooks {
    roots: Some(vec![CertificateDer::from(gateway.certificates().ca_der())]),
    resolve: Some(Arc::new(|_, port| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]))),
    ..TestHooks::default()
  };
  (spec, hooks, theirs)
}

impl Run {
  pub fn start(gateway: &Gateway, change: impl FnOnce(&mut Spec, &mut TestHooks)) -> Run {
    let (mut spec, mut hooks, device) = client(gateway, gateway.port());
    change(&mut spec, &mut hooks);
    Run::of(Tunnel::with_test_hooks(spec, hooks).unwrap(), device)
  }

  pub fn of(tunnel: Tunnel, device: TunSocket) -> Run {
    Run::again(Arc::new(tunnel), device)
  }

  /// Another attempt of a tunnel.
  pub fn again(tunnel: Arc<Tunnel>, device: TunSocket) -> Run {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let name = format!("attempt-{}", COUNT.fetch_add(1, Ordering::Relaxed));
    logs::keep(&name);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let note = |make: fn() -> Seen| {
      let seen = Arc::clone(&seen);
      move || seen.lock().unwrap().push(make())
    };
    tunnel.set_on_reconnected(note(|| Seen::Reconnected));
    {
      let seen = Arc::clone(&seen);
      tunnel.set_on_transport_changed(move |to| seen.lock().unwrap().push(Seen::Transport(to)));
    }
    let up = Arc::clone(&seen);
    let running = Arc::clone(&tunnel);
    let thread = thread::Builder::new()
      .name(name.clone())
      .spawn(move || running.connect(move |info| up.lock().unwrap().push(Seen::Up(info))))
      .unwrap();
    Run {
      tunnel,
      device,
      name,
      thread: Some(thread),
      seen,
    }
  }

  /// How long the thread of the attempt has run on a processor.
  #[cfg(unix)]
  pub fn processor_time(&self) -> Duration {
    for task in fs::read_dir("/proc/self/task").unwrap() {
      let task = task.unwrap().path();
      if fs::read_to_string(task.join("comm")).unwrap().trim() == self.name {
        let times = fs::read_to_string(task.join("schedstat")).unwrap();
        return Duration::from_nanos(times.split(' ').next().unwrap().parse().unwrap());
      }
    }
    panic!("{} does not run", self.name);
  }

  #[cfg(windows)]
  pub fn processor_time(&self) -> Duration {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetThreadTimes};

    let thread = self.thread.as_ref().unwrap().as_raw_handle();
    let mut times = [FILETIME::default(); 4];
    let [created, ended, kernel, user] = &mut times;
    // SAFETY: the handle is open as long as `self` has the thread, and the call
    // writes the four times.
    let told = unsafe { GetThreadTimes(thread, created, ended, kernel, user) };
    assert_ne!(told, 0, "{}", std::io::Error::last_os_error());
    let ticks = |time: FILETIME| u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    // Each is 100 ns.
    Duration::from_nanos((ticks(times[2]) + ticks(times[3])) * 100)
  }

  pub fn seen(&self) -> Vec<Seen> {
    self.seen.lock().unwrap().clone()
  }

  /// Waits until a connection of `gateway` has seen `kind`, and gives it.
  pub fn wait_request(&self, gateway: &Gateway, kind: RequestKind, from: usize) -> usize {
    self.wait(&format!("{kind:?} on connection {from} or later"), || {
      let records = gateway.records();
      (from..records.connections.len()).find(|conn| records.requests_on(*conn).contains(&kind))
    })
  }

  pub fn count(&self, what: &Seen) -> usize {
    self.seen().iter().filter(|seen| *seen == what).count()
  }

  /// The engine has told of `times` reconnects, and of no more. It tells of one after
  /// its line in the log, so who has waited for the line can still be too early.
  pub fn has_reconnected(&self, times: usize) {
    let told = || self.count(&Seen::Reconnected);
    self.wait("the reconnect is told", || (told() >= times).then_some(()));
    assert_eq!(told(), times);
  }

  pub fn lines(&self) -> Vec<Line> {
    logs::of(&self.name)
  }

  pub fn logged(&self, text: &str) -> bool {
    self.lines().iter().any(|line| line.text.contains(text))
  }

  /// Waits for `found`, as long as the attempt runs.
  pub fn wait<T>(&self, what: &str, mut found: impl FnMut() -> Option<T>) -> T {
    wait(what, || {
      let value = found();
      assert!(
        value.is_some() || self.runs(),
        "the attempt ended before {what}: {:#?}",
        self.lines()
      );
      value
    })
  }

  pub fn runs(&self) -> bool {
    self.thread.as_ref().is_some_and(|thread| !thread.is_finished())
  }

  pub fn wait_line(&self, text: &str) {
    self.wait(text, || self.logged(text).then_some(()));
  }

  pub fn up(&self) -> VpnSessionInfo {
    self.wait("the tunnel is up", || {
      self.seen().into_iter().find_map(|seen| match seen {
        Seen::Up(info) => Some(info),
        _ => None,
      })
    })
  }

  pub fn carries(&self, transport: Transport) {
    self.up();
    self.wait(&format!("{transport:?} carries it"), || {
      (self.tunnel.transport() == Some(transport)).then_some(())
    });
  }

  /// Pings through the tunnel every `interval` until the device stops.
  pub fn ping(&self, gateway: &Gateway, interval: Duration) -> Device {
    let knobs = DeviceKnobs {
      interval,
      ..DeviceKnobs::default()
    };
    Device::start(self.device.try_clone().unwrap(), gateway.started(), &knobs).unwrap()
  }

  /// Waits for the end.
  pub fn ended(mut self) -> Ended {
    wait("the attempt ends", || (!self.runs()).then_some(()));
    let end = self.thread.take().unwrap().join().unwrap();
    Ended {
      end,
      seen: self.seen(),
      lines: logs::take(&self.name),
      tunnel: Arc::clone(&self.tunnel),
    }
  }

  pub fn disconnect(self) -> Ended {
    self.tunnel.disconnect();
    let ended = self.ended();
    assert_eq!(ended.end, ConnectEnd::Cancelled);
    ended
  }
}

impl Drop for Run {
  /// A failed test leaves no attempt behind.
  fn drop(&mut self) {
    if self.thread.is_some() {
      self.tunnel.disconnect();
    }
  }
}

impl Ended {
  pub fn has(&self, level: Level, text: &str) -> bool {
    self.lines.iter().any(|line| line.level == level && line.text == text)
  }

  pub fn position(&self, text: &str) -> usize {
    let found = self.lines.iter().position(|line| line.text.contains(text));
    found.unwrap_or_else(|| panic!("{text} is not in {:#?}", self.lines))
  }
}

/// The limits a user gets, with `change`.
pub fn limits(change: impl FnOnce(&mut Limits)) -> Option<Limits> {
  let mut limits = Limits::DEFAULT;
  change(&mut limits);
  Some(limits)
}

/// Tries again at once, where a user's tunnel waits.
pub fn quick(limits: &mut Limits) {
  let soon = Duration::from_millis(20);
  limits.reconnect_first = soon;
  limits.reconnect_step = Duration::ZERO;
  limits.background_retry = soon;
}

/// A HIP wrapper for a gateway that wants no report. With one the client checks
/// beside its tunnel, and nothing runs it: there is no such program.
#[cfg(unix)]
pub fn idle_wrapper() -> HipWrapper {
  HipWrapper {
    program: "/nonexistent/wrapper".into(),
    // SAFETY: getuid cannot fail.
    uid: unsafe { libc::getuid() },
  }
}

#[cfg(windows)]
pub fn idle_wrapper() -> HipWrapper {
  Arc::new(|_| Err("nobody wants a report".to_owned()))
}

/// A script of the test, which ends with its directory.
#[cfg(unix)]
pub struct Script {
  pub dir: tempfile::TempDir,
  pub path: PathBuf,
}

#[cfg(unix)]
impl Script {
  /// `body` for `/bin/sh`, where `$DIR` is a directory of its own.
  pub fn new(body: &str) -> Script {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("script.sh");
    let text = format!("#!/bin/sh\nDIR='{}'\n{body}\n", dir.path().display());
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    Script { dir, path }
  }

  /// Makes the file `name`, for a script that waits for it.
  pub fn touch(&self, name: &str) {
    fs::write(self.dir.path().join(name), "").unwrap();
  }

  /// What the script wrote to `name` in its directory.
  pub fn read(&self, name: &str) -> String {
    fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
  }
}

#[cfg(unix)]
impl Script {
  /// Makes it the vpnc-script of an injected device.
  pub fn beside(&self, network: &mut Network) {
    let Network::Injected { script, .. } = network else {
      panic!("no injected device");
    };
    *script = Some(self.path.clone());
  }

  /// This script as the HIP wrapper, run as the user of the test.
  pub fn hip(&self) -> HipWrapper {
    HipWrapper {
      program: self.path.clone(),
      // SAFETY: getuid cannot fail.
      uid: unsafe { libc::getuid() },
    }
  }
}

/// The value of a variable that `env` sets.
#[cfg(windows)]
pub fn value_of<'a>(env: &'a Env, name: &str) -> &'a str {
  let set = env.iter().rfind(|(variable, _)| variable == name);
  set.and_then(|(_, value)| value.as_deref()).unwrap_or_default()
}

#[cfg(windows)]
type Body = dyn Fn(&Script, ScriptReason, &Env) -> ScriptStatus + Send + Sync;

/// What a test does in the place of the vpnc-script. Its files are texts in
/// memory.
#[cfg(windows)]
#[derive(Clone)]
pub struct Script {
  body: Arc<Body>,
  files: Arc<Mutex<HashMap<String, String>>>,
}

#[cfg(windows)]
impl Script {
  pub fn new(body: impl Fn(&Script, ScriptReason, &Env) -> ScriptStatus + Send + Sync + 'static) -> Script {
    Script {
      body: Arc::new(body),
      files: Arc::default(),
    }
  }

  /// Makes it the setup of an injected device.
  pub fn beside(&self, network: &mut Network) {
    let Network::Injected { script, .. } = network else {
      panic!("no injected device");
    };
    *script = Some(Arc::new(self.clone()));
  }

  /// What writes the HIP report, with the files of this script.
  pub fn hip(
    &self,
    report: impl Fn(&Script, &[String]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
  ) -> HipWrapper {
    let script = self.clone();
    Arc::new(move |args| report(&script, args))
  }

  pub fn append(&self, name: &str, text: &str) {
    let mut files = self.files.lock().unwrap();
    files.entry(name.to_owned()).or_default().push_str(text);
  }

  /// Adds to `name` what `env` would write in a script, with `end` behind each
  /// variable.
  pub fn append_env(&self, name: &str, reason: ScriptReason, env: &Env, end: &str) {
    let mut set = BTreeMap::from([("reason", reason.name())]);
    for (variable, value) in env {
      match value {
        Some(value) => set.insert(variable, value),
        None => set.remove(variable.as_str()),
      };
    }
    let set = set.iter().map(|(variable, value)| format!("{variable}={value}{end}"));
    self.append(name, &set.collect::<String>());
  }

  /// Makes the file `name`, for a run that waits for it.
  pub fn touch(&self, name: &str) {
    self.append(name, "");
  }

  pub fn wait_for(&self, name: &str) {
    wait(name, || self.files.lock().unwrap().contains_key(name).then_some(()));
  }

  /// What the runs wrote to `name`.
  pub fn read(&self, name: &str) -> String {
    self.files.lock().unwrap().get(name).cloned().unwrap_or_default()
  }
}

#[cfg(windows)]
impl Setup for Script {
  fn run(&self, reason: ScriptReason, env: &Env) -> ScriptStatus {
    (self.body)(self, reason, env)
  }
}
