//! One scenario, one seed, one client: openconnect or the engine against
//! gp-testgw on loopback, with the device pinging through the tunnel.

use std::{
  ffi::OsString,
  fmt::Write as _,
  fs,
  net::IpAddr,
  os::{
    fd::AsFd,
    unix::{
      fs::PermissionsExt,
      net::{UnixDatagram, UnixStream},
    },
  },
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
  },
  thread,
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use gp_testgw::{
  ClientEspDrops, ClientReport, Device, DeviceLog, Gateway, Measures, Records, Scenario,
  certs::HOST,
  proxy::{self, Access, Credentials, Exchange, Login, ProxyRecords},
  records::ControlRequest,
  scenario::ClientAction,
};
use gpst::{EspCounters, HipWrapper, Limits, Network, Spec, TestHooks, Tunnel};
use log::Level;
use openconnect::{Vpn, VpnBuilder};
use tunnel_types::{
  Configuration, ConnectEnd, LOGOUT_TIMEOUT, Proxy, ProxyLogin, RekeyPolicy, Statistics, Transport, VpnSessionInfo,
};

use crate::{
  logs::{self, Line},
  tun::TunRecorder,
};

/// The cookie of a run whose scenario names none, shaped as gpapi builds it
/// (`crates/gpapi/src/gateway/login.rs`), with the keys openconnect filters:
/// no secret of anyone.
pub const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=\
                          fedcba9876543210fedcba9876543210&portal=portal.example.com&user=jdoe&domain=EXAMPLE&\
                          preferred-ip=10.0.0.7&preferred-ipv6=fd00%3A%3A7&computer=host";
/// What the HIP wrapper of the runs reports.
const HIP_REPORT: &str = "<hip-report name=\"hip-report\"><md5-sum>0123456789abcdef0123456789abcdef</md5-sum>\
                          <user-name>jdoe</user-name><domain>EXAMPLE</domain><host-name>host</host-name>\
                          <ip-address>10.0.0.2</ip-address><categories></categories></hip-report>";

/// How the errors begin that the engine logs in every run over TLS: for the
/// certificate nobody signed, and a configuration without an MTU.
const EVERY_RUN: [&str; 2] = [
  "Accepting the server certificate though signer not found",
  "No MTU received.",
];

/// Which engine runs the tunnel, and through which entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
  /// openconnect's `vpn_run_mainloop` on a socketpair tun: the attempt starts
  /// with a reconnect, without a vpnc-script.
  Mainloop,
  /// `openconnect::Vpn::connect` with `script_tun` and the tun recorder as the
  /// tun program: the attempt as gpservice runs it.
  Openconnect,
  /// `gpst::Tunnel::connect` with the same tun program.
  Engine,
}

impl Client {
  pub fn name(self) -> &'static str {
    match self {
      Client::Mainloop => "openconnect-mainloop",
      Client::Openconnect => "openconnect",
      Client::Engine => "engine",
    }
  }
}

/// A client that is ready to connect.
#[derive(Clone)]
enum Attempt {
  Openconnect(Arc<Vpn>),
  Engine(Arc<Tunnel>),
}

impl Attempt {
  fn on_transport_changed(&self, changed: impl Fn(Transport) + Send + Sync + 'static) {
    match self {
      Attempt::Openconnect(vpn) => vpn.set_on_transport_changed(changed),
      Attempt::Engine(tunnel) => tunnel.set_on_transport_changed(changed),
    }
  }

  fn on_reconnected(&self, reconnected: impl Fn() + Send + Sync + 'static) {
    match self {
      Attempt::Openconnect(vpn) => vpn.set_on_reconnected(reconnected),
      Attempt::Engine(tunnel) => tunnel.set_on_reconnected(reconnected),
    }
  }

  fn connect(&self, connected: impl FnOnce(VpnSessionInfo) + Send + Sync + 'static) -> ConnectEnd {
    match self {
      Attempt::Openconnect(vpn) => vpn.connect(connected),
      Attempt::Engine(tunnel) => tunnel.connect(connected),
    }
  }

  fn pause(&self) {
    match self {
      Attempt::Openconnect(vpn) => vpn.pause(),
      Attempt::Engine(tunnel) => tunnel.pause(),
    }
  }

  fn disconnect(&self) {
    match self {
      Attempt::Openconnect(vpn) => vpn.disconnect(),
      Attempt::Engine(tunnel) => tunnel.disconnect(),
    }
  }

  fn configuration(&self) -> Option<Configuration> {
    match self {
      Attempt::Openconnect(vpn) => vpn.configuration(),
      Attempt::Engine(tunnel) => tunnel.configuration(),
    }
  }

  fn statistics(&self) -> Option<Statistics> {
    match self {
      Attempt::Openconnect(vpn) => vpn.statistics(),
      Attempt::Engine(tunnel) => tunnel.statistics(),
    }
  }

  fn last_error_line(&self) -> Option<String> {
    match self {
      Attempt::Openconnect(vpn) => vpn.last_error_line(),
      Attempt::Engine(tunnel) => tunnel.last_error_line(),
    }
  }

  /// openconnect has none.
  fn esp_counters(&self) -> Option<EspCounters> {
    match self {
      Attempt::Openconnect(_) => None,
      Attempt::Engine(tunnel) => Some(tunnel.esp_counters()),
    }
  }
}

/// What the runs need beside the scenario.
pub struct Tools {
  /// The tun recorder's binary.
  pub recorder: PathBuf,
  /// Where the reports go.
  pub reports: PathBuf,
  hip_wrapper: PathBuf,
  /// What the HIP wrapper got: its command line and its environment.
  hip_calls: PathBuf,
  _dir: tempfile::TempDir,
}

impl Tools {
  pub fn new(recorder: &Path, reports: &Path) -> Tools {
    let dir = tempfile::tempdir().unwrap();
    let hip_wrapper = dir.path().join("hip-report.sh");
    let hip_calls = dir.path().join("hip-calls");
    let script = format!(
      "#!/bin/sh\n{{ printf '%s\\n' \"$0\" \"$@\"; export -p; }} >> '{}'\nprintf '%s\\n' '{HIP_REPORT}'\n",
      hip_calls.display()
    );
    fs::write(&hip_wrapper, script).unwrap();
    fs::set_permissions(&hip_wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    Tools {
      recorder: recorder.to_owned(),
      reports: reports.to_owned(),
      hip_wrapper,
      hip_calls,
      _dir: dir,
    }
  }

  /// The user the HIP wrapper runs as.
  fn uid() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
  }

  /// An engine's client of `gateway` with the scenario's knobs, whose packets
  /// go to `program`, through the proxy with the URL `proxy`.
  fn spec(&self, gateway: &Gateway, scenario: &Scenario, program: String, proxy: Option<String>) -> (Spec, TestHooks) {
    let knobs = &scenario.client;
    let cookie = knobs.cookie.as_deref().unwrap_or(COOKIE);
    let proxy = proxy.map(|url| {
      let proxy = Proxy::parse(&url).unwrap();
      match knobs.proxy_login.clone() {
        Some(Credentials { user, password }) => proxy.with_login(ProxyLogin::new(user, password)).unwrap(),
        None => proxy,
      }
    });
    let spec = Spec {
      ignore_tls_errors: true,
      dpd: knobs.dpd,
      reconnect_timeout: Duration::from_secs(knobs.reconnect_timeout.into()),
      no_esp: knobs.no_esp,
      rekey: knobs.rekey,
      hip: Some(HipWrapper {
        program: self.hip_wrapper.clone(),
        uid: Tools::uid(),
      }),
      hip_interval: Duration::from_secs(knobs.hip_interval.unwrap_or(0).into()),
      proxy,
      ..Spec::new(server(gateway, scenario), cookie, Network::Script { program })
    };
    let mut limits = Limits::DEFAULT;
    if let Some(floor) = knobs.rekey_floor {
      limits.rekey_floor = Duration::from_secs(floor.into());
    }
    if let Some(wait) = knobs.rekey_after_loss {
      limits.rekey_after_loss = Duration::from_secs(wait.into());
    }
    let hooks = TestHooks {
      limits: Some(limits),
      ..TestHooks::default()
    };
    (spec, hooks)
  }

  /// A builder for openconnect as a client of `gateway` with the scenario's
  /// knobs. It has no proxy, so it would connect past one.
  pub fn builder(&self, gateway: &Gateway, scenario: &Scenario) -> VpnBuilder {
    let knobs = &scenario.client;
    assert_eq!(
      knobs.rekey,
      RekeyPolicy::Gateway,
      "{}: a policy openconnect does not have",
      scenario.name
    );
    assert!(scenario.proxy.is_none(), "{}: a proxy", scenario.name);
    let builder = Vpn::builder(&server(gateway, scenario), knobs.cookie.as_deref().unwrap_or(COOKIE))
      .user_agent("PAN GlobalProtect".to_owned())
      .local_hostname("host".to_owned())
      .ignore_tls_errors(true)
      .dpd_interval(knobs.dpd)
      .reconnect_timeout(knobs.reconnect_timeout)
      .no_dtls(knobs.no_esp)
      .hip(true)
      .csd_uid(Tools::uid())
      .csd_wrapper(self.hip_wrapper.to_str().unwrap().to_owned());
    match knobs.hip_interval {
      Some(seconds) => builder.hip_interval(seconds),
      None => builder,
    }
  }
}

/// The gateway's URL as the client gets it.
fn server(gateway: &Gateway, scenario: &Scenario) -> String {
  match &scenario.client.host {
    Some(host) => format!("https://{host}:{}/", gateway.port()),
    None => gateway.url(),
  }
}

/// What a run gave.
pub struct Run {
  pub scenario: String,
  pub seed: u64,
  pub client: Client,
  /// The gateway's start on the wall clock.
  pub started: SystemTime,
  pub gateway_port: u16,
  pub measures: Measures,
  pub records: Records,
  pub device: DeviceLog,
  /// The transports the client reported, and when.
  pub transports: Vec<(Duration, Transport)>,
  /// When the client reported a reconnect.
  pub reconnects: Vec<Duration>,
  /// How the client ended after the run, when a disconnect ended it then.
  pub end_after_run: Option<(ConnectEnd, Duration)>,
  /// The fault window in the gateway's time.
  pub window: Option<(Duration, Option<Duration>)>,
  /// What the client gave once it was up; nothing with [`Client::Mainloop`].
  pub session: Option<VpnSessionInfo>,
  /// The tunnel's settings, as of the attempt's setup.
  pub configuration: Option<Configuration>,
  /// The tunnel's counters at the end of the device's log, when it ran then.
  pub statistics: Option<Statistics>,
  /// The engine's counters of ESP; none of openconnect.
  pub esp_counters: Option<EspCounters>,
  /// The tun program's environment; none with [`Client::Mainloop`].
  pub environment: Option<Vec<(OsString, OsString)>>,
  /// The client's lines, from the gateway's start.
  pub log: Vec<String>,
  pub last_error_line: Option<String>,
  /// The client's errors among them, without their times and without those
  /// that every run of the engine has ([`EVERY_RUN`]).
  pub errors: Vec<String>,
  /// Whether the gateway sat behind a load balancer.
  pub nlb: bool,
  /// The proxy between the client and the gateway, and what it saw.
  pub proxy: Option<ProxyRun>,
  /// What a password must not be in, beside the report: all the client's
  /// lines, the gateway's requests, and the command lines and environments of
  /// the processes of the run.
  unreported: Vec<(&'static str, String)>,
}

/// The proxy of a run.
pub struct ProxyRun {
  pub records: ProxyRecords,
  /// The one it takes.
  pub credentials: Option<Credentials>,
  /// Where it listens.
  pub ip: IpAddr,
  /// The gateway's port and its own, which differ from run to run.
  ports: [u16; 2],
}

impl ProxyRun {
  /// `text` with names for the ports of this run.
  pub fn without_ports(&self, text: &str) -> String {
    let [gateway, proxy] = self.ports;
    text
      .replace(&format!(":{gateway}"), ":<gateway port>")
      .replace(&format!(":{proxy}"), ":<proxy port>")
  }

  fn login(&self, login: Option<Login>) -> &'static str {
    match login {
      None => "no login",
      Some(login) if login.taken => "the login",
      Some(login)
        if self
          .credentials
          .as_ref()
          .is_some_and(|right| right.hash() == login.hash) =>
      {
        "the login, refused"
      }
      Some(_) => "another login, refused",
    }
  }

  /// What the proxy saw, line by line.
  fn summary(&self) -> Vec<String> {
    let records = &self.records;
    let datagrams = match &records.datagrams {
      Some(datagrams) => format!("{} datagrams", datagrams.len()),
      None => "datagrams not counted, the port is closed".to_owned(),
    };
    let mut lines = vec![format!(
      "proxy: {} connections, {} to the gateway, {datagrams}",
      records.connections.len(),
      records.opened.len(),
    )];
    for request in &records.requests {
      let answer = |answer: Option<String>| answer.unwrap_or_else(|| "no answer".to_owned());
      let exchange = match &request.exchange {
        Exchange::Connect {
          target,
          login,
          answer: status,
          ..
        } => {
          let status = answer(status.map(|status| status.to_string()));
          format!("CONNECT {target}, {}: {status}", self.login(*login))
        }
        Exchange::Socks5 {
          methods,
          method,
          login,
          target,
          answer: code,
        } => {
          let method = answer(method.map(|method| method.to_string()));
          let target = match target {
            Some((kind, target)) => format!("CONNECT {target} by address type {kind}"),
            None => "no CONNECT".to_owned(),
          };
          let code = answer(code.map(|code| code.to_string()));
          format!(
            "methods {methods:?}: {method}, {}, {target}: {code}",
            self.login(*login)
          )
        }
      };
      let line = format!("{} on {}: {exchange}", secs(Some(request.at)), request.conn);
      lines.push(self.without_ports(&line));
    }
    lines
  }
}

/// How long to wait with a start at `now`, so that a pause does not come just
/// after a whole second of the wall clock. openconnect counts those: to it the
/// last ESP packet, some milliseconds old, is then a second old, and it goes to
/// TLS at once (design §8.6).
fn before_a_start(scenario: &Scenario, now: Duration) -> Duration {
  let mut actions = scenario.actions.iter();
  let pause = actions.find(|(_, action)| matches!(action, ClientAction::Pause));
  match pause.map(|(at, _)| (now + *at).subsec_millis()) {
    None | Some(200..800) => Duration::ZERO,
    Some(into) => Duration::from_millis(u64::from((1200 - into) % 1000)),
  }
}

/// Runs `scenario` with `seed` against gp-testgw in strict mode.
pub fn run(scenario: &Scenario, seed: u64, client: Client, tools: &Tools) -> Run {
  let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
  thread::sleep(before_a_start(scenario, now));
  let gateway = Gateway::start(scenario.gateway_for(seed).strict());
  match client {
    Client::Engine => run_engine_on(gateway, scenario, seed, tools, |_, _| ()),
    _ => run_on(gateway, scenario, seed, client, tools, |builder| builder),
  }
}

/// [`run_engine_on`] up to the first answer at the device, with seed 7. The
/// scenario's duration only ends a run without one, so a slow machine takes
/// longer and fails nothing.
pub fn run_to_the_first_answer(
  scenario: &Scenario,
  tools: &Tools,
  prepare: impl FnOnce(&mut Spec, &mut TestHooks),
) -> Run {
  let gateway = Gateway::start(scenario.gateway_for(7).strict());
  let answered = |device: &Device| !device.log().answers.is_empty();
  let build = engine(scenario, tools, prepare);
  run_until(gateway, scenario, 7, Client::Engine, tools, build, answered)
}

/// Runs `scenario` with openconnect against `gateway`, which the caller
/// started with the scenario's setup for `seed`; `prepare` changes the client
/// before it is built, after the scenario's knobs.
pub fn run_on(
  gateway: Gateway,
  scenario: &Scenario,
  seed: u64,
  client: Client,
  tools: &Tools,
  prepare: impl FnOnce(VpnBuilder) -> VpnBuilder,
) -> Run {
  let build = openconnect(scenario, client, tools, prepare);
  run_until(gateway, scenario, seed, client, tools, build, |_| false)
}

/// [`run_on`] with the engine.
pub fn run_engine_on(
  gateway: Gateway,
  scenario: &Scenario,
  seed: u64,
  tools: &Tools,
  prepare: impl FnOnce(&mut Spec, &mut TestHooks),
) -> Run {
  let build = engine(scenario, tools, prepare);
  run_until(gateway, scenario, seed, Client::Engine, tools, build, |_| false)
}

/// Runs `client` against `gateway` up to the first answer at the device, with
/// the user's MTU, if there is one.
pub fn run_until_answered(
  gateway: Gateway,
  scenario: &Scenario,
  client: Client,
  tools: &Tools,
  mtu: Option<u32>,
) -> Run {
  let mtu = mtu.unwrap_or(0);
  let answered = |device: &Device| !device.log().answers.is_empty();
  match client {
    Client::Engine => {
      let build = engine(scenario, tools, |spec, _| spec.mtu = mtu);
      run_until(gateway, scenario, 7, client, tools, build, answered)
    }
    _ => {
      let build = openconnect(scenario, client, tools, |builder| builder.mtu(mtu));
      run_until(gateway, scenario, 7, client, tools, build, answered)
    }
  }
}

/// How to build the engine for a run: for its gateway, with the program that
/// takes the tun and the proxy's URL.
fn engine(
  scenario: &Scenario,
  tools: &Tools,
  prepare: impl FnOnce(&mut Spec, &mut TestHooks),
) -> impl FnOnce(&Gateway, String, Option<String>) -> Attempt {
  move |gateway, program, proxy| {
    let (mut spec, mut hooks) = tools.spec(gateway, scenario, program, proxy);
    prepare(&mut spec, &mut hooks);
    Attempt::Engine(Arc::new(Tunnel::with_test_hooks(spec, hooks).unwrap()))
  }
}

/// How to build openconnect for a run: for its gateway, with the program that
/// takes the tun.
fn openconnect(
  scenario: &Scenario,
  client: Client,
  tools: &Tools,
  prepare: impl FnOnce(VpnBuilder) -> VpnBuilder,
) -> impl FnOnce(&Gateway, String, Option<String>) -> Attempt {
  move |gateway, script, _| {
    let builder = tools
      .builder(gateway, scenario)
      .script(script)
      .script_tun(client == Client::Openconnect);
    Attempt::Openconnect(Arc::new(prepare(builder).build().unwrap()))
  }
}

/// Runs the client that `build` gives until `is_over`, at the latest until the
/// scenario's end.
fn run_until(
  gateway: Gateway,
  scenario: &Scenario,
  seed: u64,
  client: Client,
  tools: &Tools,
  build: impl FnOnce(&Gateway, String, Option<String>) -> Attempt,
  is_over: impl Fn(&Device) -> bool,
) -> Run {
  logs::install();
  assert_loopback(&gateway, scenario);
  let start = gateway.started();
  let started = SystemTime::now() - start.elapsed();
  let recorder = Arc::new(TunRecorder::new().unwrap());
  let script = match client {
    Client::Mainloop => "true".to_owned(),
    Client::Openconnect | Client::Engine => recorder.command(&tools.recorder),
  };
  let _ = fs::remove_file(&tools.hip_calls);
  let proxy = scenario.proxy.clone().map(|setup| proxy::Proxy::start(setup, &gateway));
  let attempt = build(&gateway, script, proxy.as_ref().map(proxy::Proxy::url));

  let transports = Arc::new(Mutex::new(Vec::new()));
  let reconnects = Arc::new(Mutex::new(Vec::new()));
  {
    let transports = Arc::clone(&transports);
    attempt.on_transport_changed(move |transport| transports.lock().unwrap().push((start.elapsed(), transport)));
    let reconnects = Arc::clone(&reconnects);
    attempt.on_reconnected(move || reconnects.lock().unwrap().push(start.elapsed()));
  }

  let thread_name = logs::thread_name(&format!("{} {seed}", scenario.name));
  let (done, ended) = mpsc::channel();
  let (tun_sender, tuns) = mpsc::channel::<(UnixDatagram, Option<UnixStream>)>();
  let stop_accepting = Arc::new(AtomicBool::new(false));
  let session = Arc::new(Mutex::new(None));
  {
    let attempt = attempt.clone();
    match client {
      Client::Mainloop => {
        let Attempt::Openconnect(vpn) = attempt else {
          panic!("only openconnect has this entry point");
        };
        let (tun, device) = UnixDatagram::pair().unwrap();
        tun_sender.send((device, None)).unwrap();
        thread::Builder::new()
          .name(thread_name.clone())
          .spawn(move || done.send(openconnect::testing::run_mainloop(&vpn, tun.as_fd())))
          .unwrap();
      }
      Client::Openconnect | Client::Engine => {
        let session = Arc::clone(&session);
        let connected = move |info| *session.lock().unwrap() = Some(info);
        thread::Builder::new()
          .name(thread_name.clone())
          .spawn(move || done.send(attempt.connect(connected)))
          .unwrap();
        let recorder = Arc::clone(&recorder);
        let stop = Arc::clone(&stop_accepting);
        thread::spawn(move || {
          if let Some(accepted) = recorder.accept(&stop) {
            let (tun, stream) = accepted.expect("the tun recorder did not hand over the tun");
            let _ = tun_sender.send((tun, Some(stream)));
          }
        });
      }
    }
  }

  let deadline = start + scenario.duration;
  let mut actions = scenario.actions.clone();
  actions.sort_by_key(|(at, _)| *at);
  let mut actions = actions.into_iter().peekable();
  let mut device = None;
  let mut keep_recorder = None;
  let mut end = None;
  loop {
    if device.is_none()
      && let Ok((tun, stream)) = tuns.try_recv()
    {
      device = Some(Device::start(tun, start, &scenario.device).unwrap());
      keep_recorder = stream;
    }
    while let Some((_, action)) = actions.next_if(|(at, _)| start + *at <= Instant::now()) {
      match action {
        ClientAction::Pause => attempt.pause(),
        ClientAction::Disconnect => attempt.disconnect(),
      }
    }
    let now = Instant::now();
    if now >= deadline || device.as_ref().is_some_and(&is_over) {
      break;
    }
    match ended.recv_timeout((deadline - now).min(Duration::from_millis(10))) {
      Ok(code) => {
        end = Some((code, start.elapsed()));
        break;
      }
      Err(mpsc::RecvTimeoutError::Timeout) => {}
      Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the attempt's thread is gone"),
    }
  }

  let arguments = command_lines();

  let device_log = match device {
    Some(device) => device.stop(),
    None => DeviceLog {
      until: start.elapsed(),
      ..DeviceLog::default()
    },
  };
  let statistics = end.is_none().then(|| attempt.statistics()).flatten();
  let end_after_run = end.is_none().then(|| {
    attempt.disconnect();
    let code = ended
      .recv_timeout(LOGOUT_TIMEOUT + Duration::from_secs(5))
      .expect("the attempt did not end after a disconnect");
    (code, start.elapsed())
  });
  stop_accepting.store(true, Ordering::Relaxed);
  drop(keep_recorder);
  let environment = (client != Client::Mainloop)
    .then(|| recorder.environment().ok())
    .flatten();
  let proxy = proxy.map(|proxy| ProxyRun {
    ip: proxy.address().ip(),
    ports: [gateway.port(), proxy.address().port()],
    records: proxy.stop(),
    credentials: match &scenario.proxy.as_ref().unwrap().access {
      Access::Password(credentials) => Some(credentials.clone()),
      _ => None,
    },
  });
  let gateway_port = gateway.port();
  let records = gateway.stop();

  let transports = transports.lock().unwrap().clone();
  let reconnects = reconnects.lock().unwrap().clone();
  let esp_counters = attempt.esp_counters();
  let drops = esp_counters.unwrap_or_default();
  let report = ClientReport {
    switches: switches(&transports, device_log.until),
    reconnects: reconnects.clone(),
    end: end.map(|(code, at)| (format!("{code:?}"), at)),
    esp_drops: ClientEspDrops {
      unknown_spi: drops.unknown_spi,
      forged: drops.forged,
      replayed: drops.stale,
      malformed: drops.malformed,
    },
  };
  let window = scenario.window.and_then(|(from, until)| {
    let from = from.time(&records)?;
    Some((from, until.and_then(|until| until.time(&records))))
  });
  let measures = Measures::of(&device_log, &records, &report, window);
  let lines = logs::take(&thread_name);
  let up_to = |level: Level| lines.iter().filter(move |line: &&Line| line.level <= level);
  let requests = records.connections.iter().flat_map(|connection| &connection.requests);
  let requests: Vec<_> = requests
    .map(|request| String::from_utf8_lossy(&request.http.raw))
    .collect();
  let unreported = vec![
    (
      "the log",
      lines.iter().map(|line| format!("{}\n", line.text)).collect::<String>(),
    ),
    ("the gateway's requests", requests.join("\n")),
    ("a command line", arguments),
    ("the tun program's environment", format!("{environment:?}")),
    (
      "the HIP wrapper's command line or environment",
      fs::read(&tools.hip_calls)
        .map(|calls| String::from_utf8_lossy(&calls).into_owned())
        .unwrap_or_default(),
    ),
  ];
  let run = Run {
    scenario: scenario.name.clone(),
    seed,
    client,
    started,
    gateway_port,
    measures,
    records,
    device: device_log,
    transports,
    reconnects,
    end_after_run,
    window,
    session: session.lock().unwrap().take(),
    configuration: attempt.configuration(),
    statistics,
    esp_counters,
    environment,
    log: up_to(Level::Debug).map(|line| line.since(start)).collect(),
    errors: up_to(Level::Warn)
      .map(|line| line.text.trim_end().to_owned())
      .filter(|error| !EVERY_RUN.iter().any(|start| error.starts_with(start)))
      .collect(),
    last_error_line: attempt.last_error_line(),
    nlb: scenario.gateway.nlb.is_some(),
    proxy,
    unreported,
  };
  let logins = [
    scenario.client.proxy_login.as_ref(),
    run.proxy.as_ref().and_then(|proxy| proxy.credentials.as_ref()),
  ];
  for login in logins.into_iter().flatten() {
    let places = run.places_of(login);
    assert!(places.is_empty(), "{}: the password is in {places:?}", scenario.name);
  }
  if let Some(proxy) = &run.proxy {
    assert_eq!(proxy.records.violations, [""; 0], "{}", scenario.name);
    let with = if scenario.client.proxy_login.is_some() {
      "with"
    } else {
      "without"
    };
    let line = format!("<proxy port>, {with} a password");
    let logged = run.log.iter().map(|text| proxy.without_ports(text));
    let logged = logged.filter(|text| text.contains(" PROXY: ") && text.ends_with(&line));
    assert_eq!(logged.count(), 1, "{}: {line}", scenario.name);
  }
  if client == Client::Engine {
    let places = run.secrets_told(scenario.client.cookie.as_deref().unwrap_or(COOKIE));
    assert_eq!(places, [""; 0], "{}: a cookie or a key", scenario.name);
  }
  run
}

/// The command lines of this process and of those it started that run now,
/// which every user of a machine can read.
fn command_lines() -> String {
  let mut lines = String::new();
  let mut processes = vec![std::process::id()];
  while let Some(process) = processes.pop() {
    let dir = PathBuf::from(format!("/proc/{process}"));
    let line = fs::read(dir.join("cmdline")).unwrap_or_default();
    lines.push_str(&String::from_utf8_lossy(&line).replace('\0', " "));
    lines.push('\n');
    for thread in fs::read_dir(dir.join("task")).into_iter().flatten().flatten() {
      let children = fs::read_to_string(thread.path().join("children")).unwrap_or_default();
      processes.extend(
        children
          .split_whitespace()
          .filter_map(|child| child.parse::<u32>().ok()),
      );
    }
  }
  lines
}

/// The ground rule of every run: the gateway listens on loopback only. A
/// client gets its name, or an address of loopback that is not the gateway's,
/// only with a proxy.
fn assert_loopback(gateway: &Gateway, scenario: &Scenario) {
  if let Some(host) = &scenario.client.host {
    assert!(scenario.proxy.is_some(), "{}: {host} without a proxy", scenario.name);
    let hosts = [HOST, "127.0.0.1", "[::1]"];
    assert!(hosts.contains(&host.as_str()), "{}: {host}", scenario.name);
  }
  let url = gateway.url();
  let host = url
    .strip_prefix("https://")
    .and_then(|rest| rest.split(':').next())
    .and_then(|host| host.parse::<IpAddr>().ok());
  assert!(
    host.is_some_and(|host| host.is_loopback()),
    "the gateway is not on loopback: {url}"
  );
}

/// When the tunnel moved between ESP and TLS within the run. `Negotiating`
/// only says that ESP is being set up, so the first carrier is no switch,
/// and neither is ESP that comes back up after a rekey.
fn switches(transports: &[(Duration, Transport)], until: Duration) -> Vec<Duration> {
  let mut carrier = None;
  let mut switches = Vec::new();
  for (at, transport) in transports.iter().filter(|(at, _)| *at <= until) {
    if *transport == Transport::Negotiating {
      continue;
    }
    if carrier.is_some_and(|carrier| carrier != *transport) {
      switches.push(*at);
    }
    carrier = Some(*transport);
  }
  switches
}

/// Whether `request`, to a gateway that started at `started`, has the
/// wall-clock time at which it left, in whole seconds.
pub fn has_its_time(request: &ControlRequest, started: SystemTime) -> bool {
  let came = (started + request.at).duration_since(UNIX_EPOCH).unwrap();
  (-0.1..1.5).contains(&(came.as_secs_f64() - f64::from(request.time)))
}

fn secs(duration: Option<Duration>) -> String {
  duration.map_or_else(|| "-".to_owned(), |duration| format!("{:.2} s", duration.as_secs_f64()))
}

impl Run {
  /// The run's measures on one line, as the reference keeps them.
  pub fn summary(&self) -> String {
    let m = &self.measures;
    let load = m.gateway_load;
    let end = match &m.end {
      Some((code, at)) => format!("{code} at {}", secs(Some(*at))),
      None => "running".to_owned(),
    };
    format!(
      "{} seed {}: gap_rtt {}, gap_up {}, first_answer {}, time_to_tls {}, time_back_to_esp {}, lost {} ({} outside \
       the window), answers {}, rtt_p50 {}, rtt_p99 {}, switches {}, end {end}, load {} connections {} getconfig {} \
       hip checks {} hip reports {} logouts",
      self.scenario,
      self.seed,
      secs(m.longest_gap_rtt),
      secs(m.longest_gap_up),
      secs(m.first_answer),
      secs(m.time_to_tls),
      secs(m.time_back_to_esp),
      m.lost,
      m.lost_outside_window,
      m.answers,
      secs(m.rtt_p50),
      secs(m.rtt_p99),
      m.switches,
      load.connections,
      load.getconfigs,
      load.hip_checks,
      load.hip_reports,
      load.logouts,
    )
  }

  /// The value of the tun program's variable `name`.
  pub fn variable(&self, name: &str) -> Option<&str> {
    let mut variables = self.environment.iter().flatten();
    let (_, value) = variables.find(|(key, _)| key == name)?;
    value.to_str()
  }

  /// The access routes the tun program got, those of IPv4 first.
  pub fn split_routes(&self) -> Vec<String> {
    let routes = |prefix: &'static str| {
      let count = self.variable(prefix).and_then(|count| count.parse().ok()).unwrap_or(0);
      (0..count).map(move |index: usize| {
        let of = |what| self.variable(&format!("{prefix}_{index}_{what}")).unwrap_or("-");
        format!("{}/{}", of("ADDR"), of("MASKLEN"))
      })
    };
    routes("CISCO_SPLIT_INC")
      .chain(routes("CISCO_IPV6_SPLIT_INC"))
      .collect()
  }

  /// When each tunnel GET was answered with the `110 ` line.
  pub fn nlb_lines(&self) -> Vec<Duration> {
    let connections = self.records.connections.iter();
    let with_line = connections.filter(|connection| connection.nlb_line);
    with_line.filter_map(|connection| connection.tunnel).collect()
  }

  /// The exchange with a load balancer and what the client set up, on one
  /// line, as the reference keeps them.
  pub fn nlb_summary(&self) -> String {
    let list = |items: Vec<String>| {
      if items.is_empty() {
        "-".to_owned()
      } else {
        items.join(", ")
      }
    };
    let requests = self.records.control_requests.iter().map(|request| {
      let answered = if request.answered { "answered" } else { "unanswered" };
      let at = secs(Some(request.at));
      format!("{at} for configuration {} {answered}", request.config)
    });
    let lines = self.nlb_lines().into_iter().map(|at| secs(Some(at)));
    let variable = |name| self.variable(name).unwrap_or("-");
    format!(
      "control requests {}; 110 lines {}; address {}, IPv6 address {}, DNS {}, routes {}",
      list(requests.collect()),
      list(lines.collect()),
      variable("INTERNAL_IP4_ADDRESS"),
      variable("INTERNAL_IP6_ADDRESS"),
      variable("INTERNAL_IP4_DNS"),
      list(self.split_routes())
    )
  }

  /// `text` with names for the ports of this run, when it had a proxy.
  pub fn without_ports(&self, text: &str) -> String {
    let proxy = self.proxy.as_ref();
    proxy.map_or_else(|| text.to_owned(), |proxy| proxy.without_ports(text))
  }

  /// What the proxy saw, and the gateway's address that the client reported,
  /// line by line; nothing without a proxy.
  pub fn proxy_summary(&self) -> Vec<String> {
    let Some(proxy) = &self.proxy else {
      return Vec::new();
    };
    let address = self.variable("VPNGATEWAY").unwrap_or("-");
    let mut lines = proxy.summary();
    lines.insert(1, format!("VPNGATEWAY {address}"));
    lines
  }

  /// Where the password of `credentials`, or a part of it, stands in what the
  /// run left behind, and in which form.
  pub fn places_of(&self, credentials: &Credentials) -> Vec<String> {
    let report = self.report("");
    let proxy = format!("{:?}", self.proxy.as_ref().map(|proxy| &proxy.records));
    let mut texts: Vec<(&str, &str)> = vec![("the report", &report), ("the proxy's records", &proxy)];
    texts.extend(self.unreported.iter().map(|(place, text)| (*place, text.as_str())));
    let found = texts
      .into_iter()
      .filter_map(|(place, text)| Some(format!("{place}, {}", credentials.found_in(text)?)));
    found.collect()
  }

  /// Where the log or the report has a part of `cookie` that is a secret, or a
  /// key of ESP or of a load balancer. The gateway's requests have to have
  /// them, and the HIP wrapper gets the cookie as openconnect gives it.
  fn secrets_told(&self, cookie: &str) -> Vec<&'static str> {
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let fields = cookie.split('&').filter_map(|field| field.split_once('='));
    let mut secrets: Vec<String> = fields
      .filter(|(name, _)| matches!(*name, "authcookie" | "persistent-cookie"))
      .map(|(_, value)| value.to_owned())
      .collect();
    for config in &self.records.configs {
      for sa in [&config.c2s, &config.s2c].into_iter().flatten() {
        secrets.extend([hex(&sa.enc_key), hex(&sa.mac_key)]);
      }
      if let Some(nlb) = &config.nlb {
        secrets.extend([hex(&nlb.hs_key), nlb.enc_hs_key.clone(), nlb.tunnel_opaque.clone()]);
      }
    }
    secrets.retain(|secret| !secret.is_empty());
    let mut texts = vec![("the report", self.report(""))];
    let others = self.unreported.iter();
    let others = others.filter(|(place, _)| matches!(*place, "the log" | "the tun program's environment"));
    texts.extend(others.map(|(place, text)| (*place, text.clone())));
    let told = |text: &str| {
      let text = text.to_lowercase();
      secrets.iter().any(|secret| text.contains(&secret.to_lowercase()))
    };
    let places = texts.into_iter().filter(|(_, text)| told(text));
    places.map(|(place, _)| place).collect()
  }

  /// Everything about the run, for a reader who wants to know why.
  pub fn report(&self, build: &str) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "{} with {}", self.summary(), self.client.name());
    let _ = writeln!(text, "build: {build}");
    let _ = writeln!(text, "window: {:?}", self.window);
    let _ = writeln!(text, "transports: {:?}", self.transports);
    let _ = writeln!(text, "reconnects: {:?}", self.reconnects);
    let _ = writeln!(text, "end after the run: {:?}", self.end_after_run);
    let _ = writeln!(text, "last error line: {:?}", self.last_error_line);
    let _ = writeln!(text, "session: {:?}", self.session);
    let _ = writeln!(text, "settings: {:?}", self.configuration);
    let _ = writeln!(text, "statistics: {:?}", self.statistics);
    let _ = writeln!(text, "ESP counters: {:?}", self.esp_counters);
    let _ = writeln!(text, "configurations: {:?}", self.configs());
    if self.nlb {
      let _ = writeln!(text, "NLB: {}", self.nlb_summary());
    }
    for line in self.proxy_summary() {
      let _ = writeln!(text, "{line}");
    }
    let _ = writeln!(text, "requests per connection:");
    for (conn, connection) in self.records.connections.iter().enumerate() {
      let requests: Vec<String> = connection
        .requests
        .iter()
        .map(|request| format!("{:?} at {}", request.kind, secs(Some(request.at))))
        .collect();
      let _ = writeln!(
        text,
        "  {conn}: listener {}, accepted {}, closed by client {}, by gateway {}: {}",
        connection.listener,
        secs(Some(connection.accepted)),
        secs(connection.closed_by_client),
        secs(connection.closed_by_gateway),
        requests.join(", ")
      );
    }
    let _ = writeln!(text, "gateway ESP drops: {:?}", self.records.esp);
    let _ = writeln!(text, "measures: {:#?}", self.measures);
    let _ = writeln!(text, "log:");
    for line in &self.log {
      let _ = writeln!(text, "  {line}");
    }
    text
  }

  /// When the gateway handed out each configuration.
  pub fn configs(&self) -> Vec<Duration> {
    self.records.configs.iter().map(|config| config.at).collect()
  }

  /// Writes the report under `dir`, as `<client>/<scenario>-<seed>.txt`.
  pub fn write_report(&self, dir: &Path, build: &str) -> PathBuf {
    let dir = dir.join(self.client.name());
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{}-{}.txt", self.scenario, self.seed));
    fs::write(&path, self.report(build)).unwrap();
    path
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;

  /// A run in which nothing happened.
  pub fn empty(scenario: &str, client: Client) -> Run {
    let (device, records) = (DeviceLog::default(), Records::default());
    Run {
      scenario: scenario.to_owned(),
      seed: 7,
      client,
      started: UNIX_EPOCH,
      gateway_port: 443,
      measures: Measures::of(&device, &records, &ClientReport::default(), None),
      records,
      device,
      transports: Vec::new(),
      reconnects: Vec::new(),
      end_after_run: None,
      window: None,
      session: None,
      configuration: None,
      statistics: None,
      esp_counters: None,
      environment: None,
      log: Vec::new(),
      last_error_line: None,
      errors: Vec::new(),
      nlb: false,
      proxy: None,
      unreported: Vec::new(),
    }
  }

  /// The guard of every engine run finds what it looks for.
  #[test]
  fn a_cookie_or_a_key_in_the_log_is_found() {
    let sa = |byte| gp_testgw::esp::Sa {
      spi: 1,
      suite: gp_testgw::Suite::Aes128CbcSha1,
      enc_key: vec![byte; 16],
      mac_key: vec![byte + 1; 20],
    };
    let mut run = empty("a_run", Client::Engine);
    run.records.configs = vec![gp_testgw::records::ConfigRecord {
      n: 1,
      at: Duration::ZERO,
      conn: 0,
      c2s: Some(sa(0xa1)),
      s2c: Some(sa(0xb1)),
      nlb: None,
    }];
    assert_eq!(run.secrets_told(COOKIE), [""; 0]);
    let hex = |byte: u8, count: usize| format!("{byte:02x}").repeat(count);
    for secret in [
      "0123456789abcdef0123456789abcdef".to_owned(),
      "fedcba9876543210fedcba9876543210".to_owned(),
      hex(0xa1, 16),
      hex(0xa2, 20).to_uppercase(),
      hex(0xb1, 16),
      hex(0xb2, 20),
    ] {
      run.unreported = vec![("the log", format!("a line\nwith {secret} in it\n"))];
      assert_eq!(run.secrets_told(COOKIE), ["the log"], "{secret}");
    }
    run.unreported.clear();
    run.log = vec!["    0.100 DEBUG authcookie=0123456789abcdef0123456789abcdef".to_owned()];
    assert_eq!(run.secrets_told(COOKIE), ["the report"]);
  }

  #[test]
  fn the_cookie_has_gpapis_keys_in_gpapis_order() {
    let keys: Vec<&str> = COOKIE
      .split('&')
      .map(|field| field.split_once('=').unwrap().0)
      .collect();
    assert_eq!(
      keys,
      [
        "authcookie",
        "persistent-cookie",
        "portal",
        "user",
        "domain",
        "preferred-ip",
        "preferred-ipv6",
        "computer"
      ]
    );
    assert!(!COOKIE.contains(' '));
  }

  #[test]
  fn no_pause_comes_just_after_a_whole_second() {
    let mut scenario = gp_testgw::matrix::scenarios("nlb_pause").remove(0);
    for pause in [20_000, 20_350] {
      scenario.actions = vec![(Duration::from_millis(pause), ClientAction::Pause)];
      for now in (1_700_000_000_000..1_700_000_001_000).map(Duration::from_millis) {
        let wait = before_a_start(&scenario, now);
        let into = (now + wait + scenario.actions[0].0).subsec_millis();
        assert!((200..800).contains(&into), "{now:?}: {into} ms");
        assert!(wait <= Duration::from_millis(400), "{now:?}: {wait:?}");
      }
    }
    scenario.actions = vec![(Duration::from_secs(20), ClientAction::Disconnect)];
    assert_eq!(before_a_start(&scenario, Duration::from_secs(1)), Duration::ZERO);
  }

  #[test]
  fn the_time_of_a_control_request_is_the_wall_clocks() {
    let started = UNIX_EPOCH + Duration::from_millis(1_700_000_000_250);
    let has_its_time = |time| {
      let request = ControlRequest {
        at: Duration::from_millis(2_500),
        config: 1,
        time,
        answered: true,
      };
      has_its_time(&request, started)
    };
    assert!(has_its_time(1_700_000_002));
    // Late, early, and what a monotonic clock could give.
    for time in [1_700_000_001, 1_700_000_003, 0, 2, 86_400] {
      assert!(!has_its_time(time), "{time}");
    }
  }

  #[test]
  fn switches_are_moves_between_esp_and_tls() {
    use Transport::{Esp, Negotiating, Tls};
    let at = Duration::from_secs;
    let reported = [
      (at(0), Negotiating),
      (at(1), Esp),
      (at(5), Negotiating),
      (at(6), Esp),
      (at(9), Tls),
      (at(12), Negotiating),
      (at(13), Esp),
      (at(20), Tls),
    ];
    assert_eq!(switches(&reported, at(15)), [at(9), at(13)]);
    assert_eq!(switches(&reported[..2], at(15)), []);
  }
}
