//! A whole tunnel on Windows, against the gateway of the example `serve` of
//! `gp-testgw`, which runs on this machine. For an administrator, with
//! `wintun.dll` beside the program:
//!
//! `console --from <file> [--for <seconds>] [--journal <folder>] [--timed-rekey]`
//!
//! `<file>` is what `serve --to <file>` wrote. It is of no use for another
//! gateway: it connects to 127.0.0.1 only, and refuses a configuration with a
//! DNS server or anything outside 198.18.0.0/15. The address and the routes come
//! on an adapter of its own, "GP Client Test". See the top of `wintun.rs` for what
//! the DLL does to other programs that use Wintun.
//!
//! New keys come when ESP was lost, as by default, and with `--timed-rekey` at the
//! interval that the gateway gives.
//!
//! It ends after 120 s, or the time given, at a Ctrl-C, and when the tunnel ends.
//! Each time it takes back what it made, and says whether anything is left. The
//! journal of the routes outside the tunnel, of which a test has none, lies in a
//! temporary folder or in the one that is given, which has to exist.
//!
//! The states of the tunnel go to standard output and the log to standard error,
//! both with the time of the day in UTC. The exit code is 0 when it ended by its
//! time or by hand and nothing is left, 1 when the tunnel ended or failed, 2 for a
//! wrong option or file, and 3 when something hung.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
  windows::main()
}

#[cfg(not(windows))]
fn main() {
  eprintln!("This tunnel is for Windows");
}

#[cfg(windows)]
mod windows {
  use std::{
    fs, io,
    path::PathBuf,
    process::{ExitCode, exit},
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
  };

  use gpst::{ClientOs, ConnectEnd, Network, RekeyPolicy, Spec, Transport, Tunnel};
  use gpst_windows::{
    folder::Folder,
    machine::{Machine, TestNetwork},
    wintun::{TEST, find},
  };
  use log::{Level, LevelFilter, Log, Metadata, Record};
  use tokio::{
    signal::windows::{ctrl_break, ctrl_c, ctrl_close},
    sync::oneshot,
  };

  /// Longer than the adapter, the logout and the way back take together.
  const HANGS: Duration = Duration::from_secs(60);

  /// Where the lines of each kind go. It is the logger too.
  struct Output {
    state: fn(&str),
    log: fn(&str),
  }

  static CONSOLE: Output = Output {
    state: |text| println!("{} {text}", clock()),
    log: |text| eprintln!("{} {text}", clock()),
  };

  impl Log for Output {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
      metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record<'_>) {
      if !self.enabled(record.metadata()) {
        return;
      }
      let text = record.args().to_string();
      (self.log)(&format!("{:5} {text}", record.level()));
      // Only the log tells of a rekey, and of what went wrong.
      if record.level() <= Level::Warn || text.starts_with("Rekey ") {
        (self.state)(&text);
      }
    }

    fn flush(&self) {}
  }

  /// The time of the day, in UTC.
  fn clock() -> String {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let (hours, minutes) = (seconds / 3600 % 24, seconds / 60 % 60);
    format!(
      "{hours:02}:{minutes:02}:{:02}.{:03}",
      seconds % 60,
      since.subsec_millis()
    )
  }

  struct Options {
    from: PathBuf,
    time: Duration,
    journal: Option<PathBuf>,
    rekey: RekeyPolicy,
  }

  fn options(mut given: impl Iterator<Item = String>) -> Result<Options, String> {
    let (mut from, mut time, mut journal) = (None, Duration::from_secs(120), None);
    let mut rekey = RekeyPolicy::default();
    while let Some(name) = given.next() {
      let mut value = || given.next().ok_or_else(|| format!("{name} needs a value"));
      match name.as_str() {
        "--from" => from = Some(value()?.into()),
        "--for" => {
          let value = value()?;
          let seconds = value.parse::<u32>();
          let seconds = seconds.map_err(|_| format!("{value:?} is no number of seconds"))?;
          time = Duration::from_secs(seconds.into());
        }
        "--journal" => journal = Some(value()?.into()),
        "--timed-rekey" => rekey = RekeyPolicy::Gateway,
        _ => return Err(format!("{name:?} is no option")),
      }
    }
    let from = from.ok_or("--from has to name the file of serve")?;
    Ok(Options {
      from,
      time,
      journal,
      rekey,
    })
  }

  /// How the gateway is reached. The cookie is a secret, so this has no Debug.
  struct Access {
    port: u16,
    pin: String,
    cookie: String,
  }

  /// Reads the file of `serve`. No error has anything of its content.
  fn access(text: &str) -> Result<Access, String> {
    let value = |name: &str| {
      let values = text.lines().filter_map(|line| line.split_once('='));
      let mut values = values.filter(|(found, _)| *found == name);
      match (values.next(), values.next()) {
        (Some((_, value)), None) if !value.is_empty() => Ok(value.to_owned()),
        _ => Err(format!("The file has to have one line {name}=<value>")),
      }
    };
    let port = value("port")?.parse().ok().filter(|port| *port > 0);
    Ok(Access {
      port: port.ok_or("The port in the file is none")?,
      pin: value("pin")?,
      cookie: value("cookie")?,
    })
  }

  pub fn main() -> ExitCode {
    let given = options(std::env::args().skip(1)).and_then(|options| {
      let text = fs::read_to_string(&options.from);
      let text = text.map_err(|error| format!("Cannot read {}: {error}", options.from.display()))?;
      Ok((access(&text)?, options))
    });
    let (access, options) = match given {
      Ok(given) => given,
      Err(error) => {
        eprintln!("{error}\nThe options are described at the top of examples/console.rs");
        return ExitCode::from(2);
      }
    };
    if log::set_logger(&CONSOLE).is_ok() {
      log::set_max_level(LevelFilter::Info);
    }
    // The adapter goes with the process, and with that all that was set up.
    let limit = options.time + HANGS;
    thread::spawn(move || {
      thread::sleep(limit);
      eprintln!("It hangs");
      exit(3);
    });
    match on_an_adapter(access, &options) {
      Ok(true) => ExitCode::SUCCESS,
      Ok(false) => ExitCode::FAILURE,
      Err(error) => {
        (CONSOLE.state)(&format!("It failed: {error}"));
        ExitCode::FAILURE
      }
    }
  }

  /// Whether it ended by its time or by hand, and nothing is left.
  fn on_an_adapter(access: Access, options: &Options) -> io::Result<bool> {
    let temporary = tempfile::tempdir()?;
    let folder = options.journal.as_deref().unwrap_or(temporary.path());
    // No network card gets a route: the gateway is on this machine.
    let machine = Arc::new(Machine::start(&Folder::at(folder)?, TestNetwork { cards: Vec::new() })?);
    let network = Network::Device {
      interface: Some(TEST.to_owned()),
      script: Arc::clone(&machine) as _,
      dns_domains: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let end = runtime.block_on(async {
      // Before anything is made, since each would end the process otherwise.
      let (mut interrupt, mut stop, mut close) = (ctrl_c()?, ctrl_break()?, ctrl_close()?);
      let by_hand = async {
        tokio::select! {
          _ = interrupt.recv() => (),
          _ = stop.recv() => (),
          _ = close.recv() => (),
        }
      };
      run(access, options.rekey, network, options.time, by_hand, &CONSOLE).await
    });
    // The engine did this already, unless it panicked.
    let taken_back = machine.take_back();
    let nothing_left = is_gone() && taken_back;
    (CONSOLE.state)(if nothing_left {
      "Nothing is left"
    } else {
      "LEFT: a part of the network of the tunnel, see the log"
    });
    Ok(end? == ConnectEnd::Cancelled && nothing_left)
  }

  /// Waits until Windows has let go of the adapter.
  fn is_gone() -> bool {
    let start = Instant::now();
    while find(TEST).is_some() {
      if start.elapsed() > Duration::from_secs(10) {
        return false;
      }
      thread::sleep(Duration::from_millis(50));
    }
    true
  }

  /// Runs the tunnel until it ends, for `time` at most and until `by_hand` is done.
  async fn run(
    access: Access,
    rekey: RekeyPolicy,
    network: Network,
    time: Duration,
    by_hand: impl Future<Output = ()>,
    output: &'static Output,
  ) -> io::Result<ConnectEnd> {
    let Access { port, pin, cookie } = access;
    let mut spec = Spec::new(format!("127.0.0.1:{port}"), cookie, network);
    spec.client_os = ClientOs::Windows;
    spec.peer_cert_pin = Some(pin);
    spec.rekey = rekey;
    let tunnel = Arc::new(Tunnel::new(spec).map_err(io::Error::other)?);
    tunnel.set_on_transport_changed(|transport| {
      (output.state)(match transport {
        Transport::Negotiating => "Waiting for ESP",
        Transport::Esp => "Over ESP",
        Transport::Tls => "Over HTTPS",
      });
    });
    tunnel.set_on_reconnected(|| (output.state)("Connected again"));

    (output.state)("Started");
    let (running, mut ended) = oneshot::channel::<()>();
    let attempt = thread::Builder::new().name("tunnel".to_owned()).spawn({
      let tunnel = Arc::clone(&tunnel);
      move || {
        // It goes at the end, also after a panic.
        let _running = running;
        tunnel.connect(|_| (output.state)("Connected"))
      }
    })?;
    let why = tokio::select! {
      _ = &mut ended => None,
      () = tokio::time::sleep(time) => Some("The time is over"),
      () = by_hand => Some("Stopped by hand"),
    };
    if let Some(why) = why {
      (output.state)(why);
      tunnel.disconnect();
      let _ = ended.await;
    }
    let end = attempt.join();
    let end = end.map_err(|_| io::Error::other("the thread of the tunnel panicked"))?;

    let esp = tunnel.esp_counters();
    (output.state)(&format!(
      "Over ESP {} datagrams came and {} went, with {} answers to {} probes",
      esp.received, esp.sent, esp.answers, esp.probes
    ));
    let error = tunnel.last_error_line();
    let error = error.map_or(String::new(), |error| format!(", the last error was: {error}"));
    (output.state)(&format!("The end: {end:?}{error}"));
    Ok(end)
  }

  #[cfg(test)]
  mod tests {
    use std::{future::pending, sync::Mutex};

    use gp_testgw::{At, ConfigTemplate, Device, Fault, Gateway, certs::pin, device::pair, scenario::DeviceKnobs};
    use gpst::{ScriptReason, ScriptStatus, Setup};

    use super::*;

    const COOKIE: &str = "authcookie=0123456789abcdef&user=jdoe";

    fn given(text: &str) -> Result<Options, String> {
      options(text.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn it_ends_after_two_minutes_unless_told_otherwise() {
      let usual = given("--from file").unwrap();
      assert_eq!(
        (usual.from, usual.time, usual.journal, usual.rekey),
        ("file".into(), Duration::from_secs(120), None, RekeyPolicy::OnLoss)
      );
      let all = given("--for 5 --journal folder --timed-rekey --from file").unwrap();
      assert_eq!(
        (all.time, all.journal, all.rekey),
        (Duration::from_secs(5), Some("folder".into()), RekeyPolicy::Gateway)
      );
    }

    #[test]
    fn a_wrong_option_is_refused() {
      for text in [
        "",
        "--for 5",
        "--from",
        "--from file --for",
        "--from file --for -1",
        "--from file --for soon",
        "--from file --server gw.example.com",
        "--from file --route 0.0.0.0/0",
        "--from file other",
      ] {
        assert!(given(text).is_err(), "{text} is taken");
      }
    }

    #[test]
    fn the_file_of_serve_is_read() {
      let read = access("port=4433\nudp_port=4501\npin=pin-sha256:abc=\ncookie=authcookie=1&user=jdoe\n");
      let Access { port, pin, cookie } = read.unwrap_or_else(|error| panic!("{error}"));
      assert_eq!(
        (port, pin.as_str(), cookie.as_str()),
        (4433, "pin-sha256:abc=", "authcookie=1&user=jdoe")
      );
    }

    #[test]
    fn a_file_that_is_not_whole_is_refused_without_its_secret() {
      for (text, missing) in [
        ("", "port="),
        ("port=1\npin=p\n", "cookie="),
        ("port=1\npin=p\ncookie=\n", "cookie="),
        ("port=1\ncookie=secret\n", "pin="),
        ("port=1\nport=2\npin=p\ncookie=secret\n", "port="),
        ("port=0\npin=p\ncookie=secret\n", "The port"),
        ("port=secret\npin=p\ncookie=secret\n", "The port"),
        ("server=gw.example.com\npin=p\ncookie=secret\n", "port="),
      ] {
        let error = access(text).err().unwrap_or_else(|| panic!("{text:?} is taken"));
        assert!(
          error.contains(missing) && !error.contains("secret"),
          "{text:?}: {error}"
        );
      }
    }

    #[test]
    fn the_clock_shows_the_time_of_the_day() {
      let now = clock();
      let shape: String = now.chars().map(|c| if c.is_ascii_digit() { '0' } else { c }).collect();
      assert_eq!(shape, "00:00:00.000", "{now}");
    }

    /// The network of a tunnel without an adapter, and what pings through it.
    fn sockets(gateway: &Gateway, setup: Option<Arc<dyn Setup>>) -> (Network, Device) {
      let (ours, theirs) = pair().unwrap();
      let device = Device::start(theirs, gateway.started(), &DeviceKnobs::default()).unwrap();
      let network = Network::Injected {
        fd: ours.into(),
        script: setup,
      };
      (network, device)
    }

    fn to(gateway: &Gateway) -> Access {
      let lines = format!(
        "port={}\npin={}\ncookie={COOKIE}\n",
        gateway.port(),
        pin(&gateway.certificates().valid.cert)
      );
      access(&lines).unwrap_or_else(|error| panic!("{error}"))
    }

    fn block_on<T>(test: impl Future<Output = T>) -> T {
      let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
      runtime.unwrap().block_on(test)
    }

    fn on_an_adapter() -> gp_testgw::Setup {
      gp_testgw::Setup::default().config(|_| ConfigTemplate::on_an_adapter())
    }

    struct Reasons(Mutex<Vec<ScriptReason>>);

    impl Setup for Reasons {
      fn run(&self, reason: ScriptReason, _env: &gpst::Env) -> ScriptStatus {
        self.0.lock().unwrap().push(reason);
        ScriptStatus::Exited(0)
      }
    }

    /// The one test with the log, which has the lines of all tests.
    #[test]
    fn it_tells_the_states_and_no_secret_and_ends_after_its_time() {
      static STATES: Mutex<Vec<String>> = Mutex::new(Vec::new());
      static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
      static OUTPUT: Output = Output {
        state: |text| STATES.lock().unwrap().push(text.to_owned()),
        log: |text| LOG.lock().unwrap().push(text.to_owned()),
      };
      log::set_logger(&OUTPUT).unwrap();
      log::set_max_level(LevelFilter::Info);
      let rekey = Duration::from_secs(2);
      let gateway = Gateway::start(on_an_adapter().config(|config| config.rekey_every(rekey)));
      let reasons = Arc::new(Reasons(Mutex::default()));
      let (network, device) = sockets(&gateway, Some(Arc::clone(&reasons) as _));
      let start = Instant::now();
      let end = block_on(run(
        to(&gateway),
        RekeyPolicy::Gateway,
        network,
        rekey * 3 / 2,
        pending(),
        &OUTPUT,
      ))
      .unwrap();
      assert_eq!(end, ConnectEnd::Cancelled);
      assert!(start.elapsed() >= rekey * 3 / 2);
      assert!(!device.stop().answers.is_empty());

      let states = STATES.lock().unwrap().clone();
      let mut from = 0;
      for state in [
        "Started",
        "Over ESP",
        "Connected",
        "Rekey 1 by policy",
        "Connected again",
        "The time is over",
        "Over ESP ",
        "The end: Cancelled",
      ] {
        let found = states[from..].iter().position(|told| told.starts_with(state));
        from += 1 + found.unwrap_or_else(|| panic!("no {state} from {from} in {states:#?}"));
      }
      let log = LOG.lock().unwrap().clone();
      assert!(log.iter().any(|line| line.contains("Logout successful")), "{log:#?}");
      for line in states.iter().chain(&log) {
        assert!(!line.contains("0123456789abcdef") && !line.contains("jdoe"), "{line}");
      }
      use ScriptReason::{AttemptReconnect, Connect, Disconnect, PreInit, Reconnect};
      let reasons = reasons.0.lock().unwrap().clone();
      assert_eq!(reasons, [PreInit, Connect, AttemptReconnect, Reconnect, Disconnect]);
      assert_eq!(gateway.records().violations, Vec::<String>::new());
    }

    #[test]
    fn a_stop_by_hand_logs_out_at_once() {
      static OUTPUT: Output = Output {
        state: |_| (),
        log: |_| (),
      };
      let gateway = Gateway::start(on_an_adapter());
      let (network, _device) = sockets(&gateway, None);
      let by_hand = async { tokio::time::sleep(Duration::from_secs(1)).await };
      let long = Duration::from_secs(600);
      let end = block_on(run(
        to(&gateway),
        RekeyPolicy::default(),
        network,
        long,
        by_hand,
        &OUTPUT,
      ));
      assert_eq!(end.unwrap(), ConnectEnd::Cancelled);
    }

    #[test]
    fn it_ends_with_the_tunnel_and_says_why() {
      static STATES: Mutex<Vec<String>> = Mutex::new(Vec::new());
      static OUTPUT: Output = Output {
        state: |text| STATES.lock().unwrap().push(text.to_owned()),
        log: |_| (),
      };
      let session = on_an_adapter().config(|config| config.rekey_every(Duration::from_secs(1)));
      let gateway = Gateway::start(session.fault(Fault::SessionEnded {
        from: At::Config(1, Duration::ZERO),
      }));
      let (network, _device) = sockets(&gateway, None);
      let long = Duration::from_secs(600);
      let end = block_on(run(
        to(&gateway),
        RekeyPolicy::Gateway,
        network,
        long,
        pending(),
        &OUTPUT,
      ))
      .unwrap();
      assert_eq!(end, ConnectEnd::Exited(-1));
      let states = STATES.lock().unwrap().clone();
      let last = states.last().unwrap();
      assert!(last.contains("the last error was: Reconnect failed"), "{states:#?}");
    }

    /// The network that the program gives the tunnel refuses it before anything is
    /// made. So no adapter is asked for, not even the one of this test.
    #[test]
    fn a_gateway_that_wants_more_than_the_range_gets_no_tunnel() {
      static STATES: Mutex<Vec<String>> = Mutex::new(Vec::new());
      static OUTPUT: Output = Output {
        state: |text| STATES.lock().unwrap().push(text.to_owned()),
        log: |_| (),
      };
      let folder = tempfile::tempdir().unwrap();
      let machine = Machine::start(&Folder::at(folder.path()).unwrap(), TestNetwork { cards: Vec::new() }).unwrap();
      let machine: Arc<dyn Setup> = Arc::new(machine);
      let configurations: [fn(ConfigTemplate) -> ConfigTemplate; 3] = [
        |config| ConfigTemplate {
          access_routes: Vec::new(),
          ..config
        },
        |config| ConfigTemplate {
          access_routes: vec!["198.18.0.0/15".into(), "10.0.0.0/8".into()],
          ..config
        },
        |config| ConfigTemplate {
          dns: vec!["198.18.0.53".into()],
          ..config
        },
      ];
      for configuration in configurations {
        let gateway = Gateway::start(on_an_adapter().config(configuration));
        let (network, _device) = sockets(&gateway, Some(Arc::clone(&machine)));
        let long = Duration::from_secs(600);
        let end = block_on(run(
          to(&gateway),
          RekeyPolicy::default(),
          network,
          long,
          pending(),
          &OUTPUT,
        ))
        .unwrap();
        let states = std::mem::take(&mut *STATES.lock().unwrap());
        assert!(end.local_setup_failed(), "{end:?}, {states:#?}");
        let last = states.last().unwrap();
        assert!(last.contains("this run is not allowed to set"), "{states:#?}");
        assert!(!states.iter().any(|state| state == "Connected"), "{states:#?}");
      }
    }

    /// Against the program itself: `SERVE_FILE` names what its `--to` wrote.
    #[test]
    #[ignore = "needs a serve that runs"]
    fn the_file_of_a_serve_that_runs_leads_to_it() {
      let text = fs::read_to_string(std::env::var_os("SERVE_FILE").unwrap()).unwrap();
      let access = access(&text).unwrap_or_else(|error| panic!("{error}"));
      let (ours, theirs) = pair().unwrap();
      let device = Device::start(theirs, Instant::now(), &DeviceKnobs::default()).unwrap();
      let network = Network::Injected {
        fd: ours.into(),
        script: None,
      };
      let time = Duration::from_secs(std::env::var("SERVE_FOR").unwrap().parse().unwrap());
      let _ = log::set_logger(&CONSOLE);
      log::set_max_level(LevelFilter::Info);
      let end = block_on(run(access, RekeyPolicy::Gateway, network, time, pending(), &CONSOLE)).unwrap();
      let device = device.stop();
      println!(
        "{} of {} pings were answered, {end:?}",
        device.answers.len(),
        device.sent.len()
      );
    }
  }
}
