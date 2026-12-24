//! The vpnc-script, and a program in the place of the device (design §5.1,
//! §5.3).

use std::{collections::BTreeMap, fs, path::Path, time::Duration};
#[cfg(unix)]
use std::{
  os::{
    fd::FromRawFd as _,
    unix::{net::UnixDatagram, process::CommandExt as _},
  },
  process::{Command, Stdio},
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  thread,
};

use gp_testgw::{Answer, Conns, Fault, Gateway, RequestKind, Setup, device::pair};
#[cfg(windows)]
use gp_testgw::{ConfigTemplate, certs::pin};
#[cfg(unix)]
use gp_testgw::{Device, Suite, scenario::DeviceKnobs};
#[cfg(unix)]
use gpst::Network;
use gpst::{ConnectEnd, Transport, Tunnel};
#[cfg(windows)]
use gpst::{ScriptReason, ScriptStatus};
#[cfg(windows)]
use gpst_windows::plan::Plan;
use log::Level;

use crate::support::{Run, Script, Seen, client, limits};
#[cfg(unix)]
use crate::{
  load,
  mini::{Mini, flood},
  support::wait,
};

/// What `env -0` wrote, less what the shell sets itself.
fn environment(text: &str) -> BTreeMap<String, String> {
  let vars = text.split('\0').filter_map(|var| var.split_once('='));
  vars
    .filter(|(name, _)| !matches!(*name, "PWD" | "OLDPWD" | "SHLVL" | "_"))
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

/// [`environment`] less what this process has as well.
fn added(text: &str) -> BTreeMap<String, String> {
  let mut added = environment(text);
  added.retain(|name, value| std::env::var(name.as_str()).as_ref() != Ok(value));
  added
}

/// The part of `env-differences.txt` for a document, or nothing.
fn differences<'a>(text: &'a str, document: &str) -> &'a str {
  let mut blocks = text.split("\n\n");
  let found = blocks.find_map(|block| block.strip_prefix("document ")?.strip_prefix(document));
  found.filter(|rest| rest.starts_with('\n')).unwrap_or_default()
}

/// The user's MTU and the variables of a golden vector, a later one in the
/// place of an earlier one (`gpst-core/tests/vectors/README.md`).
fn captured(vector: &str) -> (u32, BTreeMap<String, String>) {
  let mut env = BTreeMap::new();
  let mut mtu = 0;
  for line in vector.lines() {
    if let Some(var) = line.strip_prefix("env ") {
      let (name, value) = var.split_once('=').unwrap();
      let value = value
        .replace("\\n", "\n")
        .replace("{pid}", &std::process::id().to_string());
      assert!(!value.contains('\\'), "another escape in {line}");
      env.insert(name.to_owned(), value);
    } else if let Some(value) = line.strip_prefix("user-mtu ") {
      mtu = value.parse().unwrap_or_default();
    }
  }
  env.remove("VPNFD");
  (mtu, env)
}

#[test]
fn the_script_gets_the_environment_of_the_golden_vectors() {
  let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../gpst-core/tests/vectors");
  let differ = fs::read_to_string(vectors.join("env-differences.txt")).unwrap();
  let mut documents = 0;
  for file in fs::read_dir(vectors.join("getconfig")).unwrap() {
    let file = file.unwrap().path();
    let name = file.file_stem().unwrap().to_str().unwrap();
    let vector = fs::read_to_string(vectors.join("env").join(format!("{name}.txt"))).unwrap();
    let (mtu, expected) = captured(&(vector + differences(&differ, name)));
    let document = Fault::Answer {
      request: RequestKind::Getconfig,
      connections: Conns::All,
      opening_only: false,
      times: None,
      answer: Answer::Body(fs::read_to_string(&file).unwrap()),
    };
    let gateway = Gateway::start(Setup::default().fault(document));
    #[cfg(unix)]
    let script = Script::new("env -0 > \"$DIR/$reason\"");
    #[cfg(windows)]
    let script = Script::new(|script, reason, env| {
      script.append_env(reason.name(), reason, env, "\0");
      ScriptStatus::Exited(0)
    });
    let run = Run::start(&gateway, |spec, hooks| {
      spec.mtu = mtu;
      script.beside(&mut spec.network);
      // The document's ports are no socket of this gateway.
      hooks.limits = limits(|limits| limits.esp_wait = Duration::from_millis(20));
    });
    run.up();
    run.disconnect();
    for reason in ["pre-init", "connect", "disconnect"] {
      let mut env = added(&script.read(reason));
      assert_eq!(env.remove("reason").as_deref(), Some(reason));
      let device = env.remove("TUNDEV");
      assert_eq!(device.is_some(), reason != "pre-init", "{name}: {reason}");
      assert_eq!(env, expected, "{name}: {reason}");
    }
    documents += 1;
  }
  assert_eq!(documents, 10);
}

#[test]
fn scripts_run_one_after_another_at_their_times() {
  let gateway = Gateway::start(Setup::tls_only().strict());
  #[cfg(unix)]
  let script = Script::new("echo \"begin $reason\" >> \"$DIR/log\"; sleep 0.02; echo \"end $reason\" >> \"$DIR/log\"");
  #[cfg(windows)]
  let script = Script::new(|script, reason, _| {
    script.append("log", &format!("begin {}\n", reason.name()));
    std::thread::sleep(Duration::from_millis(20));
    script.append("log", &format!("end {}\n", reason.name()));
    ScriptStatus::Exited(0)
  });
  let run = Run::start(&gateway, |spec, _| script.beside(&mut spec.network));
  run.up();
  run.tunnel.pause();
  run.wait_line("Tunnel re-established");
  assert_eq!(run.count(&Seen::Reconnected), 2, "at the pause, and when it is done");
  run.disconnect();
  let mut expected = String::new();
  for reason in ["pre-init", "connect", "attempt-reconnect", "reconnect", "disconnect"] {
    expected.push_str(&format!("begin {reason}\nend {reason}\n"));
  }
  assert_eq!(script.read("log"), expected);
}

#[test]
fn a_cancel_waits_for_the_script_that_runs() {
  let gateway = Gateway::start(Setup::tls_only().strict());
  #[cfg(unix)]
  let script = Script::new(
    "echo \"$reason\" >> \"$DIR/log\"\n\
     if [ $reason = connect ]; then while [ -d \"$DIR\" ] && [ ! -e \"$DIR/go\" ]; do sleep 0.01; done; echo done >> \"$DIR/log\"; fi",
  );
  #[cfg(windows)]
  let script = Script::new(|script, reason, _| {
    script.append("log", &format!("{}\n", reason.name()));
    if reason == ScriptReason::Connect {
      script.wait_for("go");
      script.append("log", "done\n");
    }
    ScriptStatus::Exited(0)
  });
  let run = Run::start(&gateway, |spec, hooks| {
    script.beside(&mut spec.network);
    hooks.slow_script = Some(Duration::from_millis(20));
  });
  run.wait("the connect script", || {
    script.read("log").contains("connect").then_some(())
  });
  run.tunnel.disconnect();
  let what = if cfg!(windows) {
    "setup of the network"
  } else {
    "vpnc-script"
  };
  run.wait_line(&format!("The {what} still runs (reason connect) after 0 s"));
  assert!(run.runs());
  assert_eq!(script.read("log"), "pre-init\nconnect\n");
  script.touch("go");
  let ended = run.ended();
  assert_eq!(ended.end, ConnectEnd::Cancelled);
  assert_eq!(script.read("log"), "pre-init\nconnect\ndone\ndisconnect\n");
  let slow = ended.lines.iter().filter(|line| line.text.contains("still runs"));
  assert_eq!(slow.count(), 1);
  assert!(!ended.seen.iter().any(|seen| matches!(seen, Seen::Up(_))));
  assert_eq!(gateway.records().count(RequestKind::Logout), 1);
}

#[cfg(unix)]
static INTERRUPTS: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
extern "C" fn count_interrupt(_: libc::c_int) {
  INTERRUPTS.fetch_add(1, Ordering::Relaxed);
}

/// Not a test: the client of the next one, which starts it. An interrupt
/// disconnects it, as it does gpclient. Its script is slow while there is a
/// file `hold-<reason>` in `GPST_TEST_CLIENT`.
#[cfg(unix)]
#[test]
#[ignore = "the client of another test, which starts it"]
fn the_client() {
  let Some(directory) = std::env::var_os("GPST_TEST_CLIENT") else {
    return;
  };
  let handler = count_interrupt as extern "C" fn(libc::c_int);
  // SAFETY: the handler only adds to an atomic.
  let before = unsafe { libc::signal(libc::SIGINT, handler as libc::sighandler_t) };
  assert_ne!(before, libc::SIG_ERR);
  let script = Script::new(&format!(
    "cd '{}' || exit 1\n\
     cut -d ' ' -f 5 /proc/$$/stat >> groups\n\
     echo \"begin $reason\" >> log\n\
     while [ -e \"hold-$reason\" ]; do sleep 0.01; done\n\
     echo \"end $reason\" >> log",
    Path::new(&directory).display()
  ));
  let gateway = Gateway::start(Setup::tls_only().strict());
  let run = Run::start(&gateway, |spec, _| script.beside(&mut spec.network));
  run.wait("an interrupt", || {
    (INTERRUPTS.load(Ordering::Relaxed) > 0).then_some(())
  });
  let ended = run.disconnect();
  assert!(
    !ended.lines.iter().any(|line| line.text.contains("vpnc-script")),
    "{:#?}",
    ended.lines
  );
  wait("the second interrupt", || {
    (INTERRUPTS.load(Ordering::Relaxed) == 2).then_some(())
  });
  assert_eq!(gateway.records().count(RequestKind::Logout), 1);
}

/// A Ctrl-C in a terminal is an interrupt for each process of the group.
/// Windows runs no process in the place of the script.
#[cfg(unix)]
#[test]
fn an_interrupt_of_the_clients_group_stops_no_script() {
  let directory = tempfile::tempdir().unwrap();
  let path = |name: &str| directory.path().join(name);
  let read = |name: &str| fs::read_to_string(path(name)).unwrap_or_default();
  for reason in ["connect", "disconnect"] {
    fs::write(path(&format!("hold-{reason}")), "").unwrap();
  }
  let output = fs::File::create(path("output")).unwrap();
  let mut client = Command::new(std::env::current_exe().unwrap())
    .args(["--ignored", "--exact", "--nocapture", "script::the_client"])
    .env("GPST_TEST_CLIENT", directory.path())
    .process_group(0)
    .stdin(Stdio::null())
    .stdout(output.try_clone().unwrap())
    .stderr(output)
    .spawn()
    .unwrap();
  let group = libc::pid_t::try_from(client.id()).unwrap();
  let mut interrupted = 0;
  let status = wait("the client ends", || {
    if let Some(status) = client.try_wait().unwrap() {
      return Some(status);
    }
    let reason = *["connect", "disconnect"].get(interrupted)?;
    if read("log").contains(&format!("begin {reason}\n")) {
      // SAFETY: the group of the client, which nobody has waited for.
      assert_eq!(unsafe { libc::kill(-group, libc::SIGINT) }, 0);
      fs::remove_file(path(&format!("hold-{reason}"))).unwrap();
      interrupted += 1;
    }
    None
  });
  assert!(status.success(), "{status}: {}", read("output"));
  assert_eq!(interrupted, 2);
  let whole = ["pre-init", "connect", "disconnect"].map(|reason| format!("begin {reason}\nend {reason}\n"));
  assert_eq!(read("log"), whole.concat());
  let groups = read("groups");
  assert_eq!(groups.lines().count(), 3);
  assert!(groups.lines().all(|script| script != group.to_string()), "{groups}");
}

#[test]
fn a_script_that_fails_is_told_and_no_more() {
  let gateway = Gateway::start(Setup::tls_only().strict());
  #[cfg(unix)]
  let script = Script::new("[ $reason != connect ] || exit 3");
  #[cfg(windows)]
  let script = Script::new(|_, reason, _| ScriptStatus::Exited(if reason == ScriptReason::Connect { 3 } else { 0 }));
  let run = Run::start(&gateway, |spec, _| script.beside(&mut spec.network));
  run.up();
  let device = run.ping(&gateway, Duration::from_millis(1));
  run.wait("an answer", || (!device.log().answers.is_empty()).then_some(()));
  let ended = run.disconnect();
  let line = if cfg!(windows) {
    "The setup of the network failed in part (connect)"
  } else {
    "The vpnc-script returned error 3 (connect)"
  };
  assert!(ended.has(Level::Warn, line), "{:#?}", ended.lines);
}

#[test]
fn no_script_runs_before_a_transport_carries() {
  let gateway = Gateway::start(Setup::tls_only().fault(Fault::silent_at(RequestKind::TunnelGet)));
  #[cfg(unix)]
  let script = Script::new("echo \"$reason\" >> \"$DIR/log\"");
  #[cfg(windows)]
  let script = Script::new(|script, reason, _| {
    script.append("log", &format!("{}\n", reason.name()));
    ScriptStatus::Exited(0)
  });
  let run = Run::start(&gateway, |spec, hooks| {
    script.beside(&mut spec.network);
    hooks.limits = limits(|limits| limits.exchange = Duration::from_millis(200));
    spec.reconnect_timeout = Duration::ZERO;
  });
  run.wait_line("did not answer");
  let ended = run.ended();
  assert_ne!(ended.end, ConnectEnd::Cancelled);
  assert_eq!(script.read("log"), "");
  assert!(!ended.seen.iter().any(|seen| matches!(seen, Seen::Up(_))));
}

/// What cannot set up the network ends the attempt, which takes back only what
/// `Connect` began. A script that starts always ends with a status instead.
#[cfg(windows)]
#[test]
fn a_setup_that_cannot_ends_the_attempt() {
  for (stops_at, runs) in [
    (ScriptReason::PreInit, "pre-init\n"),
    (ScriptReason::Connect, "pre-init\nconnect\ndisconnect\n"),
  ] {
    let gateway = Gateway::start(Setup::tls_only().strict());
    let script = Script::new(move |script, reason, _| {
      script.append("log", &format!("{}\n", reason.name()));
      if reason == stops_at {
        ScriptStatus::NotStarted("no address".to_owned())
      } else {
        ScriptStatus::Exited(0)
      }
    });
    let run = Run::start(&gateway, |spec, _| script.beside(&mut spec.network));
    let ended = run.ended();
    assert_eq!(ended.end, ConnectEnd::Exited(1), "{:#?}", ended.lines);
    let line = format!("The network cannot be set up ({}): no address", stops_at.name());
    assert_eq!(ended.tunnel.last_error_line(), Some(line));
    assert_eq!(script.read("log"), runs);
    assert!(!ended.seen.iter().any(|seen| matches!(seen, Seen::Up(_))));
    assert_eq!(gateway.records().count(RequestKind::Logout), 1);
  }
}

/// What `serve` of gp-testgw gives a client with a real adapter: a pin in the
/// place of a CA, and nothing that touches the machine outside its range.
#[cfg(windows)]
#[test]
fn a_gateway_for_an_adapter_stays_in_its_range() {
  let setup = Setup::default().strict().config(|_| ConfigTemplate::on_an_adapter());
  let gateway = Gateway::start(setup);
  let script = Script::new(|script, reason, env| {
    if reason == ScriptReason::Connect {
      let plan = Plan::read(env).unwrap();
      assert_eq!(plan.inclusions, ["198.18.0.0/15".parse().unwrap()]);
      let outside = plan.outside("198.18.0.0/15".parse().unwrap());
      script.append("outside", &format!("{outside:?}"));
    }
    ScriptStatus::Exited(0)
  });
  let run = Run::start(&gateway, |spec, hooks| {
    script.beside(&mut spec.network);
    hooks.roots = Some(Vec::new());
    spec.peer_cert_pin = Some(pin(&gateway.certificates().valid.cert));
  });
  run.carries(Transport::Esp);
  assert_eq!(run.up().ipv4.as_deref(), Some("198.18.0.2"));
  run.disconnect();
  assert_eq!(script.read("outside"), "[]");
}

/// Not a test: the program of the next one, which starts it. It hands the
/// tunnel's packets to the socket `test` of its directory, and back. Windows
/// has no program in the place of the device.
#[cfg(unix)]
#[test]
#[ignore = "the program of another test, which starts it"]
fn the_program() {
  let Some(directory) = std::env::var_os("GPST_TEST_PROGRAM") else {
    return;
  };
  let directory = Path::new(&directory);
  let starts = fs::read_to_string(directory.join("starts")).unwrap_or_default();
  fs::write(directory.join("starts"), format!("{starts}{}\n", std::process::id())).unwrap();
  let environment = std::env::vars().map(|(name, value)| format!("{name}={value}\0"));
  fs::write(directory.join("env"), environment.collect::<String>()).unwrap();
  let fd = std::env::var("VPNFD").unwrap().parse().unwrap();
  // SAFETY: the driver gave it for this program alone.
  let tun = unsafe { UnixDatagram::from_raw_fd(fd) };
  let test = UnixDatagram::bind(directory.join("program")).unwrap();
  test.connect(directory.join("test")).unwrap();
  let copy = |from: &UnixDatagram, to: &UnixDatagram| {
    let mut packet = vec![0; 65536];
    while let Ok(len) = from.recv(&mut packet) {
      if to.send(&packet[..len]).is_err() {
        return;
      }
    }
  };
  thread::scope(|scope| {
    scope.spawn(|| copy(&tun, &test));
    copy(&test, &tun);
  });
}

/// The command that starts [`the_program`] with `directory`.
#[cfg(unix)]
fn the_program_in(directory: &str) -> String {
  let me = std::env::current_exe().unwrap();
  format!(
    "GPST_TEST_PROGRAM='{directory}' exec '{}' --ignored --exact script::the_program",
    me.display()
  )
}

/// With a program in the place of the device, which Windows does not have.
#[cfg(unix)]
#[test]
fn a_script_tun_gets_the_packets_and_the_environment() {
  for ends_itself in [false, true] {
    let gateway = Gateway::start(Setup::esp(Suite::Aes128Gcm16).strict());
    let files = Script::new("");
    let directory = files.dir.path().display().to_string();
    let far = UnixDatagram::bind(files.dir.path().join("test")).unwrap();
    let program = the_program_in(&directory);
    let run = Run::start(&gateway, |spec, _| spec.network = Network::Script { program });
    assert_eq!(run.up().tun_iface.as_deref(), Some("(script)"));
    wait("the program", || far.connect(files.dir.path().join("program")).ok());
    let device = Device::start(far.try_clone().unwrap(), gateway.started(), &DeviceKnobs::default()).unwrap();
    let answers = |count: usize| {
      let before = device.log().answers.len();
      run.wait("answers", || {
        (device.log().answers.len() >= before + count).then_some(())
      });
    };
    answers(5);
    run.tunnel.pause();
    run.wait("the tunnel after the pause", || {
      (run.count(&Seen::Reconnected) == 1 && run.tunnel.transport() == Some(Transport::Esp)).then_some(())
    });
    answers(5);
    drop(device);

    let starts = files.read("starts");
    let pid = starts.trim().parse::<libc::pid_t>().expect("it has started once");
    let env = added(&files.read("env"));
    assert!(!env.contains_key("TUNDEV") && !env.contains_key("reason"));
    for (name, value) in [("INTERNAL_IP4_ADDRESS", "10.0.0.2"), ("VPNGATEWAY", "127.0.0.1")] {
      assert_eq!(env.get(name).map(String::as_str), Some(value));
    }
    let ended = if ends_itself {
      // SAFETY: the program this test has started, which its driver has not
      // waited for.
      assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
      let ended = run.ended();
      assert_eq!(ended.tunnel.last_error_line().as_deref(), Some("Tunnel script exited"));
      assert_eq!(ended.end, ConnectEnd::Exited(-libc::EPIPE));
      ended
    } else {
      run.disconnect()
    };
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "the program still runs");
    assert!(!ended.lines.iter().any(|line| line.text.contains("vpnc-script")));
    assert_eq!(gateway.records().count(RequestKind::Logout), 1);
  }
}

/// Its socket often shows the end of a program before the program does. Windows
/// has no such program.
#[cfg(unix)]
#[test]
fn a_program_that_ends_under_traffic_ends_the_attempt_as_a_program() {
  for reads in [true, false] {
    let gateway = Mini::start(None, flood(1000, Arc::default()));
    let files = Script::new("");
    let directory = files.dir.path().display().to_string();
    let far = UnixDatagram::bind(files.dir.path().join("test")).unwrap();
    let (mut spec, hooks, device) = load::client(&gateway);
    let program = if reads {
      the_program_in(&directory)
    } else {
      // The packets for it wait in the queue of the driver.
      format!("echo $$ > '{directory}/starts'; exec sleep 60")
    };
    spec.network = Network::Script { program };
    let run = Run::of(Tunnel::with_test_hooks(spec, hooks).unwrap(), device);
    run.up();
    // Takes what the program hands on, for as long as it does.
    far.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&taken);
    let over = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&over);
    let taker = thread::spawn(move || {
      while !done.load(Ordering::Relaxed) {
        if let Ok(len) = far.recv(&mut [0; 2000]) {
          assert_eq!(len, 1000);
          count.fetch_add(1, Ordering::Relaxed);
        }
      }
    });
    run.wait("the flood", || {
      let received = run.tunnel.statistics()?.rx_packets;
      (received > 1000 && (taken.load(Ordering::Relaxed) > 100) == reads).then_some(())
    });
    let pid = files.read("starts").trim().parse::<libc::pid_t>().unwrap();
    // SAFETY: the program this test has started, which its driver has not
    // waited for.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    let ended = run.ended();
    over.store(true, Ordering::Relaxed);
    taker.join().unwrap();
    assert_eq!(ended.end, ConnectEnd::Exited(-libc::EPIPE), "{:#?}", ended.lines);
    assert_eq!(ended.tunnel.last_error_line().as_deref(), Some("Tunnel script exited"));
    assert!(!ended.lines.iter().any(|line| line.text.contains("tun device")));
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "nobody has waited for it");
    gateway.stop();
  }
}

#[test]
fn a_device_whose_other_end_is_closed_ends_the_attempt() {
  let gateway = Gateway::start(Setup::tls_only().strict());
  let (spec, hooks, device) = client(&gateway, gateway.port());
  // A ping whose answer finds nobody. Only that shows the end of the device, so
  // it is closed before the tunnel is up and the ping can be answered.
  device.send(&gp_testgw::device::ping(0).packet()).unwrap();
  drop(device);
  let ended = Run::of(Tunnel::with_test_hooks(spec, hooks).unwrap(), pair().unwrap().0).ended();
  assert_eq!(ended.end, ConnectEnd::Exited(1), "{:#?}", ended.lines);
  assert!(ended.seen.iter().any(|seen| matches!(seen, Seen::Up(_))));
  assert_eq!(gateway.records().count(RequestKind::Logout), 1);
}
