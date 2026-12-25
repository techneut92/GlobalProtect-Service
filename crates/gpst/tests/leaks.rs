//! An attempt leaves nothing behind, however it ends. A process of its own,
//! as it counts what the whole process has.

#[allow(dead_code)]
#[path = "l3/logs.rs"]
mod logs;
#[allow(dead_code)]
#[path = "l3/support.rs"]
mod support;

use std::{
  fs,
  sync::Arc,
  thread,
  time::{Duration, Instant},
};
#[cfg(unix)]
use std::{io::ErrorKind, process::Command};

use gp_testgw::{
  Certificates, Conns, Fault, Gateway, RequestKind, Setup, Suite,
  proxy::{Proxy, ProxyFault, ProxyKind, ProxySetup},
};
#[cfg(unix)]
use gpst::Network;
#[cfg(windows)]
use gpst::ScriptStatus;
use gpst::{ConnectEnd, Transport, Tunnel};
use support::{Run, Script, Seen, client, wait};

/// The descriptors, threads and children of this process. On Windows the
/// descriptors are handles, and no attempt starts a child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
  descriptors: usize,
  threads: usize,
  children: usize,
}

#[cfg(unix)]
fn held() -> Held {
  let count = |path: &str| fs::read_dir(path).unwrap().count();
  let children = fs::read_dir("/proc/self/task").unwrap().map(|task| {
    let task = task.unwrap().path();
    match fs::read_to_string(task.join("children")) {
      Ok(children) => children.split_whitespace().count(),
      // A thread that ended meanwhile, whose children another one has now.
      Err(error) if error.kind() == ErrorKind::NotFound && !task.exists() => 0,
      Err(error) => panic!("the children of {}: {error}", task.display()),
    }
  });
  Held {
    children: children.sum(),
    descriptors: count("/proc/self/fd"),
    threads: count("/proc/self/task"),
  }
}

#[cfg(windows)]
fn held() -> Held {
  use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
  use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::{
      Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
      },
      Threading::{GetCurrentProcess, GetProcessHandleCount},
    },
  };

  let mut handles = 0;
  // SAFETY: the handle of this process is always valid, and the call writes one
  // number.
  let counted = unsafe { GetProcessHandleCount(GetCurrentProcess(), &raw mut handles) };
  assert_ne!(counted, 0, "{}", std::io::Error::last_os_error());

  // SAFETY: takes numbers only.
  let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
  assert_ne!(snapshot, INVALID_HANDLE_VALUE, "{}", std::io::Error::last_os_error());
  // SAFETY: the handle is ours, and is closed here only.
  let _closes = unsafe { OwnedHandle::from_raw_handle(snapshot) };
  // It has the threads of the whole system.
  let mut thread = THREADENTRY32 {
    dwSize: size_of::<THREADENTRY32>() as u32,
    ..THREADENTRY32::default()
  };
  let mut threads = 0;
  // SAFETY: the snapshot is open, and the entry tells its size.
  let mut more = unsafe { Thread32First(snapshot, &raw mut thread) };
  while more != 0 {
    threads += usize::from(thread.th32OwnerProcessID == std::process::id());
    // SAFETY: as above.
    more = unsafe { Thread32Next(snapshot, &raw mut thread) };
  }
  Held {
    descriptors: handles as usize,
    threads,
    children: 0,
  }
}

/// Ends one attempt per stage it can be in.
fn attempts(certificates: &Arc<Certificates>, how: usize) {
  let gateway = |setup| Gateway::with_certificates(setup, Arc::clone(certificates));
  // The owner goes, which stops it, see `Drop` of `Run`.
  let leave = |run: Run| {
    let tunnel = Arc::downgrade(&run.tunnel);
    drop(run);
    wait("the attempt ends", || (tunnel.strong_count() == 0).then_some(()));
  };
  let stop = |run: Run| match how % 3 {
    0 => assert_eq!(run.disconnect().end, ConnectEnd::Cancelled),
    1 => {
      run.tunnel.pause();
      assert!(matches!(run.ended().end, ConnectEnd::Exited(_)));
    }
    _ => leave(run),
  };
  // One that is up goes on after a pause, over TLS on a new connection.
  let stop_up = |run: Run, transport| {
    run.carries(transport);
    run.tunnel.pause();
    let reconnects = if transport == Transport::Tls { 2 } else { 1 };
    run.wait("the tunnel after the pause", || {
      (run.count(&Seen::Reconnected) == reconnects).then_some(())
    });
    run.carries(transport);
    if how.is_multiple_of(2) {
      assert_eq!(run.disconnect().end, ConnectEnd::Cancelled);
    } else {
      leave(run);
    }
  };

  for silence in [
    Fault::SilentHandshake {
      connections: Conns::All,
    },
    Fault::silent_at(RequestKind::Getconfig),
  ] {
    let gateway = gateway(Setup::tls_only().fault(silence));
    let run = Run::start(&gateway, |_, _| ());
    run.wait("the gateway keeps silent", || {
      gateway.records().connections.first()?.silent
    });
    stop(run);
  }

  let behind = gateway(Setup::tls_only());
  let proxy = Proxy::start(ProxySetup::new(ProxyKind::Http).fault(ProxyFault::Silent), &behind);
  let run = Run::start(&behind, |spec, hooks| {
    spec.proxy = Some(gpst::Proxy::parse(&proxy.url()).unwrap());
    let address = proxy.address();
    hooks.resolve = Some(Arc::new(move |_, _| Ok(vec![address])));
  });
  run.wait("the proxy keeps silent", || {
    (!proxy.records().connections.is_empty()).then_some(())
  });
  stop(run);

  #[cfg(unix)]
  {
    let hip = gateway(Setup::tls_only().fault(Fault::HipReportNeeded));
    let wrapper = Script::new("echo $$ > \"$DIR/pid\"; sleep 60");
    let run = Run::start(&hip, |spec, _| spec.hip = Some(wrapper.hip()));
    run.wait("the wrapper", || (!wrapper.read("pid").is_empty()).then_some(()));
    stop(run);
  }

  // Up, once with a script and once with a program, which Windows does not have.
  #[cfg(unix)]
  let script = Script::new("true");
  for (setup, transport) in [
    (Setup::esp(Suite::Aes128Gcm16), Transport::Esp),
    (Setup::tls_only(), Transport::Tls),
  ] {
    let gateway = gateway(setup);
    #[cfg(windows)]
    let script = Script::new(|script, reason, _| {
      script.append("log", &format!("{}\n", reason.name()));
      ScriptStatus::Exited(0)
    });
    let run = Run::start(&gateway, |spec, _| script.beside(&mut spec.network));
    stop_up(run, transport);
    #[cfg(windows)]
    {
      let log = script.read("log");
      assert!(
        log.starts_with("pre-init\nconnect\n") && log.ends_with("\ndisconnect\n"),
        "{log}"
      );
    }
    #[cfg(unix)]
    {
      let program = "exec sleep 60".to_owned();
      let run = Run::start(&gateway, |spec, _| spec.network = Network::Script { program });
      stop_up(run, transport);
    }
    // One that never runs.
    let (spec, hooks, _device) = client(&gateway, gateway.port());
    drop(Tunnel::with_test_hooks(spec, hooks).unwrap());
  }
}

/// That [`held`] counts one more of each.
#[cfg(unix)]
fn counts() {
  let before = held();
  let file = fs::File::open("/dev/null").unwrap();
  let descriptors = before.descriptors + 1;
  assert_eq!(held(), Held { descriptors, ..before });
  drop(file);

  let (go_on, wait) = std::sync::mpsc::channel::<()>();
  let thread = thread::spawn(move || {
    // One of another thread than this counts too.
    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let _ = wait.recv();
    child.kill().unwrap();
    child.wait().unwrap();
  });
  support::wait("a thread and a child more", || {
    let more = Held {
      threads: before.threads + 1,
      children: before.children + 1,
      ..before
    };
    (held() == more).then_some(())
  });
  drop(go_on);
  thread.join().unwrap();
  support::wait("the same as before", || (held() == before).then_some(()));
}

#[cfg(windows)]
fn counts() {
  let before = held();
  let file = fs::File::open(std::env::current_exe().unwrap()).unwrap();
  let descriptors = before.descriptors + 1;
  assert_eq!(held(), Held { descriptors, ..before });
  drop(file);

  let (go_on, wait) = std::sync::mpsc::channel::<()>();
  let thread = thread::spawn(move || {
    let _ = wait.recv();
  });
  support::wait("a thread more", || (held().threads == before.threads + 1).then_some(()));
  drop(go_on);
  thread.join().unwrap();
  support::wait("the same as before", || (held() == before).then_some(()));
}

/// Whether nothing is left beyond `before`. What ends with an attempt may take a
/// moment to go.
fn nothing_beyond(before: Held) -> bool {
  let deadline = Instant::now() + Duration::from_secs(5);
  loop {
    let now = held();
    if now.descriptors <= before.descriptors && now.threads <= before.threads && now.children == 0 {
      return true;
    }
    if Instant::now() > deadline {
      eprintln!("{before:?} became {now:?}");
      return false;
    }
    thread::sleep(Duration::from_millis(1));
  }
}

#[test]
fn an_attempt_leaves_nothing_behind() {
  counts();
  let certificates = Arc::new(Certificates::issue());
  attempts(&certificates, 0);
  // What is set up once for the process stays, and some of it comes late: on
  // Windows with OpenSSL 4.1 one handle in the sixth round, and none in the
  // thirty after it. What an attempt leaves behind comes again each time.
  let clean = (0..3).any(|_| {
    let before = held();
    assert_eq!(before.children, 0);
    for how in 0..6 {
      attempts(&certificates, how);
    }
    nothing_beyond(before)
  });
  assert!(clean, "each time six rounds left something behind");
}
