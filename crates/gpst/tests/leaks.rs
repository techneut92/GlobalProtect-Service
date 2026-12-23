//! An attempt leaves nothing behind, however it ends. A process of its own,
//! as it counts what the whole process has.
// It counts what Linux shows of a process in /proc.
#![cfg(unix)]

#[allow(dead_code)]
#[path = "l3/logs.rs"]
mod logs;
#[allow(dead_code)]
#[path = "l3/support.rs"]
mod support;

use std::{fs, io::ErrorKind, process::Command, sync::Arc, thread};

use gp_testgw::{
  Certificates, Conns, Fault, Gateway, RequestKind, Setup, Suite,
  proxy::{Proxy, ProxyFault, ProxyKind, ProxySetup},
};
use gpst::{ConnectEnd, Network, Transport, Tunnel};
use support::{Run, Script, Seen, client, wait};

/// The descriptors, threads and children of this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
  descriptors: usize,
  threads: usize,
  children: usize,
}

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

  let hip = gateway(Setup::tls_only().fault(Fault::HipReportNeeded));
  let wrapper = Script::new("echo $$ > \"$DIR/pid\"; sleep 60");
  let run = Run::start(&hip, |spec, _| spec.hip = Some(wrapper.hip()));
  run.wait("the wrapper", || (!wrapper.read("pid").is_empty()).then_some(()));
  stop(run);

  // Up, once with a script and once with a program.
  let script = Script::new("true");
  for (setup, transport) in [
    (Setup::esp(Suite::Aes128Gcm16), Transport::Esp),
    (Setup::tls_only(), Transport::Tls),
  ] {
    let gateway = gateway(setup);
    let run = Run::start(&gateway, |spec, _| script.beside(&mut spec.network));
    stop_up(run, transport);
    let program = "exec sleep 60".to_owned();
    let run = Run::start(&gateway, |spec, _| spec.network = Network::Script { program });
    stop_up(run, transport);
    // One that never runs.
    let (spec, hooks, _device) = client(&gateway, gateway.port());
    drop(Tunnel::with_test_hooks(spec, hooks).unwrap());
  }
}

/// That [`held`] counts one more of each.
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

#[test]
fn an_attempt_leaves_nothing_behind() {
  counts();
  let certificates = Arc::new(Certificates::issue());
  // What is set up once for the process stays.
  attempts(&certificates, 0);
  let before = held();
  assert_eq!(before.children, 0);
  for how in 0..6 {
    attempts(&certificates, how);
  }
  wait("the same as before", || {
    let now = held();
    let more = now.descriptors > before.descriptors || now.threads > before.threads || now.children > 0;
    (!more).then_some(())
  });
}
