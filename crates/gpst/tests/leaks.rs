//! An attempt leaves nothing behind, however it ends. A process of its own,
//! as it counts what the whole process has.

#[allow(dead_code)]
#[path = "l3/logs.rs"]
mod logs;
#[allow(dead_code)]
#[path = "l3/support.rs"]
mod support;

use std::{fs, sync::Arc};

use gp_testgw::{Certificates, Conns, Fault, Gateway, RequestKind, Setup, Suite};
use gpst::{ConnectEnd, Network, Tunnel};
use support::{Run, Script, client, wait};

/// The descriptors, threads and children of this process.
#[derive(Debug)]
struct Held {
  descriptors: usize,
  threads: usize,
  children: usize,
}

fn held() -> Held {
  let count = |path: &str| fs::read_dir(path).unwrap().count();
  let children = fs::read_dir("/proc/self/task").unwrap().map(|task| {
    let children = task.unwrap().path().join("children");
    fs::read_to_string(children)
      .unwrap_or_default()
      .split_whitespace()
      .count()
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
  let stop = |run: Run| match how % 3 {
    0 => assert_eq!(run.disconnect().end, ConnectEnd::Cancelled),
    1 => {
      run.tunnel.pause();
      assert!(matches!(run.ended().end, ConnectEnd::Exited(_)));
    }
    // The owner goes, which stops it, see `Drop` of `Run`.
    _ => {
      let tunnel = Arc::downgrade(&run.tunnel);
      drop(run);
      wait("the attempt ends", || (tunnel.strong_count() == 0).then_some(()));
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

  let hip = gateway(Setup::tls_only().fault(Fault::HipReportNeeded));
  let wrapper = Script::new("echo $$ > \"$DIR/pid\"; sleep 60");
  let run = Run::start(&hip, |spec, _| spec.hip = Some(wrapper.hip()));
  run.wait("the wrapper", || (!wrapper.read("pid").is_empty()).then_some(()));
  stop(run);

  // Up, once with a script and once with a program.
  let script = Script::new("true");
  for setup in [Setup::esp(Suite::Aes128Gcm16), Setup::tls_only()] {
    let gateway = gateway(setup);
    let run = Run::start(&gateway, |spec, _| script.beside(&mut spec.network));
    run.up();
    run.disconnect();
    let program = "exec sleep 60".to_owned();
    let run = Run::start(&gateway, |spec, _| spec.network = Network::Script { program });
    run.up();
    run.disconnect();
    // One that never runs.
    let (spec, hooks, _device) = client(&gateway, gateway.port());
    drop(Tunnel::with_test_hooks(spec, hooks).unwrap());
  }
}

#[test]
fn an_attempt_leaves_nothing_behind() {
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
