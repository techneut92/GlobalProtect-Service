//! The HIP wrapper of an attempt (design §7.4). What it runs with is tested
//! in `hip.rs` of the crate.

use std::{
  fs::File,
  os::fd::AsRawFd as _,
  path::Path,
  time::{Duration, Instant},
};

use gp_testgw::{Fault, Gateway, RequestKind, Setup, Suite, records::Carrier};
use gpst::{ConnectEnd, Transport};

use crate::support::{CODE_INVALID, Run, Script, limits, wait};

const REPORT: &str = "<hip-report><md5-sum>0123456789abcdef0123456789abcdef</md5-sum></hip-report>";

fn asked_for_a_report(setup: Setup) -> Gateway {
  Gateway::start(setup.strict().fault(Fault::HipReportNeeded))
}

#[test]
fn the_wrapper_gets_its_arguments_and_its_report_is_sent() {
  let gateway = asked_for_a_report(Setup::tls_only());
  let wrapper = Script::new(&format!(
    "for arg in \"$@\"; do echo \"$arg\"; done > \"$DIR/args\"\necho \"$APP_VERSION\" > \"$DIR/version\"\n\
     echo '{REPORT}'"
  ));
  let run = Run::start(&gateway, |spec, _| {
    spec.hip = Some(wrapper.hip());
    spec.client_version = Some("6.2.1-9".into());
    spec.os_version = Some("Linux Example 1".into());
    spec.host_id = Some("host-1".into());
  });
  run.up();
  run.disconnect();
  let args = wrapper.read("args");
  let args = args.lines().collect::<Vec<_>>();
  let [options @ .., "--md5", md5] = &args[..] else {
    panic!("{args:?}");
  };
  let expected = [
    "--client-version",
    "6.2.1-9",
    "--client-os",
    "Linux",
    "--os-version",
    "Linux Example 1",
    "--host-id",
    "host-1",
    "--cookie",
    "portal=portal.example.com&user=jdoe&domain=EXAMPLE&preferred-ip=10.0.0.7&preferred-ipv6=fd00%3A%3A7&computer=host",
    "--client-ip",
    "10.0.0.2",
  ];
  // The two secret fields of the cookie are not among them.
  assert_eq!(options, expected);
  assert!(
    md5.len() == 32 && md5.bytes().all(|byte| byte.is_ascii_hexdigit()),
    "{md5}"
  );
  assert_eq!(wrapper.read("version"), "6.2.1-9\n");

  let records = gateway.stop();
  let first = [
    RequestKind::Getconfig,
    RequestKind::HipCheck,
    RequestKind::HipReport,
    RequestKind::TunnelGet,
  ];
  assert_eq!(records.requests_on(0), first);
  let body = String::from_utf8(records.connections[0].requests[2].http.body.clone()).unwrap();
  let report = "&client-ip=10.0.0.2&report=%3chip-report%3e%3cmd5-sum%3e0123456789abcdef";
  assert!(body.contains(report), "{body}");
}

#[test]
fn a_wrapper_that_fails_ends_the_first_setup() {
  let child = "sleep 60 & echo $! > \"$DIR/child\"; wait";
  for (body, end, line) in [
    (child, CODE_INVALID, "HIP script timed out after 1 s"),
    ("exit 7", CODE_INVALID, "HIP script returned non-zero status: 7"),
    (
      "yes",
      ConnectEnd::Exited(-libc::E2BIG),
      "HIP report exceeds the 4096-byte output limit.",
    ),
    ("true", CODE_INVALID, "HIP report is empty."),
  ] {
    let gateway = asked_for_a_report(Setup::tls_only());
    let wrapper = Script::new(body);
    let run = Run::start(&gateway, |spec, hooks| {
      spec.hip = Some(wrapper.hip());
      hooks.limits = limits(|limits| {
        limits.hip_run = Duration::from_secs(1);
        limits.hip_output = 4096;
      });
    });
    let ended = run.ended();
    assert_eq!(ended.end, end, "{body}: {:#?}", ended.lines);
    ended.position(line);
    if body == child {
      let pid = wrapper.read("child");
      wait("its child is gone", || {
        let state = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).unwrap_or_default();
        (state.is_empty() || state.contains(") Z ")).then_some(())
      });
    }
    assert_eq!(gateway.records().count(RequestKind::HipReport), 0);
  }

  let gateway = asked_for_a_report(Setup::tls_only());
  let run = Run::start(&gateway, |spec, _| {
    let mut wrapper = Script::new("").hip();
    wrapper.program = "/nonexistent/wrapper".into();
    spec.hip = Some(wrapper);
  });
  assert_eq!(run.ended().end, CODE_INVALID);
}

/// The check beside the tunnel, whose wrapper waits.
#[test]
fn a_slow_wrapper_does_not_stop_the_tunnel() {
  for (setup, transport, carrier) in [
    (Setup::esp(Suite::Aes256CbcSha256), Transport::Esp, Carrier::Esp),
    (Setup::tls_only(), Transport::Tls, Carrier::Tls),
  ] {
    let gateway = asked_for_a_report(setup);
    let wrapper = Script::new(&format!(
      "if [ -e \"$DIR/slow\" ]; then echo $$ > \"$DIR/runs\"; while [ -d \"$DIR\" ] && [ ! -e \"$DIR/go\" ]; do sleep 0.01; done; fi\n\
       echo '{REPORT}'"
    ));
    let run = Run::start(&gateway, |spec, _| {
      spec.hip = Some(wrapper.hip());
      spec.hip_interval = Duration::from_millis(100);
    });
    run.carries(transport);
    wrapper.touch("slow");
    run.wait("the slow wrapper", || (!wrapper.read("runs").is_empty()).then_some(()));
    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("200 answers", || (device.log().answers.len() >= 200).then_some(()));
    let before = gateway.records().count(RequestKind::HipReport);
    wrapper.touch("go");
    run.wait("its report", || {
      (gateway.records().count(RequestKind::HipReport) > before).then_some(())
    });
    assert_eq!(device.stop().other, 0);
    let records = gateway.records();
    assert!(records.data().all(|packet| packet.carrier == carrier));
    assert_eq!(
      records.count(RequestKind::TunnelGet),
      usize::from(transport == Transport::Tls)
    );
    run.disconnect();
  }
}

/// Holds up whoever opens a file, as a file system does that hangs: a lease,
/// which the kernel would take back after 45 s.
struct Hang(File);

impl Hang {
  fn on(path: &Path) -> Hang {
    // Of the kernel's, which the libc crate leaves out.
    const F_SETSIG: libc::c_int = 10;
    let hang = Hang(File::open(path).unwrap());
    // Told by a signal that does nothing by default, instead of SIGIO.
    assert_eq!(hang.control(F_SETSIG, libc::SIGURG), 0);
    // There is none while the wrapper runs.
    wait("the lease", || {
      (hang.control(libc::F_SETLEASE, libc::F_WRLCK) == 0).then_some(())
    });
    hang
  }

  fn control(&self, command: libc::c_int, argument: libc::c_int) -> libc::c_int {
    // SAFETY: these commands take a number, for a descriptor of ours.
    unsafe { libc::fcntl(self.0.as_raw_fd(), command, argument) }
  }

  fn holds_someone(&self) -> bool {
    self.control(libc::F_GETLEASE, 0) != libc::F_WRLCK
  }
}

#[test]
fn a_wrapper_whose_start_hangs_does_not_stop_the_tunnel() {
  for (setup, transport) in [
    (Setup::esp(Suite::Aes128Gcm16), Transport::Esp),
    (Setup::tls_only(), Transport::Tls),
  ] {
    let gateway = asked_for_a_report(setup);
    let wrapper = Script::new(&format!("echo '{REPORT}'"));
    let run = Run::start(&gateway, |spec, _| {
      spec.hip = Some(wrapper.hip());
      spec.hip_interval = Duration::from_millis(100);
    });
    run.carries(transport);
    let hang = Hang::on(&wrapper.path);
    run.wait("its start", || hang.holds_someone().then_some(()));
    let before = gateway.records().count(RequestKind::HipReport);
    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("200 answers", || (device.log().answers.len() >= 200).then_some(()));
    assert_eq!(gateway.records().count(RequestKind::HipReport), before);
    drop(hang);
    run.wait("its report", || {
      (gateway.records().count(RequestKind::HipReport) > before).then_some(())
    });
    assert_eq!(device.stop().other, 0);

    // One that hangs is ended as any other.
    let hang = Hang::on(&wrapper.path);
    run.wait("its start", || hang.holds_someone().then_some(()));
    let start = Instant::now();
    let ended = run.disconnect();
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(!ended.lines.iter().any(|line| line.text.contains("has not ended yet")));
  }
}

#[test]
fn a_disconnect_kills_a_wrapper_that_runs() {
  let gateway = asked_for_a_report(Setup::tls_only());
  let wrapper = Script::new("echo $$ > \"$DIR/pid\"; sleep 60");
  let run = Run::start(&gateway, |spec, _| spec.hip = Some(wrapper.hip()));
  run.wait("the wrapper", || (!wrapper.read("pid").is_empty()).then_some(()));
  let pid = wrapper.read("pid");
  run.disconnect();
  // Waited for as well: nothing of it is left.
  assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
}
