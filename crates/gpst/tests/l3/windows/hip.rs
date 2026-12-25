//! The HIP report of an attempt, which code of this process writes.

use std::time::{Duration, Instant};

use gp_testgw::{Fault, Gateway, RequestKind, Setup, Suite, records::Carrier};
use gpst::{ConnectEnd, HipWrapper, ScriptStatus, Transport};

use crate::support::{CODE_INVALID, Run, Script, limits};

const REPORT: &str = "<hip-report><md5-sum>0123456789abcdef0123456789abcdef</md5-sum></hip-report>";

fn asked_for_a_report(setup: Setup) -> Gateway {
  Gateway::start(setup.strict().fault(Fault::HipReportNeeded))
}

/// Files for a report. No setup of the network runs here.
fn files() -> Script {
  Script::new(|_, _, _| ScriptStatus::Exited(0))
}

#[test]
fn the_report_gets_its_arguments_and_is_sent() {
  let gateway = asked_for_a_report(Setup::tls_only());
  let files = files();
  let run = Run::start(&gateway, |spec, _| {
    spec.hip = Some(files.hip(|files, args| {
      files.append("args", &args.join("\n"));
      Ok(REPORT.into())
    }));
    spec.client_version = Some("6.2.1-9".into());
    spec.os_version = Some("Example 1".into());
    spec.host_id = Some("host-1".into());
  });
  run.up();
  run.disconnect();
  let args = files.read("args");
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
    "Example 1",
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
fn a_report_that_fails_ends_the_first_setup() {
  type Report = fn(&Script, &[String]) -> Result<Vec<u8>, String>;
  let reports: [(Report, _, _); 5] = [
    (
      |files, _| {
        files.wait_for("go");
        Ok(REPORT.into())
      },
      CODE_INVALID,
      "HIP script timed out after 1 s",
    ),
    (
      |_, _| Err("nothing answers".into()),
      CODE_INVALID,
      "Failed to run the HIP script: nothing answers",
    ),
    (
      |_, _| Ok(vec![b'x'; 4097]),
      ConnectEnd::Exited(-libc::E2BIG),
      "HIP report exceeds the 4096-byte output limit.",
    ),
    (|_, _| Ok(Vec::new()), CODE_INVALID, "HIP report is empty."),
    (
      |_, _| panic!("a part of the report"),
      CODE_INVALID,
      "Failed to run the HIP script: it panicked",
    ),
  ];
  for (report, end, line) in reports {
    let gateway = asked_for_a_report(Setup::tls_only());
    let files = files();
    let run = Run::start(&gateway, |spec, hooks| {
      spec.hip = Some(files.hip(report));
      hooks.limits = limits(|limits| {
        limits.hip_run = Duration::from_secs(1);
        limits.hip_output = 4096;
      });
    });
    let ended = run.ended();
    files.touch("go");
    assert_eq!(ended.end, end, "{line}: {:#?}", ended.lines);
    ended.position(line);
    assert_eq!(gateway.records().count(RequestKind::HipReport), 0);
  }
}

/// The check beside the tunnel, whose report waits.
#[test]
fn a_slow_report_does_not_stop_the_tunnel() {
  for (setup, transport, carrier) in [
    (Setup::esp(Suite::Aes256CbcSha256), Transport::Esp, Carrier::Esp),
    (Setup::tls_only(), Transport::Tls, Carrier::Tls),
  ] {
    let gateway = asked_for_a_report(setup);
    let files = files();
    let run = Run::start(&gateway, |spec, _| {
      spec.hip = Some(files.hip(|files, _| {
        // The first is that of the setup.
        files.append("runs", "x");
        if files.read("runs").len() > 1 {
          files.wait_for("go");
        }
        Ok(REPORT.into())
      }));
      spec.hip_interval = Duration::from_millis(100);
    });
    run.carries(transport);
    run.wait("the slow report", || (files.read("runs").len() > 1).then_some(()));
    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("200 answers", || (device.log().answers.len() >= 200).then_some(()));
    let before = gateway.records().count(RequestKind::HipReport);
    files.touch("go");
    run.wait("its report", || {
      (gateway.records().count(RequestKind::HipReport) > before).then_some(())
    });
    assert_eq!(device.stop().other, 0);
    let records = gateway.records();
    assert!(records.data().all(|packet| packet.carrier == carrier));
    run.disconnect();
  }
}

#[test]
fn a_disconnect_does_not_wait_for_a_report_that_hangs() {
  let gateway = asked_for_a_report(Setup::tls_only());
  let files = files();
  let run = Run::start(&gateway, |spec, _| {
    spec.hip = Some(files.hip(|files, _| {
      files.touch("runs");
      files.wait_for("go");
      Ok(REPORT.into())
    }));
  });
  files.wait_for("runs");
  let start = Instant::now();
  run.disconnect();
  let took = start.elapsed();
  files.touch("go");
  assert!(took < Duration::from_secs(5), "{took:?}");
  assert_eq!(gateway.stop().count(RequestKind::HipReport), 0);
}

/// What the service will hand over. The gateway is in this process, so the
/// report does not leave it, and no failure prints a part of it.
#[test]
fn the_report_of_this_machine_reaches_the_gateway() {
  let gateway = asked_for_a_report(Setup::tls_only());
  let report: HipWrapper = std::sync::Arc::new(|args| {
    let report = hip_report::report_for(args).map_err(|error| error.to_string())?;
    Ok(report.into_bytes())
  });
  let run = Run::start(&gateway, |spec, _| {
    spec.hip = Some(report);
    spec.host_id = Some("host-1".into());
  });
  run.up();
  run.disconnect();
  let records = gateway.stop();
  assert_eq!(records.count(RequestKind::HipReport), 1);
  let body = String::from_utf8(records.connections[0].requests[2].http.body.clone()).unwrap();
  for part in [
    "%3cuser-name%3ejdoe%3c",
    "%3chost-id%3ehost-1%3c",
    "%3chip-report-version%3e4%3c",
  ] {
    assert!(body.contains(part), "{part}");
  }
}
