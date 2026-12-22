use super::*;
use crate::config::HipConfig;

fn with_wrapper() -> CoreConfig {
  CoreConfig {
    hip: Some(HipConfig::default()),
    host_id: Some("host-1".into()),
    ..config()
  }
}

/// Up to the run of the wrapper: its task and its arguments.
fn at_the_wrapper() -> (Rig, ConnId, TaskId, Vec<String>) {
  let mut rig = Rig::started(with_wrapper(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, HIP_NEEDED);
  match rig.next() {
    Action::RunHip {
      task,
      args,
      app_version,
    } => {
      assert_eq!(app_version, "6.3.0-33");
      rig.quiet();
      (rig, conn, task, args)
    }
    other => panic!("{other:?}"),
  }
}

#[test]
fn the_wrapper_gets_openconnects_arguments_and_no_secret() {
  let (.., args) = at_the_wrapper();
  let pairs: Vec<(&str, &str)> = args
    .chunks(2)
    .map(|pair| (pair[0].as_str(), pair[1].as_str()))
    .collect();
  let [version, os, os_version, host_id, cookie, client_ip, md5] = pairs[..] else {
    panic!("{pairs:?}");
  };
  assert_eq!(version, ("--client-version", "6.3.0-33"));
  assert_eq!(os, ("--client-os", "Linux"));
  assert_eq!(os_version, ("--os-version", "Linux"));
  assert_eq!(host_id, ("--host-id", "host-1"));
  assert_eq!(
    cookie,
    (
      "--cookie",
      "portal=GP-Portal&user=u1&domain=example&computer=host&preferred-ip=10.0.0.2"
    )
  );
  assert_eq!(client_ip, ("--client-ip", "10.0.0.2"));
  assert_eq!((md5.0, md5.1.len()), ("--md5", 32));
}

#[test]
fn a_report_is_submitted_before_the_tunnel_request() {
  let (mut rig, conn, task, _) = at_the_wrapper();
  rig.secs(59);
  rig.input(Input::HipDone {
    task,
    result: Ok(b"<hip-report/>".to_vec().into()),
  });
  let request = rig.request(conn, "/ssl-vpn/hipreport.esp");
  assert!(request.contains("report=%3chip-report"), "{request}");
  rig.answer(conn, DONE);
  assert!(rig.logged("HIP report submitted successfully."));
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
}

#[test]
fn each_failure_of_the_wrapper_fails_the_setup_and_none_blames_the_gateway() {
  let mebibyte = 1 << 20;
  for (result, failure) in [
    (Err(HipError::Exited(1)), Failure::Invalid),
    (Err(HipError::Killed(9)), Failure::Invalid),
    (Err(HipError::NotStarted("No such file".into())), Failure::Invalid),
    (Ok(Bytes::default()), Failure::Invalid),
    (Ok(b"<hip\0report/>".to_vec().into()), Failure::Invalid),
    (Err(HipError::TooBig), Failure::HipTooBig),
    (Ok(vec![b'x'; mebibyte + 1].into()), Failure::HipTooBig),
  ] {
    let (mut rig, conn, task, _) = at_the_wrapper();
    rig.input(Input::HipDone { task, result });
    rig.closes(conn);
    rig.quiet();
    rig.failed_first(failure);
    assert!(rig.last_error().unwrap().contains("HIP"), "{:?}", rig.last_error());
  }
  let (mut rig, conn, task, _) = at_the_wrapper();
  rig.input(Input::HipDone {
    task,
    result: Ok(vec![b'x'; mebibyte].into()),
  });
  rig.request(conn, "/ssl-vpn/hipreport.esp");
}

#[test]
fn the_wrapper_gets_60_s_and_is_then_killed() {
  let (mut rig, conn, task, _) = at_the_wrapper();
  rig.pass(Duration::from_millis(59_999));
  rig.quiet();
  rig.pass(Duration::from_millis(1));
  assert_eq!(rig.next(), Action::Abandon { task });
  rig.closes(conn);
  rig.failed_first(Failure::Invalid);
  assert_eq!(rig.last_error(), Some("HIP script timed out after 60 s"));

  rig.input(Input::HipDone {
    task,
    result: Ok(b"<hip-report/>".to_vec().into()),
  });
  rig.quiet();
}

#[test]
fn a_cancel_kills_the_wrapper() {
  let (mut rig, conn, task, _) = at_the_wrapper();
  rig.input(Input::Cancel);
  assert_eq!(rig.next(), Action::Abandon { task });
  rig.closes(conn);
  assert!(rig.ended().cancelled);
}

#[test]
fn a_report_the_gateway_refuses_fails_the_setup() {
  let (mut rig, conn, task, _) = at_the_wrapper();
  rig.input(Input::HipDone {
    task,
    result: Ok(b"<hip-report/>".to_vec().into()),
  });
  rig.request(conn, "/ssl-vpn/hipreport.esp");
  rig.answer(
    conn,
    "<response status=\"error\"><error>no such report</error></response>",
  );
  rig.closes(conn);
  rig.failed_first(Failure::Invalid);
}

const NOT_CONFIGURED: &str = "Gateway requested a HIP report, but HIP reporting is not configured. VPN connectivity \
                              may be disabled or limited without HIP report submission.";

#[test]
fn without_a_wrapper_the_tunnel_comes_up_with_one_warning() {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  let hip_needed = |rig: &mut Rig, conn| {
    rig.request(conn, "/ssl-vpn/getconfig.esp");
    rig.answer(conn, &getconfig("10.0.0.2"));
    rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
    rig.answer(conn, HIP_NEEDED);
    rig.request(conn, "/ssl-tunnel-connect.sslvpn");
    rig.data(conn, "START_TUNNEL");
  };
  hip_needed(&mut rig, conn);
  rig.bring_up_device();
  assert_eq!(rig.count(NOT_CONFIGURED), 1);

  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  hip_needed(&mut rig, conn);
  rig.runs(ScriptReason::Reconnect);
  assert!(rig.is_running());
  assert_eq!(rig.count(NOT_CONFIGURED), 1, "said at the first setup alone");
}

#[test]
fn a_wrapper_that_fails_at_a_reconnect_is_tried_again() {
  let (mut rig, conn, task, _) = at_the_wrapper();
  rig.input(Input::HipDone {
    task,
    result: Ok(b"<hip-report/>".to_vec().into()),
  });
  rig.request(conn, "/ssl-vpn/hipreport.esp");
  rig.answer(conn, DONE);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  rig.bring_up_device();

  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, HIP_NEEDED);
  let Action::RunHip { task, .. } = rig.next() else {
    panic!("no HIP wrapper");
  };
  rig.input(Input::HipDone {
    task,
    result: Err(HipError::Exited(1)),
  });
  rig.quiet();
  assert_eq!(rig.end, None);
  assert!(rig.logged("sleep 10s, remaining timeout 300s"));
}
