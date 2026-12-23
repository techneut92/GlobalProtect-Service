use super::*;
use crate::{VerifyPolicy, verify::Rejection};

#[test]
fn no_dtls_sends_the_tunnel_get_in_the_first_setup() {
  let mut rig = Rig::started(CoreConfig { esp: false, ..config() }, &[FIRST]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.input(Input::Connected {
    conn,
    local: "192.0.2.77:50000".parse().unwrap(),
    peer: FIRST.parse().unwrap(),
    spki: [7; 32],
    path: PathInfo {
      path_mtu: None,
      mss: Some(1400),
    },
    accepted: Acceptance::WebPki,
  });
  rig.configure(conn, &esp::getconfig_with_keys(1));
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  assert_eq!(rig.events, [Event::Transport(Transport::Tls)]);
  assert_eq!(rig.core.tunnel_conn(), Some(conn), "the main connection is the tunnel");
  rig.bring_up_device();
  let Some(Event::Settings(settings)) = rig.events.get(1) else {
    panic!("{:?}", rig.events);
  };
  assert_eq!(settings.mtu, Some(1395), "the MSS less the record's 5 bytes");
}

#[test]
fn the_requests_carry_what_the_configuration_gave() {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.answer(conn, &getconfig("10.0.0.9"));
  let request = rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  assert!(request.contains("client-ip=10.0.0.9"), "{request}");
}

/// Every wait of a first setup, by the words of its deadline's line.
fn stages() -> [(&'static str, Rig, ConnId); 4] {
  let start = || {
    let mut rig = Rig::started(
      CoreConfig {
        hip: Some(crate::config::HipConfig::default()),
        ..config()
      },
      &[FIRST],
    );
    let conn = rig.open(FIRST);
    rig.request(conn, "/ssl-vpn/getconfig.esp");
    (rig, conn)
  };
  let checked = |answer: &str| {
    let (mut rig, conn) = start();
    rig.answer(conn, &getconfig("10.0.0.2"));
    rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
    if !answer.is_empty() {
      rig.answer(conn, answer);
    }
    (rig, conn)
  };
  let first = start();
  let check = checked("");
  let mut report = checked(HIP_NEEDED);
  let Action::RunHip { task, .. } = report.0.next() else {
    panic!("no HIP wrapper");
  };
  report.0.input(Input::HipDone {
    task,
    result: Ok(b"<hip-report/>".to_vec().into()),
  });
  report.0.request(report.1, "/ssl-vpn/hipreport.esp");
  let mut tunnel = checked(NO_HIP);
  tunnel.0.request(tunnel.1, "/ssl-tunnel-connect.sslvpn");
  [
    ("the configuration request", first.0, first.1),
    ("the HIP check", check.0, check.1),
    ("the HIP report", report.0, report.1),
    ("the tunnel request", tunnel.0, tunnel.1),
  ]
}

#[test]
fn silence_at_any_stage_ends_the_first_setup_after_30_s_without_a_logout() {
  for (what, mut rig, conn) in stages() {
    rig.pass(Duration::from_millis(29_999));
    rig.quiet();
    rig.pass(Duration::from_millis(1));
    rig.closes(conn);
    rig.quiet();
    rig.failed_first(Failure::OutOfReach);
    let line = format!("The gateway did not answer {what} within 30 s");
    assert_eq!(rig.last_error(), Some(line.as_str()));
    assert!(rig.logged("Connecting the tunnel failed: the gateway is out of reach"));
    assert_eq!(rig.ended().connect_end(), tunnel_types::ConnectEnd::Exited(-5));
  }
}

#[test]
fn a_cancel_or_a_pause_at_any_stage_ends_the_first_setup_at_once() {
  for (input, failure, cancelled, line) in [
    (Input::Cancel, None, true, None),
    (
      Input::Pause,
      Some(Failure::Interrupted),
      false,
      Some("The tunnel was paused before it was up"),
    ),
  ] {
    for (what, mut rig, conn) in stages() {
      // An error that ended nothing.
      let before = rig.last_error().map(str::to_owned);
      assert_eq!(before.is_some(), what != "the configuration request", "at {what}");
      rig.input(input.clone());
      rig.closes(conn);
      rig.quiet();
      let end = End {
        failure: failure.clone(),
        cancelled,
        never_up: true,
        ..End::default()
      };
      assert_eq!(rig.ended(), &end, "at {what}");
      assert_eq!(rig.last_error(), line.or(before.as_deref()), "at {what}");
      assert_eq!(rig.events, []);
    }
  }
}

/// A gateway that closes the connection before a whole head answered nothing
/// valid; one that is lost, or closes within the body, is out of reach.
#[test]
fn an_answer_that_breaks_off_has_its_code() {
  let head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n";
  for (answer, error, failure, code) in [
    ("", None, Failure::Invalid, -22),
    (head, None, Failure::Invalid, -22),
    (&format!("{head}\r\nabc"), None, Failure::OutOfReach, -5),
    (
      "",
      Some(NetError("Connection reset by peer".into())),
      Failure::OutOfReach,
      -5,
    ),
  ] {
    let [(_, mut rig, conn), ..] = stages();
    rig.data(conn, answer);
    rig.input(Input::TlsClosed { conn, error });
    rig.closes(conn);
    rig.quiet();
    assert_eq!(rig.ended().failure, Some(failure), "{answer:?}");
    assert_eq!(rig.ended().connect_end(), tunnel_types::ConnectEnd::Exited(code));
  }
}

#[test]
fn an_end_of_the_tunnel_request_has_its_failure() {
  let tunnel = |fault: fn(&mut Rig, ConnId)| {
    let [.., (_, mut rig, conn)] = stages();
    fault(&mut rig, conn);
    rig.closes(conn);
    rig.quiet();
    assert_eq!(rig.count("Retrying failed POST request on new connection"), 0);
    rig.ended().failure.clone().unwrap()
  };
  assert_eq!(tunnel(|rig, conn| rig.closed_by_gateway(conn)), Failure::GatewayClosed);
  assert_eq!(
    tunnel(|rig, conn| {
      rig.input(Input::TlsClosed {
        conn,
        error: Some(NetError("Connection reset by peer".into())),
      });
    }),
    Failure::OutOfReach
  );
  assert_eq!(
    tunnel(|rig, conn| rig.data(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")),
    Failure::Refused
  );
}

#[test]
fn a_first_setup_that_is_redirected_fails_and_goes_nowhere() {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.data(
    conn,
    response("302 Found", "Location: https://other.example.com/x\r\n", ""),
  );
  rig.closes(conn);
  rig.quiet();
  rig.failed_first(Failure::Invalid);
}

#[test]
fn what_the_engine_cannot_serve_ends_the_first_handshake_with_its_name() {
  let unsupported = || ConnError::Unsupported("no common TLS version".into());
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, unsupported());
  rig.quiet();
  let end = rig.ended();
  assert_eq!(end.unsupported.as_deref(), Some("no common TLS version"));
  assert!(end.never_up);
  assert_eq!(end.connect_end(), tunnel_types::ConnectEnd::Exited(-95));
  assert_eq!(
    rig.last_error(),
    Some(if cfg!(windows) {
      "The native tunnel engine cannot serve this gateway: no common TLS version. On Windows there is no other \
         engine. Report the gateway at https://github.com/techneut92/GlobalProtect-Service/issues"
    } else {
      "The native tunnel engine cannot serve this gateway: no common TLS version. To connect, choose the \
         openconnect engine in the app. If the app makes no choice, set engine = openconnect in \
         /etc/gpservice/tunnel.conf, with this gateway in its gateways line if there is one"
    })
  );
  assert_eq!(rig.events, []);

  // Once a handshake succeeded, the gateway is one that can be served.
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.data(
    conn,
    response("200 OK", "Connection: close\r\n", &getconfig("10.0.0.2")),
  );
  rig.closes(conn);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, unsupported());
  assert_eq!(rig.ended().unsupported, None);
  rig.failed_first(Failure::OutOfReach);
}

#[test]
fn a_refused_certificate_is_the_end_only_before_the_first_setup() {
  let rejection = Rejection {
    pin: "pin-sha256:abc".into(),
    reason: "certificate expired".into(),
  };
  let refused = || ConnError::CertRejected(rejection.clone());
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, refused());
  rig.quiet();
  assert_eq!(rig.ended().rejected.as_ref(), Some(&rejection));
  assert_eq!(rig.ended().connect_end(), tunnel_types::ConnectEnd::PeerCertRejected);
  assert_eq!(
    rig.last_error(),
    Some("Rejecting the server certificate pin-sha256:abc: certificate expired")
  );
  assert!(rig.logged("Failed to open HTTPS connection to gw.example.com"));

  let (mut rig, conn) = Rig::up(config());
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, refused());
  assert_eq!(rig.end, None);
  assert!(rig.logged("sleep 10s, remaining timeout 300s"), "tried again");
}

#[test]
fn an_accepted_certificate_is_logged_with_its_problem() {
  let verify = VerifyPolicy::Main {
    ignore_errors: true,
    pin: None,
  };
  let mut rig = Rig::started(
    CoreConfig {
      verify: verify.clone(),
      ..config()
    },
    &[FIRST],
  );
  let Some(Action::Connect {
    conn, verify: asked, ..
  }) = rig.actions.pop_front()
  else {
    panic!("no connection");
  };
  assert_eq!(asked, verify);
  rig.input(Input::Connected {
    conn,
    local: "192.0.2.77:50000".parse().unwrap(),
    peer: FIRST.parse().unwrap(),
    spki: [7; 32],
    path: PathInfo::default(),
    accepted: Acceptance::ErrorsIgnored("signer not found".into()),
  });
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  assert!(rig.logged("Server certificate verify failed: signer not found"));
}

#[test]
fn only_a_start_starts_the_attempt() {
  let mut rig = Rig::new(config());
  for input in [
    Input::Tick,
    Input::Pause,
    Input::Tun(Packet::new(&[0x45; 20])),
    Input::TunUp { name: DEVICE.into() },
    Input::TlsData {
      conn: ConnId(1),
      data: Bytes::default(),
    },
  ] {
    rig.input(input);
  }
  rig.quiet();
  rig.input(Input::Start { unix: 0 });
  rig.input(Input::Start { unix: 0 });
  assert!(matches!(rig.next(), Action::Resolve { .. }));
  rig.quiet();
}

#[test]
fn a_cancel_before_the_start_ends_at_once() {
  let mut rig = Rig::new(config());
  rig.input(Input::Cancel);
  rig.quiet();
  let end = rig.ended();
  assert!(end.cancelled && end.never_up);
  rig.input(Input::Start { unix: 0 });
  rig.quiet();
}
