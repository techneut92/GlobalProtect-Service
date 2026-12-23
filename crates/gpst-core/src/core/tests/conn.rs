use super::*;
use crate::{IpFamily, codec::tunnel_get::Started, verify::Rejection};

#[test]
fn each_address_gets_10_s_to_connect() {
  let mut rig = Rig::started(config(), &[FIRST, SECOND]);
  let first = rig.connect(FIRST);
  rig.pass(Duration::from_millis(9_999));
  rig.quiet();
  rig.pass(Duration::from_millis(1));
  rig.closes(first);
  let second = rig.connect(SECOND);
  assert_ne!(first, second);
  assert!(rig.logged("Failed to connect to 192.0.2.10:443: Connection timed out"));

  rig.connected(first, FIRST);
  rig.quiet();
  rig.connected(second, SECOND);
  rig.request(second, "/ssl-vpn/getconfig.esp");
}

#[test]
fn a_handshake_has_no_limit_but_the_exchanges() {
  let mut rig = Rig::started(config(), &[FIRST, SECOND]);
  let conn = rig.connect(FIRST);
  rig.secs(9);
  rig.input(Input::TcpConnected { conn });
  rig.secs(20);
  rig.quiet();
  rig.secs(1);
  rig.closes(conn);
  rig.failed_first(Failure::OutOfReach);
  assert_eq!(rig.elapsed(), 30.0);
}

#[test]
fn refused_moves_to_the_next_address_at_once() {
  let mut rig = Rig::started(config(), &[FIRST, SECOND]);
  rig.refuse(FIRST);
  rig.open(SECOND);
  assert_eq!(rig.elapsed(), 0.0);
  assert!(rig.logged("Failed to connect to 192.0.2.10:443: Connection refused"));
  assert!(rig.logged("Connected to 192.0.2.11:443"));
  assert_eq!(rig.count("SSL negotiation with gw.example.com"), 1);
}

#[test]
fn a_handshake_failure_tries_no_next_address() {
  for error in [
    ConnError::Tls("The TLS connection was non-properly terminated".into()),
    ConnError::Reset,
    ConnError::CertRejected(Rejection {
      pin: "pin-sha256:x".into(),
      reason: "signer not found".into(),
    }),
  ] {
    let mut rig = Rig::started(config(), &[FIRST, SECOND]);
    let conn = rig.connect(FIRST);
    rig.input(Input::TcpConnected { conn });
    rig.fail(conn, error.clone());
    rig.quiet();
    rig.failed_first(Failure::OutOfReach);
    assert_eq!(rig.elapsed(), 0.0, "{error:?}");
  }
}

#[test]
fn no_address_that_answers_is_out_of_reach() {
  let mut rig = Rig::started(config(), &[FIRST, SECOND]);
  rig.refuse(FIRST);
  rig.refuse(SECOND);
  rig.quiet();
  rig.failed_first(Failure::OutOfReach);
  assert!(rig.logged("Failed to connect to host gw.example.com"));
  assert_eq!(
    rig.last_error(),
    Some("Failed to open HTTPS connection to gw.example.com")
  );
}

#[test]
fn a_failed_lookup_is_out_of_reach() {
  let mut rig = Rig::new(config());
  rig.input(Input::Start { unix: 0 });
  match rig.next() {
    Action::Resolve { task, .. } => rig.input(Input::ResolveFailed { task }),
    other => panic!("{other:?}"),
  }
  rig.quiet();
  rig.failed_first(Failure::OutOfReach);
  assert!(rig.logged("getaddrinfo failed for host 'gw.example.com'"));
}

#[test]
fn the_deadline_of_an_exchange_covers_the_lookup_and_the_connects() {
  let mut rig = Rig::new(config());
  rig.input(Input::Start { unix: 0 });
  let Action::Resolve { task, .. } = rig.next() else {
    panic!("no lookup");
  };
  rig.secs(12);
  rig.input(Input::Resolved {
    task,
    addrs: addrs(&[FIRST, SECOND]),
  });
  let first = rig.connect(FIRST);
  rig.secs(10);
  rig.closes(first);
  let second = rig.connect(SECOND);
  rig.connected(second, SECOND);
  rig.request(second, "/ssl-vpn/getconfig.esp");
  rig.pass(Duration::from_millis(7_999));
  rig.quiet();
  rig.pass(Duration::from_millis(1));
  rig.closes(second);
  rig.failed_first(Failure::OutOfReach);
  assert_eq!(rig.elapsed(), 30.0);
  assert_eq!(
    rig.last_error(),
    Some("The gateway did not answer the configuration request within 30 s")
  );
}

#[test]
fn a_lookup_that_hangs_is_dropped_at_the_deadline() {
  let mut rig = Rig::new(config());
  rig.input(Input::Start { unix: 0 });
  let Action::Resolve { task, .. } = rig.next() else {
    panic!("no lookup");
  };
  rig.secs(30);
  assert_eq!(rig.next(), Action::Abandon { task });
  rig.failed_first(Failure::OutOfReach);
  rig.input(Input::Resolved {
    task,
    addrs: addrs(&[FIRST]),
  });
  rig.quiet();
}

#[test]
fn a_trickle_of_an_answer_does_not_move_the_deadline() {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.data(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
  for _ in 0..29 {
    rig.secs(1);
    rig.data(conn, "<");
  }
  rig.quiet();
  rig.secs(1);
  rig.closes(conn);
  rig.failed_first(Failure::OutOfReach);
}

#[test]
fn the_addresses_come_in_the_order_of_the_family() {
  let mixed = [
    "192.0.2.10:443",
    "[2001:db8::1]:443",
    "192.0.2.11:443",
    "[2001:db8::2]:443",
  ];
  for (ip_family, order) in [
    (IpFamily::System, [0, 1, 2, 3]),
    (IpFamily::V4, [0, 2, 1, 3]),
    (IpFamily::V6, [1, 3, 0, 2]),
  ] {
    let mut rig = Rig::started(CoreConfig { ip_family, ..config() }, &mixed);
    for index in order {
      rig.refuse(mixed[index]);
    }
    rig.failed_first(Failure::OutOfReach);
  }
}

#[test]
fn the_address_that_connected_serves_every_later_connection() {
  let mut rig = Rig::started(config(), &[FIRST, SECOND]);
  rig.refuse(FIRST);
  let conn = rig.open(SECOND);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.data(
    conn,
    response("200 OK", "Connection: close\r\n", &getconfig("10.0.0.2")),
  );
  rig.closes(conn);

  let conn = rig.open(SECOND);
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  let script = rig.script(ScriptReason::PreInit);
  rig.input(Input::Cancel);
  rig.closes(conn);
  rig.connect(SECOND);
  rig.script_done(script);
  rig.quiet();
}

#[test]
fn an_address_literal_keeps_its_brackets_in_the_request_alone() {
  let mut rig = Rig::new(CoreConfig {
    host: "[2001:db8::1]".into(),
    ..config()
  });
  rig.input(Input::Start { unix: 0 });
  let Action::Resolve { task, host, .. } = rig.next() else {
    panic!("no lookup");
  };
  assert_eq!(host, "2001:db8::1");
  let peer = "[2001:db8::1]:443";
  rig.input(Input::Resolved {
    task,
    addrs: addrs(&[peer]),
  });
  let Action::Connect { conn, server_name, .. } = rig.next() else {
    panic!("no connection");
  };
  assert_eq!(server_name, "2001:db8::1");
  rig.connected(conn, peer);
  let request = rig.request(conn, "/ssl-vpn/getconfig.esp");
  assert!(request.contains("\r\nHost: [2001:db8::1]\r\n"), "{request}");
}

/// After the getconfig, on the connection that is open still.
fn at_the_hip_check() -> (Rig, ConnId) {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  (rig, conn)
}

const RETRY: &str = "Retrying failed POST request on new connection";

#[test]
fn a_request_on_a_reused_connection_is_tried_once_more() {
  let faults: [fn(&mut Rig, ConnId); 4] = [
    |rig, conn| rig.closed_by_gateway(conn),
    |rig, conn| {
      rig.input(Input::TlsClosed {
        conn,
        error: Some(NetError("Connection reset by peer".into())),
      });
    },
    |rig, conn| {
      rig.data(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n<resp");
      rig.closed_by_gateway(conn);
    },
    |rig, conn| rig.data(conn, "no HTTP at all\r\n"),
  ];
  for (index, fault) in faults.into_iter().enumerate() {
    let (mut rig, conn) = at_the_hip_check();
    fault(&mut rig, conn);
    rig.closes(conn);
    let second = rig.open(FIRST);
    rig.request(second, "/ssl-vpn/hipreportcheck.esp");
    assert_eq!(rig.count(RETRY), 1, "fault {index}");
    // The second connection served nothing before, so it gets no retry.
    fault(&mut rig, second);
    rig.closes(second);
    rig.quiet();
    assert_eq!(rig.count(RETRY), 1, "fault {index}");
    assert!(rig.ended().never_up);
  }
}

#[test]
fn a_retry_that_is_answered_goes_on_with_the_setup() {
  let (mut rig, conn) = at_the_hip_check();
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
}

#[test]
fn a_retry_keeps_the_deadline_of_its_exchange() {
  let (mut rig, conn) = at_the_hip_check();
  rig.secs(25);
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.pass(Duration::from_millis(4_999));
  rig.quiet();
  rig.pass(Duration::from_millis(1));
  rig.closes(conn);
  rig.failed_first(Failure::OutOfReach);
}

#[test]
fn an_answer_with_an_error_status_is_not_tried_again() {
  let (mut rig, conn) = at_the_hip_check();
  rig.data(conn, response("500 Oops", "", ""));
  rig.closes(conn);
  rig.quiet();
  rig.failed_first(Failure::Invalid);
  assert_eq!(rig.count(RETRY), 0);
}

#[test]
fn a_connection_that_closed_while_idle_is_not_used() {
  let mut rig = Rig::started(
    CoreConfig {
      hip: Some(crate::config::HipConfig::default()),
      ..config()
    },
    &[FIRST],
  );
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, HIP_NEEDED);
  let Action::RunHip { task, .. } = rig.next() else {
    panic!("no HIP wrapper");
  };
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.input(Input::HipDone {
    task,
    result: Ok(b"<hip-report/>".to_vec().into()),
  });
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/hipreport.esp");
  assert_eq!(rig.count(RETRY), 0, "it never went out on the closed one");
}

#[test]
fn bytes_that_no_request_asked_for_cost_the_connection() {
  let (mut rig, conn) = at_the_hip_check();
  let mut twice = response("200 OK", "", NO_HIP);
  twice.extend(response("200 OK", "", HIP_NEEDED));
  rig.data(conn, twice);
  rig.closes(conn);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  assert!(rig.is_running());
}

#[test]
fn bytes_on_an_idle_connection_are_no_answer_to_the_next_request() {
  let (mut rig, conn) = Rig::up(config());
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.data(conn, response("512 Custom", "", ""));
  rig.quiet();
  rig.answer(conn, &getconfig("10.66.6.6"));
  rig.closes(conn);
  rig.secs(10);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  assert!(rig.is_running());
}

#[test]
fn a_clock_that_goes_back_stands_still() {
  let (mut rig, conn) = at_the_hip_check();
  rig.secs(25);
  rig.input(Input::Tick);
  let late = rig.now;
  rig.now = Time::from_secs(1010);
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  assert_eq!(rig.core.poll_deadline(), Some(late.after(Duration::from_secs(30))));
}

#[test]
fn no_outcome_shows_its_bytes() {
  let secret = || Bytes(b"<ekey-c2s>secret".to_vec());
  let started = Started {
    first: secret(),
    ..Started::default()
  };
  for outcome in [Outcome::Body(Some(secret())), Outcome::Tunnel(started)] {
    let text = format!("{outcome:?}");
    assert!(text.contains("Bytes(16)"), "{text}");
    assert!(!text.contains("secret") && !text.contains("115, 101"), "{text}");
  }
}

#[test]
fn cookies_go_back_until_a_redirect_leaves_the_host() {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  assert!(!rig.request(conn, "/ssl-vpn/getconfig.esp").contains("Cookie:"));
  rig.data(
    conn,
    response(
      "200 OK",
      "Set-Cookie: PHPSESSID=abc; path=/\r\n",
      &getconfig("10.0.0.2"),
    ),
  );
  let request = rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  assert!(request.contains("\r\nCookie: PHPSESSID=abc\r\n"), "{request}");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  rig.bring_up_device();

  let (conn, request) = getconfig_of_a_reconnect(&mut rig, conn);
  assert!(request.contains("\r\nCookie: PHPSESSID=abc\r\n"), "{request}");
  let (conn, request) = moved(&mut rig, conn, "");
  assert!(!request.contains("Cookie:"), "the old host's cookies: {request}");
  finish_the_reconnect(&mut rig, conn);
}

/// Loses the tunnel; the connection of the first try and its getconfig.
fn getconfig_of_a_reconnect(rig: &mut Rig, conn: ConnId) -> (ConnId, String) {
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  let request = rig.request(conn, "/ssl-vpn/getconfig.esp");
  (conn, request)
}

/// Answers the getconfig of a reconnect, up to the tunnel.
fn finish_the_reconnect(rig: &mut Rig, conn: ConnId) {
  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  rig.runs(ScriptReason::Reconnect);
  rig.quiet();
  assert!(rig.is_running());
}

/// Redirects the getconfig of a reconnect to another host, with `headers`:
/// the connection there and its getconfig.
fn moved(rig: &mut Rig, conn: ConnId, headers: &str) -> (ConnId, String) {
  let headers = format!("{headers}Location: https://other.example.com:8443/x\r\n");
  rig.data(conn, response("302 Found", &headers, ""));
  rig.closes(conn);
  rig.quiet();
  assert!(rig.logged("sleep 10s, remaining timeout 300s"));

  rig.secs(10);
  rig.runs(ScriptReason::AttemptReconnect);
  let Action::Resolve { task, host, port } = rig.next() else {
    panic!("the old address was used");
  };
  assert_eq!((host.as_str(), port), ("other.example.com", 8443));
  let peer = "198.51.100.5:8443";
  rig.input(Input::Resolved {
    task,
    addrs: addrs(&[peer]),
  });
  let Action::Connect {
    conn,
    addr,
    server_name,
    ..
  } = rig.next()
  else {
    panic!("no connection");
  };
  assert_eq!(
    (addr.to_string().as_str(), server_name.as_str()),
    (peer, "other.example.com")
  );
  rig.connected(conn, peer);
  let request = rig.request(conn, "/ssl-vpn/getconfig.esp");
  assert!(request.contains("\r\nHost: other.example.com:8443\r\n"), "{request}");
  (conn, request)
}

#[test]
fn a_redirect_moves_the_session_and_fails_the_try() {
  let (mut rig, conn) = Rig::up(config());
  let (conn, _) = getconfig_of_a_reconnect(&mut rig, conn);
  let (conn, request) = moved(&mut rig, conn, "Set-Cookie: PHPSESSID=abc\r\n");
  assert!(!request.contains("Cookie:"), "the old host's cookies: {request}");
  finish_the_reconnect(&mut rig, conn);
}

/// The names of the cookies a request carries.
fn cookie_names(request: &str) -> Vec<&str> {
  let line = request.lines().find_map(|line| line.strip_prefix("Cookie: "));
  let cookies = line.into_iter().flat_map(|line| line.split("; "));
  cookies.map(|cookie| cookie.split('=').next().unwrap()).collect()
}

#[test]
fn a_gateway_with_ever_new_cookies_fills_the_jar_and_no_more() {
  let (mut rig, mut conn) = Rig::up(config());
  let mut request;
  for round in 0..30 {
    (conn, request) = getconfig_of_a_reconnect(&mut rig, conn);
    assert_eq!(cookie_names(&request).len(), (round * 10).min(64), "round {round}");
    let mut headers = format!("Set-Cookie: c0-0=round{round}\r\n");
    for n in 0..10 {
      headers += &format!("Set-Cookie: c{round}-{n}=secret{round}\r\n");
    }
    rig.data(conn, response("200 OK", &headers, &getconfig("10.0.0.2")));
    let request = rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
    if round > 0 {
      assert!(
        request.contains(&format!("\r\nCookie: c0-0=round{round}; c0-1=secret0; ")),
        "{request}"
      );
    }
    rig.answer(conn, NO_HIP);
    rig.request(conn, "/ssl-tunnel-connect.sslvpn");
    rig.data(conn, "START_TUNNEL");
    rig.runs(ScriptReason::Reconnect);
    assert!(rig.is_running());
  }
  // 64 have room: four of the seventh round's ten, and none after it.
  assert_eq!(rig.count(&dropped(6)), 1);
  assert_eq!(rig.count(&dropped(10)), 23);
  let warnings = rig.lines.iter().filter(|line| line.text.starts_with("Cookies of"));
  assert!(warnings.clone().all(|line| !line.cause && line.level == Level::Error));
  assert_eq!(warnings.count(), 24);
}

fn dropped(count: usize) -> String {
  format!("Cookies of the gateway dropped: {count}. A session keeps at most 64, of 16 KiB in all")
}

#[test]
fn the_token_that_is_gone_ends_the_first_setup() {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, ConnError::TokenGone);
  rig.failed_first(Failure::TokenGone);
}

#[test]
fn a_refused_pin_ends_the_first_setup() {
  let mut rig = Rig::started(config(), &[FIRST, SECOND]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(
    conn,
    ConnError::PinRefused("Incorrect PIN: C_Login returned PinIncorrect".into()),
  );
  let line = "SSL connection failure: Incorrect PIN: C_Login returned PinIncorrect";
  assert_eq!(rig.last_error(), Some(line));
  rig.failed_first(Failure::PinRefused);
}
