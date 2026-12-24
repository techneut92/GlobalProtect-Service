use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::{
  esp::Opened,
  frame,
  scenario::{ConfigTemplate, Conns, Setup},
};

mod nlb;

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000);
const SECOND: Duration = Duration::from_secs(1);

fn model(setup: Setup) -> GatewayModel {
  GatewayModel::new(
    setup,
    Addresses {
      port: 4443,
      udp_port: 4501,
      second_port: Some(4444),
    },
  )
}

fn drain(model: &mut GatewayModel) -> Vec<Output> {
  std::iter::from_fn(|| model.poll_output()).collect()
}

fn post(path: &str) -> Vec<u8> {
  format!("POST {path} HTTP/1.1\r\nHost: gw\r\nContent-Length: 19\r\n\r\nuser=u&authcookie=c").into_bytes()
}

const GETCONFIG: &str = "/ssl-vpn/getconfig.esp";
const HIP_CHECK: &str = "/ssl-vpn/hipreportcheck.esp";
const TUNNEL: &[u8] = b"GET /ssl-tunnel-connect.sslvpn?user=u&authcookie=c HTTP/1.1\r\n\r\n";

/// Accepts connection `conn` and finishes its handshake.
fn open(model: &mut GatewayModel, at: Duration, conn: usize) -> Vec<Output> {
  model.handle(at, Input::Accepted { conn, listener: 0 });
  let mut out = drain(model);
  model.handle(at, Input::Handshake { conn });
  out.extend(drain(model));
  out
}

fn bytes(model: &mut GatewayModel, at: Duration, conn: usize, data: &[u8]) -> Vec<Output> {
  model.handle(at, Input::Bytes { conn, data });
  drain(model)
}

fn tick(model: &mut GatewayModel, at: Duration) -> Vec<Output> {
  model.handle(at, Input::Tick);
  drain(model)
}

fn sent(outputs: &[Output]) -> Vec<String> {
  outputs
    .iter()
    .filter_map(|output| match output {
      Output::Send { data, .. } => Some(String::from_utf8_lossy(data).into_owned()),
      _ => None,
    })
    .collect()
}

fn status(answer: &str) -> &str {
  answer.split(' ').nth(1).unwrap()
}

/// A configured tunnel: connection 0 has fetched a configuration.
fn configured(setup: Setup) -> GatewayModel {
  let mut model = model(setup);
  open(&mut model, Duration::ZERO, 0);
  let answers = sent(&bytes(&mut model, Duration::ZERO, 0, &post(GETCONFIG)));
  assert_eq!(status(&answers[0]), "200");
  model
}

fn echo(seq: u16, destination: [u8; 4]) -> Echo {
  Echo {
    source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    destination: IpAddr::V4(destination.into()),
    request: true,
    id: 7,
    seq,
    payload: b"monitor\0\0pan ha ".to_vec(),
  }
}

const PROBE: [u8; 4] = [10, 99, 0, 1];
const PEER_HOST: [u8; 4] = [10, 99, 0, 9];

/// Sends `echo` over ESP at `at`, with its number as the ESP sequence
/// number, and opens what came back with the client's inbound SA. A number
/// goes out once per configuration, or the gateway drops it as a replay.
fn esp(model: &mut GatewayModel, at: Duration, echo: &Echo) -> Vec<Result<Opened, OpenError>> {
  esp_labelled(model, at, echo, echo.seq.into(), 4)
}

fn esp_labelled(
  model: &mut GatewayModel,
  at: Duration,
  echo: &Echo,
  seq: u32,
  next_header: u8,
) -> Vec<Result<Opened, OpenError>> {
  let (c2s, s2c) = model.keys().map(|(c2s, s2c)| (c2s.clone(), s2c.clone())).unwrap();
  let iv = vec![0x42; c2s.suite.iv_len()];
  let datagram = OpensslEsp.seal(&c2s, seq, &iv, &echo.packet(), next_header);
  model.handle(
    at,
    Input::Datagram {
      from: PEER,
      data: &datagram,
    },
  );
  drain(model)
    .into_iter()
    .filter_map(|output| match output {
      Output::Datagram { to, data } => {
        assert_eq!(to, PEER);
        let spi = u32::from_be_bytes(data[..4].try_into().unwrap());
        Some(if spi == s2c.spi {
          OpensslEsp.open(&s2c, &data)
        } else {
          Ok(Opened {
            spi,
            seq: 0,
            next_header: 0,
            inner: Vec::new(),
          })
        })
      }
      _ => None,
    })
    .collect()
}

fn answered(model: &mut GatewayModel, at: Duration, echo: &Echo) -> bool {
  let answers = esp(model, at, echo);
  assert!(answers.len() <= 1);
  answers.first().is_some_and(|answer| {
    let opened = answer.as_ref().unwrap();
    opened.spi == model.keys().unwrap().1.spi
  })
}

#[test]
fn each_configuration_has_new_random_keys_for_each_direction_in_every_suite() {
  for suite in Suite::ALL {
    let mut model = model(Setup::esp(suite));
    open(&mut model, Duration::ZERO, 0);
    let mut spis = Vec::new();
    for n in 0..3 {
      let answer = &sent(&bytes(&mut model, Duration::ZERO, 0, &post(GETCONFIG)))[0];
      assert!(
        answer.contains(&format!("<enc-algo>{}</enc-algo>", suite.enc_algo())),
        "{answer}"
      );
      assert_eq!(answer.contains("<hmac-algo>"), !suite.is_gcm());
      assert_eq!(answer.contains("<akey-c2s>"), !suite.is_gcm());
      assert!(answer.contains("<udp-port>4501</udp-port>"));
      let (c2s, s2c) = model.keys().unwrap();
      assert_ne!(c2s.enc_key, s2c.enc_key);
      assert_eq!(c2s.enc_key.len(), suite.enc_key_len());
      let ekey = format!(
        "<ekey-c2s><bits>{}</bits><val>{}</val></ekey-c2s>",
        suite.enc_key_len() * 8,
        c2s.enc_key.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
      );
      assert!(answer.contains(&ekey), "{answer}");
      spis.extend([c2s.spi, s2c.spi]);
      assert_eq!(model.records().configs.len(), n + 1);
    }
    let mut distinct = spis.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), spis.len(), "{suite:?}");
  }
}

#[test]
fn a_tunnel_over_tls_answers_keepalives_and_echoes() {
  let mut model = configured(Setup::tls_only().strict());
  assert!(model.keys().is_none());
  assert_eq!(sent(&bytes(&mut model, SECOND, 0, &post(HIP_CHECK))).len(), 1);
  open(&mut model, SECOND, 1);
  let answers = bytes(&mut model, SECOND, 1, TUNNEL);
  assert_eq!(
    answers,
    [Output::Send {
      conn: 1,
      data: b"START_TUNNEL".to_vec()
    }]
  );
  assert_eq!(
    bytes(&mut model, SECOND, 1, &frame::KEEPALIVE),
    [Output::Send {
      conn: 1,
      data: frame::KEEPALIVE.to_vec()
    }]
  );
  let ping = echo(3, PEER_HOST);
  let answers = bytes(&mut model, SECOND, 1, &frame::data(&ping.packet()));
  let [Output::Send { data, .. }] = answers.as_slice() else {
    panic!("{answers:?}");
  };
  let mut decoder = FrameDecoder::default();
  decoder.push(data);
  let Some(Frame::Data { packet, .. }) = decoder.next_frame().unwrap() else {
    panic!();
  };
  assert_eq!(Echo::parse(&packet).unwrap(), ping.reply());
  let records = model.records();
  assert_eq!(
    records.requests_per_connection(),
    [
      vec![RequestKind::Getconfig, RequestKind::HipCheck],
      vec![RequestKind::TunnelGet]
    ]
  );
  assert_eq!(records.connections[1].keepalives, 1);
  assert_eq!(records.arrivals[0].echo, Some((7, 3)));
  assert!(records.violations.is_empty(), "{:?}", records.violations);
}

#[test]
fn every_configuration_names_the_tunnel_path() {
  let mut model = model(Setup::tls_only());
  open(&mut model, Duration::ZERO, 0);
  let answers = sent(&bytes(&mut model, Duration::ZERO, 0, &post(GETCONFIG)));
  assert!(
    answers[0].contains("<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>"),
    "{}",
    answers[0]
  );
}

/// A client without a tunnel path may ask for `(null)?...`. The latest
/// configuration names the path: the template's, or the one in a body served
/// instead, and one without it keeps the path.
#[test]
fn a_tunnel_get_off_the_tunnel_path_is_a_violation() {
  let get = |target: &str| format!("GET {target} HTTP/1.1\r\n\r\n").into_bytes();
  let mut gateway = configured(Setup::tls_only().strict());
  open(&mut gateway, SECOND, 1);
  assert_eq!(
    sent(&bytes(&mut gateway, SECOND, 1, &get("(null)?user=u&authcookie=c"))).len(),
    1
  );
  let violations = &gateway.records().violations;
  assert_eq!(violations.len(), 1, "{violations:?}");
  assert!(violations[0].contains("(null)"), "{violations:?}");
  assert_eq!(gateway.records().requests_on(1), [RequestKind::TunnelGet]);

  let mut unnamed = configured(Setup::tls_only().config(|config| ConfigTemplate {
    ssl_tunnel_url: None,
    ..config
  }));
  open(&mut unnamed, SECOND, 1);
  bytes(&mut unnamed, SECOND, 1, TUNNEL);
  assert_eq!(unnamed.records().violations.len(), 1, "no configuration named a path");

  let body = |path: &str| format!("<response status=\"success\">{path}<ip-address>10.0.0.2</ip-address></response>");
  let served = [
    body("<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn?tunnel=2&amp;x=y</ssl-tunnel-url>"),
    body(""),
  ];
  let mut setup = Setup::tls_only().strict();
  for (conn, served) in served.into_iter().enumerate() {
    setup = setup.fault(Fault::Answer {
      request: RequestKind::Getconfig,
      connections: Conns::Only(conn),
      opening_only: false,
      times: None,
      answer: Answer::Body(served),
    });
  }
  let mut served = model(setup);
  for conn in 0..2 {
    open(&mut served, SECOND, conn);
    bytes(&mut served, SECOND, conn, &post(GETCONFIG));
  }
  open(&mut served, SECOND, 2);
  bytes(
    &mut served,
    SECOND,
    2,
    &get("/ssl-tunnel-connect.sslvpn?tunnel=2&x=y?user=u&authcookie=c"),
  );
  assert!(
    served.records().violations.is_empty(),
    "{:?}",
    served.records().violations
  );
  open(&mut served, SECOND, 3);
  bytes(&mut served, SECOND, 3, TUNNEL);
  assert_eq!(
    served.records().violations.len(),
    1,
    "the standard path instead of the one named"
  );
}

#[test]
fn the_tunnel_bytes_are_kept_only_when_captured() {
  let ping = frame::data(&echo(3, PEER_HOST).packet());
  for capture in [false, true] {
    let setup = Setup::tls_only();
    let mut model = configured(if capture { setup.capture_tunnel() } else { setup });
    open(&mut model, SECOND, 1);
    let mut first = TUNNEL.to_vec();
    first.extend(frame::KEEPALIVE);
    bytes(&mut model, SECOND, 1, &first);
    bytes(&mut model, SECOND, 1, &ping);
    let kept = &model.records().connections[1].tunnel_bytes;
    let expected = if capture {
      [&frame::KEEPALIVE[..], &ping].concat()
    } else {
      Vec::new()
    };
    assert_eq!(*kept, expected, "capture: {capture}");
    assert!(model.records().connections[0].tunnel_bytes.is_empty());
  }
}

#[test]
fn strict_mode_records_what_does_not_come_in_a_record_of_its_own() {
  let mut model = model(Setup::default().strict());
  open(&mut model, Duration::ZERO, 0);
  let request = post(GETCONFIG);
  let (head, tail) = request.split_at(20);
  assert!(bytes(&mut model, Duration::ZERO, 0, head).is_empty());
  assert_eq!(sent(&bytes(&mut model, Duration::ZERO, 0, tail)).len(), 1);
  assert_eq!(model.records().violations.len(), 1);
  let two = [post(HIP_CHECK), post(HIP_CHECK)].concat();
  assert_eq!(sent(&bytes(&mut model, Duration::ZERO, 0, &two)).len(), 2);
  assert_eq!(model.records().violations.len(), 3);

  open(&mut model, Duration::ZERO, 1);
  bytes(&mut model, Duration::ZERO, 1, TUNNEL);
  let two = [frame::KEEPALIVE, frame::KEEPALIVE].concat();
  assert_eq!(bytes(&mut model, Duration::ZERO, 1, &two).len(), 2);
  assert_eq!(model.records().violations.len(), 4);

  let mut lenient = configured(Setup::default());
  bytes(&mut lenient, Duration::ZERO, 0, head);
  bytes(&mut lenient, Duration::ZERO, 0, tail);
  assert!(lenient.records().violations.is_empty());
}

#[test]
fn esp_answers_probes_and_data_under_the_inbound_sa_in_every_suite() {
  for suite in Suite::ALL {
    let mut model = configured(Setup::esp(suite));
    let probe = echo(1, PROBE);
    let answers = esp(&mut model, SECOND, &probe);
    let opened = answers[0].as_ref().unwrap();
    assert_eq!(opened.next_header, 4);
    assert_eq!(Echo::parse(&opened.inner).unwrap(), probe.reply());
    assert_eq!(model.records().esp_up, Some(SECOND));
    assert!(answered(&mut model, SECOND, &echo(2, PEER_HOST)));
    let records = model.records();
    assert_eq!(records.arrivals.len(), 2);
    assert!(records.arrivals[0].probe && !records.arrivals[1].probe);
    assert_eq!(records.departures[1].seq, Some(2));
  }
}

#[test]
fn esp_on_an_old_spi_or_with_a_bad_mac_is_counted_not_answered() {
  let mut model = configured(Setup::default());
  let (old, _) = model.keys().map(|(c2s, s2c)| (c2s.clone(), s2c.clone())).unwrap();
  bytes(&mut model, SECOND, 0, &post(GETCONFIG));
  let datagram = OpensslEsp.seal(&old, 1, &[0; 16], &echo(1, PROBE).packet(), 4);
  model.handle(
    SECOND,
    Input::Datagram {
      from: PEER,
      data: &datagram,
    },
  );
  let (c2s, _) = model.keys().unwrap();
  let mut forged = OpensslEsp.seal(c2s, 1, &[0; 16], &echo(1, PROBE).packet(), 4);
  forged[20] ^= 1;
  model.handle(
    SECOND,
    Input::Datagram {
      from: PEER,
      data: &forged,
    },
  );
  assert!(drain(&mut model).is_empty());
  let drops = &model.records().esp;
  assert_eq!(
    (drops.unknown_spi, drops.last_unknown_spi, drops.forged),
    (1, Some(old.spi), 1)
  );
}

/// RFC 4303, 3.4.3: each number is taken once under an SA, a late one only
/// within the window of 64, and only an authentic datagram moves the window.
#[test]
fn a_repeated_or_too_old_esp_number_is_dropped() {
  for strict in [false, true] {
    let mut model = configured(Setup {
      strict,
      ..Setup::default()
    });
    let (c2s, _) = model.keys().unwrap();
    let mut forged = OpensslEsp.seal(c2s, 1000, &[0; 16], &echo(1, PROBE).packet(), 4);
    forged[20] ^= 1;
    model.handle(
      SECOND,
      Input::Datagram {
        from: PEER,
        data: &forged,
      },
    );
    let taken = |model: &mut GatewayModel, seq| !esp_labelled(model, SECOND, &echo(1, PEER_HOST), seq, 4).is_empty();
    let sent = [
      (0, false),
      (1, true),
      (1, false),
      (3, true),
      (2, true),
      (2, false),
      (3, false),
      (100, true),
      (37, true),
      (37, false),
      (36, false),
      (99, true),
      (164, true),
      (100, false),
      (101, true),
    ];
    for (index, (seq, expected)) in sent.into_iter().enumerate() {
      assert_eq!(taken(&mut model, seq), expected, "number {seq} at {index}");
    }
    let refused = sent.iter().filter(|(_, taken)| !taken).count();
    let records = model.records();
    assert_eq!((records.esp.replayed, records.esp.forged), (refused as u64, 1));
    assert_eq!(records.arrivals.len(), sent.len() - refused);
    let violations = &records.violations;
    assert_eq!(violations.len(), if strict { refused } else { 0 }, "{violations:?}");

    bytes(&mut model, SECOND, 0, &post(GETCONFIG));
    assert!(taken(&mut model, 1), "new keys count from 1 again");
    assert_eq!(model.records().esp.replayed, refused as u64);
  }
}

#[test]
fn a_datagram_lost_on_the_way_leaves_its_number_free() {
  let mut model = configured(Setup::default().strict().fault(Fault::EspIgnored { from: At::secs(5) }));
  let mut lossy = configured(Setup::default().strict().fault(Fault::EspLoss {
    from: At::START,
    rate: 1.0,
    bad_spi: None,
  }));
  for model in [&mut model, &mut lossy] {
    for _ in 0..2 {
      assert!(!answered(model, SECOND * 5, &echo(1, PEER_HOST)));
    }
    let records = model.records();
    assert_eq!((records.esp.ignored + records.esp.lost, records.esp.replayed), (2, 0));
    assert!(records.violations.is_empty(), "{:?}", records.violations);
  }
}

#[test]
fn strict_mode_records_a_packet_labelled_as_another_protocol() {
  let v4 = echo(1, PEER_HOST);
  let v6 = Echo {
    source: "fd00::2".parse().unwrap(),
    destination: "fd00::9".parse().unwrap(),
    ..v4.clone()
  };
  for strict in [false, true] {
    let mut model = configured(Setup {
      strict,
      ..Setup::default()
    });
    open(&mut model, SECOND, 1);
    bytes(&mut model, SECOND, 1, TUNNEL);
    let mut expected = 0;
    let labels = [
      (&v4, 4, 0x0800u16, true),
      (&v6, 41, 0x86dd, true),
      (&v4, 41, 0x86dd, false),
      (&v6, 4, 0x0800, false),
    ];
    for (seq, (echo, next_header, ethertype, right)) in (1..).zip(labels) {
      if strict && !right {
        expected += 1;
      }
      assert_eq!(esp_labelled(&mut model, SECOND, echo, seq, next_header).len(), 1);
      let violations = &model.records().violations;
      assert_eq!(violations.len(), expected, "next header {next_header}: {violations:?}");

      if strict && !right {
        expected += 1;
      }
      let mut frame = frame::data(&echo.packet());
      frame[4..6].copy_from_slice(&ethertype.to_be_bytes());
      assert_eq!(bytes(&mut model, SECOND, 1, &frame).len(), 1);
      let violations = &model.records().violations;
      assert_eq!(violations.len(), expected, "ethertype {ethertype:#06x}: {violations:?}");
    }
  }
}

#[test]
fn a_first_answer_delay_holds_the_answers_of_later_connections() {
  let delay = Duration::from_secs(3);
  let mut model = model(Setup::default().fault(Fault::FirstAnswerDelay {
    from_connection: 1,
    delay,
  }));
  open(&mut model, Duration::ZERO, 0);
  assert_eq!(sent(&bytes(&mut model, Duration::ZERO, 0, &post(GETCONFIG))).len(), 1);
  open(&mut model, SECOND, 1);
  assert!(bytes(&mut model, SECOND, 1, &post(HIP_CHECK)).is_empty());
  assert!(bytes(&mut model, SECOND * 2, 1, &post(GETCONFIG)).is_empty());
  assert_eq!(model.deadline(), Some(SECOND + delay));
  assert!(tick(&mut model, SECOND * 3).is_empty());
  let answers = sent(&tick(&mut model, SECOND + delay));
  assert_eq!(answers.len(), 2);
  assert!(answers[1].contains("<ipsec>"));
  assert_eq!(sent(&bytes(&mut model, SECOND * 5, 1, &post(HIP_CHECK))).len(), 1);
}

#[test]
fn an_outage_fills_the_backlog_freezes_connections_and_loses_esp() {
  let mut model = configured(Setup::default().fault(Fault::Outage {
    from: At::secs(10),
    until: At::secs(20),
  }));
  assert!(answered(&mut model, SECOND, &echo(1, PROBE)));
  assert_eq!(model.deadline(), Some(SECOND * 10));
  assert_eq!(
    tick(&mut model, SECOND * 10),
    [
      Output::Listener {
        listener: 0,
        state: ListenerState::Full
      },
      Output::Listener {
        listener: 1,
        state: ListenerState::Full
      }
    ]
  );
  assert!(bytes(&mut model, SECOND * 11, 0, &post(HIP_CHECK)).is_empty());
  assert!(!answered(&mut model, SECOND * 12, &echo(2, PROBE)));
  assert_eq!(model.records().esp.ignored, 1);
  let after = tick(&mut model, SECOND * 20);
  assert!(after.contains(&Output::Listener {
    listener: 0,
    state: ListenerState::Open
  }));
  assert_eq!(sent(&after).len(), 1);
  assert_eq!(model.records().connections[0].requests[1].at, SECOND * 20);
  assert!(answered(&mut model, SECOND * 21, &echo(3, PROBE)));
}

#[test]
fn esp_loss_is_keyed_on_the_content_and_the_seed() {
  let lossy = |seed| {
    let mut model = configured(Setup::default().seed(seed).fault(Fault::EspLoss {
      from: At::START,
      rate: 0.3,
      bad_spi: None,
    }));
    (1..=200)
      .filter(|seq| !answered(&mut model, SECOND, &echo(*seq, PEER_HOST)))
      .collect::<Vec<_>>()
  };
  let lost = lossy(1);
  assert!((30..90).contains(&lost.len()), "{}", lost.len());
  assert_eq!(lossy(1), lost);
  assert_ne!(lossy(2), lost);

  let mut model = configured(Setup::default().fault(Fault::EspLoss {
    from: At::START,
    rate: 1.0,
    bad_spi: Some(0xbad),
  }));
  let answers = esp(&mut model, SECOND, &echo(1, PEER_HOST));
  assert_eq!(answers[0].as_ref().unwrap().spi, 0xbad);
}

#[test]
fn probes_go_unanswered_after_a_time_but_the_first_of_each_configuration() {
  let mut model = configured(Setup::default().fault(Fault::ProbesUnanswered {
    from: At::START,
    first_answered: true,
  }));
  assert!(answered(&mut model, SECOND, &echo(1, PROBE)));
  assert!(!answered(&mut model, SECOND, &echo(2, PROBE)));
  assert!(answered(&mut model, SECOND, &echo(3, PEER_HOST)));
  bytes(&mut model, SECOND, 0, &post(GETCONFIG));
  assert!(answered(&mut model, SECOND, &echo(4, PROBE)));
  assert!(!answered(&mut model, SECOND, &echo(5, PROBE)));
}

#[test]
fn data_is_answered_one_in_k_or_not_at_all_after_a_time() {
  let mut model = configured(Setup::default().fault(Fault::DataAnsweredOneIn {
    from: At::secs(5),
    k: 4,
  }));
  assert!(answered(&mut model, SECOND, &echo(1, PEER_HOST)));
  let answered_seqs: Vec<u16> = (2..=9)
    .filter(|seq| answered(&mut model, SECOND * 5, &echo(*seq, PEER_HOST)))
    .collect();
  assert_eq!(answered_seqs, [4, 8]);
  assert!(answered(&mut model, SECOND * 5, &echo(10, PROBE)));

  let mut model = configured(Setup::default().fault(Fault::DataUnanswered { from: At::secs(5) }));
  assert!(answered(&mut model, SECOND, &echo(1, PEER_HOST)));
  assert!(!answered(&mut model, SECOND * 5, &echo(2, PEER_HOST)));
  assert!(answered(&mut model, SECOND * 5, &echo(3, PROBE)));
}

#[test]
fn each_config_moves_the_start_of_a_fault() {
  let mut model = configured(Setup::default().fault(Fault::DataUnanswered {
    from: At::EachConfig {
      from: 2,
      after: SECOND * 5,
    },
  }));
  assert!(answered(&mut model, SECOND * 10, &echo(1, PEER_HOST)));
  bytes(&mut model, SECOND * 10, 0, &post(GETCONFIG));
  assert!(answered(&mut model, SECOND * 14, &echo(2, PEER_HOST)));
  assert!(!answered(&mut model, SECOND * 15, &echo(3, PEER_HOST)));
  bytes(&mut model, SECOND * 16, 0, &post(GETCONFIG));
  assert!(answered(&mut model, SECOND * 17, &echo(4, PEER_HOST)));
  assert_eq!(model.deadline(), Some(SECOND * 21));
}

#[test]
fn strays_go_out_on_the_previous_inbound_spi_after_a_rekey() {
  let mut model = configured(Setup::default().fault(Fault::StraysOnOldSpi { every: 2 }));
  let first_s2c = model.keys().unwrap().1.spi;
  assert!(answered(&mut model, SECOND, &echo(1, PEER_HOST)));
  assert!(answered(&mut model, SECOND, &echo(2, PEER_HOST)));
  bytes(&mut model, SECOND, 0, &post(GETCONFIG));
  let spis: Vec<u32> = (3..7)
    .map(|seq| esp(&mut model, SECOND, &echo(seq, PEER_HOST))[0].as_ref().unwrap().spi)
    .collect();
  let current = model.keys().unwrap().1.spi;
  assert_eq!(spis, [current, first_s2c, current, first_s2c]);
}

#[test]
fn ignored_esp_and_a_closed_udp_socket() {
  let mut model = configured(
    Setup::default()
      .fault(Fault::EspIgnored { from: At::secs(5) })
      .fault(Fault::UdpClosed { at: At::secs(8) }),
  );
  assert!(answered(&mut model, SECOND, &echo(1, PROBE)));
  assert!(!answered(&mut model, SECOND * 5, &echo(2, PROBE)));
  assert_eq!(model.records().esp.ignored, 1);
  assert_eq!(model.deadline(), Some(SECOND * 8));
  assert_eq!(tick(&mut model, SECOND * 8), [Output::CloseUdp]);
  assert!(tick(&mut model, SECOND * 9).is_empty());
}

#[test]
fn answer_faults_pick_their_request_connection_and_count() {
  let mut model = model(
    Setup::default()
      .second_listener()
      .fault(Fault::hip_check_on_later_connections(Answer::Drop))
      .fault(Fault::on_later_connections(
        RequestKind::Getconfig,
        Answer::Status(512),
        Some(1),
      ))
      .fault(Fault::Answer {
        request: RequestKind::Logout,
        connections: Conns::All,
        opening_only: false,
        times: None,
        answer: Answer::Redirect(Location::SecondListener { path: "/gw".into() }),
      }),
  );
  open(&mut model, Duration::ZERO, 0);
  assert_eq!(
    status(&sent(&bytes(&mut model, Duration::ZERO, 0, &post(HIP_CHECK)))[0]),
    "200"
  );
  open(&mut model, Duration::ZERO, 1);
  assert_eq!(
    bytes(&mut model, Duration::ZERO, 1, &post(HIP_CHECK)),
    [Output::Close { conn: 1 }]
  );
  open(&mut model, Duration::ZERO, 2);
  assert_eq!(
    status(&sent(&bytes(&mut model, Duration::ZERO, 2, &post(GETCONFIG)))[0]),
    "512"
  );
  assert_eq!(
    status(&sent(&bytes(&mut model, Duration::ZERO, 2, &post(HIP_CHECK)))[0]),
    "200"
  );
  assert_eq!(
    status(&sent(&bytes(&mut model, Duration::ZERO, 2, &post(GETCONFIG)))[0]),
    "200"
  );
  let logout = &sent(&bytes(&mut model, Duration::ZERO, 2, &post("/ssl-vpn/logout.esp")))[0];
  assert!(logout.contains("Location: https://127.0.0.1:4444/gw\r\n"), "{logout}");
  assert_eq!(model.records().connections[1].closed_by_gateway, Some(Duration::ZERO));
  assert_eq!(model.records().configs.len(), 1);
}

#[test]
fn a_session_that_ended_gets_no_configuration_and_no_tunnel() {
  let end = Fault::SessionEnded { from: At::secs(5) };
  let mut model = configured(Setup::default().fault(end));
  let answer = |model: &mut GatewayModel, at, conn, request: &[u8]| {
    let answers = sent(&bytes(model, at, conn, request));
    answers.first().map(|answer| status(answer).to_owned())
  };
  for (conn, at, config, tunnel) in [(1, SECOND * 4, "200", "START_TUNNEL"), (2, SECOND * 5, "403", "502")] {
    open(&mut model, at, conn);
    assert_eq!(answer(&mut model, at, conn, &post(GETCONFIG)).as_deref(), Some(config));
    let given = sent(&bytes(&mut model, at, conn, TUNNEL));
    assert!(given[0].contains(tunnel), "{given:?}");
  }
  // The tunnel of before goes on, and the client can still log out.
  assert_eq!(model.records().connections[1].closed_by_gateway, None);
  assert_eq!(
    answer(&mut model, SECOND * 6, 0, &post("/ssl-vpn/logout.esp")).as_deref(),
    Some("200")
  );
}

#[test]
fn error_texts_silence_and_the_hip_report() {
  let mut model = model(
    Setup::default()
      .fault(Fault::HipReportNeeded)
      .fault(Fault::on_later_connections(
        RequestKind::Getconfig,
        Answer::Error("Invalid authentication cookie".into()),
        None,
      ))
      .fault(Fault::silent_at(RequestKind::TunnelGet)),
  );
  open(&mut model, Duration::ZERO, 0);
  let check = &sent(&bytes(&mut model, Duration::ZERO, 0, &post(HIP_CHECK)))[0];
  assert!(check.contains("<hip-report-needed>yes</hip-report-needed>"));
  open(&mut model, Duration::ZERO, 1);
  let error = &sent(&bytes(&mut model, Duration::ZERO, 1, &post(GETCONFIG)))[0];
  assert!(error.ends_with("<response status=\"error\"><error>Invalid authentication cookie</error></response>"));
  open(&mut model, SECOND, 2);
  assert!(bytes(&mut model, SECOND, 2, TUNNEL).is_empty());
  assert_eq!(model.records().connections[2].silent, Some(SECOND));
}

#[test]
fn the_listener_follows_its_faults() {
  let initial = |fault| drain(&mut model(Setup::default().fault(fault)));
  assert_eq!(
    initial(Fault::NoListener),
    [Output::Listener {
      listener: 0,
      state: ListenerState::Refusing
    }]
  );
  assert_eq!(
    initial(Fault::BacklogFull),
    [Output::Listener {
      listener: 0,
      state: ListenerState::Full
    }]
  );

  let mut gone = model(Setup::default().fault(Fault::ListenerGoneAfterFirstConnection));
  assert!(drain(&mut gone).is_empty());
  assert!(open(&mut gone, Duration::ZERO, 0).contains(&Output::Listener {
    listener: 0,
    state: ListenerState::Refusing
  }));

  let mut refusing = model(Setup::default().fault(Fault::ListenerRefuses {
    from: At::secs(5),
    until: Some(At::secs(8)),
  }));
  assert_eq!(refusing.deadline(), Some(SECOND * 5));
  assert_eq!(
    tick(&mut refusing, SECOND * 5),
    [Output::Listener {
      listener: 0,
      state: ListenerState::Refusing
    }]
  );
  assert_eq!(refusing.deadline(), Some(SECOND * 8));
  assert_eq!(
    tick(&mut refusing, SECOND * 8),
    [Output::Listener {
      listener: 0,
      state: ListenerState::Open
    }]
  );
  assert_eq!(refusing.deadline(), None);
}

#[test]
fn connections_can_be_closed_or_held_at_the_handshake() {
  let mut model = model(
    Setup::default()
      .fault(Fault::ClosedAtAccept {
        connections: Conns::Only(0),
      })
      .fault(Fault::SilentHandshake {
        connections: Conns::From(1),
      }),
  );
  model.handle(Duration::ZERO, Input::Accepted { conn: 0, listener: 0 });
  assert_eq!(drain(&mut model), [Output::Close { conn: 0 }]);
  model.handle(SECOND, Input::Accepted { conn: 1, listener: 0 });
  assert_eq!(drain(&mut model), [Output::HoldHandshake { conn: 1 }]);
  model.handle(SECOND * 2, Input::ClientHello { conn: 1 });
  let records = model.records();
  assert_eq!(records.connections[0].closed_by_gateway, Some(Duration::ZERO));
  assert_eq!(records.connections[1].client_hello, Some(SECOND * 2));
  assert_eq!(records.connections[1].silent, Some(SECOND * 2));
}

#[test]
fn a_tunnel_connection_can_be_left_unread_or_closed() {
  let mut model = configured(
    Setup::tls_only()
      .fault(Fault::TunnelNotRead { at: At::secs(5) })
      .fault(Fault::CloseTunnel { at: At::secs(10) }),
  );
  open(&mut model, SECOND, 1);
  bytes(&mut model, SECOND, 1, TUNNEL);
  assert_eq!(tick(&mut model, SECOND * 5), [Output::StopReading { conn: 1 }]);
  assert_eq!(tick(&mut model, SECOND * 10), [Output::Close { conn: 1 }]);
  assert_eq!(model.records().connections[1].closed_by_gateway, Some(SECOND * 10));
  assert!(model.records().connections[0].closed_by_gateway.is_none());
  assert!(tick(&mut model, SECOND * 11).is_empty());
}

#[test]
fn the_client_closing_is_recorded_once() {
  let mut model = configured(Setup::default());
  model.handle(SECOND, Input::Closed { conn: 0 });
  model.handle(SECOND * 2, Input::Closed { conn: 0 });
  assert_eq!(model.records().connections[0].closed_by_client, Some(SECOND));
  assert!(bytes(&mut model, SECOND * 3, 0, &post(HIP_CHECK)).is_empty());
}

#[test]
fn a_bound_keeps_the_last_packets_and_counts_the_others() {
  for (kept, left) in [(None, 25), (Some(10), 14), (Some(0), 0)] {
    let mut model = configured(Setup {
      packets_kept: kept,
      ..Setup::default()
    });
    for seq in 1..=25 {
      assert!(answered(&mut model, SECOND, &echo(seq, PEER_HOST)));
    }
    let records = model.records();
    assert_eq!((records.arrivals.len(), records.departures.len()), (left, left));
    let forgotten = (records.forgotten_arrivals, records.forgotten_departures);
    assert_eq!(forgotten, (25 - left, 25 - left), "{kept:?}");
    let last = records.arrivals.last().map(|arrival| arrival.echo);
    assert_eq!(last, (left > 0).then_some(Some((7, 25))));
  }
}
