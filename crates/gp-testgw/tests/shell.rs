//! The shell on loopback, against plain OpenSSL and UDP clients.

use std::{
  io::{ErrorKind, Read, Write},
  net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::{Duration, Instant},
};

use gp_testgw::{
  At, Certificates, Conns, Fault, Gateway, Parts, RequestKind, Setup,
  esp::{EspCodec, OpenError, Opened, OpensslEsp, Sa},
  frame,
  icmp::Echo,
};
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslStream, SslVerifyMode};

fn connect(gateway: &Gateway) -> SslStream<TcpStream> {
  connect_to(Ipv4Addr::LOCALHOST, gateway.port())
}

fn connect_to(address: Ipv4Addr, port: u16) -> SslStream<TcpStream> {
  let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
  connector.set_verify(SslVerifyMode::NONE);
  let stream = TcpStream::connect((address, port)).unwrap();
  stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
  connector.build().connect("localhost", stream).unwrap()
}

/// Sends `request` in one record and reads one answer of `Content-Length`.
fn exchange(tls: &mut SslStream<TcpStream>, request: &[u8]) -> String {
  tls.write_all(request).unwrap();
  let mut answer = Vec::new();
  let mut buffer = [0; 4096];
  loop {
    let len = tls.read(&mut buffer).unwrap();
    assert!(len > 0, "the gateway closed the connection");
    answer.extend(&buffer[..len]);
    let text = String::from_utf8_lossy(&answer).into_owned();
    if let Some((head, body)) = text.split_once("\r\n\r\n") {
      let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
      if body.len() >= length {
        return text;
      }
    }
  }
}

fn post(path: &str) -> Vec<u8> {
  format!("POST {path} HTTP/1.1\r\nHost: gw\r\nContent-Length: 19\r\n\r\nuser=u&authcookie=c").into_bytes()
}

/// Sends a probe over ESP under the first configuration's keys, and checks
/// the answer.
fn probe_over_esp(gateway: &Gateway) {
  let records = gateway.records();
  let (c2s, s2c) = (
    records.configs[0].c2s.clone().unwrap(),
    records.configs[0].s2c.clone().unwrap(),
  );
  let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
  udp.connect(("127.0.0.1", gateway.udp_port())).unwrap();
  udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
  let probe = Echo {
    source: "10.0.0.2".parse().unwrap(),
    destination: "10.99.0.1".parse().unwrap(),
    request: true,
    id: 1,
    seq: 1,
    payload: b"monitor\0\0pan ha ".to_vec(),
  };
  udp
    .send(&OpensslEsp.seal(&c2s, 1, &[7; 16], &probe.packet(), 4))
    .unwrap();
  let mut buffer = [0; 2048];
  let len = udp.recv(&mut buffer).unwrap();
  let opened = OpensslEsp.open(&s2c, &buffer[..len]).unwrap();
  assert_eq!(Echo::parse(&opened.inner).unwrap(), probe.reply());
}

#[test]
fn a_tunnel_over_esp_and_tls_on_loopback() {
  let gateway = Gateway::start(Setup::default().strict());
  let mut tls = connect(&gateway);
  let config = exchange(&mut tls, &post("/ssl-vpn/getconfig.esp"));
  assert!(config.contains(&format!("<udp-port>{}</udp-port>", gateway.udp_port())));
  assert!(exchange(&mut tls, &post("/ssl-vpn/hipreportcheck.esp")).contains("<hip-report-needed>no"));
  probe_over_esp(&gateway);

  let mut buffer = [0; 2048];
  let mut tunnel = connect(&gateway);
  tunnel
    .write_all(b"GET /ssl-tunnel-connect.sslvpn?user=u&authcookie=c HTTP/1.1\r\n\r\n")
    .unwrap();
  let len = tunnel.read(&mut buffer).unwrap();
  assert_eq!(&buffer[..len], b"START_TUNNEL");
  tunnel.write_all(&frame::KEEPALIVE).unwrap();
  let len = tunnel.read(&mut buffer).unwrap();
  assert_eq!(&buffer[..len], frame::KEEPALIVE);

  let records = gateway.stop();
  assert_eq!(
    records.requests_per_connection(),
    [
      vec![RequestKind::Getconfig, RequestKind::HipCheck],
      vec![RequestKind::TunnelGet]
    ]
  );
  assert!(records.esp_up.is_some());
  assert!(records.violations.is_empty());
}

#[test]
fn a_connection_made_just_before_the_stop_is_recorded() {
  let certificates = Arc::new(Certificates::issue());
  for _ in 0..10 {
    let setup = Setup::default().strict();
    let gateway = Gateway::with_codec(setup, Arc::clone(&certificates), Box::new(OpensslEsp));
    let _connection = TcpStream::connect(("127.0.0.1", gateway.port())).unwrap();
    assert_eq!(gateway.stop().connections.len(), 1);
  }
}

/// OpenSSL's ESP, counting the datagrams it seals and opens.
struct Counting(Arc<AtomicUsize>);

impl EspCodec for Counting {
  fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
    self.0.fetch_add(1, Ordering::Relaxed);
    OpensslEsp.seal(sa, seq, iv, inner, next_header)
  }

  fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError> {
    self.0.fetch_add(1, Ordering::Relaxed);
    OpensslEsp.open(sa, datagram)
  }
}

#[test]
fn a_plugged_codec_seals_and_opens_the_gateways_esp() {
  let calls = Arc::new(AtomicUsize::new(0));
  let codec = Box::new(Counting(Arc::clone(&calls)));
  let gateway = Gateway::with_codec(Setup::default(), Arc::new(Certificates::issue()), codec);
  let mut tls = connect(&gateway);
  exchange(&mut tls, &post("/ssl-vpn/getconfig.esp"));
  probe_over_esp(&gateway);
  assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn another_address_and_a_certificate_for_each_connection() {
  let certificates = Arc::new(Certificates::issue());
  let presented = [&certificates.valid, &certificates.second].map(|issued| {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_private_key(&issued.key).unwrap();
    acceptor.set_certificate(&issued.cert).unwrap();
    acceptor.build()
  });
  let gateway = Gateway::with_parts(
    Setup::default(),
    Parts {
      certificates: Some(Arc::clone(&certificates)),
      address: Some(Ipv4Addr::new(127, 0, 0, 2)),
      acceptor: Some(Arc::new(move |conn| presented[conn].clone())),
      ..Parts::default()
    },
  );
  assert_eq!(gateway.url(), format!("https://127.0.0.2:{}/", gateway.port()));
  for issued in [&certificates.valid, &certificates.second] {
    let mut tls = connect_to(Ipv4Addr::new(127, 0, 0, 2), gateway.port());
    exchange(&mut tls, &post("/ssl-vpn/getconfig.esp"));
    let shown = tls.ssl().peer_certificate().unwrap();
    assert_eq!(shown.to_der().unwrap(), issued.cert.to_der().unwrap());
  }
  let udp = UdpSocket::bind("127.0.0.2:0").unwrap();
  udp.send_to(&[0; 40], ("127.0.0.2", gateway.udp_port())).unwrap();
  let arrived = |records: &gp_testgw::Records| (records.esp.unknown_spi == 1).then_some(());
  assert!(gateway.wait(Duration::from_secs(5), arrived).is_some());
}

#[test]
#[should_panic(expected = "strict mode")]
fn strict_mode_fails_the_test_that_breaks_it() {
  let gateway = Gateway::start(Setup::default().strict());
  let mut tls = connect(&gateway);
  let request = post("/ssl-vpn/getconfig.esp");
  tls.write_all(&request[..10]).unwrap();
  exchange(&mut tls, &request[10..]);
}

/// Windows tries a port that refuses for 2 s before it says so, and takes the
/// connection when the port opens meanwhile.
const REFUSED_WITHIN: Duration = Duration::from_secs(if cfg!(windows) { 4 } else { 1 });
const REFUSED_UNTIL: Duration = Duration::from_millis(if cfg!(windows) { 3000 } else { 500 });

fn connect_within(port: u16, limit: Duration) -> std::io::Result<TcpStream> {
  TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), limit)
}

#[test]
fn the_listener_refuses_or_leaves_connections_unanswered_on_its_port() {
  let gateway = Gateway::start(Setup::default().fault(Fault::NoListener));
  let refused = connect_within(gateway.port(), REFUSED_WITHIN).unwrap_err();
  assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);

  let gateway = Gateway::start(Setup::default().fault(Fault::BacklogFull));
  let unanswered = connect_within(gateway.port(), Duration::from_millis(500)).unwrap_err();
  assert_eq!(unanswered.kind(), ErrorKind::TimedOut);
  assert!(gateway.records().connections.is_empty());

  let gateway = Gateway::start(Setup::default().fault(Fault::ListenerRefuses {
    from: At::START,
    until: Some(At::Start(REFUSED_UNTIL)),
  }));
  let refused = connect_within(gateway.port(), REFUSED_WITHIN).unwrap_err();
  assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
  while gateway.elapsed() < REFUSED_UNTIL + Duration::from_millis(100) {
    std::thread::sleep(Duration::from_millis(20));
  }
  let mut tls = connect(&gateway);
  assert!(exchange(&mut tls, &post("/ssl-vpn/hipreportcheck.esp")).starts_with("HTTP/1.1 200"));
}

#[test]
fn an_outage_holds_answers_and_connections_until_it_ends() {
  let gateway = Gateway::start(Setup::default().fault(Fault::Outage {
    from: At::Start(Duration::from_millis(300)),
    until: At::Start(Duration::from_millis(1500)),
  }));
  let mut tls = connect(&gateway);
  while gateway.elapsed() < Duration::from_millis(400) {
    std::thread::sleep(Duration::from_millis(20));
  }
  let started = Instant::now();
  exchange(&mut tls, &post("/ssl-vpn/hipreportcheck.esp"));
  assert!(
    gateway.elapsed() >= Duration::from_millis(1500),
    "{:?}",
    started.elapsed()
  );
  let records = gateway.records();
  assert!(records.connections[0].requests[0].at >= Duration::from_millis(1500));
}

#[test]
fn a_held_handshake_and_a_closed_udp_socket() {
  let gateway = Gateway::start(
    Setup::default()
      .fault(Fault::SilentHandshake {
        connections: Conns::All,
      })
      .fault(Fault::UdpClosed {
        at: At::Start(Duration::from_millis(200)),
      }),
  );
  let mut stream = TcpStream::connect(("127.0.0.1", gateway.port())).unwrap();
  stream.write_all(&[22, 3, 1, 0, 4, 1, 0, 0, 0]).unwrap();
  let hello = gateway.wait(Duration::from_secs(5), |records| {
    records.connections.first()?.client_hello
  });
  assert!(hello.is_some());
  stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
  let mut buffer = [0; 16];
  let silence = stream.read(&mut buffer).unwrap_err().kind();
  assert!(
    matches!(silence, ErrorKind::WouldBlock | ErrorKind::TimedOut),
    "{silence}"
  );
  drop(stream);
  let closed = gateway.wait(Duration::from_secs(5), |records| {
    records.connections[0].closed_by_client
  });
  assert!(closed.is_some());

  while gateway.elapsed() < Duration::from_millis(300) {
    std::thread::sleep(Duration::from_millis(20));
  }
  let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
  udp.connect(("127.0.0.1", gateway.udp_port())).unwrap();
  udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
  let refused = (0..20).find_map(|_| {
    let _ = udp.send(b"esp");
    std::thread::sleep(Duration::from_millis(20));
    udp
      .recv(&mut buffer)
      .err()
      // Windows says that the connection was reset.
      .filter(|error| matches!(error.kind(), ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset))
  });
  assert!(refused.is_some(), "no ICMP port unreachable");
}

/// After an outage a client sends what the device pinged meanwhile, some 250
/// packets at once, faster than the gateway opens them.
#[test]
fn a_burst_waits_in_the_udp_socket_while_the_gateway_is_busy() {
  const BURST: u64 = 300;
  let gateway = Gateway::start(Setup::default());
  let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
  udp.connect(("127.0.0.1", gateway.udp_port())).unwrap();
  // The gateway takes no datagram while `wait` looks at its records.
  gateway.wait(Duration::ZERO, |_| {
    (0..BURST).try_for_each(|_| udp.send(&[0; 132]).map(drop)).ok()
  });
  let taken = gateway.wait(Duration::from_secs(5), |records| {
    (records.esp.unknown_spi == BURST).then_some(())
  });
  let records = gateway.stop();
  assert!(taken.is_some(), "took {} of {BURST}", records.esp.unknown_spi);
}

#[test]
fn a_redirect_points_at_the_second_listener_with_its_own_certificate() {
  let gateway = Gateway::start(Setup::default().second_listener().fault(Fault::on_later_connections(
    RequestKind::Getconfig,
    gp_testgw::Answer::Redirect(gp_testgw::Location::SecondListener {
      path: "/ssl-vpn/getconfig.esp".into(),
    }),
    None,
  )));
  let mut first = connect(&gateway);
  exchange(&mut first, &post("/ssl-vpn/getconfig.esp"));
  let mut second = connect(&gateway);
  let answer = exchange(&mut second, &post("/ssl-vpn/getconfig.esp"));
  let port = gateway.second_port().unwrap();
  assert!(answer.contains(&format!("Location: https://127.0.0.1:{port}/ssl-vpn/getconfig.esp\r\n")));

  let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
  connector.set_verify(SslVerifyMode::NONE);
  let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
  let tls = connector.build().connect("localhost", stream).unwrap();
  let presented = tls.ssl().peer_certificate().unwrap();
  assert_eq!(
    presented.to_der().unwrap(),
    gateway.certificates().second.cert.to_der().unwrap()
  );
  assert_eq!(gateway.records().connections[2].listener, 1);
}
