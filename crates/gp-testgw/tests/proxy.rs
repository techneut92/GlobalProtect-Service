//! The proxy in front of the gateway, against plain sockets and OpenSSL.

use std::{
  io::{ErrorKind, Read, Write},
  net::{IpAddr, Ipv6Addr, Shutdown, TcpStream, UdpSocket},
  time::Duration,
};

use gp_testgw::{
  Gateway, RequestKind, Setup,
  certs::{HOST, OTHER_HOST},
  proxy::{Access, After407, Credentials, Exchange, Proxy, ProxyFault, ProxyKind, ProxySetup},
};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

const TIMEOUT: Duration = Duration::from_secs(5);

fn login() -> Credentials {
  Credentials::new("jdoe", "granite:otter/7")
}

fn start(setup: ProxySetup) -> (Gateway, Proxy) {
  let gateway = Gateway::start(Setup::tls_only());
  let proxy = Proxy::start(setup, &gateway);
  (gateway, proxy)
}

fn http() -> ProxySetup {
  ProxySetup::new(ProxyKind::Http)
}

fn socks5() -> ProxySetup {
  ProxySetup::new(ProxyKind::Socks5)
}

fn connect(proxy: &Proxy) -> TcpStream {
  let stream = TcpStream::connect(proxy.address()).unwrap();
  stream.set_read_timeout(Some(TIMEOUT)).unwrap();
  stream
}

fn connect_request(target: &str, login: Option<&Credentials>) -> Vec<u8> {
  let authorization = login.map_or_else(String::new, |login| {
    format!("Proxy-Authorization: {}\r\n", login.basic())
  });
  format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{authorization}\r\n").into_bytes()
}

/// Reads until `end` came, or the connection closed.
fn read_until(stream: &mut TcpStream, end: &[u8]) -> Vec<u8> {
  let mut read = Vec::new();
  let mut byte = [0];
  while !read.ends_with(end) && matches!(stream.read(&mut byte), Ok(1)) {
    read.push(byte[0]);
  }
  read
}

fn read_exact(stream: &mut TcpStream, len: usize) -> Vec<u8> {
  let mut read = vec![0; len];
  stream.read_exact(&mut read).unwrap();
  read
}

/// Whether the proxy closed the connection, after what it still sent.
fn is_closed(stream: &mut TcpStream) -> bool {
  match stream.read_to_end(&mut Vec::new()) {
    Ok(_) => true,
    Err(error) => error.kind() == ErrorKind::ConnectionReset,
  }
}

fn status(stream: &mut TcpStream, request: &[u8]) -> String {
  stream.write_all(request).unwrap();
  let head = read_until(stream, b"\r\n\r\n");
  String::from_utf8(head)
    .unwrap()
    .lines()
    .next()
    .unwrap_or_default()
    .to_owned()
}

fn socks_connect(target: &str, port: u16) -> Vec<u8> {
  let mut request = vec![5, 1, 0, 3, target.len() as u8];
  request.extend(target.as_bytes());
  request.extend(port.to_be_bytes());
  request
}

/// A HIP check over TLS on `stream`, which leads to the gateway.
fn check_reaches_the_gateway(stream: TcpStream, gateway: &Gateway) {
  let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
  connector.set_verify(SslVerifyMode::NONE);
  let mut tls = connector.build().connect(HOST, stream).unwrap();
  let request = "POST /ssl-vpn/hipreportcheck.esp HTTP/1.1\r\nHost: gw\r\nContent-Length: 6\r\n\r\nuser=u";
  tls.write_all(request.as_bytes()).unwrap();
  let mut answer = [0; 12];
  tls.read_exact(&mut answer).unwrap();
  assert_eq!(&answer, b"HTTP/1.1 200");
  let checks = gateway.wait(TIMEOUT, |records| {
    Some(records.count(RequestKind::HipCheck)).filter(|count| *count == 1)
  });
  assert_eq!(checks, Some(1));
}

#[test]
fn an_http_proxy_leads_to_the_gateway_by_name_and_by_address() {
  for host in [HOST, "127.0.0.1", "[::1]"] {
    let (gateway, proxy) = start(http());
    let target = format!("{host}:{}", gateway.port());
    let mut stream = connect(&proxy);
    // The proxy reads a request that comes in pieces.
    let request = connect_request(&target, None);
    stream.write_all(&request[..9]).unwrap();
    std::thread::yield_now();
    assert_eq!(
      status(&mut stream, &request[9..]),
      "HTTP/1.1 200 Connection established"
    );
    check_reaches_the_gateway(stream, &gateway);
    let records = proxy.stop();
    assert_eq!((records.connections.len(), records.opened.len()), (1, 1));
    assert_eq!(records.violations, [""; 0]);
  }
}

#[test]
fn a_socks5_proxy_on_ipv6_leads_to_the_gateway() {
  let mut setup = socks5();
  setup.ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
  let (gateway, proxy) = start(setup);
  assert_eq!(proxy.url(), format!("socks5://[::1]:{}", proxy.address().port()));
  let mut stream = connect(&proxy);
  stream.write_all(&[5, 1, 0]).unwrap();
  assert_eq!(read_exact(&mut stream, 2), [5, 0]);
  stream.write_all(&socks_connect(HOST, gateway.port())).unwrap();
  assert_eq!(read_exact(&mut stream, 10)[..4], [5, 0, 0, 1]);
  check_reaches_the_gateway(stream, &gateway);
}

/// The guard behind "no test reaches a host outside loopback": a client that
/// asks for another host gets a refusal, and the test a violation.
#[test]
fn no_proxy_connects_to_another_host() {
  let (gateway, proxy) = start(http());
  let port = gateway.port();
  let others = [
    "192.0.2.1:443".to_owned(),
    format!("192.0.2.1:{port}"),
    format!("gateway.example.com:{port}"),
    format!("{HOST}:{}", port ^ 1),
  ];
  for target in &others {
    let answer = status(&mut connect(&proxy), &connect_request(target, None));
    assert_eq!(answer, "HTTP/1.1 403 Forbidden", "{target}");
  }
  let get = format!("GET http://{HOST}:{port}/ HTTP/1.1\r\n\r\n");
  assert_eq!(status(&mut connect(&proxy), get.as_bytes()), "HTTP/1.1 403 Forbidden");
  let records = proxy.stop();
  assert_eq!(records.violations.len(), 5, "{:?}", records.violations);
  assert_eq!(records.opened, []);

  let proxy = Proxy::start(socks5(), &gateway);
  let mut stream = connect(&proxy);
  stream.write_all(&[5, 1, 0]).unwrap();
  assert_eq!(read_exact(&mut stream, 2), [5, 0]);
  let mut request = vec![5, 1, 0, 1, 192, 0, 2, 1];
  request.extend(port.to_be_bytes());
  stream.write_all(&request).unwrap();
  assert_eq!(read_exact(&mut stream, 10)[..2], [5, 2]);
  assert!(is_closed(&mut stream));
  let records = proxy.stop();
  assert_eq!(records.violations.len(), 1, "{:?}", records.violations);
  assert_eq!(records.opened, []);
  assert!(gateway.records().connections.is_empty());
}

/// A real proxy serves no client that gets a byte of the protocol wrong.
#[test]
fn a_socks5_client_that_gets_the_protocol_wrong_is_refused() {
  let gateway = Gateway::start(Setup::tls_only());
  let right = [
    vec![5, 1, 2],
    [&[1, 4][..], b"jdoe", &[15], b"granite:otter/7"].concat(),
    socks_connect(HOST, gateway.port()),
  ];
  for (message, byte, value, violation) in [
    (0, 0, 4, "SOCKS version 4 in place of 5"),
    (1, 0, 5, "login version 5 in place of 1"),
    (2, 0, 4, "SOCKS version of the request 4 in place of 5"),
    (2, 1, 2, "SOCKS command 2 for "),
    (2, 2, 1, "reserved byte 1 in place of 0"),
    (2, 3, 2, "address type 2"),
  ] {
    let proxy = Proxy::start(socks5().access(Access::Password(login())), &gateway);
    let mut stream = connect(&proxy);
    for message in &right[..message] {
      stream.write_all(message).unwrap();
      read_exact(&mut stream, 2);
    }
    let mut wrong = right[message].clone();
    wrong[byte] = value;
    stream.write_all(&wrong).unwrap();
    assert!(is_closed(&mut stream), "{violation}");
    let records = proxy.stop();
    let [seen] = &records.violations[..] else {
      panic!("{violation}: {:?}", records.violations);
    };
    assert!(seen.starts_with(&format!("connection 0: {violation}")), "{seen}");
    assert_eq!(records.opened, [], "{violation}");
  }

  // The control: the same messages as they should be.
  let proxy = Proxy::start(socks5().access(Access::Password(login())), &gateway);
  let mut stream = connect(&proxy);
  for (message, answer) in right.iter().zip([&[5, 2][..], &[1, 0], &[5, 0, 0, 1]]) {
    stream.write_all(message).unwrap();
    assert_eq!(read_exact(&mut stream, answer.len()), answer);
  }
  let records = proxy.stop();
  assert_eq!(records.violations, [""; 0]);
  assert_eq!(records.opened.len(), 1);
}

/// The one host beside the gateway that a client may ask for, and only where
/// the proxy named it. The proxy does not connect to it either.
#[test]
fn a_proxy_that_names_another_host_refuses_it() {
  let (gateway, proxy) = start(http().fault(ProxyFault::NamesAnotherHost));
  let port = gateway.port();
  let mut stream = connect(&proxy);
  stream
    .write_all(&connect_request(&format!("{HOST}:{port}"), None))
    .unwrap();
  let expected = format!("HTTP/1.1 200 Connection established\r\nLocation: https://{OTHER_HOST}:{port}/\r\n\r\n");
  let answer = read_exact(&mut stream, expected.len());
  assert_eq!(String::from_utf8(answer).unwrap(), expected);

  let refused = |proxy: &Proxy, target: &str| {
    let answer = status(&mut connect(proxy), &connect_request(target, None));
    assert_eq!(answer, "HTTP/1.1 403 Forbidden", "{target}");
  };
  let named = format!("{OTHER_HOST}:{port}");
  refused(&proxy, &named);
  assert_eq!(proxy.records().violations, [""; 0]);
  refused(&proxy, &format!("{OTHER_HOST}:{}", port ^ 1));
  let records = proxy.stop();
  assert_eq!(records.violations.len(), 1, "{:?}", records.violations);
  assert_eq!(records.opened.len(), 1, "the gateway's");

  let proxy = Proxy::start(http(), &gateway);
  refused(&proxy, &named);
  assert_eq!(proxy.stop().violations.len(), 1, "a host that no proxy named");
}

#[test]
fn a_password_is_asked_for_compared_and_recorded_by_its_hash() {
  let wrong = Credentials::new("jdoe", "copper lantern");
  let (gateway, proxy) = start(http().access(Access::Password(login())));
  let target = format!("{HOST}:{}", gateway.port());
  let mut stream = connect(&proxy);
  for login in [None, Some(&wrong), Some(&login())] {
    let taken = login.is_some_and(|login| *login == self::login());
    let answer = status(&mut stream, &connect_request(&target, login));
    let expected = if taken {
      "HTTP/1.1 200 Connection established"
    } else {
      "HTTP/1.1 407 Proxy Authentication Required"
    };
    assert_eq!(answer, expected);
    if !taken {
      assert_eq!(read_exact(&mut stream, 12), b"log in first");
    }
  }
  let http_records = proxy.stop();

  let proxy = Proxy::start(socks5().access(Access::Password(login())), &gateway);
  for (login, code) in [(&wrong, 1), (&login(), 0)] {
    let mut stream = connect(&proxy);
    stream.write_all(&[5, 2, 0, 2]).unwrap();
    assert_eq!(read_exact(&mut stream, 2), [5, 2]);
    let mut message = vec![1, login.user.len() as u8];
    message.extend(login.user.as_bytes());
    message.push(login.password.len() as u8);
    message.extend(login.password.as_bytes());
    stream.write_all(&message).unwrap();
    assert_eq!(read_exact(&mut stream, 2), [1, code]);
    if code != 0 {
      assert!(is_closed(&mut stream));
    }
  }
  let socks_records = proxy.stop();

  for (records, expected) in [
    (&http_records, vec![None, Some(&wrong), Some(&login())]),
    (&socks_records, vec![Some(&wrong), Some(&login())]),
  ] {
    let logins = records.requests.iter().map(|request| match &request.exchange {
      Exchange::Connect { login, .. } | Exchange::Socks5 { login, .. } => login.map(|login| (login.hash, login.taken)),
    });
    let logins: Vec<_> = logins.collect();
    let expected: Vec<_> = expected
      .into_iter()
      .map(|credentials| credentials.map(|credentials| (credentials.hash(), *credentials == login())))
      .collect();
    assert_eq!(logins, expected);
    for credentials in [&wrong, &login()] {
      assert_eq!(credentials.found_in(&format!("{records:?}")), None);
    }
  }
  let Exchange::Connect { request, .. } = &http_records.requests[2].exchange else {
    panic!("{:?}", http_records.requests[2]);
  };
  assert_eq!(
    *request,
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {{credentials}}\r\n\r\n")
  );
}

#[test]
fn a_407_says_what_becomes_of_the_connection() {
  for (after, lines, body, closes) in [
    (After407::Stays, "Content-Length: 12\r\n", "log in first", false),
    (
      After407::StaysChunked,
      "Transfer-Encoding: chunked\r\n",
      "c\r\nlog in first\r\n0\r\n\r\n",
      false,
    ),
    (After407::StaysWithoutLength, "", "", false),
    (
      After407::Closes,
      "Content-Length: 12\r\nConnection: close\r\n",
      "log in first",
      true,
    ),
    (
      After407::ClosesWithoutLength,
      "Connection: close\r\n",
      "log in first",
      true,
    ),
    (
      After407::ClosesByProxyConnection,
      "Content-Length: 12\r\nProxy-Connection: close\r\n",
      "log in first",
      true,
    ),
    (After407::ClosesUnsaid, "Content-Length: 12\r\n", "log in first", true),
    (After407::ClosesHttp10, "Content-Length: 12\r\n", "log in first", true),
  ] {
    let setup = http()
      .access(Access::Nobody)
      .schemes(&["NTLM", "Basic"])
      .after_407(after);
    let (gateway, proxy) = start(setup);
    let request = connect_request(&format!("{HOST}:{}", gateway.port()), Some(&login()));
    let mut stream = connect(&proxy);
    stream.write_all(&request).unwrap();
    let version = if after == After407::ClosesHttp10 { "1.0" } else { "1.1" };
    let expected = format!(
      "HTTP/{version} 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\nProxy-Authenticate: Basic\r\n\
       {lines}\r\n{body}"
    );
    let answer = read_exact(&mut stream, expected.len());
    assert_eq!(String::from_utf8(answer).unwrap(), expected, "{after:?}");
    if closes {
      assert!(is_closed(&mut stream), "{after:?}");
    } else {
      stream.write_all(&request).unwrap();
      assert_eq!(
        read_exact(&mut stream, 12),
        format!("HTTP/{version} 407").as_bytes(),
        "{after:?}"
      );
    }
  }
}

#[test]
fn a_proxy_refuses_closes_or_stays_silent_as_it_is_told() {
  let request = |gateway: &Gateway| connect_request(&format!("{HOST}:{}", gateway.port()), None);

  let (gateway, proxy) = start(http().fault(ProxyFault::Refuses { code: 502 }));
  assert_eq!(
    status(&mut connect(&proxy), &request(&gateway)),
    "HTTP/1.1 502 Bad Gateway"
  );

  let (gateway, proxy) = start(http().fault(ProxyFault::ClosedAtRequest));
  assert_eq!(status(&mut connect(&proxy), &request(&gateway)), "");

  let (_gateway, proxy) = start(http().fault(ProxyFault::ClosedAtAccept));
  assert!(is_closed(&mut connect(&proxy)));

  // A silent proxy reads on, and closes only when the client does.
  let (gateway, proxy) = start(http().fault(ProxyFault::Silent));
  let mut stream = connect(&proxy);
  stream.write_all(&request(&gateway)).unwrap();
  stream.shutdown(Shutdown::Write).unwrap();
  let mut answer = Vec::new();
  stream.read_to_end(&mut answer).unwrap();
  assert_eq!(answer, b"");
  let mut open = connect(&proxy);
  open.write_all(&request(&gateway)).unwrap();
  let seen = proxy.wait(TIMEOUT, |records| {
    (records.requests.len() == 2).then(|| records.requests.clone())
  });
  for request in seen.expect("the requests of the clients that got no answer") {
    assert!(
      matches!(request.exchange, Exchange::Connect { answer: None, .. }),
      "{request:?}"
    );
  }
  // Stopping does not wait for the client.
  proxy.stop();
  assert!(is_closed(&mut open));
}

/// The forms of the answer that opens the tunnel, byte for byte.
#[test]
fn the_answer_that_opens_the_tunnel_has_the_form_it_is_told() {
  let (gateway, proxy) = start(
    http()
      .fault(ProxyFault::OpensInHttp10)
      .fault(ProxyFault::Headers(vec!["Set-Cookie: a=b".to_owned()]))
      .fault(ProxyFault::BytesBehindTheAnswer(b"hello".to_vec()))
      .fault(ProxyFault::ByteByByte),
  );
  let mut stream = connect(&proxy);
  let request = connect_request(&format!("{HOST}:{}", gateway.port()), None);
  stream.write_all(&request).unwrap();
  let expected = b"HTTP/1.0 200 Connection established\r\nSet-Cookie: a=b\r\n\r\nhello";
  assert_eq!(read_exact(&mut stream, expected.len()), expected);
  proxy.stop();

  let port = gateway.port().to_be_bytes();
  let name = [&[5, 0, 0, 3, 200][..], &[b'p'; 200], &port].concat();
  let ipv6 = [&[5, 0, 0, 4][..], &Ipv6Addr::LOCALHOST.octets(), &port].concat();
  for (fault, expected) in [(ProxyFault::BoundToName(200), name), (ProxyFault::BoundToIpv6, ipv6)] {
    let proxy = Proxy::start(socks5().fault(fault), &gateway);
    let mut stream = connect(&proxy);
    stream.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read_exact(&mut stream, 2), [5, 0]);
    stream.write_all(&socks_connect(HOST, gateway.port())).unwrap();
    assert_eq!(read_exact(&mut stream, expected.len()), expected);
  }
}

#[test]
fn a_proxy_that_is_gone_refuses_connections_and_drops_the_open_ones() {
  let (gateway, proxy) = start(http());
  let request = connect_request(&format!("{HOST}:{}", gateway.port()), None);
  let mut open = connect(&proxy);
  assert_eq!(status(&mut open, &request), "HTTP/1.1 200 Connection established");
  proxy.take_away();
  assert!(is_closed(&mut open));
  let refused = TcpStream::connect(proxy.address()).unwrap_err();
  assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
  proxy.bring_back();
  assert_eq!(
    status(&mut connect(&proxy), &request),
    "HTTP/1.1 200 Connection established"
  );
}

#[test]
fn a_proxy_takes_no_password_while_it_is_told_so() {
  let right = login();
  let (gateway, proxy) = start(http().access(Access::Password(right.clone())));
  let request = connect_request(&format!("{HOST}:{}", gateway.port()), Some(&right));
  let answers = |status_line: &str| assert_eq!(status(&mut connect(&proxy), &request), status_line);
  answers("HTTP/1.1 200 Connection established");
  proxy.refuse_passwords();
  answers("HTTP/1.1 407 Proxy Authentication Required");
  answers("HTTP/1.1 407 Proxy Authentication Required");
  proxy.take_passwords();
  answers("HTTP/1.1 200 Connection established");
  proxy.stop();

  let proxy = Proxy::start(socks5().access(Access::Password(right.clone())), &gateway);
  let answer = || {
    let mut stream = connect(&proxy);
    stream.write_all(&[5, 1, 2]).unwrap();
    assert_eq!(read_exact(&mut stream, 2), [5, 2]);
    let (user, password) = (right.user.as_bytes(), right.password.as_bytes());
    let login = [&[1, user.len() as u8][..], user, &[password.len() as u8], password].concat();
    stream.write_all(&login).unwrap();
    read_exact(&mut stream, 2)
  };
  assert_eq!(answer(), [1, 0]);
  proxy.refuse_passwords();
  assert_eq!(answer(), [1, 1]);
  proxy.take_passwords();
  assert_eq!(answer(), [1, 0]);
}

/// The gateway's own port on the proxy's address is the proxy's, so a client
/// that sends ESP there reaches neither the gateway nor another program.
#[test]
fn a_datagram_to_the_proxy_does_not_reach_the_gateway() {
  let gateway = Gateway::start(Setup::default());
  let proxy = Proxy::start(http(), &gateway);
  let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
  let send = |ip: IpAddr| {
    socket
      .send_to(&[1, 2, 3, 4, 0, 0, 0, 1], (ip, gateway.udp_port()))
      .unwrap()
  };
  send(proxy.address().ip());
  let seen = proxy.wait(TIMEOUT, |records| {
    records.datagrams.as_ref().filter(|seen| seen.len() == 1).map(Vec::len)
  });
  assert_eq!(seen, Some(1));
  assert_eq!(gateway.records().esp, Default::default());
  send("127.0.0.1".parse().unwrap());
  let at_the_gateway = gateway.wait(TIMEOUT, |records| (records.esp != Default::default()).then_some(()));
  assert_eq!(at_the_gateway, Some(()), "the control: a datagram to the gateway");
  drop(proxy);

  // Nobody counts what comes to a closed port.
  let mut setup = http();
  setup.swallows_datagrams = false;
  let proxy = Proxy::start(setup, &gateway);
  send(proxy.address().ip());
  assert_eq!(proxy.stop().datagrams, None);
}
