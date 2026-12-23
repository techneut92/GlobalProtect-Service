//! A proxy on loopback for the tests of the sign-in, which leads to one server
//! of the test whatever it is asked for.

use std::{
  io::{self, Read, Write},
  net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
  sync::{Arc, Mutex, MutexGuard, PoisonError},
  thread,
  time::Duration,
};

use tunnel_types::{Proxy, ProxyKind, ProxyLogin};

/// What a [`TestProxy`] does with a request, once it is satisfied with the
/// login.
#[derive(Debug, Clone, Copy)]
pub enum ProxyDoes {
  Connects,
  /// Connects, but cannot reach the server of this name.
  ConnectsBut(&'static str),
  /// Sends these bytes and closes the connection.
  Answers(&'static [u8]),
  /// Opens the way as if it had connected, and then closes the connection.
  Hangs,
  Waits,
}

/// One request as the proxy got it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
  /// Host and port; nothing when the login was not good enough to get to them.
  pub target: Option<String>,
  /// The host came as a name, and not as an address of SOCKS5.
  pub named: bool,
  /// The user name and the password, with a colon between them.
  pub login: Option<String>,
}

#[derive(Default)]
struct Seen {
  asked: Vec<Asked>,
  outgoing: Vec<SocketAddr>,
  /// How many requests get in with the right login, when not all do.
  logins: Option<usize>,
}

pub struct TestProxy {
  kind: ProxyKind,
  address: SocketAddr,
  seen: Arc<Mutex<Seen>>,
}

fn locked(seen: &Mutex<Seen>) -> MutexGuard<'_, Seen> {
  seen.lock().unwrap_or_else(PoisonError::into_inner)
}

impl TestProxy {
  /// A proxy to `server` that wants `login`, the user name and the password
  /// with a colon between them, or none.
  pub fn start(kind: ProxyKind, login: Option<&str>, server: SocketAddr, does: ProxyDoes) -> TestProxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::<Mutex<Seen>>::default();
    let served = Served {
      login: login.map(str::to_owned),
      server,
      does,
      seen: Arc::clone(&seen),
    };
    let served = Arc::new(served);
    thread::spawn(move || {
      while let Ok((client, _)) = listener.accept() {
        let served = Arc::clone(&served);
        thread::spawn(move || {
          client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
          // A client that goes away is of no interest here.
          let _ = match kind {
            ProxyKind::Http => served.http(client),
            ProxyKind::Socks5 => served.socks5(client),
          };
        });
      }
    });
    TestProxy { kind, address, seen }
  }

  /// This proxy as a setting, with `login` as in [`start`](Self::start).
  pub fn setting(&self, login: Option<&str>) -> Proxy {
    let scheme = match self.kind {
      ProxyKind::Http => "http",
      ProxyKind::Socks5 => "socks5",
    };
    let proxy = Proxy::parse(&format!("{scheme}://{}", self.address)).unwrap();
    match login {
      Some(login) => {
        let (username, password) = login.split_once(':').unwrap();
        let login = ProxyLogin::new(username, password.to_owned());
        proxy.with_login(login).unwrap()
      }
      None => proxy,
    }
  }

  pub fn asked(&self) -> Vec<Asked> {
    locked(&self.seen).asked.clone()
  }

  /// Refuses every login after the first `times` requests, as when the password
  /// of the account changes.
  pub fn takes_logins(&self, times: usize) {
    locked(&self.seen).logins = Some(times);
  }

  /// Whether a connection from `peer` is one of this proxy's to the server.
  pub fn opened(&self, peer: SocketAddr) -> bool {
    locked(&self.seen).outgoing.contains(&peer)
  }
}

struct Served {
  login: Option<String>,
  server: SocketAddr,
  does: ProxyDoes,
  seen: Arc<Mutex<Seen>>,
}

impl Served {
  /// Whether a request with `login` gets in.
  fn takes(&self, login: Option<&str>) -> bool {
    let Some(wanted) = &self.login else {
      return true;
    };
    let seen = locked(&self.seen);
    login == Some(wanted.as_str()) && seen.logins.is_none_or(|times| seen.asked.len() < times)
  }

  fn note(&self, target: Option<String>, named: bool, login: Option<String>) {
    locked(&self.seen).asked.push(Asked { target, named, login });
  }

  fn http(&self, mut client: TcpStream) -> io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
      let mut byte = [0];
      client.read_exact(&mut byte)?;
      head.extend(byte);
    }
    let text = String::from_utf8(head.clone()).map_err(io::Error::other)?;
    let mut request = text.split(' ');
    let (method, target) = (request.next().unwrap_or_default(), request.next().unwrap_or_default());
    let login = text.lines().find_map(|line| {
      let (name, value) = line.split_once(": Basic ")?;
      let value = openssl::base64::decode_block(value).ok()?;
      name
        .eq_ignore_ascii_case("proxy-authorization")
        .then(|| String::from_utf8(value).unwrap())
    });
    let refused = !self.takes(login.as_deref());
    let connect = method == "CONNECT";
    // An http:// server is asked for with its URL and no CONNECT.
    let host = target
      .strip_prefix("http://")
      .map_or(target, |rest| rest.split('/').next().unwrap_or(rest));
    self.note((!refused).then(|| host.to_owned()), true, login);
    if refused {
      let answer = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
        Proxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      return finish(client, answer);
    }
    let opened: &[u8] = if connect {
      b"HTTP/1.1 200 Connection established\r\n\r\n"
    } else {
      b""
    };
    let first: &[u8] = if connect { b"" } else { &head };
    self.go_on(client, host, opened, b"HTTP/1.1 502 Bad Gateway\r\n\r\n", first)
  }

  fn socks5(&self, mut client: TcpStream) -> io::Result<()> {
    let [version, methods] = read(&mut client)?;
    assert_eq!(version, 5);
    let mut offered = vec![0; methods.into()];
    client.read_exact(&mut offered)?;
    let method = if self.login.is_some() { 2 } else { 0 };
    if !offered.contains(&method) {
      self.note(None, false, None);
      return finish(client, &[5, 0xff]);
    }
    client.write_all(&[5, method])?;
    let mut login = None;
    if method == 2 {
      let [version] = read(&mut client)?;
      assert_eq!(version, 1);
      let (username, password) = (read_text(&mut client)?, read_text(&mut client)?);
      login = Some(format!("{username}:{password}"));
      if !self.takes(login.as_deref()) {
        self.note(None, false, login);
        return finish(client, &[1, 1]);
      }
      client.write_all(&[1, 0])?;
    }
    let [version, command, _, kind] = read(&mut client)?;
    assert_eq!((version, command), (5, 1));
    let (host, named) = match kind {
      1 => (Ipv4Addr::from(read::<4>(&mut client)?).to_string(), false),
      4 => (format!("[{}]", Ipv6Addr::from(read::<16>(&mut client)?)), false),
      _ => (read_text(&mut client)?, true),
    };
    let port = u16::from_be_bytes(read(&mut client)?);
    let target = format!("{host}:{port}");
    self.note(Some(target.clone()), named, login);
    let [opened, unreachable] = [0, 4].map(|status| [5, status, 0, 1, 0, 0, 0, 0, 0, 0]);
    self.go_on(client, &target, &opened, &unreachable, b"")
  }

  /// Does with `client` what this proxy does. `opened` is the answer to one
  /// that gets a connection to `target`, whose first bytes to the server are
  /// `first`, and `unreachable` to one that gets none.
  fn go_on(
    &self,
    mut client: TcpStream,
    target: &str,
    opened: &[u8],
    unreachable: &[u8],
    first: &[u8],
  ) -> io::Result<()> {
    let host = target.rsplit_once(':').map_or(target, |(host, _)| host);
    match self.does {
      ProxyDoes::ConnectsBut(name) if name == host => finish(client, unreachable),
      ProxyDoes::Answers(answer) => finish(client, answer),
      ProxyDoes::Hangs => finish(client, opened),
      ProxyDoes::Waits => client.read_exact(&mut [0]),
      ProxyDoes::Connects | ProxyDoes::ConnectsBut(_) => {
        let mut server = TcpStream::connect(self.server)?;
        locked(&self.seen).outgoing.push(server.local_addr()?);
        client.write_all(opened)?;
        server.write_all(first)?;
        let (mut from_client, mut to_server) = (client.try_clone()?, server.try_clone()?);
        thread::spawn(move || {
          let _ = io::copy(&mut from_client, &mut to_server);
          let _ = to_server.shutdown(Shutdown::Write);
        });
        let copied = io::copy(&mut server, &mut client);
        let _ = client.shutdown(Shutdown::Write);
        copied.map(drop)
      }
    }
  }
}

fn read<const N: usize>(client: &mut TcpStream) -> io::Result<[u8; N]> {
  let mut bytes = [0; N];
  client.read_exact(&mut bytes)?;
  Ok(bytes)
}

fn read_text(client: &mut TcpStream) -> io::Result<String> {
  let [length] = read(client)?;
  let mut text = vec![0; length.into()];
  client.read_exact(&mut text)?;
  String::from_utf8(text).map_err(io::Error::other)
}

/// Sends `answer` and ends the connection without a reset, which would take
/// the answer from the client.
fn finish(mut client: TcpStream, answer: &[u8]) -> io::Result<()> {
  client.write_all(answer)?;
  client.shutdown(Shutdown::Write)?;
  io::copy(&mut client, &mut io::sink()).map(drop)
}
