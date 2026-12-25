//! A proxy in front of the test gateway, HTTP CONNECT or SOCKS5, with the
//! faults of a proxy. It listens on loopback and connects to that gateway
//! alone, whatever a client asks for. It knows the gateway by a name that no
//! resolver has, so a client that looks the name up itself gets nowhere.

use std::{
  fmt, io,
  io::Write,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
  sync::{
    Arc, Condvar, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
  },
  thread::{self, JoinHandle},
  time::{Duration, Instant},
};

pub use gpapi::testing::{PROXY_VARIABLES, connections_to_a_proxy_of_the_machine, is_proxy_variable};
use openssl::{base64, sha::sha256};

use crate::{
  certs::{HOST, OTHER_HOST},
  http::{self, HttpRequest},
  shell::{Gateway, bound_socket, listening_socket},
  timed,
};

/// How often the proxy looks for connections, datagrams and the time.
const POLL: Duration = Duration::from_millis(5);
/// How long the test gateway may take over a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The methods of SOCKS5 (RFC 1928).
const NO_LOGIN: u8 = 0;
const PASSWORD: u8 = 2;
const NO_METHOD: u8 = 0xff;
/// The answers of SOCKS5 to a CONNECT.
const SOCKS_GRANTED: u8 = 0;
const SOCKS_NOT_ALLOWED: u8 = 2;
const SOCKS_HOST_UNREACHABLE: u8 = 4;
const SOCKS_REFUSED: u8 = 5;

/// A user name and password. `Debug` shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
  pub user: String,
  pub password: String,
}

impl fmt::Debug for Credentials {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Credentials(redacted)")
  }
}

impl Credentials {
  pub fn new(user: &str, password: &str) -> Credentials {
    Credentials {
      user: user.to_owned(),
      password: password.to_owned(),
    }
  }

  fn joined(&self) -> Vec<u8> {
    format!("{}:{}", self.user, self.password).into_bytes()
  }

  /// SHA-256 of `user:password`, as [`Login`] has it.
  pub fn hash(&self) -> [u8; 32] {
    sha256(&self.joined())
  }

  /// The value of `Proxy-Authorization` for Basic.
  pub fn basic(&self) -> String {
    format!("Basic {}", base64::encode_block(&self.joined()))
  }

  /// The form in which `text` holds the password, or eight characters of it
  /// in a row: as it is, percent-encoded, in hexadecimal, as a list of bytes,
  /// or in base64 at any offset, as in a `Proxy-Authorization` header.
  pub fn found_in(&self, text: &str) -> Option<&'static str> {
    let password = self.password.as_bytes();
    let characters = |text: &str| text.chars().map(String::from).collect::<Vec<_>>();
    let bytes = |digits: fn(&u8) -> String| password.iter().map(digits).collect::<Vec<_>>();
    let decoded = String::from_utf8_lossy(&http::percent_decoded(text.as_bytes())).into_owned();
    let mut forms = vec![
      ("as it is", text, characters(&self.password)),
      ("percent-encoded", decoded.as_str(), characters(&self.password)),
      ("in hexadecimal", text, bytes(|byte| format!("{byte:02x}"))),
      ("in hexadecimal", text, bytes(|byte| format!("{byte:02X}"))),
      ("as a list of bytes", text, bytes(|byte| format!("{byte}, "))),
    ];
    for offset in 0..3 {
      let base64 = base64_within(password, offset);
      let url_safe = base64.replace('+', "-").replace('/', "_");
      forms.push(("in base64", text, characters(&base64)));
      forms.push(("in base64", text, characters(&url_safe)));
    }
    let found = forms.into_iter().find(|(_, text, pieces)| {
      let window = pieces.len().clamp(1, 8);
      pieces.windows(window).any(|pieces| text.contains(&pieces.concat()))
    });
    found.map(|(form, ..)| form)
  }
}

/// The characters that `secret` alone decides in a base64 text in which it
/// stands `offset` bytes, modulo 3, from the start.
fn base64_within(secret: &[u8], offset: usize) -> String {
  let mut bytes = vec![0; offset];
  bytes.extend(secret);
  let whole = bytes.len() * 8 / 6;
  let text = base64::encode_block(&bytes);
  let own = text.get((offset * 8).div_ceil(6)..whole);
  own.unwrap_or_default().to_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
  /// HTTP CONNECT, without TLS to the proxy.
  Http,
  Socks5,
}

/// Whom a proxy serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
  Open,
  /// Whoever has these: Basic, or the user name and password of SOCKS5.
  Password(Credentials),
  /// Nobody: an HTTP proxy asks for a login and takes none, and a SOCKS5 proxy
  /// takes no method.
  Nobody,
}

/// What an HTTP proxy does with the connection after a 407.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After407 {
  /// It takes the next request on it. The body has a `Content-Length`.
  Stays,
  /// The same, with the body in chunks.
  StaysChunked,
  /// The same, but without a word on the length of the body, which is empty.
  StaysWithoutLength,
  /// It says `Connection: close`, and closes it.
  Closes,
  /// It says `Connection: close`, and the body, of unsaid length, ends there.
  ClosesWithoutLength,
  /// It says `Proxy-Connection: close`, and closes it.
  ClosesByProxyConnection,
  /// It closes it without a word.
  ClosesUnsaid,
  /// It answers in HTTP/1.0, where a connection closes unsaid.
  ClosesHttp10,
}

/// What a proxy does wrong, or does as few do. Times are the gateway's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyFault {
  /// It refuses connections and drops the open ones.
  Gone { from: Duration, until: Duration },
  /// It takes connections and never answers.
  Silent,
  /// It closes every connection as it takes it.
  ClosedAtAccept,
  /// It closes the connection at the request to connect, unanswered.
  ClosedAtRequest,
  /// It answers the request to connect with this HTTP status or SOCKS5 error.
  Refuses { code: u16 },
  /// It takes no password, the right one neither.
  PasswordRefused { from: Duration, until: Duration },
  /// These bytes follow the answer that opens the tunnel, in one write with it.
  BytesBehindTheAnswer(Vec<u8>),
  /// The answer that opens the tunnel is in HTTP/1.0.
  OpensInHttp10,
  /// It carries these header lines.
  Headers(Vec<String>),
  /// It carries a `Location` with [`OTHER_HOST`] at the gateway's port. A
  /// request for that host gets a 403, as any other but the gateway's, but is
  /// no violation.
  NamesAnotherHost,
  /// A SOCKS5 proxy cannot find this host, so asking for it is no violation.
  CannotFind(String),
  /// Each byte of its answers is a write of its own.
  ByteByByte,
  /// The SOCKS5 answer that opens the tunnel gives a name of this many
  /// characters, at most 255, in place of an IPv4 address.
  BoundToName(u8),
  /// It gives an IPv6 address.
  BoundToIpv6,
}

/// What a proxy is like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySetup {
  pub kind: ProxyKind,
  /// Where it listens: a loopback address, and not the gateway's, so that a
  /// datagram to the proxy does not reach the gateway.
  pub ip: IpAddr,
  pub access: Access,
  /// The schemes an HTTP proxy asks for in a 407, one header line each.
  pub schemes: Vec<String>,
  pub after_407: After407,
  /// Whether datagrams to the gateway's ESP port at the proxy's address
  /// vanish, as behind a firewall. Otherwise they find the port closed.
  pub swallows_datagrams: bool,
  pub faults: Vec<ProxyFault>,
}

impl ProxySetup {
  pub fn new(kind: ProxyKind) -> ProxySetup {
    ProxySetup {
      kind,
      ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
      access: Access::Open,
      schemes: vec!["Basic realm=\"proxy\"".to_owned()],
      after_407: After407::Stays,
      swallows_datagrams: true,
      faults: Vec::new(),
    }
  }

  pub fn access(mut self, access: Access) -> ProxySetup {
    self.access = access;
    self
  }

  pub fn schemes(mut self, schemes: &[&str]) -> ProxySetup {
    self.schemes = schemes.iter().map(|&scheme| scheme.to_owned()).collect();
    self
  }

  pub fn after_407(mut self, after_407: After407) -> ProxySetup {
    self.after_407 = after_407;
    self
  }

  pub fn fault(mut self, fault: ProxyFault) -> ProxySetup {
    self.faults.push(fault);
    self
  }
}

/// The user name and password a client gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Login {
  /// SHA-256 of `user:password`.
  pub hash: [u8; 32],
  /// Whether the proxy took them.
  pub taken: bool,
}

/// What a client asked of the proxy, and what it got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exchange {
  Connect {
    /// The request as it came, with `{credentials}` for those of
    /// `Proxy-Authorization`.
    request: String,
    /// The host and port of the request line.
    target: String,
    login: Option<Login>,
    /// The status; `None` when no answer went out.
    answer: Option<u16>,
  },
  Socks5 {
    /// The methods the client offered.
    methods: Vec<u8>,
    method: Option<u8>,
    login: Option<Login>,
    /// The address type of the request to connect, and the host and port.
    target: Option<(u8, String)>,
    answer: Option<u8>,
  },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRequest {
  pub at: Duration,
  /// The connection to the proxy, counted from 0.
  pub conn: usize,
  pub exchange: Exchange,
}

/// What the proxy saw. No password is in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyRecords {
  /// When each connection came.
  pub connections: Vec<Duration>,
  pub requests: Vec<ProxyRequest>,
  /// When each connection to the gateway was opened.
  pub opened: Vec<Duration>,
  /// When each datagram came to the ESP port at the proxy's address; `None`
  /// when that port is closed, as nobody counts them then.
  pub datagrams: Option<Vec<Duration>>,
  /// Requests that were none, broke the protocol, or asked for another host
  /// than the gateway.
  pub violations: Vec<String>,
}

struct State {
  records: ProxyRecords,
  /// Whether the proxy takes connections; not while it is gone.
  listens: bool,
  /// A handle on every open connection, to cut it.
  streams: Vec<TcpStream>,
  threads: Vec<JoinHandle<()>>,
}

struct Shared {
  setup: ProxySetup,
  gateway: SocketAddr,
  start: Instant,
  state: Mutex<State>,
  changed: Condvar,
  /// Whether [`Proxy::take_away`] took the proxy away.
  taken_away: AtomicBool,
  /// Whether [`Proxy::refuse_passwords`] has it take none.
  refuses_passwords: AtomicBool,
  stop: AtomicBool,
}

impl Shared {
  fn lock(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  fn record(&self, change: impl FnOnce(&mut ProxyRecords, Duration)) {
    let mut state = self.lock();
    change(&mut state.records, self.start.elapsed());
    self.changed.notify_all();
  }

  /// Whether a fault of the proxy is on, among those that `time` gives the
  /// times of.
  fn active(&self, time: impl Fn(&ProxyFault) -> Option<(Duration, Duration)>) -> bool {
    let now = self.start.elapsed();
    let mut times = self.setup.faults.iter().filter_map(time);
    times.any(|(from, until)| (from..until).contains(&now))
  }

  fn gone(&self) -> bool {
    self.taken_away.load(Ordering::Relaxed)
      || self.active(|fault| match fault {
        ProxyFault::Gone { from, until } => Some((*from, *until)),
        _ => None,
      })
  }

  fn set_listens(&self, listens: bool) {
    self.lock().listens = listens;
    self.changed.notify_all();
  }

  /// Whether a request for another host than the gateway is a violation.
  fn is_violation(&self, request: &HttpRequest) -> bool {
    let named = self.has(&ProxyFault::NamesAnotherHost);
    let target = format!("{OTHER_HOST}:{}", self.gateway.port());
    !(named && request.method == "CONNECT" && request.target == target)
  }

  fn takes(&self, login: &[u8]) -> Login {
    let refused = self.refuses_passwords.load(Ordering::Relaxed)
      || self.active(|fault| match fault {
        ProxyFault::PasswordRefused { from, until } => Some((*from, *until)),
        _ => None,
      });
    let hash = sha256(login);
    let right = matches!(&self.setup.access, Access::Password(credentials) if credentials.hash() == hash);
    Login {
      hash,
      taken: right && !refused,
    }
  }

  fn has(&self, fault: &ProxyFault) -> bool {
    self.setup.faults.contains(fault)
  }

  fn refusal(&self) -> Option<u16> {
    self.setup.faults.iter().find_map(|fault| match fault {
      ProxyFault::Refuses { code } => Some(*code),
      _ => None,
    })
  }

  fn send(&self, mut client: &TcpStream, answer: &[u8]) -> io::Result<()> {
    if self.has(&ProxyFault::ByteByByte) {
      return answer.iter().try_for_each(|byte| client.write_all(&[*byte]));
    }
    client.write_all(answer)
  }

  /// `answer`, which opens the tunnel, with what the faults put behind it.
  fn opening(&self, mut answer: Vec<u8>) -> Vec<u8> {
    for fault in &self.setup.faults {
      if let ProxyFault::BytesBehindTheAnswer(bytes) = fault {
        answer.extend(bytes);
      }
    }
    answer
  }

  fn connect(&self) -> io::Result<TcpStream> {
    let gateway = TcpStream::connect_timeout(&self.gateway, CONNECT_TIMEOUT)?;
    gateway.set_nodelay(true)?;
    let_cut_end_a_read(&gateway);
    let handle = gateway.try_clone()?;
    let mut state = self.lock();
    state.streams.push(handle);
    let now = self.start.elapsed();
    state.records.opened.push(now);
    Ok(gateway)
  }
}

/// A proxy on loopback in front of one test gateway.
pub struct Proxy {
  shared: Arc<Shared>,
  accept: Option<JoinHandle<()>>,
  address: SocketAddr,
}

impl Proxy {
  pub fn start(setup: ProxySetup, gateway: &Gateway) -> Proxy {
    assert!(setup.ip.is_loopback(), "a proxy on {}", setup.ip);
    let listener = listening_socket(SocketAddr::new(setup.ip, 0), None);
    let address = listener.local_addr().unwrap();
    let datagrams = setup.swallows_datagrams.then(|| {
      let socket = UdpSocket::bind((setup.ip, gateway.udp_port())).unwrap();
      socket.set_nonblocking(true).unwrap();
      socket
    });
    let shared = Arc::new(Shared {
      setup,
      gateway: SocketAddr::from((Ipv4Addr::LOCALHOST, gateway.port())),
      start: gateway.started(),
      state: Mutex::new(State {
        records: ProxyRecords {
          datagrams: datagrams.is_some().then(Vec::new),
          ..ProxyRecords::default()
        },
        listens: true,
        streams: Vec::new(),
        threads: Vec::new(),
      }),
      changed: Condvar::new(),
      taken_away: AtomicBool::new(false),
      refuses_passwords: AtomicBool::new(false),
      stop: AtomicBool::new(false),
    });
    let accept = {
      let shared = Arc::clone(&shared);
      thread::Builder::new()
        .name("gp-testgw proxy".into())
        .spawn(move || accept(&shared, listener, address, datagrams.as_ref()))
        .unwrap()
    };
    Proxy {
      shared,
      accept: Some(accept),
      address,
    }
  }

  pub fn address(&self) -> SocketAddr {
    self.address
  }

  /// `http://<address>` or `socks5://<address>`.
  pub fn url(&self) -> String {
    let scheme = match self.shared.setup.kind {
      ProxyKind::Http => "http",
      ProxyKind::Socks5 => "socks5",
    };
    format!("{scheme}://{}", self.address)
  }

  pub fn records(&self) -> ProxyRecords {
    self.shared.lock().records.clone()
  }

  /// Refuses connections and has dropped the open ones when it returns, as
  /// with [`ProxyFault::Gone`], until [`bring_back`](Self::bring_back).
  pub fn take_away(&self) {
    self.set_taken_away(true);
  }

  /// Takes connections again when it returns.
  pub fn bring_back(&self) {
    self.set_taken_away(false);
  }

  fn set_taken_away(&self, away: bool) {
    self.shared.taken_away.store(away, Ordering::Relaxed);
    let state = self.shared.lock();
    let waiting = |state: &mut State| state.listens == away;
    let (state, waited) = self
      .shared
      .changed
      .wait_timeout_while(state, CONNECT_TIMEOUT, waiting)
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    drop(state);
    assert!(!waited.timed_out(), "the proxy did not do as it was told");
  }

  /// Takes no password, the right one neither, as with
  /// [`ProxyFault::PasswordRefused`], until
  /// [`take_passwords`](Self::take_passwords).
  pub fn refuse_passwords(&self) {
    self.shared.refuses_passwords.store(true, Ordering::Relaxed);
  }

  /// Takes the right password again.
  pub fn take_passwords(&self) {
    self.shared.refuses_passwords.store(false, Ordering::Relaxed);
  }

  /// What `found` gives once it gives something, or `None` after `timeout`.
  pub fn wait<T>(&self, timeout: Duration, mut found: impl FnMut(&ProxyRecords) -> Option<T>) -> Option<T> {
    let mut value = None;
    let state = self.shared.lock();
    let waiting = self.shared.changed.wait_timeout_while(state, timeout, |state| {
      value = found(&state.records);
      value.is_none()
    });
    drop(waiting);
    value
  }

  /// Stops the proxy and returns its records.
  pub fn stop(mut self) -> ProxyRecords {
    self.shut_down();
    self.records()
  }

  fn shut_down(&mut self) {
    let Some(accept) = self.accept.take() else {
      return;
    };
    self.shared.stop.store(true, Ordering::Relaxed);
    let _ = accept.join();
    let threads = {
      let mut state = self.shared.lock();
      cut(&mut state.streams);
      std::mem::take(&mut state.threads)
    };
    for thread in threads {
      // A thread that connected to the gateway meanwhile left a new stream.
      while !thread.is_finished() {
        cut(&mut self.shared.lock().streams);
        thread::sleep(Duration::from_millis(1));
      }
      let _ = thread.join();
    }
  }
}

impl Drop for Proxy {
  fn drop(&mut self) {
    self.shut_down();
  }
}

fn cut(streams: &mut Vec<TcpStream>) {
  for stream in streams.drain(..) {
    let _ = stream.shutdown(Shutdown::Both);
  }
}

/// On Windows a read that waits does not see the end that [`cut`] makes, only
/// the next one does.
fn let_cut_end_a_read(stream: &TcpStream) {
  if cfg!(windows) {
    stream.set_read_timeout(Some(POLL)).unwrap();
  }
}

/// Waits for bytes or the end, past the time limit of [`let_cut_end_a_read`].
fn receive(stream: &TcpStream, buffer: &mut [u8]) -> io::Result<usize> {
  loop {
    match timed::read(stream, buffer) {
      Err(error) if cfg!(windows) && error.kind() == io::ErrorKind::TimedOut => {}
      read => return read,
    }
  }
}

fn receive_exact(stream: &TcpStream, mut buffer: &mut [u8]) -> io::Result<()> {
  while !buffer.is_empty() {
    match receive(stream, buffer)? {
      0 => return Err(io::ErrorKind::UnexpectedEof.into()),
      len => buffer = &mut buffer[len..],
    }
  }
  Ok(())
}

/// Takes the connections and the datagrams, and keeps the time of the faults.
fn accept(shared: &Arc<Shared>, listener: TcpListener, address: SocketAddr, datagrams: Option<&UdpSocket>) {
  /// While the proxy is gone, a bound socket that does not listen holds its
  /// port.
  enum Port {
    Listens(TcpListener),
    Held(socket2::Socket),
  }

  let mut port = Port::Listens(listener);
  loop {
    // Read first, so that each connection made before the stop is taken.
    let stops = shared.stop.load(Ordering::Relaxed);
    port = match (port, shared.gone()) {
      (Port::Listens(listener), true) => {
        let holder = bound_socket(address, None);
        drop(listener);
        cut(&mut shared.lock().streams);
        shared.set_listens(false);
        Port::Held(holder)
      }
      (Port::Held(holder), false) => {
        let listener = listening_socket(address, None);
        drop(holder);
        shared.set_listens(true);
        Port::Listens(listener)
      }
      (port, _) => port,
    };
    if let Some(socket) = datagrams {
      while socket.recv_from(&mut [0; 2048]).is_ok() {
        shared.record(|records, now| records.datagrams.iter_mut().for_each(|seen| seen.push(now)));
      }
    }
    let accepted = match &port {
      Port::Listens(listener) => listener.accept().ok(),
      Port::Held(_) => None,
    };
    match accepted {
      Some((client, _)) => take(shared, client),
      None if stops => return,
      None => thread::sleep(POLL),
    }
  }
}

fn take(shared: &Arc<Shared>, client: TcpStream) {
  client.set_nonblocking(false).unwrap();
  client.set_nodelay(true).unwrap();
  let_cut_end_a_read(&client);
  let Ok(handle) = client.try_clone() else {
    return;
  };
  let mut state = shared.lock();
  let conn = state.records.connections.len();
  let now = shared.start.elapsed();
  state.records.connections.push(now);
  shared.changed.notify_all();
  if shared.has(&ProxyFault::ClosedAtAccept) {
    let _ = client.shutdown(Shutdown::Both);
    return;
  }
  state.streams.push(handle);
  let shared = Arc::clone(shared);
  let thread = thread::Builder::new()
    .name(format!("gp-testgw proxy {conn}"))
    .spawn(move || serve(&shared, conn, &client))
    .unwrap();
  state.threads.push(thread);
}

fn serve(shared: &Shared, conn: usize, client: &TcpStream) {
  let opened = match shared.setup.kind {
    ProxyKind::Http => http_proxy(shared, conn, client),
    ProxyKind::Socks5 => socks_proxy(shared, conn, client),
  };
  if let Ok(Some((gateway, early))) = opened {
    relay(shared, client, &gateway, &early);
  }
  let _ = client.shutdown(Shutdown::Both);
}

/// Carries bytes both ways until either side closes, `early` first.
fn relay(shared: &Shared, client: &TcpStream, gateway: &TcpStream, early: &[u8]) {
  thread::scope(|scope| {
    scope.spawn(|| {
      copy(shared, gateway, client);
      // What the gateway sent last still reaches the client.
      let _ = client.shutdown(Shutdown::Write);
    });
    let mut towards = gateway;
    if towards.write_all(early).is_ok() {
      copy(shared, client, gateway);
    }
    let _ = gateway.shutdown(Shutdown::Both);
  });
}

fn copy(shared: &Shared, from: &TcpStream, mut to: &TcpStream) {
  let mut buffer = vec![0; 16 * 1024];
  while let Ok(len @ 1..) = receive(from, &mut buffer) {
    // The accept loop cuts the connection, once it refuses new ones.
    if shared.gone() {
      continue;
    }
    if to.write_all(&buffer[..len]).is_err() {
      return;
    }
  }
}

/// Reads what the client sends until it closes the connection.
fn ignore(client: &TcpStream) {
  let mut buffer = [0; 4096];
  while let Ok(1..) = receive(client, &mut buffer) {}
}

/// A connection to the gateway, and what the client sent for it already.
type Opened = (TcpStream, Vec<u8>);

/// Answers requests until one opens a connection to the gateway; `None` when
/// the connection ends before.
fn http_proxy(shared: &Shared, conn: usize, client: &TcpStream) -> io::Result<Option<Opened>> {
  let mut buffer = Vec::new();
  loop {
    let request = loop {
      match http::parse(&buffer) {
        Ok(Some((request, used))) => {
          buffer.drain(..used);
          break request;
        }
        Ok(None) => {}
        Err(_) => {
          shared.record(|records, _| {
            let violation = format!("connection {conn}: {} bytes that are no request", buffer.len());
            records.violations.push(violation);
          });
          return Ok(None);
        }
      }
      let mut read = [0; 4096];
      let len = receive(client, &mut read)?;
      if len == 0 {
        return Ok(None);
      }
      buffer.extend(&read[..len]);
    };
    let authorization = request.header("Proxy-Authorization");
    let login = authorization.map(|value| {
      let basic = value.strip_prefix("Basic ").unwrap_or_default();
      shared.takes(&base64::decode_block(basic).unwrap_or_default())
    });
    let mut gateway = None;
    let answer = if shared.has(&ProxyFault::Silent) || shared.has(&ProxyFault::ClosedAtRequest) {
      None
    } else if shared.setup.access != Access::Open && !login.is_some_and(|login| login.taken) {
      Some(407)
    } else if let Some(code) = shared.refusal() {
      Some(code)
    } else if request.method != "CONNECT" || !is_gateway(&request.target, shared.gateway.port()) {
      Some(403)
    } else {
      gateway = shared.connect().ok();
      Some(if gateway.is_some() { 200 } else { 502 })
    };
    shared.record(|records, at| {
      if answer == Some(403) && shared.refusal().is_none() && shared.is_violation(&request) {
        let violation = format!("connection {conn}: {} for {:?}", request.method, request.target);
        records.violations.push(violation);
      }
      records.requests.push(ProxyRequest {
        at,
        conn,
        exchange: Exchange::Connect {
          request: without_credentials(&request),
          target: request.target.clone(),
          login,
          answer,
        },
      });
    });
    match answer {
      Some(407) => {
        let (head, body, closes) = challenge(&shared.setup);
        shared.send(client, format!("{head}\r\n{body}").as_bytes())?;
        if closes {
          return Ok(None);
        }
      }
      Some(200) => {
        let version = if shared.has(&ProxyFault::OpensInHttp10) {
          "1.0"
        } else {
          "1.1"
        };
        let mut head = format!("HTTP/{version} 200 Connection established\r\n");
        for fault in &shared.setup.faults {
          match fault {
            ProxyFault::Headers(lines) => head.extend(lines.iter().map(|line| format!("{line}\r\n"))),
            ProxyFault::NamesAnotherHost => {
              let port = shared.gateway.port();
              head.push_str(&format!("Location: https://{OTHER_HOST}:{port}/\r\n"));
            }
            _ => {}
          }
        }
        let answer = shared.opening(format!("{head}\r\n").into_bytes());
        shared.send(client, &answer)?;
        return Ok(gateway.map(|gateway| (gateway, buffer)));
      }
      Some(status) => {
        shared.send(client, &http::response(status, &[], b"refused"))?;
        return Ok(None);
      }
      None if shared.has(&ProxyFault::Silent) => {
        ignore(client);
        return Ok(None);
      }
      None => return Ok(None),
    }
  }
}

/// The request without the credentials of its `Proxy-Authorization`.
fn without_credentials(request: &HttpRequest) -> String {
  let text = String::from_utf8_lossy(&request.raw).into_owned();
  let value = request.header("Proxy-Authorization").unwrap_or_default();
  let credentials = value.split_once(' ').map_or(value, |(_, credentials)| credentials);
  if credentials.is_empty() {
    return text;
  }
  text.replace(credentials, "{credentials}")
}

/// The head of a 407, up to the empty line, its body, and whether the
/// connection closes behind it.
fn challenge(setup: &ProxySetup) -> (String, String, bool) {
  let version = if setup.after_407 == After407::ClosesHttp10 {
    "1.0"
  } else {
    "1.1"
  };
  let mut head = format!("HTTP/{version} 407 Proxy Authentication Required\r\n");
  for scheme in &setup.schemes {
    head.push_str(&format!("Proxy-Authenticate: {scheme}\r\n"));
  }
  let text = "log in first";
  let length = format!("Content-Length: {}\r\n", text.len());
  let (lines, body, closes) = match setup.after_407 {
    After407::Stays => (length, text.to_owned(), false),
    After407::StaysChunked => {
      let body = format!("{:x}\r\n{text}\r\n0\r\n\r\n", text.len());
      ("Transfer-Encoding: chunked\r\n".to_owned(), body, false)
    }
    After407::StaysWithoutLength => (String::new(), String::new(), false),
    After407::Closes => (format!("{length}Connection: close\r\n"), text.to_owned(), true),
    After407::ClosesWithoutLength => ("Connection: close\r\n".to_owned(), text.to_owned(), true),
    After407::ClosesByProxyConnection => (format!("{length}Proxy-Connection: close\r\n"), text.to_owned(), true),
    After407::ClosesUnsaid | After407::ClosesHttp10 => (length, text.to_owned(), true),
  };
  (head + &lines, body, closes)
}

/// Whether `target`, a host and port as in a CONNECT, is the test gateway.
fn is_gateway(target: &str, port: u16) -> bool {
  let Some((host, asked)) = target.rsplit_once(':') else {
    return false;
  };
  asked == port.to_string() && [HOST, "127.0.0.1", "[::1]"].contains(&host)
}

/// Serves one SOCKS5 connection up to the connection to the gateway; `None`
/// when it ends before.
fn socks_proxy(shared: &Shared, conn: usize, client: &TcpStream) -> io::Result<Option<Opened>> {
  let mut socks = Socks::default();
  let gateway = socks.serve(shared, client);
  shared.record(|records, at| {
    if let Some(violation) = socks.violation.take() {
      records.violations.push(format!("connection {conn}: {violation}"));
    }
    records.requests.push(ProxyRequest {
      at,
      conn,
      exchange: Exchange::Socks5 {
        methods: socks.methods,
        method: socks.method,
        login: socks.login,
        target: socks.target,
        answer: socks.answer,
      },
    });
  });
  let Some(gateway) = gateway? else {
    return Ok(None);
  };
  // Recorded before the answer goes out, as with an HTTP proxy.
  shared.send(client, &socks.opening)?;
  Ok(Some((gateway, Vec::new())))
}

/// What came and went on a SOCKS5 connection so far.
#[derive(Default)]
struct Socks {
  methods: Vec<u8>,
  method: Option<u8>,
  login: Option<Login>,
  target: Option<(u8, String)>,
  answer: Option<u8>,
  violation: Option<String>,
  /// The answer that opens the tunnel, which is still to go out.
  opening: Vec<u8>,
}

impl Socks {
  /// Whether `byte` is as the protocol has it. If not, that is a violation,
  /// and the connection ends without an answer, as `what` was read wrong.
  fn is(&mut self, byte: u8, expected: u8, what: &str) -> bool {
    if byte != expected {
      self.violation = Some(format!("{what} {byte} in place of {expected}"));
    }
    byte == expected
  }

  fn serve(&mut self, shared: &Shared, client: &TcpStream) -> io::Result<Option<TcpStream>> {
    let [version, count] = read(client)?;
    if !self.is(version, 5, "SOCKS version") {
      return Ok(None);
    }
    self.methods = read_some(client, count)?;
    if shared.has(&ProxyFault::Silent) {
      ignore(client);
      return Ok(None);
    }
    let wanted = match shared.setup.access {
      Access::Open => NO_LOGIN,
      Access::Password(_) => PASSWORD,
      Access::Nobody => NO_METHOD,
    };
    let method = if self.methods.contains(&wanted) {
      wanted
    } else {
      NO_METHOD
    };
    self.method = Some(method);
    shared.send(client, &[5, method])?;
    if method == NO_METHOD {
      return Ok(None);
    }
    if method == PASSWORD {
      let [version, len] = read(client)?;
      if !self.is(version, 1, "login version") {
        return Ok(None);
      }
      let mut login = read_some(client, len)?;
      let [len] = read(client)?;
      login.push(b':');
      login.extend(read_some(client, len)?);
      let login = shared.takes(&login);
      self.login = Some(login);
      shared.send(client, &[1, u8::from(!login.taken)])?;
      if !login.taken {
        return Ok(None);
      }
    }
    let [version, command, reserved, kind] = read(client)?;
    if !self.is(version, 5, "SOCKS version of the request") || !self.is(reserved, 0, "reserved byte") {
      return Ok(None);
    }
    // A name in brackets is none, so a proxy that looks it up finds nothing.
    let host = match kind {
      1 => Ipv4Addr::from(read(client)?).to_string(),
      3 => {
        let [len] = read(client)?;
        String::from_utf8_lossy(&read_some(client, len)?).into_owned()
      }
      4 => format!("[{}]", Ipv6Addr::from(read::<16>(client)?)),
      _ => {
        self.violation = Some(format!("address type {kind}"));
        return Ok(None);
      }
    };
    let target = format!("{host}:{}", u16::from_be_bytes(read(client)?));
    self.target = Some((kind, target.clone()));
    if shared.has(&ProxyFault::ClosedAtRequest) {
      return Ok(None);
    }
    let (mut gateway, mut answer) = (None, SOCKS_GRANTED);
    if let Some(code) = shared.refusal() {
      answer = u8::try_from(code).expect("a SOCKS5 error is a byte");
    } else if kind == 3 && (host.starts_with('[') || shared.has(&ProxyFault::CannotFind(host.clone()))) {
      answer = SOCKS_HOST_UNREACHABLE;
    } else if command != 1 || !is_gateway(&target, shared.gateway.port()) {
      self.violation = Some(format!("SOCKS command {command} for {target:?}"));
      answer = SOCKS_NOT_ALLOWED;
    } else {
      gateway = shared.connect().ok();
      if gateway.is_none() {
        answer = SOCKS_REFUSED;
      }
    }
    self.answer = Some(answer);
    let bound = shared.setup.faults.iter().find_map(|fault| match fault {
      ProxyFault::BoundToName(len) => Some([&[3, *len][..], &vec![b'p'; (*len).into()]].concat()),
      ProxyFault::BoundToIpv6 => Some([&[4][..], &Ipv6Addr::LOCALHOST.octets()].concat()),
      _ => None,
    });
    let mut reply = vec![5, answer, 0];
    reply.extend(bound.unwrap_or_else(|| vec![1, 127, 0, 0, 1]));
    reply.extend(shared.gateway.port().to_be_bytes());
    if gateway.is_some() {
      self.opening = shared.opening(reply);
    } else {
      shared.send(client, &reply)?;
    }
    Ok(gateway)
  }
}

fn read<const N: usize>(client: &TcpStream) -> io::Result<[u8; N]> {
  let mut bytes = [0; N];
  receive_exact(client, &mut bytes)?;
  Ok(bytes)
}

fn read_some(client: &TcpStream, len: u8) -> io::Result<Vec<u8>> {
  let mut bytes = vec![0; len.into()];
  receive_exact(client, &mut bytes)?;
  Ok(bytes)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn credentials() -> Credentials {
    Credentials::new("jdoe", "correct horse/battery+staple")
  }

  /// The positive control of every check that a text holds no password.
  #[test]
  fn a_password_is_found_in_every_form() {
    let credentials = credentials();
    let password = &credentials.password;
    let base64 = |before: &str| base64::encode_block(format!("{before}{password}, and more").as_bytes());
    for (text, form) in [
      (format!("the password {password}."), "as it is"),
      ("Failed for 'battery+staple'".to_owned(), "as it is"),
      (
        "jdoe:correct%20horse%2Fbattery%2Bstaple@proxy".to_owned(),
        "percent-encoded",
      ),
      ("correct%20horse%2fbattery".to_owned(), "percent-encoded"),
      ("%63%6fr%72ect%20horse".to_owned(), "percent-encoded"),
      (format!("Proxy-Authorization: {}", credentials.basic()), "in base64"),
      (base64(""), "in base64"),
      (base64("a"), "in base64"),
      (base64("ab"), "in base64"),
      (base64("abc").replace('+', "-").replace('/', "_"), "in base64"),
      ("636f727265637420686f727365".to_owned(), "in hexadecimal"),
      ("626174746572792B737461706C65".to_owned(), "in hexadecimal"),
      (format!("{:?}", password.as_bytes()), "as a list of bytes"),
    ] {
      assert_eq!(credentials.found_in(&text), Some(form), "{text}");
    }
    for text in ["", "jdoe", "the right battery", "Proxy-Authorization: {credentials}"] {
      assert_eq!(credentials.found_in(text), None, "{text}");
    }
    assert_eq!(
      Credentials::new("jdoe", "short").found_in("too short"),
      Some("as it is")
    );
    assert_eq!(Credentials::new("jdoe", "").found_in("anything"), None);
  }

  #[test]
  fn debug_shows_no_password() {
    let credentials = credentials();
    let setup = ProxySetup::new(ProxyKind::Http).access(Access::Password(credentials.clone()));
    assert_eq!(credentials.found_in(&format!("{credentials:?} {setup:?}")), None);
  }

  #[test]
  fn only_the_test_gateway_is_the_gateway() {
    for target in ["gateway.gp-testgw.test:4433", "127.0.0.1:4433", "[::1]:4433"] {
      assert!(is_gateway(target, 4433), "{target}");
    }
    for target in [
      "gateway.gp-testgw.test:443",
      "gateway.gp-testgw.test",
      "127.0.0.2:4433",
      "192.0.2.1:4433",
      "example.com:4433",
      "::1:4433",
      "",
    ] {
      assert!(!is_gateway(target, 4433), "{target}");
    }
  }
}
