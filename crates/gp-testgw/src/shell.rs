//! The real shell: the model on loopback sockets, with OpenSSL for TLS. One
//! thread per connection, one for UDP, one for time and one that accepts,
//! with the model behind a mutex.

use std::{
  env,
  io::{self, Read, Write},
  net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
  os::fd::{AsRawFd, FromRawFd, OwnedFd},
  sync::{
    Arc, Condvar, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError},
  },
  thread::{self, JoinHandle},
  time::{Duration, Instant},
};

use gpapi::testing::is_proxy_variable;
use openssl::{
  error::ErrorStack,
  ex_data::Index,
  ssl::{
    ClientHelloResponse, ErrorCode, HandshakeError, Ssl, SslAcceptor, SslAlert, SslMethod, SslOptions, SslVersion,
  },
};

use crate::{
  certs::Certificates,
  esp::{EspCodec, OpensslEsp},
  model::{Addresses, GatewayModel, Input, ListenerState, Output},
  records::Records,
  scenario::{Fault, Setup},
};

/// How long a thread waits for its socket before it looks at its commands
/// and the stop flag again.
const POLL: Duration = Duration::from_millis(5);
/// The receive buffer of the gateway's connections when it stops reading a
/// tunnel, so that the client's writes stall soon.
const SMALL_RCVBUF: libc::c_int = 4096;
/// The receive buffer of the gateway's UDP socket, as far as the kernel
/// allows it. After an outage a client sends some 250 packets at once, more
/// than the default holds.
const UDP_RCVBUF: libc::c_int = 1024 * 1024;
/// More than the plaintext of one TLS record.
const READ_BUFFER: usize = 17 * 1024;
/// How long the connection that fills a full listener's queue may take. It
/// takes longer only when a client's connection filled the queue first.
const FILLER_TIMEOUT: Duration = Duration::from_millis(200);

enum Command {
  StartTls,
  HoldHandshake,
  Send(Vec<u8>),
  Close,
  StopReading,
}

struct ConnSlot {
  commands: Sender<Command>,
  /// A handle on the socket, to shut it down when the gateway stops.
  stream: TcpStream,
}

/// A listening port whose state the model sets. The port stays the
/// gateway's in every state: sockets with `SO_REUSEPORT` share it, and a
/// bound socket that does not listen holds it while nothing listens.
struct Listener {
  address: Ipv4Addr,
  port: u16,
  state: ListenerState,
  socket: Option<TcpListener>,
  placeholder: Option<OwnedFd>,
  filler: Option<TcpStream>,
  rcvbuf: Option<libc::c_int>,
  /// The TLS side of a connection, by its number.
  acceptor: Acceptor,
}

/// Gives the TLS side of each connection, by its number.
pub type Acceptor = Arc<dyn Fn(usize) -> SslAcceptor + Send + Sync>;

/// What a test puts in the place of the shell's own parts.
#[derive(Default)]
pub struct Parts {
  /// Certificates issued before, so that several gateways share one test CA.
  pub certificates: Option<Arc<Certificates>>,
  /// Seals and opens ESP instead of [`OpensslEsp`].
  pub codec: Option<Box<dyn EspCodec>>,
  /// The loopback address the gateway is on, instead of 127.0.0.1.
  pub address: Option<Ipv4Addr>,
  /// The TLS side of the first listener, instead of the one that presents the
  /// setup's certificate.
  pub acceptor: Option<Acceptor>,
}

impl Listener {
  fn new(address: Ipv4Addr, acceptor: Acceptor, rcvbuf: Option<libc::c_int>) -> Listener {
    let socket = listening_socket((address, 0).into(), rcvbuf);
    Listener {
      address,
      port: socket.local_addr().unwrap().port(),
      state: ListenerState::Open,
      socket: Some(socket),
      placeholder: None,
      filler: None,
      rcvbuf,
      acceptor,
    }
  }

  fn set(&mut self, state: ListenerState) {
    if self.state == state {
      return;
    }
    let address = SocketAddr::from((self.address, self.port));
    let placeholder = self
      .placeholder
      .take()
      .unwrap_or_else(|| reuseport_socket(address, self.rcvbuf));
    self.socket = None;
    self.filler = None;
    match state {
      ListenerState::Open => self.socket = Some(listening_socket(address, self.rcvbuf)),
      ListenerState::Full => {
        // With a backlog of 0 the kernel queues one connection, and drops
        // the SYN of the next.
        let socket = reuseport_socket(address, self.rcvbuf);
        listen(&socket, 0);
        self.socket = Some(TcpListener::from(socket));
        self.filler = TcpStream::connect_timeout(&address, FILLER_TIMEOUT).ok();
      }
      ListenerState::Refusing => self.placeholder = Some(placeholder),
    }
    self.state = state;
  }
}

/// A TCP socket on `address` that takes connections and shares its port, as
/// [`reuseport_socket`] does.
pub(crate) fn listening_socket(address: SocketAddr, rcvbuf: Option<libc::c_int>) -> TcpListener {
  let socket = reuseport_socket(address, rcvbuf);
  listen(&socket, 128);
  let socket = TcpListener::from(socket);
  socket.set_nonblocking(true).unwrap();
  socket
}

/// A TCP socket on `address` with `SO_REUSEPORT`, bound, not listening.
pub(crate) fn reuseport_socket(address: SocketAddr, rcvbuf: Option<libc::c_int>) -> OwnedFd {
  // SAFETY: a new socket this function owns.
  let socket = unsafe {
    let family = if address.is_ipv4() {
      libc::AF_INET
    } else {
      libc::AF_INET6
    };
    let fd = libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
    assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
    OwnedFd::from_raw_fd(fd)
  };
  set_option(&socket, libc::SO_REUSEPORT, 1);
  if let Some(rcvbuf) = rcvbuf {
    set_option(&socket, libc::SO_RCVBUF, rcvbuf);
  }
  let bound = match address {
    SocketAddr::V4(address) => bind(
      &socket,
      &libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr {
          s_addr: u32::from(*address.ip()).to_be(),
        },
        sin_zero: [0; 8],
      },
    ),
    SocketAddr::V6(address) => bind(
      &socket,
      &libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: address.port().to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
          s6_addr: address.ip().octets(),
        },
        sin6_scope_id: 0,
      },
    ),
  };
  bound.unwrap_or_else(|error| panic!("bind to {address}: {error}"));
  socket
}

/// Binds `socket` to `address`, a C socket address of the socket's family.
fn bind<T>(socket: &OwnedFd, address: &T) -> io::Result<()> {
  // SAFETY: a socket the caller owns, and an address that lives across the
  // call and is as long as it says.
  let bound = unsafe {
    libc::bind(
      socket.as_raw_fd(),
      (address as *const T).cast(),
      size_of::<T>() as libc::socklen_t,
    )
  };
  if bound == 0 {
    Ok(())
  } else {
    Err(io::Error::last_os_error())
  }
}

fn set_option(socket: &impl AsRawFd, name: libc::c_int, value: libc::c_int) {
  let size = size_of::<libc::c_int>() as libc::socklen_t;
  // SAFETY: a socket the caller owns, and a value that lives across the call.
  let set = unsafe {
    libc::setsockopt(
      socket.as_raw_fd(),
      libc::SOL_SOCKET,
      name,
      (&raw const value).cast(),
      size,
    )
  };
  assert_eq!(set, 0, "setsockopt: {}", io::Error::last_os_error());
}

fn listen(socket: &OwnedFd, backlog: libc::c_int) {
  // SAFETY: a socket the caller owns.
  let listening = unsafe { libc::listen(socket.as_raw_fd(), backlog) };
  assert_eq!(listening, 0, "listen: {}", io::Error::last_os_error());
}

struct State {
  model: GatewayModel,
  conns: Vec<ConnSlot>,
  udp: Option<Arc<UdpSocket>>,
  listeners: Vec<Listener>,
  threads: Vec<JoinHandle<()>>,
}

struct Shared {
  state: Mutex<State>,
  changed: Condvar,
  stop: AtomicBool,
  udp_closed: AtomicBool,
  start: Instant,
  /// The count of ClientHellos per connection, with `RefuseRenegotiation`.
  hellos: Option<Index<Ssl, u32>>,
}

impl Shared {
  fn lock(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  fn stopped(&self) -> bool {
    self.stop.load(Ordering::Relaxed)
  }

  fn handle(&self, state: &mut State, input: Input<'_>) {
    state.model.handle(self.start.elapsed(), input);
    self.dispatch(state);
  }

  fn handle_now(&self, input: Input<'_>) {
    let mut state = self.lock();
    self.handle(&mut state, input);
  }

  /// Carries out the model's outputs, in order, under the lock, so that
  /// every connection gets its commands in the order the model gave them.
  fn dispatch(&self, state: &mut State) {
    while let Some(output) = state.model.poll_output() {
      let (conn, command) = match output {
        Output::StartTls { conn } => (conn, Command::StartTls),
        Output::HoldHandshake { conn } => (conn, Command::HoldHandshake),
        Output::Send { conn, data } => (conn, Command::Send(data)),
        Output::Close { conn } => (conn, Command::Close),
        Output::StopReading { conn } => (conn, Command::StopReading),
        Output::Datagram { to, data } => {
          if let Some(udp) = &state.udp {
            let _ = udp.send_to(&data, to);
          }
          continue;
        }
        Output::CloseUdp => {
          state.udp = None;
          self.udp_closed.store(true, Ordering::Relaxed);
          continue;
        }
        Output::Listener {
          listener,
          state: wanted,
        } => {
          if let Some(listener) = state.listeners.get_mut(listener) {
            listener.set(wanted);
          }
          continue;
        }
      };
      let _ = state.conns[conn].commands.send(command);
    }
    self.changed.notify_all();
  }
}

/// A gateway on a loopback address, run by the model on real sockets.
pub struct Gateway {
  shared: Arc<Shared>,
  threads: Vec<JoinHandle<()>>,
  certificates: Arc<Certificates>,
  address: Ipv4Addr,
  port: u16,
  udp_port: u16,
  second_port: Option<u16>,
  strict: bool,
}

impl Gateway {
  pub fn start(setup: Setup) -> Gateway {
    Gateway::with_certificates(setup, Arc::new(Certificates::issue()))
  }

  /// A gateway that presents certificates issued before, so that several
  /// gateways share one test CA.
  pub fn with_certificates(setup: Setup, certificates: Arc<Certificates>) -> Gateway {
    Gateway::with_parts(
      setup,
      Parts {
        certificates: Some(certificates),
        ..Parts::default()
      },
    )
  }

  /// A gateway that seals and opens ESP with `codec` instead of its own.
  pub fn with_codec(setup: Setup, certificates: Arc<Certificates>, codec: Box<dyn EspCodec>) -> Gateway {
    Gateway::with_parts(
      setup,
      Parts {
        certificates: Some(certificates),
        codec: Some(codec),
        ..Parts::default()
      },
    )
  }

  pub fn with_parts(setup: Setup, parts: Parts) -> Gateway {
    assert!(
      !env::vars_os().any(|(name, _)| is_proxy_variable(&name)),
      "a test with a variable that names a proxy of this machine"
    );
    let address = parts.address.unwrap_or(Ipv4Addr::LOCALHOST);
    let certificates = parts.certificates.unwrap_or_else(|| Arc::new(Certificates::issue()));
    let codec = parts.codec.unwrap_or_else(|| Box::new(OpensslEsp));
    let refuse_renegotiation = setup.faults.contains(&Fault::RefuseRenegotiation);
    let hellos = refuse_renegotiation.then(|| Ssl::new_ex_index::<u32>().unwrap());
    let rcvbuf = setup
      .faults
      .iter()
      .any(|fault| matches!(fault, Fault::TunnelNotRead { .. }))
      .then_some(SMALL_RCVBUF);
    let first = parts
      .acceptor
      .unwrap_or_else(|| always(acceptor(certificates.get(setup.certificate), hellos)));
    let mut listeners = vec![Listener::new(address, first, rcvbuf)];
    if setup.second_listener {
      let second = always(acceptor(&certificates.second, None));
      listeners.push(Listener::new(address, second, None));
    }
    let udp = UdpSocket::bind((address, 0)).unwrap();
    set_option(&udp, libc::SO_RCVBUF, UDP_RCVBUF);
    udp.set_read_timeout(Some(POLL)).unwrap();
    let addresses = Addresses {
      port: listeners[0].port,
      udp_port: udp.local_addr().unwrap().port(),
      second_port: listeners.get(1).map(|listener| listener.port),
    };
    let strict = setup.strict;
    let udp = Arc::new(udp);
    let shared = Arc::new(Shared {
      state: Mutex::new(State {
        model: GatewayModel::with_codec(setup, addresses, codec),
        conns: Vec::new(),
        udp: Some(Arc::clone(&udp)),
        listeners,
        threads: Vec::new(),
      }),
      changed: Condvar::new(),
      stop: AtomicBool::new(false),
      udp_closed: AtomicBool::new(false),
      start: Instant::now(),
      hellos,
    });
    shared.dispatch(&mut shared.lock());
    let threads = vec![
      spawn("gp-testgw accept", &shared, accept),
      spawn("gp-testgw time", &shared, time),
      {
        let shared = Arc::clone(&shared);
        thread::Builder::new()
          .name("gp-testgw udp".into())
          .spawn(move || receive_datagrams(&shared, udp))
          .unwrap()
      },
    ];
    Gateway {
      shared,
      threads,
      certificates,
      address,
      port: addresses.port,
      udp_port: addresses.udp_port,
      second_port: addresses.second_port,
      strict,
    }
  }

  /// `https://<address>:<port>/`.
  pub fn url(&self) -> String {
    format!("https://{}:{}/", self.address, self.port)
  }

  pub fn port(&self) -> u16 {
    self.port
  }

  pub fn udp_port(&self) -> u16 {
    self.udp_port
  }

  pub fn second_port(&self) -> Option<u16> {
    self.second_port
  }

  pub fn certificates(&self) -> &Certificates {
    &self.certificates
  }

  /// When the gateway started: time 0 of its records.
  pub fn started(&self) -> Instant {
    self.shared.start
  }

  pub fn elapsed(&self) -> Duration {
    self.shared.start.elapsed()
  }

  pub fn records(&self) -> Records {
    self.shared.lock().model.records().clone()
  }

  /// What `found` gives once it gives something, or `None` after `timeout`.
  pub fn wait<T>(&self, timeout: Duration, mut found: impl FnMut(&Records) -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + timeout;
    let mut state = self.shared.lock();
    loop {
      if let Some(value) = found(state.model.records()) {
        return Some(value);
      }
      let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())?;
      state = self
        .shared
        .changed
        .wait_timeout(state, left)
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .0;
    }
  }

  /// Waits until the gateway accepted `count` connections.
  pub fn wait_for_connections(&self, count: usize, timeout: Duration) -> bool {
    self
      .wait(timeout, |records| (records.connections.len() >= count).then_some(()))
      .is_some()
  }

  /// Stops the gateway and returns its records.
  pub fn stop(mut self) -> Records {
    self.shut_down();
    self.records()
  }

  fn shut_down(&mut self) {
    if self.shared.stop.swap(true, Ordering::Relaxed) {
      return;
    }
    self.shared.lock().udp = None;
    self.shared.changed.notify_all();
    // The accept loop may still take connections, so it ends first.
    for thread in self.threads.drain(..) {
      let _ = thread.join();
    }
    let connections = {
      let mut state = self.shared.lock();
      for conn in &state.conns {
        let _ = conn.stream.shutdown(Shutdown::Both);
      }
      std::mem::take(&mut state.threads)
    };
    for thread in connections {
      let _ = thread.join();
    }
  }
}

impl Drop for Gateway {
  fn drop(&mut self) {
    self.shut_down();
    if self.strict && !thread::panicking() {
      let violations = self.shared.lock().model.records().violations.clone();
      assert!(violations.is_empty(), "the client broke strict mode: {violations:#?}");
    }
  }
}

fn spawn(name: &str, shared: &Arc<Shared>, run: fn(&Arc<Shared>)) -> JoinHandle<()> {
  let shared = Arc::clone(shared);
  thread::Builder::new()
    .name(name.into())
    .spawn(move || run(&shared))
    .unwrap()
}

fn always(acceptor: SslAcceptor) -> Acceptor {
  Arc::new(move |_| acceptor.clone())
}

fn acceptor(issued: &gpapi::testing::Issued, hellos: Option<Index<Ssl, u32>>) -> SslAcceptor {
  let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
  builder.set_private_key(&issued.key).unwrap();
  builder.set_certificate(&issued.cert).unwrap();
  if let Some(hellos) = hellos {
    // SSL_OP_ALLOW_CLIENT_RENEGOTIATION, which the crate does not name.
    const ALLOW_CLIENT_RENEGOTIATION: SslOptions = SslOptions::from_bits_retain(1 << 8);
    builder.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    builder.set_options(ALLOW_CLIENT_RENEGOTIATION);
    builder.set_client_hello_callback(move |ssl, alert| {
      let count = ssl.ex_data(hellos).copied().unwrap_or(0) + 1;
      ssl.set_ex_data(hellos, count);
      if count > 1 {
        *alert = SslAlert::HANDSHAKE_FAILURE;
        return Err(ErrorStack::get());
      }
      Ok(ClientHelloResponse::SUCCESS)
    });
  }
  builder.build()
}

fn accept(shared: &Arc<Shared>) {
  loop {
    // Read first, so that each connection made before the stop is taken.
    let stops = shared.stopped();
    let mut accepted = false;
    {
      let mut state = shared.lock();
      for index in 0..state.listeners.len() {
        let listener = &state.listeners[index];
        if listener.state != ListenerState::Open {
          continue;
        }
        let Ok((stream, _)) = listener.socket.as_ref().unwrap().accept() else {
          continue;
        };
        accepted = true;
        let conn = state.conns.len();
        let acceptor = (listener.acceptor)(conn);
        let (commands, received) = mpsc::channel();
        let Ok(handle) = stream.try_clone() else {
          continue;
        };
        state.conns.push(ConnSlot {
          commands,
          stream: handle,
        });
        shared.handle(&mut state, Input::Accepted { conn, listener: index });
        let shared = Arc::clone(shared);
        let thread = thread::Builder::new()
          .name(format!("gp-testgw conn {conn}"))
          .spawn(move || serve(&shared, conn, stream, &received, &acceptor))
          .unwrap();
        state.threads.push(thread);
      }
    }
    if !accepted {
      if stops {
        return;
      }
      thread::sleep(POLL);
    }
  }
}

fn time(shared: &Arc<Shared>) {
  let mut state = shared.lock();
  while !shared.stopped() {
    let now = shared.start.elapsed();
    let deadline = state.model.deadline();
    if deadline.is_some_and(|deadline| deadline <= now) {
      shared.handle(&mut state, Input::Tick);
      continue;
    }
    let wait = deadline.map_or(Duration::from_millis(100), |deadline| deadline - now);
    state = shared
      .changed
      .wait_timeout(state, wait.min(Duration::from_millis(100)))
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .0;
  }
}

fn receive_datagrams(shared: &Shared, udp: Arc<UdpSocket>) {
  let mut buffer = vec![0; 65536];
  while !shared.stopped() && !shared.udp_closed.load(Ordering::Relaxed) {
    if let Ok((len, from)) = udp.recv_from(&mut buffer) {
      shared.handle_now(Input::Datagram {
        from,
        data: &buffer[..len],
      });
    }
  }
}

/// The next command, or `None` when the gateway stops or forgot the
/// connection.
fn next_command(shared: &Shared, commands: &Receiver<Command>) -> Option<Command> {
  loop {
    match commands.recv_timeout(POLL) {
      Ok(command) => return Some(command),
      Err(RecvTimeoutError::Timeout) if !shared.stopped() => {}
      Err(_) => return None,
    }
  }
}

fn serve(shared: &Shared, conn: usize, stream: TcpStream, commands: &Receiver<Command>, acceptor: &SslAcceptor) {
  stream.set_read_timeout(Some(POLL)).unwrap();
  match next_command(shared, commands) {
    Some(Command::StartTls) => tls(shared, conn, stream, commands, acceptor),
    Some(Command::HoldHandshake) => hold(shared, conn, stream, commands),
    _ => {
      let _ = stream.shutdown(Shutdown::Both);
    }
  }
}

/// Reads and drops what comes until the client closes the connection, or
/// fails it, or `until`; whether the client closed it. `None` when the
/// gateway stops or the model closes the connection first.
fn drain(
  shared: &Shared,
  mut stream: &TcpStream,
  commands: &Receiver<Command>,
  until: Option<Instant>,
) -> Option<bool> {
  let mut buffer = [0; 4096];
  loop {
    if shared.stopped() || matches!(commands.try_recv(), Ok(Command::Close)) {
      let _ = stream.shutdown(Shutdown::Both);
      return None;
    }
    match stream.read(&mut buffer) {
      Ok(0) => return Some(true),
      Ok(_) => {}
      Err(error) if is_timeout(&error) => {
        if until.is_some_and(|until| Instant::now() >= until) {
          return Some(false);
        }
      }
      Err(_) => return Some(false),
    }
  }
}

fn is_timeout(error: &io::Error) -> bool {
  matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// Reads the header of the ClientHello, reports it, and answers nothing.
fn hold(shared: &Shared, conn: usize, mut stream: TcpStream, commands: &Receiver<Command>) {
  let mut header = [0; 5];
  let mut read = 0;
  while read < header.len() {
    if shared.stopped() || matches!(commands.try_recv(), Ok(Command::Close)) {
      let _ = stream.shutdown(Shutdown::Both);
      return;
    }
    match stream.read(&mut header[read..]) {
      Ok(0) => break,
      Ok(len) => read += len,
      Err(error) if is_timeout(&error) => {}
      Err(_) => break,
    }
  }
  if read == header.len() && header[0] == 22 {
    shared.handle_now(Input::ClientHello { conn });
    if drain(shared, &stream, commands, None).is_none() {
      return;
    }
  }
  shared.handle_now(Input::Closed { conn });
}

fn tls(shared: &Shared, conn: usize, stream: TcpStream, commands: &Receiver<Command>, acceptor: &SslAcceptor) {
  let mut handshake = acceptor.accept(stream);
  let mut stream = loop {
    match handshake {
      Ok(stream) => break stream,
      Err(HandshakeError::WouldBlock(mid)) => {
        if shared.stopped() || matches!(commands.try_recv(), Ok(Command::Close)) {
          let _ = mid.get_ref().shutdown(Shutdown::Both);
          return;
        }
        handshake = mid.handshake();
      }
      Err(_) => {
        shared.handle_now(Input::Closed { conn });
        return;
      }
    }
  };
  shared.handle_now(Input::Handshake { conn });
  let mut buffer = vec![0; READ_BUFFER];
  let mut reading = true;
  loop {
    loop {
      match commands.try_recv() {
        Ok(Command::Send(data)) => {
          if stream.write_all(&data).is_err() {
            shared.handle_now(Input::Closed { conn });
            return;
          }
        }
        Ok(Command::Close) => {
          let _ = stream.get_ref().shutdown(Shutdown::Both);
          return;
        }
        Ok(Command::StopReading) => reading = false,
        Ok(Command::StartTls | Command::HoldHandshake) => {}
        Err(TryRecvError::Empty) => break,
        Err(TryRecvError::Disconnected) => return,
      }
    }
    if shared.stopped() {
      return;
    }
    if !reading {
      thread::sleep(POLL);
      continue;
    }
    match stream.ssl_read(&mut buffer) {
      Ok(len) => shared.handle_now(Input::Bytes {
        conn,
        data: &buffer[..len],
      }),
      Err(error) if matches!(error.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {}
      Err(_) => {
        let refused = shared
          .hellos
          .is_some_and(|hellos| stream.ssl().ex_data(hellos).is_some_and(|count| *count > 1));
        if refused {
          let Some(client_closed) = drain(
            shared,
            stream.get_ref(),
            commands,
            Some(Instant::now() + Duration::from_secs(1)),
          ) else {
            return;
          };
          shared.handle_now(Input::Renegotiation { conn, client_closed });
          if !client_closed && drain(shared, stream.get_ref(), commands, None).is_none() {
            return;
          }
        }
        shared.handle_now(Input::Closed { conn });
        return;
      }
    }
  }
}
