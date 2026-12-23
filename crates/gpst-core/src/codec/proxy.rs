//! The handshakes between TCP and TLS that make a proxy lead to the gateway
//! (design §3.19): HTTP CONNECT and SOCKS5 (RFC 1928 and RFC 1929). Nothing
//! that a proxy wrote goes into a refusal, since it knows the login.

use std::{
  borrow::Cow,
  net::{Ipv4Addr, Ipv6Addr},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tunnel_types::{
  Proxy, ProxyKind, ProxyLogin,
  cparse::{atoi, until_nul},
};
use zeroize::Zeroizing;

/// The most bytes the status line and headers of an answer may take.
pub const MAX_HEAD: usize = 16 * 1024;
/// The longest body of a 407 that is skipped, so that the login can go on the
/// same connection.
pub const MAX_SKIPPED: usize = 64 * 1024;

const HTTP: &[u8] = b"HTTP/1.";
const NOT_HTTP: &str = "its answer is not HTTP";
const NOT_SOCKS5: &str = "its answer is not SOCKS5";
const ASKS_FOR_A_LOGIN: &str = "asks for a user name and password";
const REFUSED_THE_LOGIN: &str = "refused the user name or password";
const UNKNOWN_SCHEME: &str = "asks for an unknown kind of authentication, which is not supported";
/// The schemes that a refusal names.
const SCHEMES: [&str; 5] = ["NTLM", "Digest", "Negotiate", "Kerberos", "Bearer"];

/// Why the proxy does not lead to the gateway: what follows "The proxy
/// {host}:{port}" in the error line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

fn refusal(what: impl Into<String>) -> Refusal {
  Refusal(what.into())
}

/// A refusal of the connection, and not of who asks for it.
pub fn no_connection(why: impl std::fmt::Display) -> Refusal {
  Refusal(format!("did not connect to the gateway: {why}"))
}

/// Bytes for the proxy, which can hold the login.
#[derive(Clone, PartialEq, Eq)]
pub struct Message(Zeroizing<Vec<u8>>);

impl Message {
  pub fn bytes(&self) -> &[u8] {
    &self.0
  }
}

impl std::fmt::Debug for Message {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "Message({} bytes)", self.0.len())
  }
}

/// What comes next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
  /// Write this, then go on with [`Handshake::read`], at first without new
  /// bytes.
  Write(Message),
  /// Read, and go on with [`Handshake::read`] or [`Handshake::closed`].
  Read,
  /// Close this connection and go on with [`Handshake::connected`] on another
  /// one to the proxy.
  Again,
  /// The connection leads to the gateway. These bytes came behind the answer
  /// of the proxy, so they are for TLS.
  Open(Vec<u8>),
}

/// One handshake, whatever reads the answers arrive in. It sends the login at
/// most once on a connection, and on no more than two.
pub struct Handshake<'a>(Kind<'a>);

enum Kind<'a> {
  Http(Http<'a>),
  Socks5(Socks5<'a>),
}

impl<'a> Handshake<'a> {
  /// Has `proxy` connect to `host`, a name or an address without brackets.
  pub fn new(proxy: &'a Proxy, host: &'a str, port: u16, user_agent: &str) -> Result<Handshake<'a>, Refusal> {
    // The host can come from a redirect of the gateway.
    if host.is_empty() || host.contains(|c: char| c.is_whitespace() || c.is_control()) {
      return Err(no_connection("its name is not valid"));
    }
    Ok(Handshake(match proxy.kind() {
      ProxyKind::Http => Kind::Http(Http::new(proxy.login(), host, port, user_agent)),
      ProxyKind::Socks5 => Kind::Socks5(Socks5::new(proxy.login(), host, port)?),
    }))
  }

  /// A connection to the proxy is up.
  pub fn connected(&mut self) -> Step {
    match &mut self.0 {
      Kind::Http(http) => http.connected(),
      Kind::Socks5(socks) => socks.connected(),
    }
  }

  /// These bytes came from the proxy.
  pub fn read(&mut self, data: &[u8]) -> Result<Step, Refusal> {
    match &mut self.0 {
      Kind::Http(http) => http.read(data),
      Kind::Socks5(socks) => socks.read(data),
    }
  }

  /// The proxy closed the connection, or it broke off.
  pub fn closed(&mut self) -> Result<Step, Refusal> {
    match &self.0 {
      Kind::Http(http) if http.takes_another_connection() => Ok(Step::Again),
      _ => Err(no_connection("it closed the connection")),
    }
  }
}

struct Http<'a> {
  /// The request up to the login.
  request: String,
  login: Option<&'a ProxyLogin>,
  /// The proxy asked for the login, so each request from then on has it.
  asked: bool,
  /// It did so on this connection.
  asked_here: bool,
  /// What is left of the body behind its 407.
  body: Option<usize>,
  answers: Answers,
}

impl<'a> Http<'a> {
  fn new(login: Option<&'a ProxyLogin>, host: &str, port: u16, user_agent: &str) -> Http<'a> {
    let host = if host.contains(':') {
      Cow::from(format!("[{host}]"))
    } else {
      Cow::from(host)
    };
    let authority = match port {
      443 => host.to_string(),
      _ => format!("{host}:{port}"),
    };
    Http {
      request: format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\n\
Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\nAccept-Encoding: identity\r\n"
      ),
      login,
      asked: false,
      asked_here: false,
      body: None,
      answers: Answers::default(),
    }
  }

  fn connected(&mut self) -> Step {
    self.asked_here = false;
    self.body = None;
    self.answers = Answers::default();
    Step::Write(self.message())
  }

  fn message(&self) -> Message {
    let login = self.login.filter(|_| self.asked).map(basic);
    let login = login.as_ref().map_or(&[][..], Message::bytes);
    joined(&[self.request.as_bytes(), login, b"\r\n"])
  }

  fn read(&mut self, data: &[u8]) -> Result<Step, Refusal> {
    self.answers.feed(data);
    loop {
      if let Some(left) = self.body {
        let left = left.saturating_sub(self.answers.skip(left));
        if left > 0 {
          self.body = Some(left);
          return Ok(Step::Read);
        }
        self.body = None;
        return Ok(Step::Write(self.message()));
      }
      let Some(answer) = self.answers.next()? else {
        return Ok(Step::Read);
      };
      match answer.status {
        100 => {}
        200 => return Ok(Step::Open(self.answers.rest())),
        407 => {
          self.log_in(&answer)?;
          match answer.body {
            Some(len) if !answer.close && len <= MAX_SKIPPED => self.body = Some(len),
            _ => return Ok(Step::Again),
          }
        }
        status => return Err(no_connection(in_words(status))),
      }
    }
  }

  /// The proxy wants to know who asks.
  fn log_in(&mut self, answer: &Answer) -> Result<(), Refusal> {
    if self.asked {
      return Err(refusal(REFUSED_THE_LOGIN));
    }
    if !answer.basic {
      return Err(match (answer.schemes.as_slice(), answer.unknown_scheme) {
        ([], true) => refusal(UNKNOWN_SCHEME),
        ([], false) => no_connection(in_words(answer.status)),
        (schemes, _) => refusal(format!(
          "asks for {} authentication, which is not supported",
          schemes.join(" or ")
        )),
      });
    }
    if self.login.is_none() {
      return Err(refusal(ASKS_FOR_A_LOGIN));
    }
    self.asked = true;
    self.asked_here = true;
    Ok(())
  }

  /// Whether the end of this connection is only that of one on which the proxy
  /// asked for the login.
  fn takes_another_connection(&self) -> bool {
    self.asked_here && self.answers.is_empty()
  }
}

/// The header with the login.
fn basic(login: &ProxyLogin) -> Message {
  let Message(plain) = joined(&[login.username().as_bytes(), b":", login.password().as_bytes()]);
  let mut encoded = Zeroizing::new(vec![0; plain.len().div_ceil(3).saturating_mul(4)]);
  let len = STANDARD
    .encode_slice(plain.as_slice(), &mut encoded)
    .unwrap_or_default();
  encoded.truncate(len);
  joined(&[b"Proxy-Authorization: Basic ", &encoded, b"\r\n"])
}

/// `parts` in one buffer that never grows: one that does leaves its bytes
/// behind in memory.
fn joined(parts: &[&[u8]]) -> Message {
  let len = parts.iter().map(|part| part.len()).fold(0, usize::saturating_add);
  let mut message = Zeroizing::new(Vec::with_capacity(len));
  for part in parts {
    message.extend_from_slice(part);
  }
  Message(message)
}

/// The number of an answer, with its usual words.
fn in_words(status: i32) -> String {
  let words = match status {
    400 => "Bad Request",
    403 => "Forbidden",
    404 => "Not Found",
    405 => "Method Not Allowed",
    407 => "Proxy Authentication Required",
    429 => "Too Many Requests",
    500 => "Internal Server Error",
    501 => "Not Implemented",
    502 => "Bad Gateway",
    503 => "Service Unavailable",
    504 => "Gateway Timeout",
    _ => return format!("HTTP {status}"),
  };
  format!("HTTP {status} {words}")
}

/// What the engine reads of an answer to a CONNECT.
#[derive(Debug, Default, PartialEq, Eq)]
struct Answer {
  status: i32,
  /// The connection is over after this answer.
  close: bool,
  /// The length of its body. None if the answer gives none, or not clearly.
  body: Option<usize>,
  basic: bool,
  /// The other schemes it offers, those of [`SCHEMES`].
  schemes: Vec<&'static str>,
  unknown_scheme: bool,
}

/// The answers of an HTTP proxy, read one head at a time.
#[derive(Default)]
struct Answers {
  buf: Vec<u8>,
  /// What of `buf` is read.
  start: usize,
  /// How many of the unread bytes were looked at, and where the last line in
  /// them starts, so that each byte is looked at once.
  at: usize,
  line: usize,
}

impl Answers {
  fn feed(&mut self, data: &[u8]) {
    self.buf.drain(..self.start);
    self.start = 0;
    self.buf.extend_from_slice(data);
  }

  fn unread(&self) -> &[u8] {
    self.buf.get(self.start..).unwrap_or_default()
  }

  fn is_empty(&self) -> bool {
    self.unread().is_empty()
  }

  /// Leaves out up to `most` bytes; how many.
  fn skip(&mut self, most: usize) -> usize {
    let skipped = self.unread().len().min(most);
    self.start = self.start.saturating_add(skipped);
    skipped
  }

  /// The bytes behind the last head.
  fn rest(&mut self) -> Vec<u8> {
    let rest = self.buf.split_off(self.start);
    *self = Answers::default();
    rest
  }

  /// The next answer up to its body, once its head is whole.
  fn next(&mut self) -> Result<Option<Answer>, Refusal> {
    let unread = self.buf.get(self.start..).unwrap_or_default();
    if unread.iter().zip(HTTP).any(|(byte, expected)| byte != expected) {
      return Err(no_connection(NOT_HTTP));
    }
    let mut end = None;
    for byte in unread.get(self.at..).unwrap_or_default() {
      let line = self.line..self.at;
      self.at = self.at.saturating_add(1);
      if *byte == b'\n' {
        self.line = self.at;
        if without_cr(unread.get(line).unwrap_or_default()).is_empty() {
          end = Some(self.at);
          break;
        }
      }
    }
    if end.unwrap_or(unread.len()) > MAX_HEAD {
      let most = MAX_HEAD / 1024;
      return Err(no_connection(format!("its answer has more than {most} KiB of headers")));
    }
    let Some(end) = end else {
      return Ok(None);
    };
    let answer = answer(unread.get(..end).unwrap_or_default())?;
    self.start = self.start.saturating_add(end);
    self.at = 0;
    self.line = 0;
    Ok(Some(answer))
  }
}

fn without_cr(line: &[u8]) -> &[u8] {
  line.strip_suffix(b"\r").unwrap_or(line)
}

/// Reads a head line by line: one that starts with a space or a tab goes on
/// with the one before, and one without a colon counts for nothing.
fn answer(head: &[u8]) -> Result<Answer, Refusal> {
  let mut lines = head.split(|byte| *byte == b'\n').map(without_cr);
  let status_line = lines.next().unwrap_or_default();
  let mut answer = Answer::default();
  let status = match status_line.strip_prefix(HTTP) {
    Some([b'0', b' ', status @ ..]) => {
      // Such a proxy may keep the connection, but need not say if it does not.
      answer.close = true;
      status
    }
    Some([b'1', b' ', status @ ..]) => status,
    _ => return Err(no_connection(NOT_HTTP)),
  };
  answer.status = atoi(status);
  if answer.status <= 0 {
    return Err(no_connection(NOT_HTTP));
  }
  let mut unclear = false;
  let mut header: Vec<u8> = Vec::new();
  // The empty line at the end of the head ends its last header.
  for line in lines {
    if line.starts_with(b" ") || line.starts_with(b"\t") {
      header.extend_from_slice(line);
      continue;
    }
    read_header(until_nul(&header), &mut answer, &mut unclear);
    header.clear();
    header.extend_from_slice(line);
  }
  if unclear {
    answer.body = None;
  }
  Ok(answer)
}

fn read_header(header: &[u8], answer: &mut Answer, unclear: &mut bool) {
  let Some(colon) = header.iter().position(|byte| *byte == b':') else {
    return;
  };
  let (name, value) = header.split_at_checked(colon).unwrap_or_default();
  let value = value.get(1..).unwrap_or_default().trim_ascii();
  let is = |other: &str| name.eq_ignore_ascii_case(other.as_bytes());
  if is("Connection") || is("Proxy-Connection") {
    let mut options = value.split(|byte| *byte == b',').map(<[u8]>::trim_ascii);
    answer.close |= options.any(|option| option.eq_ignore_ascii_case(b"close"));
  } else if is("Content-Length") {
    let len = plain_length(value);
    *unclear |= len.is_none() || answer.body.is_some_and(|known| Some(known) != len);
    answer.body = len;
  } else if is("Transfer-Encoding") {
    *unclear = true;
  } else if is("Proxy-Authenticate") {
    read_challenges(value, answer);
  }
}

/// A length in digits alone. Not `atoi`, which cuts it to 32 bits: a long body
/// would pass for a short one, and its rest for the answer to the login.
fn plain_length(value: &[u8]) -> Option<usize> {
  let digits = value.iter().all(u8::is_ascii_digit);
  let value = std::str::from_utf8(value).ok().filter(|_| digits)?;
  value.parse().ok()
}

/// The schemes of a `Proxy-Authenticate`, in which a comma separates both the
/// challenges and the parameters of one.
fn read_challenges(value: &[u8], answer: &mut Answer) {
  let (mut quoted, mut escaped) = (false, false);
  let elements = value.split(|byte| {
    if std::mem::take(&mut escaped) {
      return false;
    }
    match byte {
      b'\\' => escaped = quoted,
      b'"' => quoted = !quoted,
      _ => {}
    }
    *byte == b',' && !quoted
  });
  for element in elements.map(<[u8]>::trim_ascii) {
    let word = element.iter().position(|byte| matches!(byte, b' ' | b'\t' | b'='));
    let (word, rest) = element
      .split_at_checked(word.unwrap_or(element.len()))
      .unwrap_or_default();
    if word.is_empty() || rest.trim_ascii_start().starts_with(b"=") {
      continue;
    }
    let is = |scheme: &str| word.eq_ignore_ascii_case(scheme.as_bytes());
    match SCHEMES.into_iter().find(|scheme| is(scheme)) {
      _ if is("Basic") => answer.basic = true,
      Some(scheme) if answer.schemes.contains(&scheme) => {}
      Some(scheme) => answer.schemes.push(scheme),
      None => answer.unknown_scheme = true,
    }
  }
}

const SOCKS5: u8 = 5;
/// The version of the exchange of a user name and password.
const LOGIN: u8 = 1;
const NO_LOGIN: u8 = 0;
const GSSAPI: u8 = 1;
const PASSWORD: u8 = 2;
const NO_METHOD: u8 = 0xff;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const NAME: u8 = 3;
const IPV6: u8 = 4;

/// What the proxy is to answer next.
enum Asked {
  Method,
  Login,
  Connect,
}

struct Socks5<'a> {
  login: Option<&'a ProxyLogin>,
  /// The type of the gateway's address, the address and the port.
  target: Vec<u8>,
  asked: Asked,
  buf: Vec<u8>,
}

impl<'a> Socks5<'a> {
  fn new(login: Option<&'a ProxyLogin>, host: &str, port: u16) -> Result<Socks5<'a>, Refusal> {
    let mut target = if let Ok(addr) = host.parse::<Ipv4Addr>() {
      [&[IPV4][..], &addr.octets()].concat()
    } else if let Ok(addr) = host.parse::<Ipv6Addr>() {
      [&[IPV6][..], &addr.octets()].concat()
    } else {
      let len = u8::try_from(host.len()).map_err(|_| no_connection("its name is longer than 255 bytes"))?;
      [&[NAME, len][..], host.as_bytes()].concat()
    };
    target.extend_from_slice(&port.to_be_bytes());
    Ok(Socks5 {
      login,
      target,
      asked: Asked::Method,
      buf: Vec::new(),
    })
  }

  fn connected(&mut self) -> Step {
    self.asked = Asked::Method;
    self.buf.clear();
    let methods: &[u8] = match self.login {
      Some(_) => &[SOCKS5, 2, NO_LOGIN, PASSWORD],
      None => &[SOCKS5, 1, NO_LOGIN],
    };
    Step::Write(joined(&[methods]))
  }

  fn read(&mut self, data: &[u8]) -> Result<Step, Refusal> {
    self.buf.extend_from_slice(data);
    let version = match self.asked {
      Asked::Method | Asked::Connect => SOCKS5,
      Asked::Login => LOGIN,
    };
    let code = match self.buf.as_slice() {
      [first, ..] if *first != version => return Err(no_connection(NOT_SOCKS5)),
      [_, code, ..] => *code,
      _ => return Ok(Step::Read),
    };
    match (&self.asked, code) {
      (Asked::Method, NO_LOGIN) | (Asked::Login, 0) => {
        self.buf.drain(..2);
        self.asked = Asked::Connect;
        Ok(Step::Write(joined(&[&[SOCKS5, CONNECT, 0], &self.target])))
      }
      (Asked::Method, PASSWORD) => {
        let login = self.login.ok_or_else(|| refusal(ASKS_FOR_A_LOGIN))?;
        self.buf.drain(..2);
        self.asked = Asked::Login;
        let (name, password) = (login.username().as_bytes(), login.password().as_bytes());
        // `Proxy::with_login` takes no longer ones.
        let len = |text: &[u8]| u8::try_from(text.len()).map_err(|_| refusal(REFUSED_THE_LOGIN));
        Ok(Step::Write(joined(&[
          &[LOGIN, len(name)?],
          name,
          &[len(password)?],
          password,
        ])))
      }
      // It does not say what it wants instead of no login.
      (Asked::Method, NO_METHOD) if self.login.is_none() => Err(refusal(ASKS_FOR_A_LOGIN)),
      (Asked::Method, GSSAPI) => Err(refusal("asks for GSSAPI authentication, which is not supported")),
      (Asked::Method, _) => Err(refusal(UNKNOWN_SCHEME)),
      (Asked::Login, _) => Err(refusal(REFUSED_THE_LOGIN)),
      (Asked::Connect, 0) => self.bound(),
      (Asked::Connect, code) => Err(no_connection(socks5_error(code))),
    }
  }

  /// The address that the proxy bound is of no use here, but TLS starts behind
  /// it.
  fn bound(&mut self) -> Result<Step, Refusal> {
    let len = match self.buf.get(3..).unwrap_or_default() {
      [] | [NAME] => return Ok(Step::Read),
      [IPV4, ..] => 10,
      [NAME, len, ..] => usize::from(*len).saturating_add(7),
      [IPV6, ..] => 22,
      _ => return Err(no_connection("its answer has an address of an unknown type")),
    };
    if self.buf.len() < len {
      return Ok(Step::Read);
    }
    Ok(Step::Open(self.buf.split_off(len)))
  }
}

/// The code of a refusal, with what it means.
fn socks5_error(code: u8) -> String {
  let words = match code {
    1 => "general failure",
    2 => "connection not allowed by ruleset",
    3 => "network unreachable",
    4 => "host unreachable",
    5 => "connection refused by destination host",
    6 => "TTL expired",
    7 => "command not supported",
    8 => "address type not supported",
    _ => return format!("SOCKS5 error {code}"),
  };
  format!("SOCKS5 error {code}, {words}")
}

#[cfg(test)]
#[allow(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]
mod tests {
  use super::*;

  const GATEWAY: &str = "gateway.example.com";
  const TLS: &[u8] = b"\x16\x03\x03 for TLS";

  fn proxy(url: &str) -> Proxy {
    Proxy::parse(url).unwrap()
  }

  fn http() -> Proxy {
    proxy("http://proxy.example.com:3128")
  }

  fn socks5() -> Proxy {
    proxy("socks5://proxy.example.com:1080")
  }

  fn with_login(proxy: Proxy) -> Proxy {
    proxy.with_login(ProxyLogin::new("jdoe", "amber:7".to_owned())).unwrap()
  }

  /// What the proxy got on each connection, and how the handshake ended.
  #[derive(Debug, PartialEq, Eq)]
  struct Run {
    sent: Vec<Vec<u8>>,
    end: Result<Vec<u8>, String>,
  }

  /// Runs the handshake with a proxy that sends each of `connections` in reads
  /// of `size` bytes and then closes.
  fn run_to(proxy: &Proxy, host: &str, port: u16, connections: &[&[u8]], size: usize) -> Run {
    let mut sent = Vec::new();
    let mut handshake = match Handshake::new(proxy, host, port, "PAN GlobalProtect") {
      Ok(handshake) => handshake,
      Err(Refusal(reason)) => return Run { sent, end: Err(reason) },
    };
    let mut connections = connections.iter();
    let mut step = Ok(Step::Again);
    let mut reads: std::slice::Chunks<'_, u8> = [].chunks(1);
    loop {
      step = match step {
        Ok(Step::Again) => {
          reads = connections.next().expect("a connection too many").chunks(size);
          sent.push(Vec::new());
          Ok(handshake.connected())
        }
        Ok(Step::Write(message)) => {
          sent.last_mut().unwrap().extend_from_slice(message.bytes());
          handshake.read(&[])
        }
        Ok(Step::Read) => match reads.next() {
          Some(read) => handshake.read(read),
          None => handshake.closed(),
        },
        Ok(Step::Open(mut early)) => {
          assert_eq!(connections.len(), 0, "a connection that was not made");
          early.extend(reads.flatten());
          return Run { sent, end: Ok(early) };
        }
        Err(Refusal(reason)) => {
          assert_eq!(connections.len(), 0, "a connection that was not made");
          return Run { sent, end: Err(reason) };
        }
      };
    }
  }

  /// The same with reads of every size, all of which give the same.
  fn run(proxy: &Proxy, connections: &[&[u8]]) -> Run {
    let longest = connections.iter().map(|sent| sent.len()).max().unwrap_or(0).max(1);
    let whole = run_to(proxy, GATEWAY, 443, connections, longest);
    for size in 1..longest {
      let split = run_to(proxy, GATEWAY, 443, connections, size);
      assert_eq!(split, whole, "in reads of {size}");
    }
    whole
  }

  fn texts(sent: &[Vec<u8>]) -> Vec<&str> {
    sent.iter().map(|sent| std::str::from_utf8(sent).unwrap()).collect()
  }

  const PLAIN: &str = "CONNECT gateway.example.com:443 HTTP/1.1\r\nHost: gateway.example.com\r\n\
User-Agent: PAN GlobalProtect\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\
Accept-Encoding: identity\r\n\r\n";

  /// [`PLAIN`] with the login of [`with_login`].
  fn asked() -> String {
    let login = "Proxy-Authorization: Basic amRvZTphbWJlcjo3\r\n\r\n";
    format!("{}{login}", PLAIN.strip_suffix("\r\n").unwrap())
  }

  /// The head of a 407 with `headers`.
  fn asks(headers: &str) -> Vec<u8> {
    format!("HTTP/1.1 407 Proxy Authentication Required\r\n{headers}\r\n").into_bytes()
  }

  fn then(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
  }

  #[test]
  fn a_connect_names_the_gateway_and_its_port() {
    let ok: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
    let to = |host, port| {
      let Run { sent, end } = run_to(&with_login(http()), host, port, &[ok], 1);
      assert_eq!(end, Ok(Vec::new()));
      String::from_utf8(sent.concat()).unwrap()
    };
    assert_eq!(to(GATEWAY, 443), PLAIN);
    let start = "CONNECT gateway.example.com:8443 HTTP/1.1\r\nHost: gateway.example.com:8443\r\n";
    assert!(to(GATEWAY, 8443).starts_with(start));
    assert!(to("192.0.2.1", 443).starts_with("CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1\r\n"));
    let start = "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n";
    assert!(to("2001:db8::1", 8443).starts_with(start));
  }

  #[test]
  fn a_200_opens_the_connection_and_what_follows_is_for_tls() {
    for head in [
      "HTTP/1.1 200 Connection established\r\n\r\n",
      "HTTP/1.0 200 OK\r\n\r\n",
      "HTTP/1.1 200\n\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
      "HTTP/1.1 200 OK\r\nno header at all\r\n: x\r\nX: a\r\n b\r\n\r\n",
      "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100\r\nX: y\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
    ] {
      let answer = then(&[head.as_bytes(), TLS]);
      let Run { sent, end } = run(&with_login(http()), &[&answer]);
      assert_eq!((texts(&sent), end), (vec![PLAIN], Ok(TLS.to_vec())), "{head:?}");
    }
  }

  #[test]
  fn a_407_with_basic_gets_the_login_on_the_same_connection_if_it_stays() {
    for headers in [
      "Proxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 5\r\n",
      "Proxy-Authenticate: NTLM\r\nProxy-Authenticate: Digest realm=\"a, b\", nonce=\"0\"\r\n\
Proxy-Authenticate: Basic\r\nContent-Length: 5\r\nContent-Length: 5\r\n",
      "proxy-authenticate:Negotiate, basic realm=\"x\"\r\ncontent-length:  5 \r\nConnection: keep-alive\r\n",
      "Proxy-Authenticate:\r\n Basic\r\n\trealm=x\r\nContent-Length: 5\r\n",
      "Proxy-Authenticate: Basic\r\nContent-Length: 5\r\nContent-Length: 0000000000000000000005\r\n",
    ] {
      let answers = then(&[&asks(headers), b"hello", b"HTTP/1.1 200 OK\r\n\r\n", TLS]);
      let Run { sent, end } = run(&with_login(http()), &[&answers]);
      let expected = format!("{PLAIN}{}", asked());
      assert_eq!(
        (texts(&sent), end),
        (vec![expected.as_str()], Ok(TLS.to_vec())),
        "{headers:?}"
      );
    }
  }

  /// The proxy may close after the 407, or not say where its body ends (design
  /// §3.19, X5).
  #[test]
  fn a_407_with_basic_gets_the_login_on_a_new_connection_otherwise() {
    let basic = "Proxy-Authenticate: Basic realm=\"proxy\"\r\n";
    let long = format!("Content-Length: {}\r\n", MAX_SKIPPED + 1);
    for headers in [
      "Content-Length: 5\r\nConnection: close\r\n",
      "Content-Length: 5\r\nProxy-Connection: Keep-Alive, Close\r\n",
      "Connection: close\r\n",
      "",
      "Transfer-Encoding: chunked\r\n",
      "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
      "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
      "Content-Length: 5\r\nContent-Length: 6\r\nContent-Length: 6\r\n",
      "Content-Length: -5\r\n",
      "Content-Length: 5x\r\n",
      "Content-Length:\r\n",
      "Content-Length: 99999999999999999999\r\n",
      // 0 and 5 in their low 32 bits, and 5 in the low 64.
      "Content-Length: 4294967296\r\n",
      "Content-Length: 4294967301\r\n",
      "Content-Length: 18446744073709551621\r\n",
      "Content-Length: 5\r\nContent-Length: 4294967301\r\n",
      "Content-Length: 4294967301\r\nContent-Length: 5\r\n",
      "Content-Length: +5\r\n",
      &long,
      // Its end is that of the connection, before the proxy could read the
      // login.
      "Content-Length: 5\r\n",
      "Content-Length: 500\r\n",
    ] {
      let first = then(&[&asks(&format!("{basic}{headers}")), b"hello"]);
      let Run { sent, end } = run(&with_login(http()), &[&first, b"HTTP/1.1 200 OK\r\n\r\n"]);
      assert_eq!(end, Ok(Vec::new()), "{headers:?}");
      let stayed = headers == "Content-Length: 5\r\n";
      let on_the_first = if stayed {
        format!("{PLAIN}{}", asked())
      } else {
        PLAIN.to_owned()
      };
      assert_eq!(texts(&sent), [on_the_first.as_str(), &asked()], "{headers:?}");
    }
    let old = b"HTTP/1.0 407 x\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n";
    let Run { sent, end } = run(&with_login(http()), &[old, b"HTTP/1.0 200 OK\r\n\r\n"]);
    assert_eq!((texts(&sent), end), (vec![PLAIN, &asked()], Ok(Vec::new())));
  }

  #[test]
  fn an_http_proxy_that_refuses_says_so_once() {
    let basic = asks("Proxy-Authenticate: Basic\r\nContent-Length: 0\r\n");
    let twice = then(&[&basic, &basic]);
    let closes = asks("Proxy-Authenticate: Basic\r\nConnection: close\r\n");
    let to_ntlm = then(&[&basic, &asks("Proxy-Authenticate: NTLM\r\n")]);
    let refused = "refused the user name or password";
    let cases: [(&[&[u8]], &str); 6] = [
      (&[&twice], refused),
      (&[&closes, &closes], refused),
      (&[&closes, &basic], refused),
      (&[&to_ntlm], refused),
      (
        &[&closes, b""],
        "did not connect to the gateway: it closed the connection",
      ),
      (
        &[&then(&[&basic, b"HTTP/1.1 502 x\r\n\r\n"])],
        "did not connect to the gateway: HTTP 502 Bad Gateway",
      ),
    ];
    for (connections, reason) in cases {
      let Run { sent, end } = run(&with_login(http()), connections);
      assert_eq!(end, Err(reason.to_owned()));
      let logins = texts(&sent).concat().matches("Proxy-Authorization").count();
      assert_eq!(logins, 1, "{sent:?}");
    }
  }

  #[test]
  fn an_http_proxy_that_asks_for_something_else_gets_no_login() {
    let no_login = "asks for a user name and password";
    let unknown = "asks for an unknown kind of authentication, which is not supported";
    let none = "did not connect to the gateway: HTTP 407 Proxy Authentication Required";
    for (headers, login, reason) in [
      ("Proxy-Authenticate: Basic\r\n", false, no_login),
      (
        "Proxy-Authenticate: NTLM\r\nProxy-Authenticate: basic\r\n",
        false,
        no_login,
      ),
      (
        "Proxy-Authenticate: NTLM\r\n",
        false,
        "asks for NTLM authentication, which is not supported",
      ),
      (
        "Proxy-Authenticate: NTLM\r\n",
        true,
        "asks for NTLM authentication, which is not supported",
      ),
      (
        "Proxy-Authenticate: digest realm=\"x, Basic y\", Basic=\"z\", nonce = \"\\\", Basic\"\r\n\
Proxy-Authenticate: NTLM TlRMTVNTUAAC==\r\nProxy-Authenticate: Digest, Secret\r\n",
        true,
        "asks for Digest or NTLM authentication, which is not supported",
      ),
      ("Proxy-Authenticate: Secret\r\n", true, unknown),
      ("Proxy-Authenticate: Basically\r\n", true, unknown),
      ("Proxy-Authenticate:\r\n", true, none),
      ("Proxy-Authenticate\r\nWWW-Authenticate: Basic\r\n", true, none),
      ("", true, none),
    ] {
      let proxy = if login { with_login(http()) } else { http() };
      let Run { sent, end } = run(&proxy, &[&asks(&format!("{headers}Content-Length: 0\r\n"))]);
      assert_eq!(
        (texts(&sent), end),
        (vec![PLAIN], Err(reason.to_owned())),
        "{headers:?}"
      );
    }
  }

  #[test]
  fn an_http_proxy_that_does_not_connect_gives_its_number() {
    let not_http = "its answer is not HTTP";
    let closed = "it closed the connection";
    for (answer, why) in [
      (
        "HTTP/1.1 502 Secret\r\nContent-Length: 1\r\n\r\n",
        "HTTP 502 Bad Gateway",
      ),
      ("HTTP/1.0 403 Forbidden\r\n\r\n", "HTTP 403 Forbidden"),
      ("HTTP/1.1 418 Secret\r\n\r\n", "HTTP 418"),
      ("HTTP/1.1 101 Switching Protocols\r\n\r\n", "HTTP 101"),
      ("HTTP/1.1 201 Created\r\n\r\n", "HTTP 201"),
      ("HTTP/1.1 0\r\n\r\n", not_http),
      ("HTTP/1.1 -200\r\n\r\n", not_http),
      ("HTTP/1.1 Secret\r\n\r\n", not_http),
      ("HTTP/1.2 200 OK\r\n\r\n", not_http),
      ("HTTP/1.1200 OK\r\n\r\n", not_http),
      ("HTTP/2 200\r\n\r\n", not_http),
      ("\r\nHTTP/1.1 200 OK\r\n\r\n", not_http),
      ("\u{5}", not_http),
      ("", closed),
      ("HTTP/1.1 200 OK\r\n", closed),
      ("HTTP/1.1 100 Continue\r\n\r\n", closed),
    ] {
      let Run { sent, end } = run(&http(), &[answer.as_bytes()]);
      let reason = format!("did not connect to the gateway: {why}");
      assert_eq!((texts(&sent), end), (vec![PLAIN], Err(reason)), "{answer:?}");
    }
  }

  #[test]
  fn the_headers_and_a_skipped_body_have_a_bound() {
    let open = "HTTP/1.1 200 OK\r\nX: ";
    let filled = |len: usize| format!("{open}{}\r\n\r\n", "x".repeat(len - open.len() - 4));
    let too_large = Err("did not connect to the gateway: its answer has more than 16 KiB of headers".to_owned());
    for size in [1, 7, MAX_HEAD, MAX_HEAD + 100] {
      let end = |answer: &[u8]| run_to(&http(), GATEWAY, 443, &[answer], size).end;
      assert_eq!(end(filled(MAX_HEAD).as_bytes()), Ok(Vec::new()), "{size}");
      assert_eq!(end(filled(MAX_HEAD + 1).as_bytes()), too_large, "{size}");
      assert_eq!(
        end(format!("HTTP/1.1 200 {}", "x".repeat(MAX_HEAD)).as_bytes()),
        too_large
      );
      // Each answer counts for itself.
      let interim = format!("HTTP/1.1 100 {}\r\n\r\n", "x".repeat(MAX_HEAD - 17));
      assert_eq!(end((interim.repeat(3) + "HTTP/1.1 200\n\n").as_bytes()), Ok(Vec::new()));
    }

    let body = |len: usize| {
      let head = asks(&format!("Proxy-Authenticate: Basic\r\nContent-Length: {len}\r\n"));
      then(&[&head, &vec![b'x'; len], b"HTTP/1.1 200 OK\r\n\r\n"])
    };
    let proxy = with_login(http());
    for size in [1000, MAX_SKIPPED * 2] {
      let Run { sent, end } = run_to(&proxy, GATEWAY, 443, &[&body(MAX_SKIPPED)], size);
      assert_eq!((sent.len(), end), (1, Ok(Vec::new())));
      let ok: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
      let Run { sent, end } = run_to(&proxy, GATEWAY, 443, &[&body(MAX_SKIPPED + 1), ok], size);
      assert_eq!((sent.len(), end), (2, Ok(Vec::new())));
    }
  }

  /// The gateway's address as the proxy is asked for it.
  fn target(kind: &[u8], address: &[u8], port: u16) -> Vec<u8> {
    then(&[&[5, 1, 0], kind, address, &port.to_be_bytes()])
  }

  fn by_name() -> Vec<u8> {
    target(&[3, 19], GATEWAY.as_bytes(), 443)
  }

  #[test]
  fn socks5_asks_for_the_gateway_by_its_name_or_its_address() {
    let granted: &[u8] = &[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let to = |host, port| {
      let Run { sent, end } = run_to(&socks5(), host, port, &[granted], 1);
      assert_eq!(end, Ok(Vec::new()));
      let request = sent.concat();
      assert_eq!(request[..3], [5, 1, 0]);
      request[3..].to_vec()
    };
    assert_eq!(to(GATEWAY, 443), by_name());
    assert_eq!(to("192.0.2.1", 8443), target(&[1], &[192, 0, 2, 1], 8443));
    let v6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
    assert_eq!(to("2001:db8::1", 443), target(&[4], &v6, 443));
    let longest = "n".repeat(255);
    assert_eq!(to(&longest, 443), target(&[3, 255], longest.as_bytes(), 443));
  }

  #[test]
  fn socks5_opens_the_connection_with_and_without_the_login() {
    let bound: [Vec<u8>; 7] = [
      then(&[&[1], &[127, 0, 0, 1]]),
      then(&[&[4], &[0xff; 16]]),
      vec![3, 0],
      then(&[&[3, 1], b"n"]),
      then(&[&[3, 127], &[b'n'; 127]]),
      then(&[&[3, 128], &[0; 128]]),
      then(&[&[3, 255], &[5; 255]]),
    ];
    for bound in bound {
      let granted = then(&[&[5, 0, 0xff], &bound, &[1, 187], TLS]);
      let Run { sent, end } = run(&socks5(), &[&then(&[&[5, 0], &granted])]);
      assert_eq!((sent, end), (vec![then(&[&[5, 1, 0], &by_name()])], Ok(TLS.to_vec())));

      let proxy = with_login(socks5());
      let methods: &[u8] = &[5, 2, 0, 2];
      let Run { sent, end } = run(&proxy, &[&then(&[&[5, 0], &granted])]);
      assert_eq!((sent, end), (vec![then(&[methods, &by_name()])], Ok(TLS.to_vec())));

      let login: &[u8] = b"\x01\x04jdoe\x07amber:7";
      let Run { sent, end } = run(&proxy, &[&then(&[&[5, 2, 1, 0], &granted])]);
      assert_eq!(
        (sent, end),
        (vec![then(&[methods, login, &by_name()])], Ok(TLS.to_vec()))
      );
    }
    let long = "p".repeat(255);
    let proxy = socks5()
      .with_login(ProxyLogin::new(long.clone(), long.clone()))
      .unwrap();
    let granted: &[u8] = &[5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let Run { sent, end } = run(&proxy, &[granted]);
    assert_eq!(end, Ok(Vec::new()));
    let login = then(&[&[1, 255], long.as_bytes(), &[255], long.as_bytes()]);
    assert_eq!(sent, [then(&[&[5, 2, 0, 2], &login, &by_name()])]);
  }

  #[test]
  fn a_socks5_proxy_that_refuses_gives_its_reason() {
    let no_login = "asks for a user name and password";
    let unknown = "asks for an unknown kind of authentication, which is not supported";
    let refused = "refused the user name or password";
    let cases: [(&[u8], bool, &str); 10] = [
      (&[5, 0xff], false, no_login),
      (&[5, 0xff], true, unknown),
      (&[5, 2], false, no_login),
      (&[5, 1], true, "asks for GSSAPI authentication, which is not supported"),
      (&[5, 1], false, "asks for GSSAPI authentication, which is not supported"),
      (&[5, 3], true, unknown),
      (&[5, 0x80], false, unknown),
      (&[5, 2, 1, 1], true, refused),
      (&[5, 2, 1, 0xff], true, refused),
      (&[5, 2, 1, 2, 5, 0], true, refused),
    ];
    for (answers, login, reason) in cases {
      let proxy = if login { with_login(socks5()) } else { socks5() };
      let Run { sent, end } = run(&proxy, &[answers]);
      assert_eq!(end, Err(reason.to_owned()), "{answers:?}");
      assert!(!sent.concat().ends_with(&by_name()), "it was asked for the gateway");
    }

    let not_socks5 = "its answer is not SOCKS5";
    let closed = "it closed the connection";
    let cases: [(&[u8], &str); 20] = [
      (&[5, 0, 5, 1], "SOCKS5 error 1, general failure"),
      (&[5, 0, 5, 2], "SOCKS5 error 2, connection not allowed by ruleset"),
      (&[5, 0, 5, 3], "SOCKS5 error 3, network unreachable"),
      (&[5, 0, 5, 4], "SOCKS5 error 4, host unreachable"),
      (
        &[5, 0, 5, 5, 0, 1],
        "SOCKS5 error 5, connection refused by destination host",
      ),
      (&[5, 0, 5, 6], "SOCKS5 error 6, TTL expired"),
      (&[5, 0, 5, 7], "SOCKS5 error 7, command not supported"),
      (&[5, 0, 5, 8], "SOCKS5 error 8, address type not supported"),
      (&[5, 0, 5, 9], "SOCKS5 error 9"),
      (&[5, 0, 5, 255], "SOCKS5 error 255"),
      (&[5, 0, 5, 0, 0, 0], "its answer has an address of an unknown type"),
      (&[5, 0, 5, 0, 0, 2], "its answer has an address of an unknown type"),
      (b"HTTP/1.1 400 Bad Request\r\n\r\n", not_socks5),
      (&[4, 0], not_socks5),
      (&[5, 0, 1, 0], not_socks5),
      (&[5, 2, 5, 0], not_socks5),
      (&[], closed),
      (&[5], closed),
      (&[5, 0], closed),
      (&[5, 0, 5, 0, 0, 3, 5, 0, 0, 0, 0, 0, 0], closed),
    ];
    for (answers, why) in cases {
      let Run { end, .. } = run(&with_login(socks5()), &[answers]);
      let reason = format!("did not connect to the gateway: {why}");
      assert_eq!(end, Err(reason), "{answers:?}");
    }
  }

  #[test]
  fn a_name_that_a_request_cannot_carry_goes_to_no_proxy() {
    let refused = |proxy: &Proxy, host: &str| run_to(proxy, host, 443, &[], 1);
    let nothing = |why: &str| Run {
      sent: Vec::new(),
      end: Err(format!("did not connect to the gateway: {why}")),
    };
    for host in [
      "",
      "a b",
      "a\tb",
      "a\r\nX: y",
      "a\nb",
      "a\rb",
      "a\0b",
      "a\u{85}b",
      "a\u{2028}b",
      "a\u{7f}",
    ] {
      for proxy in [http(), socks5()] {
        assert_eq!(refused(&proxy, host), nothing("its name is not valid"), "{host:?}");
      }
    }
    for len in [256, 1100] {
      let why = "its name is longer than 255 bytes";
      assert_eq!(refused(&socks5(), &"n".repeat(len)), nothing(why));
      assert_eq!(refused(&socks5(), &"é".repeat(len / 2)), nothing(why), "in bytes");
    }
    let long = "n".repeat(1100);
    let Run { sent, end } = run_to(&http(), &long, 443, &[b"HTTP/1.1 200 OK\r\n\r\n"], 1);
    assert_eq!(end, Ok(Vec::new()), "HTTP has no such limit");
    assert!(texts(&sent)[0].starts_with(&format!("CONNECT {long}:443 HTTP/1.1\r\nHost: {long}\r\n")));
  }

  /// The proxy knows the login and writes it, plain and encoded, wherever a
  /// line could take it from.
  #[test]
  fn no_refusal_and_no_debug_has_the_login() {
    let secrets = ["jdoe", "amber:7", "amRvZTphbWJlcjo3"];
    let basic = asks("Proxy-Authenticate: Basic\r\nContent-Length: 0\r\n");
    let mut said = Vec::new();
    for secret in secrets {
      for answer in [
        format!("HTTP/1.1 502 {secret}\r\nX: {secret}\r\n\r\n{secret}"),
        format!("HTTP/1.1 407 {secret}\r\nProxy-Authenticate: {secret}\r\n\r\n"),
        format!("HTTP/1.1 407 x\r\nProxy-Authenticate: NTLM {secret}\r\n\r\n"),
        format!("HTTP/1.1 {secret}\r\n\r\n"),
        secret.to_owned(),
      ] {
        said.push(run(&with_login(http()), &[answer.as_bytes()]).end.unwrap_err());
        let later = then(&[&basic, answer.as_bytes()]);
        said.push(run(&with_login(http()), &[&later]).end.unwrap_err());
        said.push(run(&with_login(socks5()), &[answer.as_bytes()]).end.unwrap_err());
      }
    }
    for (proxy, answer) in [(with_login(http()), basic.as_slice()), (with_login(socks5()), &[5, 2])] {
      let mut handshake = Handshake::new(&proxy, GATEWAY, 443, "PAN GlobalProtect").unwrap();
      handshake.connected();
      let step = handshake.read(answer).unwrap();
      let Step::Write(message) = &step else {
        panic!("{step:?}");
      };
      let holds = |secret: &&str| {
        message
          .bytes()
          .windows(secret.len())
          .any(|part| part == secret.as_bytes())
      };
      assert!(secrets.iter().any(holds), "a message without the login");
      said.push(format!("{step:?}"));
    }
    for text in said {
      assert!(!secrets.iter().any(|secret| text.contains(secret)), "{text}");
      assert!(!text.contains("97, 109"), "{text}");
    }
  }
}
