//! openconnect's HTTP/1.1 client as far as the `.esp` requests use it: the
//! POST encoder (`oc/http.c:865-890`, `:1422-1438`), the response reader
//! (`:236-520`), the cookie jar (`:47-98`), the status rules (`:961-996`) and
//! the redirect rules (`:646-728`).

use zeroize::Zeroize;

use crate::{Failure, Line};
use tunnel_types::cparse::{atoi, is_space, strtol};

/// The most headers an answer may have.
pub const MAX_HEADERS: usize = 64;
/// The most bytes the status line and headers may take.
pub const MAX_HEAD: usize = 16 * 1024;
/// The largest body read.
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_CHUNK_LINE: usize = 1024;
/// The most cookies a session keeps, and the most bytes their names and
/// values may take. Those of one answer always fit: they come in its head.
pub const MAX_COOKIES: usize = MAX_HEADERS;
pub const MAX_COOKIE_BYTES: usize = MAX_HEAD;
/// The bytes of `HTTP/1.1 200 `, each of which httparse can refuse.
const VERSION_AND_CODE: usize = 13;
/// The headers the engine reads.
const READ: [&str; 5] = [
  "Set-Cookie",
  "Connection",
  "Location",
  "Content-Length",
  "Transfer-Encoding",
];

/// The cookies the gateway set in this session, in the order they came.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct CookieJar(Vec<(String, String)>);

impl CookieJar {
  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  /// Sets `name`, in place if it is there; an empty value removes it. False
  /// if there is no room for the value. An old one goes then too, since the
  /// gateway has replaced it.
  pub fn set(&mut self, name: &str, value: &str) -> bool {
    let existing = self.0.iter().position(|(have, _)| have == name);
    let others = self.0.iter().filter(|(have, _)| have != name);
    let bytes = others
      .flat_map(|(name, value)| [name.len(), value.len()])
      .chain([name.len(), value.len()])
      .fold(0, usize::saturating_add);
    let fits = bytes <= MAX_COOKIE_BYTES && (existing.is_some() || self.0.len() < MAX_COOKIES);
    match (existing, fits && !value.is_empty()) {
      (Some(at), true) => {
        if let Some((_, old)) = self.0.get_mut(at) {
          old.zeroize();
          *old = value.to_owned();
        }
      }
      (Some(at), false) => {
        let mut removed = self.0.remove(at);
        removed.1.zeroize();
      }
      (None, true) => self.0.push((name.to_owned(), value.to_owned())),
      (None, false) => {}
    }
    fits || value.is_empty()
  }

  pub fn clear(&mut self) {
    for (_, value) in &mut self.0 {
      value.zeroize();
    }
    self.0.clear();
  }

  pub fn get(&self, name: &str) -> Option<&str> {
    self
      .0
      .iter()
      .find(|(have, _)| have == name)
      .map(|(_, value)| value.as_str())
  }
}

impl Drop for CookieJar {
  fn drop(&mut self) {
    self.clear();
  }
}

impl std::fmt::Debug for CookieJar {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_list().entries(self.0.iter().map(|(name, _)| name)).finish()
  }
}

/// A POST of a form to `path`, which has no leading slash, as openconnect
/// writes it.
pub fn post(host: &str, port: u16, user_agent: &str, jar: &CookieJar, path: &str, body: &[u8]) -> Vec<u8> {
  let mut request = Vec::with_capacity(body.len().saturating_add(256));
  request.extend_from_slice(format!("POST /{path} HTTP/1.1\r\n").as_bytes());
  if port == 443 {
    request.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
  } else {
    request.extend_from_slice(format!("Host: {host}:{port}\r\n").as_bytes());
  }
  request.extend_from_slice(format!("User-Agent: {user_agent}\r\n").as_bytes());
  if !jar.is_empty() {
    let cookies: Vec<String> = jar.0.iter().map(|(name, value)| format!("{name}={value}")).collect();
    request.extend_from_slice(format!("Cookie: {}\r\n", cookies.join("; ")).as_bytes());
  }
  let pad = 64usize.saturating_sub(body.len() % 64);
  request.extend_from_slice(b"X-Pad: ");
  request.resize(request.len().saturating_add(pad), b'0');
  request.extend_from_slice(b"\r\n");
  request.extend_from_slice(b"Content-Type: application/x-www-form-urlencoded\r\n");
  request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
  request.extend_from_slice(body);
  request
}

/// An answer, read whole.
#[derive(Clone, PartialEq, Eq)]
pub struct Response {
  pub status: u16,
  /// The last `Location` header.
  pub location: Option<String>,
  /// The `Set-Cookie` headers, in order: name and value, the value empty to
  /// remove the cookie.
  pub cookies: Vec<(String, String)>,
  /// The connection closes after this answer.
  pub close: bool,
  pub body: Vec<u8>,
}

impl std::fmt::Debug for Response {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Response")
      .field("status", &self.status)
      .field("location", &self.location)
      .field("cookies", &self.cookies.len())
      .field("close", &self.close)
      .field("body", &self.body.len())
      .finish()
  }
}

/// Why an answer could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
  /// The answer broke the protocol; the line says how, as openconnect says
  /// it where it has a line for it, but never with bytes of the body.
  Malformed(String),
  /// The gateway closed the connection before the head of an answer was
  /// whole.
  Closed,
  /// The connection failed, or closed within the body.
  Lost,
}

impl HttpError {
  /// The failure of the request. A gateway that closes the connection instead
  /// of answering is there (`oc/http.c:198-202`).
  pub fn failure(&self) -> Failure {
    match self {
      HttpError::Malformed(_) | HttpError::Closed => Failure::Invalid,
      HttpError::Lost => Failure::OutOfReach,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
  Length(usize),
  Chunked,
  /// No length and no chunks: up to the end of the connection.
  ToClose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Chunk {
  Size,
  Data(usize),
  DataEnd,
  Trailer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
  Head,
  Body(BodyKind, Chunk),
  Done,
}

/// Where in a head a [`Search`] is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Place {
  /// In the line breaks that may come before the status line.
  #[default]
  Before,
  /// In the status line, after so many bytes of it.
  Status(usize),
  /// At the start of a line after it.
  LineStart,
  /// Further in such a line.
  Line,
}

/// Looks at each unread byte once, however small the reads are. httparse
/// starts over at every call, so it is called only where it can take or
/// refuse the head.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Search {
  /// How many of the unread bytes were looked at.
  at: usize,
  place: Place,
  after_cr: bool,
}

impl Search {
  /// Goes on over `unread`, up to the end of the head: whether httparse can
  /// have a verdict now that it did not have before. The one it misses is that
  /// of too many headers in a head without an end.
  fn verdict(&mut self, unread: &[u8]) -> bool {
    let mut verdict = false;
    for byte in unread.get(self.at..).unwrap_or_default().iter().copied() {
      self.at = self.at.saturating_add(1);
      let bare_cr = self.after_cr && byte != b'\n';
      self.after_cr = byte == b'\r';
      if bare_cr || byte == 0 {
        return true;
      }
      self.place = match (self.place, byte) {
        (Place::LineStart, b'\n') => return true,
        (Place::Before | Place::LineStart, b'\r') | (Place::Before, b'\n') => self.place,
        (Place::Before, _) => {
          verdict = true;
          Place::Status(1)
        }
        (Place::Status(len), _) => {
          verdict |= len < VERSION_AND_CODE || (byte.is_ascii_control() && byte != b'\t');
          if byte == b'\n' {
            Place::LineStart
          } else {
            Place::Status(len.saturating_add(1))
          }
        }
        (Place::Line, b'\n') => Place::LineStart,
        (Place::Line | Place::LineStart, _) => Place::Line,
      };
    }
    verdict
  }
}

/// Reads one answer from the bytes of a connection, whatever reads they
/// arrive in.
pub struct ResponseParser {
  buf: Vec<u8>,
  /// What of `buf` is read. It goes once per [`ResponseParser::feed`], as
  /// moving the rest up for each of many small chunks takes quadratic time.
  start: usize,
  /// For the end of the head or the chunk line that is unread.
  search: Search,
  state: State,
  /// Whether a `100 Continue` came before the answer.
  continued: bool,
  response: Response,
}

impl std::fmt::Debug for ResponseParser {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ResponseParser")
      .field("buf", &self.unread().len())
      .field("state", &self.state)
      .field("response", &self.response)
      .finish()
  }
}

impl Default for ResponseParser {
  fn default() -> ResponseParser {
    ResponseParser::new()
  }
}

impl ResponseParser {
  pub fn new() -> ResponseParser {
    ResponseParser {
      buf: Vec::new(),
      start: 0,
      search: Search::default(),
      state: State::Head,
      continued: false,
      response: Response {
        status: 0,
        location: None,
        cookies: Vec::new(),
        close: false,
        body: Vec::new(),
      },
    }
  }

  /// The bytes after the whole answer in the read that completed it.
  pub fn surplus(&self) -> &[u8] {
    if self.state == State::Done { self.unread() } else { &[] }
  }

  fn unread(&self) -> &[u8] {
    self.buf.get(self.start..).unwrap_or_default()
  }

  /// Adds bytes of the connection; the answer once it is whole. The parser
  /// reads one answer: bytes fed after it are refused, and belong with the
  /// surplus to whatever reads next.
  pub fn feed(&mut self, data: &[u8], lines: &mut Vec<Line>) -> Result<Option<Response>, HttpError> {
    if self.state == State::Done {
      return Err(HttpError::Malformed("Data after the HTTP response".into()));
    }
    self.buf.drain(..self.start);
    self.start = 0;
    self.buf.extend_from_slice(data);
    self.advance(lines)
  }

  /// The end of the connection: the answer, if the end completes it.
  pub fn eof(&mut self, lines: &mut Vec<Line>) -> Result<Response, HttpError> {
    // From the start again, for the verdict that the search misses.
    self.search = Search::default();
    match self.advance(lines)? {
      Some(response) => Ok(response),
      None => match self.state {
        State::Body(BodyKind::ToClose, _) => {
          self.state = State::Done;
          Ok(self.response.clone())
        }
        State::Head => Err(HttpError::Closed),
        _ => Err(HttpError::Lost),
      },
    }
  }

  fn advance(&mut self, lines: &mut Vec<Line>) -> Result<Option<Response>, HttpError> {
    loop {
      match self.state.clone() {
        State::Head => {
          if !self.head(lines)? {
            return Ok(None);
          }
        }
        State::Body(BodyKind::Length(len), _) => {
          let missing = len.saturating_sub(self.response.body.len());
          if self.take_body(missing) < missing {
            return Ok(None);
          }
          return Ok(Some(self.finish()));
        }
        State::Body(BodyKind::ToClose, _) => {
          let unread = self.unread().len();
          if self.response.body.len().saturating_add(unread) > MAX_BODY {
            return Err(too_large());
          }
          self.take_body(unread);
          return Ok(None);
        }
        State::Body(BodyKind::Chunked, chunk) => match self.chunk(chunk)? {
          Some(done) => {
            if done {
              return Ok(Some(self.finish()));
            }
          }
          None => return Ok(None),
        },
        State::Done => return Ok(None),
      }
    }
  }

  fn finish(&mut self) -> Response {
    self.state = State::Done;
    self.response.clone()
  }

  /// Moves the unread bytes to the body, up to `most` of them; how many.
  fn take_body(&mut self, most: usize) -> usize {
    let unread = self.buf.get(self.start..).unwrap_or_default();
    let taken = unread.get(..most).unwrap_or(unread);
    self.response.body.extend_from_slice(taken);
    self.start = self.start.saturating_add(taken.len());
    taken.len()
  }

  /// Reads the status line and headers; false while they are incomplete.
  fn head(&mut self, lines: &mut Vec<Line>) -> Result<bool, HttpError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Response::new(&mut headers);
    let unread = self.buf.get(self.start..).unwrap_or_default();
    let mut search = self.search;
    if !search.verdict(unread) && unread.len() <= MAX_HEAD {
      self.search = search;
      return Ok(false);
    }
    let len = match head_config().parse_response(&mut parsed, unread) {
      Ok(httparse::Status::Complete(len)) => len,
      Ok(httparse::Status::Partial) => {
        if unread.len() > MAX_HEAD {
          return Err(HttpError::Malformed("HTTP response headers too large".into()));
        }
        self.search = search;
        return Ok(false);
      }
      Err(error) => return Err(HttpError::Malformed(format!("Failed to parse HTTP response: {error}"))),
    };
    if len > MAX_HEAD {
      return Err(HttpError::Malformed("HTTP response headers too large".into()));
    }
    if unread.get(..len).is_some_and(skips_a_read_header) {
      return Err(HttpError::Malformed(format!(
        "Failed to parse HTTP response: {}",
        httparse::Error::HeaderValue
      )));
    }
    let status = parsed.code.unwrap_or(0);
    if status == 0 {
      return Err(HttpError::Malformed("Failed to parse HTTP response".into()));
    }
    let before = lines.len();
    let (minor, reason) = (parsed.version.unwrap_or(1), parsed.reason.unwrap_or_default());
    let line = format!("Got HTTP response: HTTP/1.{minor} {status} {reason}");
    lines.push(match status {
      200 | 407 => Line::debug(line.trim_end()),
      _ => Line::info(line.trim_end()),
    });
    let mut close = parsed.version == Some(0);
    let mut kind = BodyKind::ToClose;
    let mut location = None;
    let mut cookies = Vec::new();
    for header in parsed.headers.iter() {
      // httparse leaves the line breaks of a folded value in it.
      let value: Vec<u8> = header
        .value
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
      let value = value.as_slice();
      match read_header(header.name.as_bytes()) {
        Some("Set-Cookie") => cookies.push(set_cookie(value, lines)?),
        Some("Connection") => close |= value.eq_ignore_ascii_case(b"close"),
        Some("Location") => location = Some(String::from_utf8_lossy(value).into_owned()),
        Some("Content-Length") => {
          let len = atoi(value);
          let len = usize::try_from(len)
            .map_err(|_| HttpError::Malformed(format!("Response body has negative size ({len})")))?;
          if len > MAX_BODY {
            return Err(too_large());
          }
          kind = BodyKind::Length(len);
        }
        Some("Transfer-Encoding") => {
          if !value.eq_ignore_ascii_case(b"chunked") {
            return Err(HttpError::Malformed(format!(
              "Unknown Transfer-Encoding: {}",
              String::from_utf8_lossy(value)
            )));
          }
          kind = BodyKind::Chunked;
        }
        _ => {}
      }
    }
    self.start = self.start.saturating_add(len);
    self.search = Search::default();
    if status == 100 {
      // A gateway can send them until the deadline, so only the first is
      // logged.
      if self.continued {
        lines.truncate(before);
      }
      self.continued = true;
      return Ok(true);
    }
    if kind == BodyKind::ToClose && !close {
      return Err(HttpError::Malformed(
        "Cannot receive HTTP 1.0 body without closing connection".into(),
      ));
    }
    self.response.status = status;
    self.response.close = close;
    self.response.location = location.or(self.response.location.take());
    self.response.cookies.extend(cookies);
    self.state = State::Body(kind, Chunk::Size);
    Ok(true)
  }

  /// One line of the chunked body, without its CRLF.
  fn line(&mut self) -> Result<Option<Vec<u8>>, HttpError> {
    let unread = self.buf.get(self.start..).unwrap_or_default();
    let new = unread.get(self.search.at..).unwrap_or_default();
    let end = new.iter().position(|byte| *byte == b'\n');
    let end = end.map(|end| end.saturating_add(self.search.at));
    // Measured on the line, not on the buffer, so that no read size matters.
    if end.unwrap_or(unread.len()) > MAX_CHUNK_LINE {
      return Err(HttpError::Malformed("Error in chunked decoding: line too long".into()));
    }
    let Some(end) = end else {
      self.search.at = unread.len();
      return Ok(None);
    };
    self.search.at = 0;
    let mut line = unread.get(..end).unwrap_or_default().to_vec();
    self.start = self.start.saturating_add(end).saturating_add(1);
    if line.last() == Some(&b'\r') {
      line.pop();
    }
    Ok(Some(line))
  }

  /// Advances the chunked body: whether it is done, or None for more bytes.
  fn chunk(&mut self, chunk: Chunk) -> Result<Option<bool>, HttpError> {
    match chunk {
      Chunk::Size => {
        let Some(line) = self.line()? else {
          return Ok(None);
        };
        let (len, used) = strtol(&line, 16);
        let rest = line.get(used..).unwrap_or_default();
        let rest = if used > 0 {
          let spaces = rest.iter().take_while(|byte| is_space(**byte)).count();
          rest.get(spaces..).unwrap_or_default()
        } else {
          rest
        };
        if used == 0 || rest.first().is_some_and(|byte| *byte != b';') {
          return Err(HttpError::Malformed(format!(
            "Error in chunked decoding. Expected hexadecimal chunk length, got {} bytes",
            line.len()
          )));
        }
        if len == 0 {
          self.state = State::Body(BodyKind::Chunked, Chunk::Trailer);
          return Ok(Some(false));
        }
        let len =
          usize::try_from(len).map_err(|_| HttpError::Malformed(format!("HTTP chunk length is negative ({len})")))?;
        if len > MAX_BODY.saturating_sub(self.response.body.len()) {
          return Err(too_large());
        }
        self.state = State::Body(BodyKind::Chunked, Chunk::Data(len));
        Ok(Some(false))
      }
      Chunk::Data(left) => {
        let left = left.saturating_sub(self.take_body(left));
        if left > 0 {
          self.state = State::Body(BodyKind::Chunked, Chunk::Data(left));
          return Ok(None);
        }
        self.state = State::Body(BodyKind::Chunked, Chunk::DataEnd);
        Ok(Some(false))
      }
      Chunk::DataEnd | Chunk::Trailer => {
        let Some(line) = self.line()? else {
          return Ok(None);
        };
        if !line.is_empty() {
          return Err(HttpError::Malformed(format!(
            "Error in chunked decoding. Expected '', got {} bytes",
            line.len()
          )));
        }
        if chunk == Chunk::Trailer {
          return Ok(Some(true));
        }
        self.state = State::Body(BodyKind::Chunked, Chunk::Size);
        Ok(Some(false))
      }
    }
  }
}

fn head_config() -> httparse::ParserConfig {
  let mut config = httparse::ParserConfig::default();
  config.allow_obsolete_multiline_headers_in_responses(true);
  config.ignore_invalid_headers_in_responses(true);
  config
}

/// The name in [`READ`] that `name` is, in any case.
fn read_header(name: &[u8]) -> Option<&'static str> {
  READ.into_iter().find(|read| name.eq_ignore_ascii_case(read.as_bytes()))
}

/// Whether `head`, which httparse read whole, has a control character in the
/// value of a header the engine reads. httparse skips such a header, without
/// a sign that it did.
fn skips_a_read_header(head: &[u8]) -> bool {
  let mut read = false;
  head.split(|byte| *byte == b'\n').any(|line| {
    if !line.starts_with(b" ") && !line.starts_with(b"\t") {
      let colon = line.iter().position(|byte| *byte == b':');
      read = colon.and_then(|colon| read_header(line.get(..colon)?)).is_some();
    }
    let mut control = line.iter().filter(|byte| byte.is_ascii_control());
    read && control.any(|byte| !matches!(byte, b'\t' | b'\r'))
  })
}

fn too_large() -> HttpError {
  HttpError::Malformed(format!("HTTP response body over {MAX_BODY} bytes"))
}

/// A `Set-Cookie` value as openconnect reads it: the name up to `=` and the
/// value up to `;`.
fn set_cookie(value: &[u8], lines: &mut Vec<Line>) -> Result<(String, String), HttpError> {
  let semicolon = value.iter().position(|byte| *byte == b';');
  let Some(equals) = value.iter().position(|byte| *byte == b'=') else {
    return Err(HttpError::Malformed("Invalid cookie offered: Set-Cookie".into()));
  };
  let name_end = semicolon.map_or(equals, |semicolon| semicolon.min(equals));
  let value_start = equals.saturating_add(1);
  let value_end = semicolon.filter(|semicolon| *semicolon > equals).unwrap_or(value.len());
  let name = String::from_utf8_lossy(value.get(..name_end).unwrap_or_default()).into_owned();
  let value = String::from_utf8_lossy(value.get(value_start..value_end).unwrap_or_default()).into_owned();
  if name == "ClientCertAuthFailed" {
    lines.push(Line::error("SSL certificate authentication failed"));
  }
  Ok((name, value))
}

/// What a redirect does to the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redirect {
  /// Nothing beyond the failed request.
  Ignored,
  /// Later connections go to this host and port, and the jar is cleared.
  SwitchHost { host: String, port: u16 },
  /// openconnect's `handle_redirect` failed, with its line.
  Failed,
}

/// openconnect's `handle_redirect` for the `Location` of an answer other
/// than 200, on a session at `host` and `port`.
pub fn redirect(location: &str, host: &str, port: u16, lines: &mut Vec<Line>) -> Redirect {
  if let Some(rest) = location.strip_prefix("https://") {
    let authority = rest.split('/').next().unwrap_or_default();
    let (new_host, new_port) = match authority.rsplit_once(':') {
      Some((name, port_text)) => {
        let (value, used) = strtol(port_text.as_bytes(), 10);
        if used == port_text.len() {
          match u16::try_from(value).ok().filter(|port| *port > 0) {
            Some(port) => (name, port),
            None => {
              lines.push(Line::error(format!(
                "Failed to parse redirected URL '{location}': Invalid argument"
              )));
              return Redirect::Failed;
            }
          }
        } else {
          (authority, 443)
        }
      }
      None => (authority, 443),
    };
    if !new_host.eq_ignore_ascii_case(host) || new_port != port {
      return Redirect::SwitchHost {
        host: new_host.to_owned(),
        port: new_port,
      };
    }
    return Redirect::Ignored;
  }
  if location.is_empty() || location.starts_with('#') || location.starts_with('/') {
    return Redirect::Ignored;
  }
  if location.contains("://") {
    lines.push(Line::error(format!(
      "Cannot follow redirection to non-https URL '{location}'"
    )));
    return Redirect::Failed;
  }
  Redirect::Ignored
}

/// The result of an answer's status.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer<'a> {
  /// The body of a 200 answer; None after a redirect openconnect handled,
  /// which then reads as an empty response.
  pub body: Result<Option<&'a [u8]>, Failure>,
  pub redirect: Option<Redirect>,
}

impl std::fmt::Debug for Answer<'_> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let len = self.body.as_ref().map(|body| body.map(<[u8]>::len));
    f.debug_struct("Answer")
      .field("body", &len)
      .field("redirect", &self.redirect)
      .finish()
  }
}

/// openconnect's rules for the status of an answer to a GlobalProtect
/// request, which follows no redirect (`oc/http.c:961-996`).
pub fn answer<'a>(response: &'a Response, host: &str, port: u16, lines: &mut Vec<Line>) -> Answer<'a> {
  // openconnect authenticates before it looks at a redirect, and has nothing
  // to authenticate with.
  if response.status == 401 {
    lines.push(Line::error("Unexpected 401 result from server"));
    return Answer {
      body: Err(Failure::Invalid),
      redirect: None,
    };
  }
  if response.status != 200
    && let Some(location) = &response.location
  {
    let redirect = redirect(location, host, port, lines);
    let body = if redirect == Redirect::Failed {
      Err(Failure::Invalid)
    } else {
      Ok(None)
    };
    return Answer {
      body,
      redirect: Some(redirect),
    };
  }
  if response.body.is_empty() || response.status != 200 {
    if response.body.is_empty() {
      lines.push(Line::error("Unexpected empty response body from server"));
    } else {
      lines.push(Line::error(format!(
        "Unexpected {} result from server",
        response.status
      )));
    }
    let failure = match response.status {
      403 => Failure::Refused,
      512 => Failure::BadCredentials,
      405 => Failure::NotSupported("HTTP 405".into()),
      _ => Failure::Invalid,
    };
    return Answer {
      body: Err(failure),
      redirect: None,
    };
  }
  Answer {
    body: Ok(Some(&response.body)),
    redirect: None,
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  fn parse(chunks: &[&[u8]]) -> Result<Response, HttpError> {
    let mut parser = ResponseParser::new();
    let mut lines = Vec::new();
    for chunk in chunks {
      if let Some(response) = parser.feed(chunk, &mut lines)? {
        return Ok(response);
      }
    }
    parser.eof(&mut lines)
  }

  fn split_every(data: &[u8], size: usize) -> Vec<&[u8]> {
    data.chunks(size).collect()
  }

  #[test]
  fn the_post_has_openconnects_header_order_and_pad() {
    let mut jar = CookieJar::default();
    let request = post(
      "gw.example.com",
      443,
      "PAN GlobalProtect",
      &jar,
      "ssl-vpn/getconfig.esp",
      b"a=1",
    );
    assert_eq!(
      String::from_utf8(request).unwrap(),
      format!(
        "POST /ssl-vpn/getconfig.esp HTTP/1.1\r\nHost: gw.example.com\r\nUser-Agent: PAN GlobalProtect\r\n\
X-Pad: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1",
        "0".repeat(61)
      )
    );
    jar.set("a", "1");
    jar.set("b", "2");
    let request = post("gw", 8443, "UA", &jar, "x", &[b'z'; 64]);
    let text = String::from_utf8(request).unwrap();
    assert!(text.starts_with("POST /x HTTP/1.1\r\nHost: gw:8443\r\nUser-Agent: UA\r\nCookie: a=1; b=2\r\nX-Pad: "));
    assert!(
      text.contains(&format!("X-Pad: {}\r\n", "0".repeat(64))),
      "a full block of 64 pads 64"
    );
  }

  #[test]
  fn the_jar_replaces_in_place_and_removes_on_an_empty_value() {
    let mut jar = CookieJar::default();
    jar.set("a", "1");
    jar.set("b", "2");
    jar.set("a", "3");
    assert_eq!(jar.0, [("a".into(), "3".into()), ("b".into(), "2".into())]);
    jar.set("a", "");
    assert_eq!(jar.get("a"), None);
    jar.set("c", "");
    assert_eq!(jar.0.len(), 1);
    assert_eq!(format!("{jar:?}"), "[\"b\"]");
  }

  #[test]
  fn the_jar_keeps_64_cookies_and_what_it_has_can_change() {
    let mut jar = CookieJar::default();
    for n in 0..MAX_COOKIES {
      assert!(jar.set(&format!("n{n}"), "old"));
    }
    assert!(!jar.set("one-more", "x"));
    assert_eq!((jar.0.len(), jar.get("one-more")), (MAX_COOKIES, None));

    assert!(jar.set("n0", "new"), "a full jar takes a new value");
    assert_eq!(jar.0[0], ("n0".into(), "new".into()), "in its place");
    assert!(jar.set("unknown", ""), "there is nothing to refuse");
    assert!(jar.set("n1", ""));
    assert!(jar.set("one-more", "x"), "the place of the one removed");
    assert!(!jar.set("two-more", "x"));
  }

  #[test]
  fn the_jar_keeps_16_kib_and_no_value_the_gateway_replaced() {
    let mut jar = CookieJar::default();
    let half = MAX_COOKIE_BYTES / 2;
    assert!(jar.set("a", &"1".repeat(half - 1)));
    assert!(jar.set("b", &"2".repeat(half - 1)), "exactly full");
    assert!(!jar.set("c", "3"));
    assert!(jar.set("b", &"4".repeat(half - 1)), "the old value makes room");
    assert!(!jar.set("b", &"5".repeat(half)), "a byte too many");
    assert_eq!(jar.get("b"), None, "a value that the gateway no longer takes");
    assert_eq!(jar.get("a").map(str::len), Some(half - 1));
    assert!(jar.set("c", "3"));
  }

  #[test]
  fn the_cookies_of_one_answer_fit_an_empty_jar() {
    // One header gives the length of the body; each cookie takes 256 bytes.
    let cookies = (1..MAX_HEADERS).map(|n| format!("Set-Cookie:{n:0>4}={}\r\n", "v".repeat(238)));
    let cookies: String = cookies.collect();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{cookies}\r\n");
    assert!((MAX_HEAD - 256..=MAX_HEAD).contains(&head.len()), "{}", head.len());
    let response = parse(&[head.as_bytes()]).unwrap();
    assert_eq!(response.cookies.len(), MAX_HEADERS - 1);
    let mut jar = CookieJar::default();
    assert!(response.cookies.iter().all(|(name, value)| jar.set(name, value)));
  }

  #[test]
  fn bodies_by_length_chunks_or_close_read_the_same_over_any_split() {
    let forms: [&[u8]; 3] = [
      b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world",
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6 ; ext\r\n world\r\n0\r\n\r\n",
      b"HTTP/1.0 200 OK\r\n\r\nhello world",
    ];
    for form in forms {
      for size in [1, 2, 7, form.len()] {
        let response = parse(&split_every(form, size)).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(
          response.body,
          b"hello world",
          "{} split by {size}",
          String::from_utf8_lossy(form)
        );
      }
    }
  }

  #[test]
  fn headers_set_cookies_location_and_close() {
    let mut lines = Vec::new();
    let response = parse(&[b"HTTP/1.1 302 Found\r\nSet-Cookie: a=1; Path=/\r\nset-cookie: b=\r\nLocation: /x\r\nLocation: /y\r\nConnection: Close\r\nContent-Length: 0\r\n\r\n"]).unwrap();
    assert_eq!(
      response.cookies,
      [("a".into(), "1".into()), ("b".into(), String::new())]
    );
    assert_eq!(response.location.as_deref(), Some("/y"));
    assert!(response.close);
    assert!(response.body.is_empty());
    assert_eq!(
      set_cookie(b"ClientCertAuthFailed=1", &mut lines).unwrap().0,
      "ClientCertAuthFailed"
    );
    assert_eq!(lines[0].text, "SSL certificate authentication failed");
    assert_eq!(set_cookie(b"a;b=c", &mut lines).unwrap(), ("a".into(), "c".into()));
    assert!(set_cookie(b"novalue", &mut lines).is_err());
  }

  #[test]
  fn a_continue_is_skipped() {
    let response = parse(&[b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]).unwrap();
    assert_eq!(response.body, b"ok");
  }

  #[test]
  fn malformed_answers_are_refused() {
    for answer in [
      &b"HTTP/1.1 200 OK\r\n\r\nbody"[..],
      b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabX\r\n",
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-2\r\n",
      b"SSH-2.0-OpenSSH\r\n\r\n",
      b"HTTP/1.1 200 OK\x01\r\nContent-Length: 0\r\n\r\n",
      b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n",
    ] {
      assert!(
        matches!(parse(&[answer]), Err(HttpError::Malformed(_))),
        "{}",
        String::from_utf8_lossy(answer)
      );
    }
    let many: String = (0..MAX_HEADERS + 1).map(|n| format!("X-{n}: v\r\n")).collect();
    assert!(parse(&[format!("HTTP/1.1 200 OK\r\n{many}\r\n").as_bytes()]).is_err());
    let long = format!("HTTP/1.1 200 OK\r\nX: {}", "v".repeat(MAX_HEAD));
    assert!(matches!(parse(&[long.as_bytes()]), Err(HttpError::Malformed(_))));
  }

  #[test]
  fn a_folded_header_is_read_as_one_line() {
    let folded = b"HTTP/1.1 302 Found\r\nSet-Cookie: SESSID=ab\r\n cd; Path=/\r\nLocation: ftp://x\n\ttext\r\n\
Content-Length: 1\r\n 2\r\n\r\nx";
    let response = parse(&[folded]).unwrap();
    assert_eq!(response.cookies, [("SESSID".into(), "ab cd".into())]);
    assert_eq!(response.location.as_deref(), Some("ftp://x\ttext"));
    assert_eq!(response.body, b"x", "the length is atoi's, up to the fold");

    let mut jar = CookieJar::default();
    for (name, value) in &response.cookies {
      jar.set(name, value);
    }
    let request = String::from_utf8(post("gw", 443, "UA", &jar, "x", b"")).unwrap();
    assert!(request.contains("\r\nCookie: SESSID=ab cd\r\nX-Pad: "), "{request:?}");
    let mut lines = Vec::new();
    redirect(&response.location.unwrap(), "gw", 443, &mut lines);
    assert_eq!(
      lines[0].text,
      "Cannot follow redirection to non-https URL 'ftp://x\ttext'"
    );
  }

  #[test]
  fn a_line_that_is_no_header_is_skipped() {
    for odd in [
      "some text without colon",
      "X-Foo : bar",
      ": no name",
      "bad line\r\n folded: x",
    ] {
      let answer = format!("HTTP/1.1 200 OK\r\n{odd}\r\nContent-Length: 2\r\n\r\nok");
      for size in [1, answer.len()] {
        let response = parse(&split_every(answer.as_bytes(), size));
        assert_eq!(response.map(|response| response.body), Ok(b"ok".to_vec()), "{odd}");
      }
    }
    for odd in ["odd\0line", "X-Odd: a\0b", "X-Odd: a\rb", "X-Odd: \x01\rb"] {
      let answer = format!("HTTP/1.1 200 OK\r\n{odd}\r\nContent-Length: 2\r\n\r\nok");
      let result = parse(&[answer.as_bytes()]);
      assert!(matches!(result, Err(HttpError::Malformed(_))), "{odd:?}");
    }
  }

  #[test]
  fn a_control_character_in_a_header_that_is_read_is_refused() {
    let refused = Err(HttpError::Malformed(
      "Failed to parse HTTP response: invalid header value".into(),
    ));
    for header in [
      "Set-Cookie: SESSID=a\x01b",
      "set-cookie:\x7f",
      "SET-COOKIE: a=b;\r\n\tPath=\x1b",
      "Connection: close\x01",
      "Location: \x0b/x",
      "Content-Length: 2\x01",
      "Transfer-Encoding: chunked\x02",
      "X-Odd: a\x01b\r\nSet-Cookie: a=1\r\nSet-Cookie: b=\x01",
    ] {
      for before in ["", "HTTP/1.1 100 Continue\r\n\r\n"] {
        let answer = format!("{before}HTTP/1.1 200 OK\r\n{header}\r\nContent-Length: 2\r\n\r\nok");
        for size in [1, answer.len()] {
          assert_eq!(parse(&split_every(answer.as_bytes(), size)), refused, "{answer:?}");
        }
      }
    }
    for header in [
      "X-Odd: a\x01b",
      "X-Odd: a\r\n Location: \x01",
      "Set-Cookie : a=\x01",
      "Set-Cookie\x01: a=b",
      "Set-Cookie\r\n a: \x01",
    ] {
      let answer = format!("HTTP/1.1 200 OK\r\n{header}\r\nSet-Cookie: a=\tb\r\nContent-Length: 3\r\n\r\n\x01ok");
      let response = parse(&[answer.as_bytes()]).unwrap();
      assert_eq!(response.cookies, [("a".into(), "\tb".into())], "{header:?}");
      assert_eq!(response.location, None, "{header:?}");
      assert_eq!(response.body, b"\x01ok", "{header:?}");
    }
  }

  /// Feeds `head` a byte at a time, and compares with httparse over all of
  /// it at each: the same verdict, at the same byte.
  fn assert_httparses_verdicts(head: &[u8]) {
    let mut parser = ResponseParser::new();
    let mut lines = Vec::new();
    for end in 1..=head.len() {
      let head = &head[..end];
      let given = parser.feed(&head[end - 1..], &mut lines);
      let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
      let mut parsed = httparse::Response::new(&mut headers);
      let shown = head.escape_ascii();
      match head_config().parse_response(&mut parsed, head) {
        Ok(httparse::Status::Partial) => {
          assert_eq!(given, Ok(None), "{shown}");
          assert_eq!((&parser.state, parser.unread()), (&State::Head, head), "{shown}");
        }
        Ok(httparse::Status::Complete(len)) => {
          assert_eq!(len, end, "{shown}");
          assert!(given.is_err() || parser.unread().is_empty(), "{shown}");
          return;
        }
        Err(error) => {
          let refused = Err(HttpError::Malformed(format!("Failed to parse HTTP response: {error}")));
          assert_eq!(given, refused, "{shown}");
          assert_eq!(parser.feed(b"\n", &mut lines), refused, "{shown}, and a byte more");
          return;
        }
      }
    }
  }

  #[test]
  fn a_head_in_reads_of_a_byte_gets_httparses_verdict_at_the_same_byte() {
    const BYTES: &[u8] = b"\r\n\0\x01\x7f\t a:";
    let starts = [
      "",
      "\r\n\n",
      "HTTP/1.1",
      "HTTP/1.1 200",
      "HTTP/1.1 200 OK",
      "HTTP/1.1 100 Continue\r\n",
      "HTTP/1.1 200 OK\nContent-Length: 1",
      "\nHTTP/1.0 200\r\na:",
    ];
    for start in starts {
      for number in 0..BYTES.len().pow(4) {
        let end = (0..4).map(|place| BYTES[number / BYTES.len().pow(place) % BYTES.len()]);
        let head: Vec<u8> = start.bytes().chain(end).collect();
        assert_httparses_verdicts(&head);
      }
    }
    for head in [
      "SSH-2.0-OpenSSH\r\n",
      "HTTP/2.0 200 OK\r\n",
      "HTTP/1.1 2x0 OK\r\n",
      "HTTP/1.1 2000\r\n",
    ] {
      assert_httparses_verdicts(head.as_bytes());
    }
  }

  /// A head that the search has no verdict on is refused at the latest where
  /// the connection ends.
  #[test]
  fn too_many_headers_are_refused_in_reads_of_any_size() {
    let head = |headers: usize, end: &str| {
      let headers = "X: v\r\n".repeat(headers);
      format!("HTTP/1.1 200 OK\r\n{headers}{end}")
    };
    let refused = Err(HttpError::Malformed(
      "Failed to parse HTTP response: too many headers".into(),
    ));
    for end in ["\r\n", "X", &"x\n".repeat(MAX_HEAD)] {
      let head = head(MAX_HEADERS + 1, end);
      for size in [1, 100, head.len()] {
        assert_eq!(parse(&split_every(head.as_bytes(), size)), refused, "reads of {size}");
      }
    }
    let head = head(MAX_HEADERS - 1, "Content-Length: 0\r\n\r\n");
    for size in [1, 100, head.len()] {
      assert_eq!(parse(&split_every(head.as_bytes(), size)).unwrap().status, 200);
    }
  }

  #[test]
  fn a_head_and_a_chunk_line_of_the_most_bytes_and_a_byte_more() {
    let head = |len: usize| {
      let start = "\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ";
      format!("{start}{}\r\n\r\n", "v".repeat(len - start.len() - 4))
    };
    let line = |len: usize| {
      let start = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
      format!("{start}1;{}\r\nx\r\n0\r\n\r\n", "e".repeat(len - 3))
    };
    for (longest, longer, error) in [
      (head(MAX_HEAD), head(MAX_HEAD + 1), "HTTP response headers too large"),
      (
        line(MAX_CHUNK_LINE),
        line(MAX_CHUNK_LINE + 1),
        "Error in chunked decoding: line too long",
      ),
    ] {
      for size in [1, 1000, longer.len()] {
        assert!(parse(&split_every(longest.as_bytes(), size)).is_ok(), "reads of {size}");
        let refused = Err(HttpError::Malformed(error.into()));
        assert_eq!(parse(&split_every(longer.as_bytes(), size)), refused, "reads of {size}");
      }
    }
  }

  #[test]
  fn neither_an_error_nor_the_parsers_debug_shows_the_body() {
    const KEY: &str = "00112233445566778899aabbccddeeff";
    let head = "HTTP/1.1 200 OK\r\nSet-Cookie: SESSID=secret\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (chunks, error) in [
      (
        format!("10\r\n<response><ipsec><val>{KEY}</val>\r\n"),
        "Error in chunked decoding. Expected '', got 44 bytes",
      ),
      (
        format!("{KEY}</val>\r\n"),
        "Error in chunked decoding. Expected hexadecimal chunk length, got 38 bytes",
      ),
    ] {
      assert_eq!(
        parse(&[head.as_bytes(), chunks.as_bytes()]),
        Err(HttpError::Malformed(error.into()))
      );
    }
    let mut parser = ResponseParser::new();
    let partial = format!("{head}40\r\n<val>{KEY}");
    assert_eq!(parser.feed(partial.as_bytes(), &mut Vec::new()), Ok(None));
    assert_eq!(parser.feed(b"</val>", &mut Vec::new()), Ok(None));
    let mut unread = ResponseParser::new();
    unread
      .feed(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=secret", &mut Vec::new())
      .unwrap();
    for shown in [format!("{parser:?}"), format!("{unread:?}")] {
      assert!(!shown.contains("secret") && !shown.contains(KEY), "{shown}");
      assert!(!shown.contains("115, 101, 99"), "{shown}");
    }
  }

  #[test]
  fn an_answer_cut_short_is_a_closed_connection() {
    assert_eq!(
      parse(&[b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"]),
      Err(HttpError::Lost)
    );
    assert_eq!(
      parse(&[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"]),
      Err(HttpError::Lost)
    );
    for head in [&b""[..], b"HTTP/1.1 200", b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"] {
      assert_eq!(parse(&[head]), Err(HttpError::Closed));
    }
    assert_eq!(HttpError::Closed.failure(), Failure::Invalid);
    assert_eq!(HttpError::Lost.failure(), Failure::OutOfReach);
  }

  #[test]
  fn bytes_after_the_answer_are_kept_and_later_reads_refused() {
    let mut parser = ResponseParser::new();
    let mut lines = Vec::new();
    let response = parser
      .feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokSTART", &mut lines)
      .unwrap()
      .unwrap();
    assert_eq!(response.body, b"ok");
    assert_eq!(parser.surplus(), b"START");
    let more = vec![b'x'; MAX_HEAD];
    assert!(matches!(parser.feed(&more, &mut lines), Err(HttpError::Malformed(_))));
    assert_eq!(parser.surplus(), b"START");

    let mut parser = ResponseParser::new();
    parser
      .feed(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", &mut lines)
      .unwrap()
      .unwrap();
    assert_eq!(parser.surplus(), b"");
    assert!(matches!(parser.feed(b"x", &mut lines), Err(HttpError::Malformed(_))));
    assert_eq!(parser.surplus(), b"");

    let mut parser = ResponseParser::new();
    let chunked = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
1\r\no\r\n1\r\nk\r\n0\r\n\r\nSTART";
    let response = parser.feed(chunked, &mut lines).unwrap().unwrap();
    assert_eq!(response.body, b"ok");
    assert_eq!(parser.surplus(), b"START");
  }

  /// The levels are openconnect's (`oc/http.c:271-272`).
  #[test]
  fn an_answer_logs_its_status_line() {
    for (line, logged) in [
      ("HTTP/1.1 200 OK", Line::debug("Got HTTP response: HTTP/1.1 200 OK")),
      (
        "HTTP/1.1 407 Proxy Authentication Required",
        Line::debug("Got HTTP response: HTTP/1.1 407 Proxy Authentication Required"),
      ),
      (
        "HTTP/1.1 403 Forbidden",
        Line::info("Got HTTP response: HTTP/1.1 403 Forbidden"),
      ),
      (
        "HTTP/1.0 512 Custom error",
        Line::info("Got HTTP response: HTTP/1.0 512 Custom error"),
      ),
      ("HTTP/1.1 502", Line::info("Got HTTP response: HTTP/1.1 502")),
      (
        "HTTP/1.1 302 Found\tthere",
        Line::info("Got HTTP response: HTTP/1.1 302 Found\tthere"),
      ),
    ] {
      let mut lines = Vec::new();
      let head = format!("{line}\r\nContent-Length: 0\r\n\r\n");
      let answer = ResponseParser::new().feed(head.as_bytes(), &mut lines).unwrap();
      assert!(answer.is_some(), "{line}");
      assert_eq!(lines, [logged], "{line}");
    }
    // A control character never gets as far as the log.
    for phrase in ["a\rb", "a\0b", "a\x1b[2Jb"] {
      let mut lines = Vec::new();
      let head = format!("HTTP/1.1 403 {phrase}\r\nContent-Length: 0\r\n\r\n");
      assert!(
        ResponseParser::new().feed(head.as_bytes(), &mut lines).is_err(),
        "{phrase:?}"
      );
      assert_eq!(lines, [], "{phrase:?}");
    }
  }

  /// openconnect logs each of them (design §3.17, row 47).
  #[test]
  fn only_the_first_of_many_continues_is_logged() {
    let odd = "Set-Cookie: ClientCertAuthFailed=1\r\n";
    let refused = "SSL certificate authentication failed";
    let done = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    for (headers, first) in [
      ("", vec![Line::info("Got HTTP response: HTTP/1.1 100 Continue")]),
      (
        odd,
        vec![
          Line::info("Got HTTP response: HTTP/1.1 100 Continue"),
          Line::error(refused),
        ],
      ),
    ] {
      let answer = format!("HTTP/1.1 100 Continue\r\n{headers}\r\n").repeat(100) + done;
      for size in [1, 7, answer.len()] {
        let (mut parser, mut lines) = (ResponseParser::new(), Vec::new());
        let parts = split_every(answer.as_bytes(), size);
        let answers: Vec<_> = parts
          .iter()
          .filter_map(|part| parser.feed(part, &mut lines).unwrap())
          .collect();
        assert_eq!(answers.len(), 1);
        let last = Line::debug("Got HTTP response: HTTP/1.1 200 OK");
        let expected: Vec<Line> = first.iter().cloned().chain([last]).collect();
        assert_eq!(lines, expected, "reads of {size}");
      }
    }
    // What the answer itself has to say is no part of that.
    let mut lines = Vec::new();
    let answer = format!(
      "{}HTTP/1.1 403 No\r\n{odd}\r\n",
      "HTTP/1.1 100 Continue\r\n\r\n".repeat(2)
    );
    let _ = ResponseParser::new().feed(answer.as_bytes(), &mut lines);
    let texts: Vec<&str> = lines.iter().map(|line| line.text.as_str()).collect();
    let status = [
      "Got HTTP response: HTTP/1.1 100 Continue",
      "Got HTTP response: HTTP/1.1 403 No",
    ];
    assert_eq!(texts, [status[0], status[1], refused]);
  }

  fn response(status: u16, location: Option<&str>, body: &[u8]) -> Response {
    Response {
      status,
      location: location.map(str::to_owned),
      cookies: Vec::new(),
      close: false,
      body: body.to_vec(),
    }
  }

  #[test]
  fn status_rules_are_openconnects() {
    let mut lines = Vec::new();
    for (status, failure) in [
      (401, Failure::Invalid),
      (403, Failure::Refused),
      (512, Failure::BadCredentials),
      (405, Failure::NotSupported("HTTP 405".into())),
      (500, Failure::Invalid),
      (302, Failure::Invalid),
    ] {
      let answer = response(status, None, b"x");
      assert_eq!(answer_of(&answer, &mut lines), Err(failure));
      assert_eq!(
        lines.pop().unwrap().text,
        format!("Unexpected {status} result from server")
      );
    }
    let empty = response(200, None, b"");
    assert_eq!(answer_of(&empty, &mut lines), Err(Failure::Invalid));
    assert_eq!(lines.pop().unwrap().text, "Unexpected empty response body from server");
    let empty_403 = response(403, None, b"");
    assert_eq!(answer_of(&empty_403, &mut lines), Err(Failure::Refused));
    assert_eq!(lines.pop().unwrap().text, "Unexpected empty response body from server");
    let ok = response(200, Some("https://other/"), b"<x/>");
    assert_eq!(
      answer_of(&ok, &mut lines),
      Ok(Some(&b"<x/>"[..])),
      "a Location on 200 is ignored"
    );
  }

  fn answer_of<'a>(response: &'a Response, lines: &mut Vec<Line>) -> Result<Option<&'a [u8]>, Failure> {
    answer(response, "gw.example.com", 443, lines).body
  }

  #[test]
  fn the_debug_form_of_an_answer_shows_no_body() {
    let ok = response(200, None, b"secret");
    assert_eq!(
      format!("{:?}", answer(&ok, "gw", 443, &mut Vec::new())),
      "Answer { body: Ok(Some(6)), redirect: None }"
    );
  }

  #[test]
  fn a_location_on_any_other_status_is_a_redirect_that_fails() {
    let mut lines = Vec::new();
    for status in [403, 512, 302] {
      let response = response(status, Some("/elsewhere"), b"x");
      let answer = answer(&response, "gw", 443, &mut lines);
      assert_eq!(answer.body, Ok(None), "{status}: no body, so an empty response");
      assert_eq!(answer.redirect, Some(Redirect::Ignored));
    }
    let response = response(302, Some("ftp://x/"), b"");
    let answer = answer(&response, "gw", 443, &mut lines);
    assert_eq!(answer.body, Err(Failure::Invalid));
    assert!(lines.is_empty() || lines.iter().all(|line| line.text.starts_with("Cannot follow")));
  }

  #[test]
  fn a_401_is_invalid_and_its_location_has_no_effect() {
    let elsewhere = Some("https://other.example.com/");
    for location in [None, Some("/elsewhere"), Some("ftp://x/"), elsewhere] {
      for body in [&b""[..], b"x"] {
        let mut lines = Vec::new();
        let unauthorized = response(401, location, body);
        let answer = answer(&unauthorized, "gw", 443, &mut lines);
        assert_eq!(answer.body, Err(Failure::Invalid), "{location:?}");
        assert_eq!(answer.redirect, None, "{location:?}");
        assert_eq!(lines, [Line::error("Unexpected 401 result from server")]);
      }
    }
    let forbidden = response(403, elsewhere, b"x");
    assert!(matches!(
      answer(&forbidden, "gw", 443, &mut Vec::new()).redirect,
      Some(Redirect::SwitchHost { .. })
    ));
  }

  #[test]
  fn redirects_follow_openconnects_table() {
    let mut lines = Vec::new();
    let host = "gw.example.com";
    assert_eq!(
      redirect("https://other.example.com/global-protect", host, 443, &mut lines),
      Redirect::SwitchHost {
        host: "other.example.com".into(),
        port: 443
      }
    );
    assert_eq!(
      redirect("https://gw.example.com:8443/x", host, 443, &mut lines),
      Redirect::SwitchHost {
        host: "gw.example.com".into(),
        port: 8443
      }
    );
    assert_eq!(
      redirect("https://GW.example.com/x", host, 443, &mut lines),
      Redirect::Ignored
    );
    assert_eq!(
      redirect("https://gw.example.com:443", host, 443, &mut lines),
      Redirect::Ignored
    );
    for ignored in ["", "#top", "/ssl-vpn/other.esp", "relative/path"] {
      assert_eq!(redirect(ignored, host, 443, &mut lines), Redirect::Ignored, "{ignored}");
    }
    assert!(lines.is_empty());

    assert_eq!(redirect("https://gw:0/", host, 443, &mut lines), Redirect::Failed);
    assert_eq!(
      lines.pop().unwrap().text,
      "Failed to parse redirected URL 'https://gw:0/': Invalid argument"
    );
    assert_eq!(redirect("https://gw:70000/", host, 443, &mut lines), Redirect::Failed);
    lines.clear();
    assert_eq!(
      redirect("HTTPS://gw.example.com/", host, 443, &mut lines),
      Redirect::Failed
    );
    assert_eq!(
      lines.pop().unwrap().text,
      "Cannot follow redirection to non-https URL 'HTTPS://gw.example.com/'"
    );
    assert_eq!(
      redirect("http://gw.example.com/", host, 443, &mut lines),
      Redirect::Failed
    );
    assert_eq!(
      redirect("https://[::1]/", host, 443, &mut lines),
      Redirect::SwitchHost {
        host: "[::1]".into(),
        port: 443
      },
      "a port that does not parse stays in the host"
    );
  }
}
