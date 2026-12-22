//! HTTP/1.1 requests read from a byte stream, and the gateway's answers.

/// The most a request's head may take.
const MAX_HEAD: usize = 64 * 1024;
/// The most a request's body may take.
const MAX_BODY: usize = 4 * 1024 * 1024;

/// A request as the gateway read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
  pub method: String,
  /// The request target: the path and the query.
  pub target: String,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
  /// The request's bytes as they came.
  pub raw: Vec<u8>,
}

impl HttpRequest {
  pub fn path(&self) -> &str {
    self.target.split_once('?').map_or(&self.target, |(path, _)| path)
  }

  pub fn query(&self) -> Option<&str> {
    self.target.split_once('?').map(|(_, query)| query)
  }

  /// The first header named `name`, in any case.
  pub fn header(&self, name: &str) -> Option<&str> {
    self
      .headers
      .iter()
      .find(|(header, _)| header.eq_ignore_ascii_case(name))
      .map(|(_, value)| value.as_str())
  }
}

/// A request that cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError(pub String);

/// The first request in `buffer` and the bytes it took; `None` until it is
/// whole.
pub fn parse(buffer: &[u8]) -> Result<Option<(HttpRequest, usize)>, HttpError> {
  let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") else {
    return if buffer.len() > MAX_HEAD {
      Err(HttpError(format!("no end of the head in {} bytes", buffer.len())))
    } else {
      Ok(None)
    };
  };
  let head = std::str::from_utf8(&buffer[..end]).map_err(|_| HttpError("a head that is not UTF-8".into()))?;
  let mut lines = head.split("\r\n");
  let line = lines.next().unwrap_or_default();
  let mut parts = line.split(' ');
  let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
  else {
    return Err(HttpError(format!("request line {line:?}")));
  };
  if !version.starts_with("HTTP/1.") {
    return Err(HttpError(format!("version {version:?}")));
  }
  let mut headers = Vec::new();
  for line in lines {
    let (name, value) = line
      .split_once(':')
      .ok_or_else(|| HttpError(format!("header line {line:?}")))?;
    headers.push((name.to_owned(), value.trim().to_owned()));
  }
  let length = match headers
    .iter()
    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
  {
    Some((_, value)) => value
      .parse::<usize>()
      .ok()
      .filter(|length| *length <= MAX_BODY)
      .ok_or_else(|| HttpError(format!("Content-Length {value:?}")))?,
    None => 0,
  };
  let total = end + 4 + length;
  if buffer.len() < total {
    return Ok(None);
  }
  Ok(Some((
    HttpRequest {
      method: method.to_owned(),
      target: target.to_owned(),
      headers,
      body: buffer[end + 4..total].to_vec(),
      raw: buffer[..total].to_vec(),
    },
    total,
  )))
}

/// The value of the first field `name` of a form, decoded.
pub fn form_value(form: &[u8], name: &str) -> Option<String> {
  let value = form
    .split(|byte| *byte == b'&')
    .find_map(|field| field.strip_prefix(name.as_bytes())?.strip_prefix(b"="))?;
  Some(String::from_utf8_lossy(&percent_decoded(value)).into_owned())
}

/// `text` with every `%` and two hexadecimal digits as the byte they stand
/// for.
pub fn percent_decoded(text: &[u8]) -> Vec<u8> {
  let mut decoded = Vec::with_capacity(text.len());
  let mut rest = text;
  while let [byte, after @ ..] = rest {
    let escape = (*byte == b'%').then(|| after.get(..2)).flatten();
    let escape = escape.and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok());
    decoded.push(escape.unwrap_or(*byte));
    rest = if escape.is_some() { &after[2..] } else { after };
  }
  decoded
}

fn reason(status: u16) -> &'static str {
  match status {
    200 => "OK",
    302 => "Found",
    401 => "Unauthorized",
    403 => "Forbidden",
    404 => "Not Found",
    405 => "Method Not Allowed",
    502 => "Bad Gateway",
    512 => "Custom",
    _ => "Status",
  }
}

/// A whole answer, in one piece.
pub fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
  let mut answer = format!("HTTP/1.1 {status} {}\r\n", reason(status));
  for (name, value) in headers {
    answer.push_str(&format!("{name}: {value}\r\n"));
  }
  answer.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
  let mut answer = answer.into_bytes();
  answer.extend(body);
  answer
}

#[cfg(test)]
mod tests {
  use super::*;

  const POST: &[u8] = b"POST /ssl-vpn/getconfig.esp HTTP/1.1\r\nHost: gw\r\nContent-Length: 5\r\n\r\nab=cd";

  #[test]
  fn a_request_is_read_over_any_split() {
    for split in 1..POST.len() {
      let mut buffer = Vec::new();
      let mut parsed = None;
      for chunk in POST.chunks(split) {
        assert!(parsed.is_none());
        buffer.extend(chunk);
        parsed = parse(&buffer).unwrap();
      }
      let (request, used) = parsed.unwrap();
      assert_eq!(used, POST.len());
      assert_eq!(request.method, "POST");
      assert_eq!(request.path(), "/ssl-vpn/getconfig.esp");
      assert_eq!(request.header("content-length"), Some("5"));
      assert_eq!(request.body, b"ab=cd");
      assert_eq!(request.raw, POST);
    }
  }

  #[test]
  fn a_get_has_its_query_and_no_body() {
    let get = b"GET /ssl-tunnel-connect.sslvpn?user=u&authcookie=c HTTP/1.1\r\n\r\nrest";
    let (request, used) = parse(get).unwrap().unwrap();
    assert_eq!(used, get.len() - 4);
    assert_eq!(request.path(), "/ssl-tunnel-connect.sslvpn");
    assert_eq!(request.query(), Some("user=u&authcookie=c"));
    assert!(request.body.is_empty());
  }

  #[test]
  fn a_form_value_is_decoded() {
    let form = b"client-ip=10.0.0.2&client-ipv6=fd00%3A%3a7&empty=&odd=%3&client-ip=10.0.0.3";
    assert_eq!(form_value(form, "client-ip").as_deref(), Some("10.0.0.2"));
    assert_eq!(form_value(form, "client-ipv6").as_deref(), Some("fd00::7"));
    assert_eq!(form_value(form, "empty").as_deref(), Some(""));
    assert_eq!(form_value(form, "odd").as_deref(), Some("%3"));
    assert_eq!(form_value(form, "client"), None);
  }

  #[test]
  fn malformed_requests_are_errors() {
    assert!(parse(b"POST /\r\n\r\n").is_err());
    assert!(parse(b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n").is_err());
    assert!(parse(&vec![b'a'; MAX_HEAD + 1]).is_err());
  }

  #[test]
  fn an_answer_has_its_length() {
    assert_eq!(
      response(302, &[("Location", "https://other/")], b""),
      b"HTTP/1.1 302 Found\r\nLocation: https://other/\r\nContent-Length: 0\r\n\r\n"
    );
  }
}
