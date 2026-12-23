//! The gateway's XML: its error forms and JavaScript answers, the HIP check
//! answer and the getconfig document.

use std::{
  fmt,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use xml::{
  Encoding,
  attribute::OwnedAttribute,
  common::{is_name_char, is_name_start_char, is_xml10_char},
  namespace::Namespace,
  reader::{EventReader, ParserConfig, XmlEvent},
};

use crate::{
  Failure, Line,
  codec::{http::MAX_BODY, nlb::Elements},
  esp::keys::{EspKeys, Ipsec, Key, MAX_KEY},
  esp::suite::{Cipher, Mac},
};
use tunnel_types::{
  ISSUES,
  cparse::{atoi, atol, inet_pton4, inet_pton6, is_space, strtoul, until_nul},
};

/// The deepest nesting read; the gateway's documents use four levels.
const MAX_DEPTH: usize = 256;
/// The most attributes of an element, and the most bytes of a value. xml-rs
/// does not count what is written as references.
const MAX_ATTRIBUTES: usize = 256;
const MAX_ATTRIBUTE: usize = 4 * 1024;
/// The most xml-rs may copy of a document's namespaces. For each element it
/// copies the declarations of every open one, also those of the same prefix,
/// and for each attribute with a prefix the URI, so without a bound the time
/// is their number times the elements'. The longest body still fits with a
/// declaration on each element of three levels.
const MAX_NAMESPACE_COPIES: usize = 8 * MAX_BODY;
/// What the map entry of a copied declaration counts for.
const NAMESPACE_ENTRY: usize = 64;
/// The path of the tunnel GET that needs no line.
pub const STANDARD_TUNNEL_PATH: &str = "/ssl-tunnel-connect.sslvpn";

/// An element of a gateway document. The `Debug` of an element and of a text
/// shows only their size: a document holds the keys.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Element {
  pub name: String,
  pub attributes: Vec<(String, String)>,
  pub children: Vec<Node>,
}

impl fmt::Debug for Element {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Element")
      .field("attributes", &self.attributes.len())
      .field("children", &self.children.len())
      .finish_non_exhaustive()
  }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Node {
  Element(Element),
  Text(String),
}

impl fmt::Debug for Node {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Node::Element(element) => element.fmt(f),
      Node::Text(text) => write!(f, "Text({})", text.len()),
    }
  }
}

impl Element {
  pub fn attribute(&self, name: &str) -> Option<&str> {
    self
      .attributes
      .iter()
      .find(|(have, _)| have == name)
      .map(|(_, value)| value.as_str())
  }

  /// The child elements, in document order.
  pub fn elements(&self) -> impl Iterator<Item = &Element> {
    self.children.iter().filter_map(|node| match node {
      Node::Element(element) => Some(element),
      Node::Text(_) => None,
    })
  }

  /// The text of the element and all its descendants.
  pub fn content(&self) -> String {
    let mut text = String::new();
    let mut stack: Vec<std::slice::Iter<'_, Node>> = vec![self.children.iter()];
    while let Some(nodes) = stack.last_mut() {
      match nodes.next() {
        Some(Node::Text(part)) => text.push_str(part),
        Some(Node::Element(element)) => stack.push(element.children.iter()),
        None => {
          stack.pop();
        }
      }
    }
    text
  }
}

/// The most that one copy of the namespaces an element declares takes.
/// `source` is the document from the event before the element to the end of its
/// tag. They are counted there and not in `scope`, which holds each of them but
/// does not tell which are the element's.
fn declared(source: &[u8], scope: &Namespace) -> usize {
  let count = source.windows(5).filter(|part| *part == b"xmlns").count();
  if count == 0 {
    return 0;
  }
  let largest = scope
    .iter()
    .map(|(prefix, uri)| NAMESPACE_ENTRY.saturating_add(prefix.len()).saturating_add(uri.len()))
    .max();
  count.saturating_mul(largest.unwrap_or(0))
}

/// The namespace URIs that xml-rs copied into an element's attributes.
fn attribute_namespaces(attributes: &[OwnedAttribute]) -> usize {
  attributes
    .iter()
    .filter(|attribute| attribute.name.prefix.as_deref() != Some("xml"))
    .filter_map(|attribute| attribute.name.namespace.as_ref())
    .map(String::len)
    .sum()
}

/// The first root element of `body`, parsed strictly, with an explicit stack
/// so that no nesting can exhaust the thread's.
pub(crate) fn parse_strict(body: &[u8]) -> Option<Element> {
  // Without a DTD no text outgrows the body; these limits only back that up.
  let config = ParserConfig::new()
    .whitespace_to_characters(true)
    .cdata_to_characters(true)
    .ignore_comments(true)
    .trim_whitespace(false)
    .max_data_length(MAX_BODY)
    .max_attributes(MAX_ATTRIBUTES)
    .max_attribute_length(MAX_ATTRIBUTE)
    .max_entity_expansion_length(1024);
  let mut events = EventReader::new_with_config(body, config).into_iter();
  // Each open element, and what one copy of all declarations up to it takes.
  let mut stack: Vec<(Element, usize)> = Vec::new();
  let mut copied = 0usize;
  let mut unread = body;
  while let Some(event) = events.next() {
    let before = std::mem::replace(&mut unread, events.source());
    let source = before.get(..before.len().saturating_sub(unread.len()));
    match event.ok()? {
      XmlEvent::StartElement {
        name,
        attributes: given,
        namespace,
      } => {
        let outer = stack.last().map_or(0, |(_, declarations)| *declarations);
        let declarations = outer.saturating_add(declared(source?, &namespace));
        copied = copied
          .saturating_add(declarations)
          .saturating_add(attribute_namespaces(&given));
        if stack.len() >= MAX_DEPTH || copied > MAX_NAMESPACE_COPIES {
          return None;
        }
        // Not collected in place, which keeps the room xml-rs reserves for
        // each element's attributes, 768 bytes, as long as the element lives.
        let mut attributes = Vec::with_capacity(given.len());
        attributes.extend(
          given
            .into_iter()
            .map(|attribute| (attribute.name.local_name, attribute.value)),
        );
        let element = Element {
          name: name.local_name,
          attributes,
          children: Vec::new(),
        };
        stack.push((element, declarations));
      }
      XmlEvent::EndElement { .. } => {
        let (done, _) = stack.pop()?;
        match stack.last_mut() {
          Some((parent, _)) => parent.children.push(Node::Element(done)),
          None => return Some(done),
        }
      }
      XmlEvent::Characters(text) | XmlEvent::CData(text) | XmlEvent::Whitespace(text) => {
        if let Some((parent, _)) = stack.last_mut() {
          match parent.children.last_mut() {
            Some(Node::Text(before)) => before.push_str(&text),
            _ => parent.children.push(Node::Text(text)),
          }
        }
      }
      XmlEvent::EndDocument => return None,
      _ => {}
    }
  }
  None
}

/// Whether `body` declares a DTD, in any case. No gateway document has one,
/// and xml-rs expands the entities of an internal subset without a bound.
pub(crate) fn declares_dtd(body: &[u8]) -> bool {
  body.split(|byte| *byte == b'<').skip(1).any(|after| {
    [&b"!doctype"[..], b"!entity"].iter().any(|keyword| {
      after
        .get(..keyword.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(keyword))
    })
  })
}

/// The white space of XML.
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

/// `body` as text for the recovery pass, or None when it declares an encoding
/// the engine cannot read. Of windows-125x it reads the ASCII characters, all
/// that an address, a number or a key has. A byte order mark overrides the
/// declaration.
fn decoded(body: &[u8]) -> Option<String> {
  if let Some(body) = body.strip_prefix(b"\xef\xbb\xbf") {
    return Some(String::from_utf8_lossy(body).into_owned());
  }
  let text = String::from_utf8_lossy(body);
  let label = text
    .strip_prefix("<?xml")
    .filter(|rest| rest.starts_with(SPACE))
    .and_then(|rest| rest.split_once("?>"))
    .and_then(|(declaration, _)| declaration.split_once("encoding"))
    .and_then(|(_, rest)| rest.trim_start().strip_prefix('='))
    .map(str::trim_start)
    .filter(|rest| rest.starts_with(['"', '\'']))
    .and_then(|rest| rest.split(['"', '\'']).nth(1));
  match label.map(str::parse) {
    None | Some(Ok(Encoding::Utf8 | Encoding::Ascii)) => Some(text.into_owned()),
    Some(Ok(Encoding::Latin1)) => Some(body.iter().copied().map(char::from).collect()),
    Some(Err(_)) if label?.to_ascii_lowercase().starts_with("windows-125") => Some(text.into_owned()),
    _ => None,
  }
}

/// Whether `rest`, after an `&`, starts a reference that can be resolved
/// without a DTD.
fn starts_reference(rest: &str) -> bool {
  let Some(number) = rest.strip_prefix('#') else {
    return ["amp;", "lt;", "gt;", "quot;", "apos;"]
      .iter()
      .any(|name| rest.starts_with(name));
  };
  let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |hex| (hex, 16));
  let mut code = 0u32;
  for next in digits.chars() {
    match next.to_digit(radix) {
      Some(digit) => code = code.saturating_mul(radix).saturating_add(digit),
      None => return next == ';' && char::from_u32(code).is_some_and(is_xml10_char),
    }
  }
  false
}

/// Whether `rest`, after a `<`, starts a whole tag. The scan ends at the next
/// `<`, so the scans of one body never overlap.
fn starts_tag(rest: &str) -> bool {
  fn after_name(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(|first| is_name_start_char(first) && first != ':')?;
    Some(rest.trim_start_matches(is_name_char))
  }
  let after_attribute = |text| {
    let value = after_name(text)?.trim_start_matches(SPACE).strip_prefix('=')?;
    let value = value.trim_start_matches(SPACE);
    let quote = value.chars().next().filter(|first| matches!(first, '"' | '\''))?;
    value.splitn(3, quote).nth(2)
  };
  let tag = rest.split('<').next().unwrap_or_default();
  if let Some(end) = tag.strip_prefix('/') {
    return after_name(end).is_some_and(|rest| rest.trim_start_matches(SPACE).starts_with('>'));
  }
  let mut left = after_name(tag);
  while let Some(attributes) = left {
    let next = attributes.trim_start_matches(SPACE);
    if next.starts_with('>') || next.starts_with("/>") {
      return true;
    }
    left = if next.len() < attributes.len() {
      after_attribute(next)
    } else {
      None
    };
  }
  false
}

/// The one recovery pass, linear in the body, which makes text of what cannot
/// be markup:
///
/// - an `&` that starts no reference and a `<` that starts no whole tag are
///   escaped, and so is each `]`, since `]]>` may not stand in a text;
/// - what is not in the encoding becomes U+FFFD, and a character that XML
///   does not allow is dropped;
/// - comments and processing instructions go, with any XML declaration, and
///   a CDATA section becomes text.
///
/// The result ends where one of the last three has no end, so that its root
/// element has none either.
pub(crate) fn recovered(body: &[u8]) -> Option<String> {
  const SECTION: &str = "![CDATA[";
  let text = decoded(body)?;
  let mut out = String::with_capacity(text.len());
  let mut chars = text.chars();
  while let Some(next) = chars.next() {
    let rest = chars.as_str();
    if next == '<'
      && let Some((start, end)) = [("!--", "-->"), (SECTION, "]]>"), ("?", "?>")]
        .into_iter()
        .find(|(start, _)| rest.starts_with(start))
    {
      let Some((inner, after)) = rest.strip_prefix(start).and_then(|rest| rest.split_once(end)) else {
        break;
      };
      if start == SECTION {
        inner.chars().for_each(|next| push_text(&mut out, next));
      }
      chars = after.chars();
      continue;
    }
    if next == '<' && starts_tag(rest) || next == '&' && starts_reference(rest) {
      out.push(next);
    } else {
      push_text(&mut out, next);
    }
  }
  Some(out)
}

fn push_text(out: &mut String, next: char) {
  match next {
    '<' => out.push_str("&lt;"),
    '&' => out.push_str("&amp;"),
    ']' => out.push_str("&#93;"),
    _ if is_xml10_char(next) => out.push(next),
    _ => {}
  }
}

/// The root element of `body`, or None when it declares a DTD or is not XML
/// even after the recovery pass.
pub fn document(body: &[u8]) -> Option<Element> {
  if declares_dtd(body) {
    return None;
  }
  parse_strict(body).or_else(|| parse_strict(recovered(body)?.as_bytes()))
}

/// A body up to its first NUL.
fn c_text(body: &[u8]) -> &[u8] {
  until_nul(body)
}

/// The line of an error for which the gateway gave no reason.
const NO_REASON: &str = "The gateway answered with an error, without a reason";

/// The error line with the gateway's own text, if it has one.
fn error_line(text: &str) -> Line {
  let blank = |c: char| c.is_whitespace() || c.is_control();
  Line::error(if text.chars().all(blank) { NO_REASON } else { text })
}

/// What a gateway's error text says of the session.
fn error_text<T>(text: &str, lines: &mut Vec<Line>) -> Result<T, Failure> {
  match text {
    "GlobalProtect gateway does not exist" | "GlobalProtect portal does not exist" => {
      lines.push(Line::debug(text));
      Err(Failure::NoSuchGateway)
    }
    "Invalid authentication cookie"
    | "Portal name not found"
    | "Valid client certificate is required"
    | "Allow Automatic Restoration of SSL VPN is disabled" => {
      lines.push(Line::error(text));
      Err(Failure::Refused)
    }
    _ => {
      lines.push(error_line(text));
      Err(Failure::Invalid)
    }
  }
}

/// Reads a body: the error forms first, then `parse` for any other document.
/// `body` is None when the request ended without one, as after a redirect.
pub fn xml_or_error<T>(
  body: Option<&[u8]>,
  lines: &mut Vec<Line>,
  parse: impl FnOnce(&Element, &mut Vec<Line>) -> Result<T, Failure>,
) -> Result<T, Failure> {
  let Some(body) = body else {
    lines.push(Line::error("Empty response from server"));
    return Err(Failure::Invalid);
  };
  let body = c_text(body);
  let Some(root) = document(body) else {
    return javascript(body, lines);
  };
  let result = match root.name.as_str() {
    "response" if root.attribute("status") == Some("error") => {
      if let Some(error) = root.elements().find(|child| child.name == "error") {
        return error_text(&error.content(), lines);
      }
      Err(Failure::Invalid)
    }
    "prelogin-response" => {
      let mut failed = false;
      let mut message = None;
      for child in root.elements() {
        if child.name == "status" {
          failed = child.content() != "Success";
        } else if child.name == "msg" {
          message = Some(child.content());
        }
      }
      if failed {
        return error_text(&message.unwrap_or_default(), lines);
      }
      parse(&root, lines)
    }
    "challenge" => Err(Failure::Invalid),
    "html" => {
      if let Some(body) = root.elements().find(|child| child.name == "body") {
        let text = body.content();
        return javascript(c_text(text.as_bytes()), lines);
      }
      Err(Failure::Invalid)
    }
    _ => parse(&root, lines),
  };
  if matches!(result, Err(Failure::Invalid)) {
    lines.push(Line::error("Failed to parse XML server response"));
  }
  result
}

/// What `parse_javascript` found.
#[derive(Clone, PartialEq, Eq)]
pub struct Javascript {
  /// `Error` rather than `Challenge`.
  pub error: bool,
  pub message: Vec<u8>,
  pub input: Vec<u8>,
}

impl fmt::Debug for Javascript {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Javascript")
      .field("error", &self.error)
      .field("message", &self.message.len())
      .field("input", &self.input.len())
      .finish()
  }
}

/// An answer in JavaScript: a status, a message and an input, in this order,
/// with only white space and semicolons between them.
pub fn parse_javascript(text: &[u8]) -> Option<Javascript> {
  const STATUS: &[u8] = b"var respStatus = \"";
  const PROMPT: &[u8] = b"var respMsg = \"";
  const INPUT: &[u8] = b"thisForm.inputStr.value = \"";
  let text = c_text(text);
  let byte = |at: usize| text.get(at).copied().unwrap_or(0);
  let find = |from: usize, wanted: u8| {
    text
      .get(from..)
      .and_then(|rest| rest.iter().position(|byte| *byte == wanted))
      .and_then(|offset| from.checked_add(offset))
  };
  let skip = |mut at: usize, semicolons: bool| {
    while (semicolons && byte(at) == b';') || is_space(byte(at)) {
      at = at.checked_add(1)?;
    }
    Some(at)
  };
  let expect = |at: usize, wanted: &[u8]| {
    text
      .get(at..)
      .filter(|rest| rest.starts_with(wanted))
      .and_then(|_| at.checked_add(wanted.len()))
  };

  let at = skip(0, false)?;
  let start = expect(at, STATUS)?;
  let end = find(start, b'"')?;
  let status = text.get(start..).unwrap_or_default();
  let error = if status.starts_with(b"Challeng") {
    false
  } else if status.starts_with(b"Error") {
    true
  } else {
    return None;
  };

  let at = skip(end.checked_add(1)?, true)?;
  let start = expect(at, PROMPT)?;
  let mut end = start;
  loop {
    end = find(end.checked_add(1)?, b'"')?;
    if byte(end.checked_sub(1)?) != b'\\' {
      break;
    }
  }
  let quoted = text.get(start.checked_sub(1)?..=end)?;
  let message = json_string(quoted).unwrap_or_else(|| {
    quoted
      .get(1..quoted.len().saturating_sub(1))
      .unwrap_or_default()
      .to_vec()
  });

  let at = skip(end.checked_add(1)?, true)?;
  let start = expect(at, INPUT)?;
  let end = find(start, b'"')?;
  let input = text.get(start..end)?.to_vec();
  let at = skip(end.checked_add(1)?, true)?;
  if at != text.len() {
    return None;
  }
  Some(Javascript { error, message, input })
}

/// The text of a JSON string literal; None if `quoted` is not one. An escape
/// that JSON does not know stands for its character.
fn json_string(quoted: &[u8]) -> Option<Vec<u8>> {
  let mut rest = quoted.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
  let mut text = Vec::with_capacity(rest.len());
  while let Some(at) = rest.iter().position(|byte| matches!(byte, b'\\' | b'"')) {
    let (plain, escape) = rest.split_at_checked(at)?;
    text.extend_from_slice(plain);
    rest = match escape {
      [b'\\', b'u', ..] => utf16_escapes(escape, &mut text)?,
      [b'\\', letter, after @ ..] => {
        text.push(match letter {
          b'b' => 0x08,
          b'f' => 0x0c,
          b'n' => b'\n',
          b'r' => b'\r',
          b't' => b'\t',
          other => *other,
        });
        after
      }
      // A quote before the end, or an escaped one there.
      _ => return None,
    };
  }
  text.extend_from_slice(rest);
  Some(text)
}

/// Adds the text of the `\uXXXX` that `rest` starts with, all those in a row,
/// since a character can take two, and gives what follows. None if one is
/// broken or stands for half a character.
fn utf16_escapes<'a>(mut rest: &'a [u8], text: &mut Vec<u8>) -> Option<&'a [u8]> {
  let mut units = Vec::new();
  while let Some(escape) = rest.strip_prefix(b"\\u") {
    let (digits, after) = escape.split_at_checked(4)?;
    let digits = std::str::from_utf8(digits).ok()?;
    // `from_str_radix` takes a sign.
    if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
      return None;
    }
    units.push(u16::from_str_radix(digits, 16).ok()?);
    rest = after;
  }
  text.extend_from_slice(String::from_utf16(&units).ok()?.as_bytes());
  Some(rest)
}

/// A body that is not XML, read as JavaScript. No request of the tunnel
/// takes a challenge, so every form fails.
fn javascript<T>(body: &[u8], lines: &mut Vec<Line>) -> Result<T, Failure> {
  match parse_javascript(body) {
    Some(Javascript {
      error: true, message, ..
    }) => {
      lines.push(error_line(&String::from_utf8_lossy(c_text(&message))));
    }
    Some(Javascript {
      error: false, message, ..
    }) => {
      lines.push(Line::debug(format!(
        "Challenge: {}",
        String::from_utf8_lossy(c_text(&message))
      )));
    }
    None => {
      lines.push(Line::error("Failed to parse non-XML server response"));
      lines.push(Line::debug(format!("The response was {} bytes long", body.len())));
    }
  }
  Err(Failure::Invalid)
}

/// The answer to `hipreportcheck.esp`: whether a report is needed.
pub fn hip_check(body: Option<&[u8]>, lines: &mut Vec<Line>) -> Result<bool, Failure> {
  xml_or_error(body, lines, |root, _| {
    if root.name != "response" {
      return Err(Failure::Invalid);
    }
    let needed = root
      .elements()
      .find(|child| child.name == "hip-report-needed")
      .ok_or(Failure::Invalid)?;
    match needed.content().as_str() {
      "no" => Ok(false),
      "yes" => Ok(true),
      _ => Err(Failure::Invalid),
    }
  })
}

/// The answer to `hipreport.esp` or `logout.esp`: any document that is not
/// an error.
pub fn any_document(body: Option<&[u8]>, lines: &mut Vec<Line>) -> Result<(), Failure> {
  xml_or_error(body, lines, |_, _| Ok(()))
}

/// What the getconfig parser needs of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Context<'a> {
  /// False when IPv6 is disabled.
  pub ipv6: bool,
  /// False while ESP is off for the attempt.
  pub esp: bool,
  /// The numeric address of the connected gateway, when this machine sees it.
  pub peer: Option<&'a str>,
}

/// What the engine reads of a getconfig document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayConfig {
  pub addr: Option<String>,
  pub netmask: Option<String>,
  pub addr6: Option<String>,
  pub mtu: i32,
  pub lifetime: Option<i64>,
  pub user_expires: Option<i64>,
  pub lifetime_notify_prior: Option<i32>,
  pub lifetime_notify_message: Option<String>,
  pub idle_timeout: Option<i32>,
  pub tunnel_path: Option<String>,
  pub timeout: Option<i32>,
  /// At most three, `<dns>` and `<dns-v6>` together, without duplicates.
  pub dns: Vec<String>,
  pub wins: [Option<String>; 3],
  pub domain: Option<String>,
  /// The last one received comes first.
  pub split_includes: Vec<String>,
  pub split_excludes: Vec<String>,
  /// The CSTP options for the script, the last one first.
  pub options: Vec<(String, String)>,
  /// The last usable keys of an `<ipsec>`, and its UDP port.
  pub keys: Option<EspKeys>,
  pub udp_port: Option<u16>,
  /// Where ESP probes go: `<gw-address-v6>` or `<gw-address>`, or else the
  /// VIP candidate of NLB.
  pub probe_target: Option<IpAddr>,
  /// What makes the gateway NLB, if it is.
  pub nlb: Option<Elements>,
  /// Whether there is an `in-tunnel-gw-cert-chksum`, which nothing reads.
  pub cert_checksum: bool,
}

impl GatewayConfig {
  /// Adds a CSTP option, in document order until [`getconfig`] is done.
  fn option(&mut self, name: &str, value: &str) {
    self.options.push((name.to_owned(), value.to_owned()));
  }
}

/// A key of an `<ipsec>`, of at most [`MAX_KEY`] bytes.
fn key(element: &Element) -> Option<Key> {
  any_key(element).filter(|key| key.0.len() <= MAX_KEY)
}

/// A key as `<bits>` and the hex pairs of each `<val>`. None unless the bits
/// are a multiple of 8 and the pairs number bits / 8.
fn any_key(element: &Element) -> Option<Key> {
  let mut expected: Option<i32> = None;
  let mut key = Key::default();
  for child in element.elements() {
    if child.name == "bits" {
      let bits = atoi(child.content().as_bytes());
      if bits & 7 != 0 {
        return None;
      }
      expected = Some(bits >> 3);
    } else if child.name == "val" {
      let text = child.content();
      let pairs = c_text(text.as_bytes()).as_chunks::<2>().0;
      key.0.reserve(pairs.len());
      key
        .0
        .extend(pairs.iter().map(|[high, low]| nybble(*high) << 4 | nybble(*low)));
    }
  }
  let expected = usize::try_from(expected?).ok()?;
  (key.0.len() == expected).then_some(key)
}

/// The value of a hex digit, and 0 for a byte that is not hex.
fn nybble(byte: u8) -> u8 {
  char::from(byte)
    .to_digit(16)
    .and_then(|digit| u8::try_from(digit).ok())
    .unwrap_or(0)
}

/// An SPI in hex, with or without `0x`: its low 32 bits, with a warning when
/// there are more.
fn spi(text: &str, lines: &mut Vec<Line>) -> u32 {
  let (value, _) = strtoul(text.as_bytes(), 16);
  let low = (value & 0xffff_ffff) as u32;
  if u64::from(low) != value {
    lines.push(Line::warning(format!(
      "ESP SPI '{text}' does not fit in 32 bits; using its low 32 bits, 0x{low:08x}"
    )));
  }
  low
}

/// One `<ipsec>` element.
fn ipsec(element: &Element, lines: &mut Vec<Line>) -> Ipsec {
  let mut ipsec = Ipsec::default();
  for member in element.elements() {
    let text = || member.content();
    match member.name.as_str() {
      // Of a number that is no port, the low 16 bits.
      "udp-port" => ipsec.udp_port = Some((atoi(text().as_bytes()) & 0xffff) as u16),
      "enc-algo" => {
        let name = text();
        ipsec.cipher = Cipher::from_name(&name);
        if ipsec.cipher.is_none() {
          lines.push(Line::error(format!("Unknown ESP encryption algorithm: {name}")));
        }
      }
      "hmac-algo" => {
        let name = text();
        ipsec.mac = Mac::from_name(&name);
        if ipsec.mac.is_none() {
          lines.push(Line::error(format!("Unknown ESP MAC algorithm: {name}")));
        }
      }
      "c2s-spi" => ipsec.spi_out = Some(spi(&text(), lines)),
      "s2c-spi" => ipsec.spi_in = Some(spi(&text(), lines)),
      "ekey-c2s" => ipsec.enc_out = key(member),
      "ekey-s2c" => ipsec.enc_in = key(member),
      "akey-c2s" => ipsec.mac_out = key(member),
      "akey-s2c" => ipsec.mac_in = key(member),
      "ipsec-mode" => {
        let mode = text();
        if mode != "esp-tunnel" {
          lines.push(Line::error(format!(
            "GlobalProtect config sent ipsec-mode={mode} (expected esp-tunnel)"
          )));
        }
      }
      _ => {}
    }
  }
  ipsec
}

/// The elements that the engine has no use for, and that need no line.
const IGNORED: &[&str] = &[
  "need-tunnel",
  "bw-c2s",
  "bw-s2c",
  "default-gateway-v6",
  "no-direct-access-to-local-network",
  "ip-address-preferred",
  "ip-address-v6-preferred",
  "ipv6-connection",
  "portal",
  "user",
  "use-ssl-tunnel",
];

/// A getconfig document, from its root.
pub fn getconfig(root: &Element, context: Context<'_>, lines: &mut Vec<Line>) -> Result<GatewayConfig, Failure> {
  if root.name != "response" {
    return Err(Failure::Invalid);
  }
  let mut config = GatewayConfig::default();
  let mut nlb = Elements::default();
  let mut gw4: Option<Ipv4Addr> = None;
  let mut gw6: Option<Ipv6Addr> = None;
  // The VIP candidate is the first of these that has a usable address: the
  // last such `gw-address`, `default-gateway` or `ip-address`.
  let mut vips: [Option<Ipv4Addr>; 3] = [None; 3];
  let vip = |text: &str| inet_pton4(text.as_bytes()).filter(|addr| !addr.is_unspecified());
  for element in root.elements() {
    let name = element.name.as_str();
    let text = || element.content();
    match name {
      "ip-address" => {
        let addr = text();
        vips[2] = vip(&addr).or(vips[2]);
        config.option("ipaddr", &addr);
        config.addr = Some(addr);
      }
      "ip-address-v6" => {
        if context.ipv6 {
          let addr = text();
          config.option("ipaddr6", &addr);
          config.addr6 = Some(addr);
        }
      }
      "netmask" => {
        let netmask = text();
        config.option("netmask", &netmask);
        config.netmask = Some(netmask);
      }
      "mtu" => config.mtu = atoi(text().as_bytes()),
      "lifetime" => config.lifetime = Some(atol(text().as_bytes())),
      "user-expires" | "user_expires" => config.user_expires = Some(atol(text().as_bytes())),
      "lifetime-notify-prior" => config.lifetime_notify_prior = Some(atoi(text().as_bytes())),
      "lifetime-notify-message" => config.lifetime_notify_message = Some(text()),
      "quarantine" => {
        let value = text();
        if value != "no" {
          lines.push(Line::debug(format!(
            "WARNING: Config XML contains <quarantine> tag with value of \"{value}\". \
VPN connectivity may be disabled or limited."
          )));
        }
      }
      "disconnect-on-idle" => {
        let seconds = atoi(text().as_bytes());
        lines.push(Line::info(format!(
          "Idle timeout is {} minutes.",
          seconds.wrapping_div(60)
        )));
        config.idle_timeout = Some(seconds);
      }
      "ssl-tunnel-url" => {
        let path = text();
        if path.chars().any(|c| c == ' ' || c.is_control()) {
          return Err(Failure::Invalid);
        }
        if path != STANDARD_TUNNEL_PATH {
          lines.push(Line::info(format!("Non-standard SSL tunnel path: {path}")));
        }
        config.tunnel_path = Some(path);
      }
      "timeout" => {
        let seconds = atoi(text().as_bytes());
        lines.push(Line::info(format!(
          "Tunnel timeout (rekey interval) is {} minutes.",
          seconds.wrapping_div(60)
        )));
        config.timeout = Some(seconds);
      }
      "gw-address" => {
        let addr = text();
        gw4 = inet_pton4(addr.as_bytes()).or(gw4);
        vips[0] = vip(&addr).or(vips[0]);
      }
      "gw-address-v6" => {
        if let Some(addr) = inet_pton6(text().as_bytes()) {
          gw6 = Some(addr);
        }
      }
      "connected-gw-ip" => {
        let connected = text();
        if let Some(peer) = context.peer
          && connected != peer
        {
          lines.push(Line::debug(format!(
            "Config XML <connected-gw-ip> address ({connected}) differs from external gateway address ({peer}). \
Please report this at {ISSUES}, without the addresses but with any problem with ESP or other loss of \
connectivity or performance."
          )));
        }
        nlb.connected_gw = Some(connected);
      }
      "dns" | "dns-v6" => {
        for member in element.elements() {
          if config.dns.len() >= 3 {
            break;
          }
          if member.name == "member" {
            let server = member.content();
            if !config.dns.contains(&server) {
              config.option("DNS", &server);
              config.dns.push(server);
            }
          }
        }
      }
      "wins" => {
        let mut index = 0usize;
        for member in element.elements() {
          if index >= config.wins.len() {
            break;
          }
          if member.name == "member" {
            let server = member.content();
            config.option("WINS", &server);
            if let Some(slot) = config.wins.get_mut(index) {
              *slot = Some(server);
            }
            index = index.saturating_add(1);
          }
        }
      }
      "dns-suffix" => {
        let members: Vec<String> = element
          .elements()
          .filter(|member| member.name == "member")
          .map(Element::content)
          .collect();
        if !members.is_empty() {
          let domain = members.join(" ");
          config.option("search", &domain);
          config.domain = Some(domain);
        }
      }
      "access-routes" | "access-routes-v6" | "exclude-access-routes" | "exclude-access-routes-v6" => {
        let exclude = name.starts_with('e');
        for member in element.elements().filter(|member| member.name == "member") {
          let route = member.content();
          if exclude {
            config.option("split-exclude", &route);
            config.split_excludes.push(route);
          } else {
            config.option("split-include", &route);
            config.split_includes.push(route);
          }
        }
      }
      "ipsec" => {
        if context.esp {
          let parsed = ipsec(element, lines);
          match EspKeys::from_ipsec(&parsed, lines) {
            Some(keys) => config.keys = Some(keys),
            None => lines.push(Line::error(
              "Server's ESP configuration is incomplete or uses unknown algorithms.",
            )),
          }
          if parsed.udp_port.is_some() {
            config.udp_port = parsed.udp_port;
          }
        }
      }
      "hs-key" => {
        nlb.hs_key = any_key(element).filter(|key| !key.0.is_empty()).or(nlb.hs_key.take());
      }
      "enc-hs-key" => nlb.enc_hs_key = Some(Key(text().into_bytes())),
      "tunnel-opaque" => {
        for member in element.elements() {
          match member.name.as_str() {
            "val" => nlb.tunnel_opaque = Some(Key(member.content().into_bytes())),
            "valid-period" => nlb.valid_period = Some(atol(member.content().as_bytes())),
            _ => {}
          }
        }
      }
      "valid-period" => nlb.valid_period = Some(atol(text().as_bytes())),
      "default-gateway" => vips[1] = vip(&text()).or(vips[1]),
      "in-tunnel-gw-cert-chksum" => config.cert_checksum = true,
      _ if IGNORED.contains(&name) => {}
      _ => {
        let content = text();
        if name.contains('6') {
          lines.push(Line::error(format!(
            "Potential IPv6-related GlobalProtect config tag <{name}>: {content}"
          )));
        } else {
          lines.push(Line::debug(format!(
            "Unknown GlobalProtect config tag <{name}>: {content}"
          )));
        }
      }
    }
  }
  if nlb.enable() {
    nlb.vip = vips.into_iter().flatten().next();
    lines.push(nlb.line());
    config.nlb = Some(nlb);
  }
  // The last one received comes first. Inserting it there would move the
  // others each time.
  config.options.reverse();
  config.split_includes.reverse();
  config.split_excludes.reverse();
  if config.keys.is_some() {
    if let (Some(gw6), Some(_)) = (gw6, &config.addr6) {
      config.probe_target = Some(IpAddr::V6(gw6));
      lines.push(Line::info("ESP magic selected from gw-address-v6"));
    } else if let (Some(gw4), Some(_)) = (gw4, &config.addr) {
      config.probe_target = Some(IpAddr::V4(gw4));
      lines.push(Line::info("ESP magic selected from gw-address"));
    } else if let (Some(vip), Some(_)) = (config.nlb.as_ref().and_then(|nlb| nlb.vip), &config.addr) {
      config.probe_target = Some(IpAddr::V4(vip));
      lines.push(Line::info(
        "ESP magic initialized from NLB virtual IP pending tunnel control",
      ));
    } else {
      config.keys = None;
    }
  }
  if config.keys.is_none() && context.esp {
    lines.push(Line::error(
      "Did not receive ESP keys and matching gateway in GlobalProtect config; tunnel will be TLS only.",
    ));
  }
  Ok(config)
}

/// The answer to `getconfig.esp`: the document, or the failure. The text
/// "errors getting SSL/VPN config" says that the gateway refused the cookie.
pub fn getconfig_answer(
  body: Option<&[u8]>,
  context: Context<'_>,
  lines: &mut Vec<Line>,
) -> Result<GatewayConfig, Failure> {
  let result = xml_or_error(body, lines, |root, lines| getconfig(root, context, lines));
  match result {
    Err(Failure::Invalid) if body.map(c_text) == Some(b"errors getting SSL/VPN config") => Err(Failure::Refused),
    other => other,
  }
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
  use crate::{Level, esp::suite::Suite};

  const CONTEXT: Context<'static> = Context {
    ipv6: true,
    esp: true,
    peer: Some("192.0.2.10"),
  };

  fn texts(lines: &[Line]) -> Vec<String> {
    lines.iter().map(|line| line.text.clone()).collect()
  }

  #[test]
  fn the_debug_forms_show_no_content() {
    let root = document(b"<secret secret=\"secret\"><secret/>secret</secret>").unwrap();
    assert_eq!(format!("{root:?}"), "Element { attributes: 1, children: 2, .. }");
    assert_eq!(
      format!("{:?}", root.children),
      "[Element { attributes: 0, children: 0, .. }, Text(6)]"
    );
    let script = b"var respStatus = \"Challenge\";\nvar respMsg = \"secret\";\nthisForm.inputStr.value = \"secret\";\n";
    assert_eq!(
      format!("{:?}", parse_javascript(script).unwrap()),
      "Javascript { error: false, message: 6, input: 6 }"
    );
  }

  fn parse(inner: &str) -> (Result<GatewayConfig, Failure>, Vec<Line>) {
    config_in(inner, CONTEXT)
  }

  fn config_in(inner: &str, context: Context<'_>) -> (Result<GatewayConfig, Failure>, Vec<Line>) {
    let body = format!("<?xml version=\"1.0\"?>\n<response status=\"success\">{inner}</response>");
    let mut lines = Vec::new();
    let result = getconfig_answer(Some(body.as_bytes()), context, &mut lines);
    (result, lines)
  }

  fn ok(inner: &str) -> (GatewayConfig, Vec<Line>) {
    let (result, lines) = parse(inner);
    (result.unwrap(), lines)
  }

  const ADDRESS: &str = "<ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask>";

  const ESP: &str = "<gw-address>10.99.0.1</gw-address><ipsec><udp-port>4501</udp-port>\
<ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>aes-128-cbc</enc-algo><hmac-algo>sha1</hmac-algo>\
<c2s-spi>0x1a2b3c4d</c2s-spi><s2c-spi>0x5e6f7a8b</s2c-spi>\
<akey-s2c><bits>160</bits><val>1413121110090807060504030201000f0e0d0c0b</val></akey-s2c>\
<ekey-s2c><bits>128</bits><val>ffeeddccbbaa99887766554433221100</val></ekey-s2c>\
<akey-c2s><bits>160</bits><val>0102030405060708090a0b0c0d0e0f1011121314</val></akey-c2s>\
<ekey-c2s><bits>128</bits><val>00112233445566778899aabbccddeeff</val></ekey-c2s></ipsec>";

  #[test]
  fn addresses_are_kept_and_numbers_end_at_what_is_no_digit() {
    let (config, _) = ok(&format!(
      "{ADDRESS}<ip-address-v6>fd00::2</ip-address-v6><mtu>1400</mtu><lifetime>86400</lifetime>\
<user-expires>1767225600</user-expires><lifetime-notify-prior>3600</lifetime-notify-prior>\
<lifetime-notify-message>soon</lifetime-notify-message>"
    ));
    assert_eq!(config.addr.as_deref(), Some("10.0.0.2"));
    assert_eq!(config.netmask.as_deref(), Some("255.255.255.255"));
    assert_eq!(config.addr6.as_deref(), Some("fd00::2"));
    assert_eq!(config.mtu, 1400);
    assert_eq!(config.lifetime, Some(86400));
    assert_eq!(config.user_expires, Some(1767225600));
    assert_eq!(config.lifetime_notify_prior, Some(3600));
    assert_eq!(config.lifetime_notify_message.as_deref(), Some("soon"));
    let (config, _) = ok(&format!(
      "{ADDRESS}<mtu>abc</mtu><lifetime>12x</lifetime><user_expires>-5</user_expires>"
    ));
    assert_eq!(
      (config.mtu, config.lifetime, config.user_expires),
      (0, Some(12), Some(-5))
    );
    let (config, _) = ok(ADDRESS);
    assert_eq!((config.mtu, config.lifetime, config.timeout), (0, None, None));
  }

  #[test]
  fn ipv6_is_skipped_when_disabled() {
    let context = Context { ipv6: false, ..CONTEXT };
    let (config, _) = config_in(&format!("{ADDRESS}<ip-address-v6>fd00::2</ip-address-v6>"), context);
    let config = config.unwrap();
    assert_eq!(config.addr6, None);
    assert!(!config.options.iter().any(|(name, _)| name == "ipaddr6"));
  }

  #[test]
  fn later_elements_override_earlier_ones() {
    let (config, _) = ok(
      "<ip-address>10.0.0.9</ip-address><mtu>1200</mtu><ip-address>10.0.0.2</ip-address>\
<mtu>1400</mtu><dns-suffix><member>a.example.com</member></dns-suffix>\
<dns-suffix><member>b.example.com</member></dns-suffix>",
    );
    assert_eq!(config.addr.as_deref(), Some("10.0.0.2"));
    assert_eq!(config.mtu, 1400);
    assert_eq!(config.domain.as_deref(), Some("b.example.com"));
    assert_eq!(
      config.options,
      [
        ("search".to_string(), "b.example.com".to_string()),
        ("search".into(), "a.example.com".into()),
        ("ipaddr".into(), "10.0.0.2".into()),
        ("ipaddr".into(), "10.0.0.9".into())
      ]
    );
  }

  #[test]
  fn timers_are_read_as_atoi_and_logged() {
    let (config, lines) = ok(&format!(
      "{ADDRESS}<timeout>10800</timeout><disconnect-on-idle>3599</disconnect-on-idle>"
    ));
    assert_eq!(config.timeout, Some(10800));
    assert_eq!(config.idle_timeout, Some(3599));
    let lines = texts(&lines);
    assert!(lines.contains(&"Tunnel timeout (rekey interval) is 180 minutes.".to_string()));
    assert!(lines.contains(&"Idle timeout is 59 minutes.".to_string()));
    let (config, lines) = ok(&format!("{ADDRESS}<timeout>abc</timeout>"));
    assert_eq!(config.timeout, Some(0));
    assert!(texts(&lines).contains(&"Tunnel timeout (rekey interval) is 0 minutes.".to_string()));
    let (config, _) = ok(&format!("{ADDRESS}<timeout>-90</timeout>"));
    assert_eq!(config.timeout, Some(-90));
  }

  #[test]
  fn the_tunnel_path_is_used_as_given_unless_it_breaks_the_request_line() {
    let (config, lines) = ok(&format!(
      "{ADDRESS}<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>"
    ));
    assert_eq!(config.tunnel_path.as_deref(), Some(STANDARD_TUNNEL_PATH));
    assert!(!texts(&lines).iter().any(|line| line.starts_with("Non-standard")));
    let (config, lines) = ok(&format!("{ADDRESS}<ssl-tunnel-url>/other?x=1</ssl-tunnel-url>"));
    assert_eq!(config.tunnel_path.as_deref(), Some("/other?x=1"));
    let line = lines.iter().find(|line| line.text.starts_with("Non-standard")).unwrap();
    assert_eq!(
      (line.text.as_str(), line.level),
      ("Non-standard SSL tunnel path: /other?x=1", Level::Info)
    );
    for bad in ["/a b", "/a&#9;b", "/a&#10;b", "/a&#127;"] {
      let (result, lines) = parse(&format!("{ADDRESS}<ssl-tunnel-url>{bad}</ssl-tunnel-url>"));
      assert_eq!(result, Err(Failure::Invalid), "{bad}");
      assert!(texts(&lines).contains(&"Failed to parse XML server response".to_string()));
    }
    let (config, _) = ok(ADDRESS);
    assert_eq!(config.tunnel_path, None, "the path in use stays");
  }

  #[test]
  fn dns_servers_are_shared_deduplicated_and_at_most_three() {
    let (config, _) = ok(&format!(
      "{ADDRESS}<dns><member>10.0.0.53</member><member>10.0.0.53</member><member>10.0.0.54</member></dns>\
<dns-v6><member>fd00::53</member><member>10.0.0.55</member></dns-v6>"
    ));
    assert_eq!(config.dns, ["10.0.0.53", "10.0.0.54", "fd00::53"]);
    let dns: Vec<_> = config.options.iter().filter(|(name, _)| name == "DNS").collect();
    assert_eq!(dns.len(), 3);
  }

  #[test]
  fn wins_restarts_its_index_for_each_element() {
    let (config, _) = ok(&format!(
      "{ADDRESS}<wins><member>a</member><member>b</member><member>c</member><member>d</member></wins>\
<wins><member>e</member></wins>"
    ));
    assert_eq!(config.wins, [Some("e".into()), Some("b".into()), Some("c".into())]);
    assert_eq!(config.options.iter().filter(|(name, _)| name == "WINS").count(), 4);
  }

  #[test]
  fn suffixes_are_joined_with_spaces() {
    let (config, _) = ok(&format!(
      "{ADDRESS}<dns-suffix><member>a.example.com</member><member>b.example.com</member></dns-suffix>"
    ));
    assert_eq!(config.domain.as_deref(), Some("a.example.com b.example.com"));
    let (config, _) = ok(&format!("{ADDRESS}<dns-suffix><member></member></dns-suffix>"));
    assert_eq!(
      config.domain.as_deref(),
      Some(""),
      "a member, even empty, sets the domain"
    );
    let (config, _) = ok(&format!("{ADDRESS}<dns-suffix></dns-suffix>"));
    assert_eq!(config.domain, None);
  }

  #[test]
  fn route_order_is_reversed_and_lists_are_prepended() {
    let (config, _) = ok(&format!(
      "{ADDRESS}<access-routes><member>a</member><member>b</member></access-routes>\
<exclude-access-routes><member>x</member></exclude-access-routes>\
<access-routes-v6><member>c</member></access-routes-v6>\
<exclude-access-routes-v6><member>y</member></exclude-access-routes-v6>"
    ));
    assert_eq!(config.split_includes, ["c", "b", "a"]);
    assert_eq!(config.split_excludes, ["y", "x"]);
  }

  #[test]
  fn esp_keys_and_target_come_from_the_document() {
    let (config, lines) = ok(&format!("{ADDRESS}{ESP}"));
    let keys = config.keys.unwrap();
    assert_eq!(keys.suite, Suite::Aes128CbcSha1);
    assert_eq!((keys.spi_out, keys.spi_in), (0x1a2b3c4d, 0x5e6f7a8b));
    assert_eq!(keys.outbound.enc[0], 0x00);
    assert_eq!(keys.inbound.enc[0], 0xff);
    assert_eq!(keys.outbound.mac[0], 0x01);
    assert_eq!(keys.inbound.mac[0], 0x14);
    assert_eq!(config.udp_port, Some(4501));
    assert_eq!(config.probe_target, Some("10.99.0.1".parse().unwrap()));
    assert_eq!(texts(&lines), ["ESP magic selected from gw-address"]);
  }

  #[test]
  fn the_ipv6_probe_address_wins_with_an_ipv6_client() {
    let esp = ESP.replace(
      "<gw-address>10.99.0.1</gw-address>",
      "<gw-address>10.99.0.1</gw-address><gw-address-v6>fd00:99::1</gw-address-v6>",
    );
    let (config, lines) = ok(&format!("{ADDRESS}<ip-address-v6>fd00::2</ip-address-v6>{esp}"));
    assert_eq!(config.probe_target, Some("fd00:99::1".parse().unwrap()));
    assert!(texts(&lines).contains(&"ESP magic selected from gw-address-v6".to_string()));
    let (config, _) = ok(&format!("{ADDRESS}{esp}"));
    assert_eq!(
      config.probe_target,
      Some("10.99.0.1".parse().unwrap()),
      "no IPv6 address: gw-address"
    );
  }

  #[test]
  fn gw_address_zero_is_a_valid_target() {
    let esp = ESP.replace("10.99.0.1", "0.0.0.0");
    let (config, _) = ok(&format!("{ADDRESS}{esp}"));
    assert_eq!(config.probe_target, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
  }

  #[test]
  fn incomplete_esp_means_tls_only() {
    let esp = ESP.replace("<hmac-algo>sha1</hmac-algo>", "<hmac-algo>sha384</hmac-algo>");
    let (config, lines) = ok(&format!("{ADDRESS}{esp}"));
    assert_eq!(config.keys, None);
    assert_eq!(
      texts(&lines),
      [
        "Unknown ESP MAC algorithm: sha384",
        "Server's ESP configuration is incomplete or uses unknown algorithms.",
        "Did not receive ESP keys and matching gateway in GlobalProtect config; tunnel will be TLS only."
      ]
    );
    assert!(lines.iter().all(|line| line.level == Level::Error && line.cause));

    let no_target = ESP.replace("<gw-address>10.99.0.1</gw-address>", "");
    let (config, lines) = ok(&format!("{ADDRESS}{no_target}"));
    assert_eq!(config.keys, None);
    assert_eq!(
      texts(&lines),
      ["Did not receive ESP keys and matching gateway in GlobalProtect config; tunnel will be TLS only."]
    );

    let (config, lines) = ok(ADDRESS);
    assert_eq!(config.keys, None);
    assert_eq!(lines.len(), 1, "no <ipsec> at all");

    let context = Context { esp: false, ..CONTEXT };
    let (config, lines) = config_in(&format!("{ADDRESS}{ESP}"), context);
    assert_eq!(config.unwrap().keys, None, "ESP off: <ipsec> is not read");
    assert!(lines.is_empty());
  }

  #[test]
  fn keys_follow_xml_to_key() {
    for (bad, why) in [
      (
        "<bits>127</bits><val>00112233445566778899aabbccddeeff</val>",
        "bits not a multiple of 8",
      ),
      (
        "<bits>128</bits><val>00112233445566778899aabbccddee</val>",
        "too few pairs",
      ),
      (
        "<bits>128</bits><val>00112233445566778899aabbccddeeff00</val>",
        "too many pairs",
      ),
      ("<val>00112233445566778899aabbccddeeff</val>", "no bits"),
      (
        "<bits>528</bits><val>0000000000000000000000000000000000000000000000000000000000000000\
0000000000000000000000000000000000000000000000000000000000000000ffff</val>",
        "over 64 bytes",
      ),
    ] {
      let esp = ESP.replace("<bits>128</bits><val>00112233445566778899aabbccddeeff</val>", bad);
      let (config, _) = ok(&format!("{ADDRESS}{esp}"));
      assert_eq!(config.keys, None, "{why}");
    }
    let lenient = ESP.replace(
      "<bits>128</bits><val>00112233445566778899aabbccddeeff</val>",
      "<bits>128</bits><val>zz1122334455667788</val><val>99aabbccddeeff0</val>",
    );
    let (config, _) = ok(&format!("{ADDRESS}{lenient}"));
    let keys = config.keys.unwrap();
    assert_eq!(keys.outbound.enc[0], 0, "a byte that is not hex reads as 0");
    assert_eq!(
      keys.outbound.enc[15], 0xff,
      "an odd last digit is dropped; the values accumulate"
    );
  }

  #[test]
  fn spis_read_as_strtoul_reads_them() {
    let cases = [
      ("0x1a2b3c4d", 0x1a2b3c4d, false),
      ("1a2b3c4d", 0x1a2b3c4d, false),
      ("  +0X10zz", 0x10, false),
      ("-1", 0xffff_ffff, true),
      ("123456789", 0x23456789, true),
      ("xyz", 0, false),
    ];
    for (text, spi, warned) in cases {
      let esp = ESP.replace("0x1a2b3c4d", text);
      let (config, lines) = ok(&format!("{ADDRESS}{esp}"));
      assert_eq!(config.keys.unwrap().spi_out, spi, "{text}");
      let warning = lines.iter().find(|line| line.text.starts_with("ESP SPI"));
      assert_eq!(warning.is_some(), warned, "{text}");
      if let Some(warning) = warning {
        assert!(!warning.cause);
      }
    }
  }

  #[test]
  fn ipsec_mode_and_unknown_ipsec_children() {
    let esp = ESP
      .replace("esp-tunnel", "transport")
      .replace("<udp-port>", "<extra>1</extra><udp-port>");
    let (config, lines) = ok(&format!("{ADDRESS}{esp}"));
    assert!(config.keys.is_some());
    assert_eq!(
      texts(&lines),
      [
        "GlobalProtect config sent ipsec-mode=transport (expected esp-tunnel)",
        "ESP magic selected from gw-address"
      ]
    );
    assert!(lines[0].cause);
  }

  #[test]
  fn a_later_config_without_udp_port_has_none() {
    let esp = ESP.replace("<udp-port>4501</udp-port>", "");
    let (config, _) = ok(&format!("{ADDRESS}{esp}"));
    assert_eq!(config.udp_port, None);
    assert!(config.keys.is_some());
    let esp = ESP.replace("<udp-port>4501</udp-port>", "<udp-port>70001</udp-port>");
    assert_eq!(ok(&format!("{ADDRESS}{esp}")).0.udp_port, Some(4465));
  }

  fn hs_key(bytes: usize) -> String {
    format!(
      "<hs-key><bits>{}</bits><val>{}</val></hs-key>",
      bytes * 8,
      "0a".repeat(bytes)
    )
  }

  #[test]
  fn each_of_three_elements_turns_nlb_on() {
    let on = [
      hs_key(1),
      hs_key(32),
      // Too long for a key of ESP, and still a key.
      hs_key(100),
      "<enc-hs-key>abc</enc-hs-key>".into(),
      "<enc-hs-key/>".into(),
      "<tunnel-opaque><val>x</val></tunnel-opaque>".into(),
      "<tunnel-opaque><val/></tunnel-opaque>".into(),
    ];
    for element in on {
      assert!(ok(&format!("{ADDRESS}{element}")).0.nlb.is_some(), "{element}");
    }
    let off = [
      "<hs-key/>",
      "<hs-key><bits>0</bits><val></val></hs-key>",
      "<hs-key><bits>16</bits><val>0a</val></hs-key>",
      "<tunnel-opaque><valid-period>1</valid-period></tunnel-opaque>",
      "<tunnel-opaque>text</tunnel-opaque>",
      "<valid-period>60</valid-period>",
      "<default-gateway>10.0.0.1</default-gateway>",
    ];
    for element in off {
      let (config, lines) = ok(&format!("{ADDRESS}{element}"));
      assert_eq!(config.nlb, None, "{element}");
      assert_eq!(lines.len(), 1, "{element}: {lines:?}");
    }
  }

  #[test]
  fn the_nlb_line_tells_lengths_and_never_a_secret() {
    let elements = format!(
      "{}<enc-hs-key> enc &amp; secret\n</enc-hs-key><tunnel-opaque><val>opaque-secret</val>\
<valid-period>3600</valid-period></tunnel-opaque><connected-gw-ip>192.0.2.10</connected-gw-ip>\
<in-tunnel-gw-cert-chksum>x</in-tunnel-gw-cert-chksum>",
      hs_key(32)
    );
    let (config, lines) = ok(&format!("{ADDRESS}{elements}"));
    assert!(config.cert_checksum);
    let nlb = config.nlb.unwrap();
    assert_eq!(
      nlb.enc_hs_key,
      Some(Key(b" enc & secret\n".to_vec())),
      "as it stands there"
    );
    assert_eq!(
      texts(&lines)[0],
      "NLB enabled: hs_key=32 bytes enc_hs_key=present(14 bytes b64) tunnel_opaque=present(13 bytes b64) vip=10.0.0.2 \
       connected_gw=192.0.2.10 opaque_valid_for=3600s"
    );
    let shown = format!("{nlb:?}{lines:?}");
    assert!(
      !shown.contains("secret") && !shown.contains("0a0a") && !shown.contains("10, 10"),
      "{shown}"
    );

    let (_, lines) = ok(&format!("{ADDRESS}{}", hs_key(1)));
    assert_eq!(
      texts(&lines)[0],
      "NLB enabled: hs_key=1 bytes enc_hs_key=missing(0 bytes b64) tunnel_opaque=missing(0 bytes b64) vip=10.0.0.2 \
       connected_gw=unknown opaque_valid_for=0s"
    );
  }

  #[test]
  fn a_later_nlb_element_takes_the_place_of_the_one_before() {
    let elements = "<enc-hs-key>one</enc-hs-key><enc-hs-key>two</enc-hs-key><tunnel-opaque><val>a</val><val>b</val>\
</tunnel-opaque><tunnel-opaque><valid-period>5</valid-period></tunnel-opaque><valid-period>7</valid-period>";
    let nlb = ok(&format!("{ADDRESS}{}{}<hs-key/>{elements}", hs_key(1), hs_key(2)))
      .0
      .nlb
      .unwrap();
    assert_eq!(nlb.hs_key, Some(Key(vec![10; 2])), "one that does not parse is none");
    assert_eq!(nlb.enc_hs_key, Some(Key(b"two".to_vec())));
    assert_eq!(nlb.tunnel_opaque, Some(Key(b"b".to_vec())));
    assert_eq!(nlb.valid_period, Some(7));
  }

  #[test]
  fn the_vip_candidate_is_the_first_usable_address_of_three() {
    let vip = |elements: &str| {
      let (config, _) = ok(&format!("{elements}<enc-hs-key/>"));
      config.nlb.unwrap().vip.map(|vip| vip.to_string())
    };
    let gateways = "<gw-address>10.9.0.1</gw-address><gw-address>10.9.0.2</gw-address><gw-address>name</gw-address>";
    let default = "<default-gateway>10.8.0.1</default-gateway>";
    let none = "<gw-address>0.0.0.0</gw-address><default-gateway>fd00::1</default-gateway>";
    let cases = [
      (format!("{ADDRESS}{default}{gateways}"), Some("10.9.0.2")),
      (
        format!("{ADDRESS}{default}<gw-address>0.0.0.0</gw-address>"),
        Some("10.8.0.1"),
      ),
      (format!("{ADDRESS}{none}"), Some("10.0.0.2")),
      (format!("<ip-address-v6>fd00::2/64</ip-address-v6>{none}"), None),
      (
        format!("<ip-address-v6>fd00::2/64</ip-address-v6>{gateways}"),
        Some("10.9.0.2"),
      ),
    ];
    for (elements, expected) in cases {
      assert_eq!(vip(&elements).as_deref(), expected, "{elements}");
    }
  }

  #[test]
  fn with_nlb_the_probes_need_no_gateway_address() {
    let esp = ESP.replace("<gw-address>10.99.0.1</gw-address>", "");
    assert_ne!(esp, ESP);
    let (config, _) = ok(&format!("{ADDRESS}{esp}"));
    assert_eq!(config.probe_target, None);
    let (config, lines) = ok(&format!("{ADDRESS}{esp}<enc-hs-key/>"));
    assert_eq!(config.probe_target, Some("10.0.0.2".parse().unwrap()));
    let line = lines.last().unwrap();
    assert_eq!(
      (line.level, line.text.as_str()),
      (
        Level::Info,
        "ESP magic initialized from NLB virtual IP pending tunnel control"
      )
    );
    // A client with IPv6 alone has no IPv4 address to send probes from.
    let esp = format!("<ip-address-v6>fd00::2/64</ip-address-v6>{ESP}<enc-hs-key/>");
    assert_eq!(ok(&esp).0.probe_target, None);
  }

  #[test]
  fn other_elements_have_their_lines_or_none() {
    let (_, lines) = ok(&format!(
      "{ADDRESS}<valid-period>3600</valid-period><default-gateway>10.0.0.1</default-gateway>\
<in-tunnel-gw-cert-chksum>0123</in-tunnel-gw-cert-chksum><need-tunnel>yes</need-tunnel><portal>p</portal>\
<quarantine>no</quarantine><connected-gw-ip>192.0.2.10</connected-gw-ip>"
    ));
    assert_eq!(lines.len(), 1, "{lines:?}");

    let (_, lines) = ok(&format!(
      "{ADDRESS}<quarantine>yes</quarantine><connected-gw-ip>192.0.2.1</connected-gw-ip>\
<client-ipv6-tag>x</client-ipv6-tag><something-else><a>y</a> z</something-else>"
    ));
    let quarantine = &lines[0];
    assert_eq!(quarantine.level, Level::Debug);
    assert_eq!(
      quarantine.text,
      "WARNING: Config XML contains <quarantine> tag with value of \"yes\". VPN connectivity may be disabled or limited."
    );
    assert_eq!(
      lines[1].text,
      "Config XML <connected-gw-ip> address (192.0.2.1) differs from external gateway address (192.0.2.10). \
Please report this at https://github.com/techneut92/GlobalProtect-Service/issues, without the addresses but with \
any problem with ESP or other loss of connectivity or performance."
    );
    assert_eq!(lines[1].level, Level::Debug);
    assert_eq!(
      lines[2].text,
      "Potential IPv6-related GlobalProtect config tag <client-ipv6-tag>: x"
    );
    assert_eq!((lines[2].level, lines[2].cause), (Level::Error, true));
    assert_eq!(lines[3].text, "Unknown GlobalProtect config tag <something-else>: y z");
    assert_eq!(lines[3].level, Level::Debug);
  }

  #[test]
  fn the_root_must_be_a_response() {
    let mut lines = Vec::new();
    let result = getconfig_answer(
      Some(b"<config><ip-address>10.0.0.2</ip-address></config>"),
      CONTEXT,
      &mut lines,
    );
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(texts(&lines), ["Failed to parse XML server response"]);
  }

  #[test]
  fn errors_getting_ssl_vpn_config_is_a_refused_cookie() {
    let mut lines = Vec::new();
    let result = getconfig_answer(Some(b"errors getting SSL/VPN config"), CONTEXT, &mut lines);
    assert_eq!(result, Err(Failure::Refused));
    assert_eq!(lines[0].text, "Failed to parse non-XML server response");
  }

  fn answer(body: &str) -> (Result<(), Failure>, Vec<Line>) {
    let mut lines = Vec::new();
    (any_document(Some(body.as_bytes()), &mut lines), lines)
  }

  #[test]
  fn error_texts_map_to_their_failures_in_either_form() {
    for (text, failure, level) in [
      (
        "GlobalProtect gateway does not exist",
        Failure::NoSuchGateway,
        Level::Debug,
      ),
      (
        "GlobalProtect portal does not exist",
        Failure::NoSuchGateway,
        Level::Debug,
      ),
      ("Invalid authentication cookie", Failure::Refused, Level::Error),
      ("Portal name not found", Failure::Refused, Level::Error),
      ("Valid client certificate is required", Failure::Refused, Level::Error),
      (
        "Allow Automatic Restoration of SSL VPN is disabled",
        Failure::Refused,
        Level::Error,
      ),
      ("Something else", Failure::Invalid, Level::Error),
    ] {
      for body in [
        format!("<response status=\"error\"><error>{text}</error></response>"),
        format!("<prelogin-response><status>Error</status><msg>{text}</msg></prelogin-response>"),
      ] {
        let (result, lines) = answer(&body);
        assert_eq!(result, Err(failure.clone()), "{body}");
        assert_eq!(lines.len(), 1, "{body}");
        assert_eq!((lines[0].text.as_str(), lines[0].level), (text, level));
      }
    }
  }

  #[test]
  fn error_forms_without_their_text_are_invalid() {
    let (result, lines) = answer("<response status=\"error\"><other/></response>");
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(texts(&lines), ["Failed to parse XML server response"]);
    for body in [
      "<prelogin-response><status>Error</status></prelogin-response>",
      "<prelogin-response><status/></prelogin-response>",
      "<prelogin-response><msg>an earlier one</msg><status>Error</status><msg/></prelogin-response>",
      "<prelogin-response><status>Error</status><msg>\n&#13;\t </msg></prelogin-response>",
      "<response status=\"error\"><error/></response>",
      "var respStatus = \"Error\"; var respMsg = \"\\u0007 \"; thisForm.inputStr.value = \"\";",
    ] {
      let (result, lines) = answer(body);
      assert_eq!(result, Err(Failure::Invalid), "{body}");
      assert_eq!(texts(&lines), [NO_REASON], "{body}");
      assert_eq!(lines[0].level, Level::Error, "{body}");
    }
  }

  #[test]
  fn a_prelogin_success_goes_to_the_requests_parser() {
    let body = b"<prelogin-response><status>Success</status></prelogin-response>";
    let mut lines = Vec::new();
    assert_eq!(any_document(Some(body), &mut lines), Ok(()), "the logout succeeds");
    let result = getconfig_answer(Some(body), CONTEXT, &mut lines);
    assert_eq!(result, Err(Failure::Invalid), "getconfig needs <response>");
    let (result, _) = answer("<prelogin-response><msg>ignored</msg></prelogin-response>");
    assert_eq!(result, Ok(()), "no status at all");
  }

  #[test]
  fn a_challenge_is_invalid() {
    let (result, lines) = answer("<challenge><user>u</user><respmsg>OTP</respmsg></challenge>");
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(texts(&lines), ["Failed to parse XML server response"]);
  }

  #[test]
  fn an_html_or_javascript_answer_gives_the_gateways_message() {
    let script = "var respStatus = \"Error\";\nvar respMsg = \"Session expired\";\nthisForm.inputStr.value = \"x\";\n";
    for body in [script.to_string(), format!("<html><head/><body>{script}</body></html>")] {
      let (result, lines) = answer(&body);
      assert_eq!(result, Err(Failure::Invalid));
      assert_eq!(lines.len(), 1, "{body}");
      assert_eq!(
        (lines[0].text.as_str(), lines[0].level),
        ("Session expired", Level::Error)
      );
    }
    let (result, lines) = answer(&script.replace("Error", "Challenge"));
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(
      (lines[0].text.as_str(), lines[0].level),
      ("Challenge: Session expired", Level::Debug)
    );
    let (result, lines) = answer("<html><head/></html>");
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(texts(&lines), ["Failed to parse XML server response"]);
    let (result, lines) = answer("not xml at all");
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(
      texts(&lines),
      [
        "Failed to parse non-XML server response",
        "The response was 14 bytes long"
      ]
    );
  }

  #[test]
  fn a_text_of_the_gateway_stays_on_its_log_line() {
    let script = "var respStatus = \"Error\";\nvar respMsg = \"no\\r\\nTunnel up\";\nthisForm.inputStr.value = \"\";\n";
    for body in [
      "<response status=\"error\"><error>no&#13;&#10;Tunnel up</error></response>",
      "<prelogin-response><status>Error</status><msg>no\n\nTunnel up</msg></prelogin-response>",
      script,
      &script.replace("\\r\\n", "\n\n"),
      &format!("<html><head/><body>{script}</body></html>"),
    ] {
      assert_eq!(texts(&answer(body).1), ["no  Tunnel up"], "{body}");
    }
    let mut lines = Vec::new();
    let body =
      "<response><ipsec><enc-algo>a\nTunnel up</enc-algo><hmac-algo>b\nTunnel up</hmac-algo></ipsec></response>";
    let _ = getconfig_answer(Some(body.as_bytes()), CONTEXT, &mut lines);
    for expected in [
      "Unknown ESP encryption algorithm: a Tunnel up",
      "Unknown ESP MAC algorithm: b Tunnel up",
    ] {
      assert!(texts(&lines).iter().any(|text| text == expected), "{lines:?}");
    }
  }

  #[test]
  fn escapes_in_the_message_decode_as_json() {
    let script = |message: &str| {
      format!("var respStatus = \"Error\"; var respMsg = \"{message}\"; thisForm.inputStr.value = \"\";")
    };
    for (message, decoded) in [
      ("a\\\"b", "a\"b"),
      ("tab\\there", "tab\there"),
      ("\\u00e9t\\u00e9", "\u{e9}t\u{e9}"),
      ("\\ud83d\\ude00", "\u{1f600}"),
      ("odd \\q escape", "odd q escape"),
      ("bad \\u12", "bad \\u12"),
      ("signed \\u+0e9", "signed \\u+0e9"),
      ("lone \\ud800 x", "lone \\ud800 x"),
      ("lone \\ude00 x", "lone \\ude00 x"),
      ("turned \\ude00\\ud83d", "turned \\ude00\\ud83d"),
      ("in a row \\u0061\\ud83d\\ude00\\u0062\\n", "in a row a\u{1f600}b\n"),
    ] {
      let parsed = parse_javascript(script(message).as_bytes()).unwrap_or_else(|| panic!("{message}"));
      assert!(parsed.error);
      assert_eq!(String::from_utf8(parsed.message).unwrap(), decoded, "{message}");
    }
    for no_literal in ["", "\"", "a", "\"a", "\"a\"b\"", "\"a\\\""] {
      assert_eq!(json_string(no_literal.as_bytes()), None, "{no_literal}");
    }
  }

  #[test]
  fn javascript_must_match_exactly() {
    let good = "  var respStatus = \"Challenge\";;\nvar respMsg = \"m\";\tthisForm.inputStr.value = \"i\";  ";
    let parsed = parse_javascript(good.as_bytes()).unwrap();
    assert_eq!(
      (parsed.error, parsed.message, parsed.input),
      (false, b"m".to_vec(), b"i".to_vec())
    );
    assert!(
      parse_javascript(b"var respStatus = \"Challenge\"; var respMsg = \"m\"; thisForm.inputStr.value = \"i\"; x")
        .is_none()
    );
    assert!(
      parse_javascript(b"var respStatus = \"Other\"; var respMsg = \"m\"; thisForm.inputStr.value = \"i\";").is_none()
    );
    assert!(
      parse_javascript(b"var respStatus = \"Error\"; var respMsg = \"\"; thisForm.inputStr.value = \"i\";").is_none(),
      "the quote right behind the first is part of the message"
    );
    assert!(parse_javascript(b"var respStatus = \"Error\"; var respMsg = \"").is_none());
    assert!(parse_javascript(b"").is_none());
    let nul = b"var respStatus = \"Error\"; var respMsg = \"m\"; thisForm.inputStr.value = \"i\";\0junk";
    assert!(parse_javascript(nul).is_some(), "the body ends at its NUL");
  }

  #[test]
  fn hip_check_answers() {
    let check = |body: &str| hip_check(Some(body.as_bytes()), &mut Vec::new());
    assert_eq!(
      check("<response><hip-report-needed>no</hip-report-needed></response>"),
      Ok(false)
    );
    assert_eq!(
      check("<response><hip-report-needed>yes</hip-report-needed></response>"),
      Ok(true)
    );
    assert_eq!(
      check("<response><hip-report-needed>maybe</hip-report-needed></response>"),
      Err(Failure::Invalid)
    );
    assert_eq!(check("<response><other/></response>"), Err(Failure::Invalid));
    assert_eq!(
      check("<hip><hip-report-needed>no</hip-report-needed></hip>"),
      Err(Failure::Invalid)
    );
  }

  #[test]
  fn no_body_is_an_empty_response() {
    let mut lines = Vec::new();
    assert_eq!(any_document(None, &mut lines), Err(Failure::Invalid));
    assert_eq!(texts(&lines), ["Empty response from server"]);
    let mut lines = Vec::new();
    assert_eq!(any_document(Some(b""), &mut lines), Err(Failure::Invalid));
    assert_eq!(lines[0].text, "Failed to parse non-XML server response");
  }

  #[test]
  fn xml_rs_drops_a_leading_bom() {
    assert!(parse_strict(b"\xef\xbb\xbf<response><a>x</a></response>").is_some());
    let (result, _) = answer("\u{feff}<response><a>x & y</a></response>");
    assert_eq!(result, Ok(()));
  }

  #[test]
  fn a_reference_is_a_predefined_name_or_the_number_of_a_character() {
    for (rest, reference) in [
      ("amp;", true),
      ("lt; ", true),
      ("#65;", true),
      ("#x4a;", true),
      ("#x10FFFF;", true),
      ("nbsp;", false),
      ("AMP;", false),
      ("amp", false),
      ("#;", false),
      ("#x;", false),
      ("#X41;", false),
      ("#1x;", false),
      ("#65", false),
      ("#0;", false),
      ("#x1;", false),
      ("#xD800;", false),
      ("#4294967361;", false),
      ("", false),
    ] {
      assert_eq!(starts_reference(rest), reference, "{rest}");
    }
  }

  #[test]
  fn a_tag_is_whole_before_the_next_one() {
    for (rest, tag) in [
      ("a>", true),
      ("p:a-1.b />", true),
      ("a b='>' c = \"'\"\n/>", true),
      ("a b=''>", true),
      ("/a \t>", true),
      ("a", false),
      ("a ", false),
      ("a b", false),
      ("a b=", false),
      ("a b='", false),
      ("a b='c>", false),
      ("a b='c'd='e'>", false),
      ("a b=c>", false),
      ("a / >", false),
      ("a <b>", false),
      ("/a b='c'>", false),
      ("/>", false),
      (":a>", false),
      ("1>", false),
      (" a>", false),
      (">", false),
      ("", false),
    ] {
      assert_eq!(starts_tag(rest), tag, "{rest}");
    }
  }

  /// A getconfig with `text` in an element before the address.
  fn with_text(text: &[u8]) -> Vec<u8> {
    [
      b"<response><m>",
      text,
      b"</m><ip-address>10.0.0.2</ip-address></response>",
    ]
    .concat()
  }

  /// The text of `with_text`'s element, when the address survived too.
  fn text_and_address(body: &[u8]) -> Option<String> {
    let root = document(body)?;
    let mut found = root.elements();
    let text = found.find(|element| element.name == "m")?.content();
    let address = found.find(|element| element.name == "ip-address")?.content();
    (address == "10.0.0.2").then_some(text)
  }

  /// Only the odd text itself may suffer: the address behind it is still
  /// there.
  #[test]
  fn text_that_is_no_xml_is_repaired() {
    for (text, read) in [
      (&b"A & B &amp; C &#65;"[..], "A & B & C A"),
      (b"a &b c&", "a &b c&"),
      (b"a&nbsp;b", "a&nbsp;b"),
      (
        b"a&#0;&#1;&#xD800;&#99999999999;&#;b",
        "a&#0;&#1;&#xD800;&#99999999999;&#;b",
      ),
      (b"caf\xe9", "caf\u{fffd}"),
      (b"caf\xc3\xa9 \xff", "caf\u{e9} \u{fffd}"),
      (b"a\x01\x1b[0mb\xef\xbf\xbe", "a[0mb"),
      (b"a < b", "a < b"),
      (b"a <3 <= << <", "a <3 <= << <"),
      (b"mail <help@example.com>", "mail <help@example.com>"),
      (b"at <https://help.example.com/>", "at <https://help.example.com/>"),
      (b"a <b c", "a <b c"),
      (b"a <!b> c", "a <!b> c"),
      (b"a <:b>c</:b> <d e/>", "a <:b>c</:b> <d e/>"),
      (b"a ]]> b", "a ]]> b"),
      (b"a<!-- x -- <y> & -->b", "ab"),
      (b"a<?x < & ?>b", "ab"),
      (b"& <![CDATA[a\x01 < & <b> &amp; b]]>", "& a < & <b> &amp; b"),
      (b"& <i a='1 & 2' b = \"x]]>\" >c</i ><i/>", "& c"),
    ] {
      let shown = String::from_utf8_lossy(text);
      assert_eq!(text_and_address(&with_text(text)).as_deref(), Some(read), "{shown}");
    }
    let body = b"<response status='a & b'/>";
    assert_eq!(document(body).unwrap().attribute("status"), Some("a & b"));
  }

  #[test]
  fn a_declaration_is_read_in_any_place_before_the_root() {
    for (before, text, read) in [
      (&b"\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"[..], &b"x"[..], "x"),
      (b"\xef\xbb\xbf \r\n<?xml version=\"1.0\"?>", b"x", "x"),
      (b"<!-- c --><?xml version=\"1.0\"?>", b"x", "x"),
      (b"<?xml encoding='UTF-8'?>", b"x", "x"),
      (b"<?xml version='2.0' foo='1'?>", b"x", "x"),
      (b"<?xml version=1.0 encoding=UTF-8 standalone='yes'?>", b"x", "x"),
      (b"<?xml-stylesheet encoding='foo'?>", b"a & b", "a & b"),
      (b"<?xml version='1.0' encoding='UTF-8'?>", b"caf\xe9", "caf\u{fffd}"),
      (b"<?xml version='1.0' encoding='US-ASCII'?>", b"a & b", "a & b"),
      (
        b"<?xml version='1.0' encoding='ISO-8859-1'?>",
        b"caf\xe9 & \x01",
        "caf\u{e9} & ",
      ),
      (
        b"\xef\xbb\xbf<?xml version='1.0' encoding='ISO-8859-1'?>",
        b"\xc3\xa9 &",
        "\u{e9} &",
      ),
      (
        b"<?xml version='1.0' encoding = \"Windows-1252\"?>",
        b"a\x93b",
        "a\u{fffd}b",
      ),
    ] {
      let shown = String::from_utf8_lossy(before);
      let body = [before, &with_text(text)].concat();
      assert_eq!(text_and_address(&body).as_deref(), Some(read), "{shown}");
    }
    assert_eq!(
      text_and_address(&with_text(b"a<?xml version='1.0'?>b")).as_deref(),
      Some("ab")
    );
  }

  /// What is missing or in the wrong place could be a route or a key, so no
  /// part of such a document is used.
  #[test]
  fn what_the_recovery_pass_leaves_is_refused() {
    let whole = String::from_utf8(with_text(b"x")).unwrap();
    let with = |element: &str| whole.replace("<m>x</m>", element);
    let nested = "<a>".repeat(256) + &"</a>".repeat(256);
    for (name, body) in [
      ("cut short", whole.replace("</response>", "")),
      (
        "cut short in a comment",
        whole.replace("</response>", "<!-- </response>"),
      ),
      ("a wrong end tag", with("<m>x</n>")),
      ("an end tag without a name", with("<m>x</>")),
      ("an end tag with more than a name", with("<m>x</m a>")),
      ("an attribute twice", with("<m a='1' a='2'>x</m>")),
      (
        "an attribute twice by its namespace",
        with("<m xmlns:p='u' xmlns:q='u' p:a='1' q:a='2'>x</m>"),
      ),
      ("an attribute without a value", with("<m a>x</m>")),
      ("a < in an attribute", with("<m a='1 < 2'>x</m>")),
      ("a tag in an attribute", with("<m a='<b>'>x</m>")),
      ("an attribute's name with a colon first", with("<m :a='1'>x</m>")),
      ("a name that ends with a colon", with("<m:>x</m:>")),
      ("a name with two colons", with("<p:q:m>x</p:q:m>")),
      ("an attribute's name with two colons", with("<m p:q:a='1'>x</m>")),
      ("an undeclared prefix", with("<p:m>x</p:m>")),
      ("an attribute's undeclared prefix", with("<m p:a='1'>x</m>")),
      ("an emptied prefix", with("<m xmlns:p=''>x</m>")),
      ("a reserved prefix", with("<xml:m>x</xml:m>")),
      ("a reserved prefix declared as another", with("<m xmlns:xml='u'>x</m>")),
      ("a reserved default namespace", with("<m xmlns='xml'>x</m>")),
      ("257 levels", whole.replace("</response>", &(nested + "</response>"))),
      (
        "a multibyte encoding",
        format!("<?xml version='1.0' encoding='GB2312'?>{whole}"),
      ),
      (
        "an unknown encoding",
        format!("<?xml version='1.0' encoding='foo'?>{whole}"),
      ),
      ("a missing end tag", whole.replace("</m>", "")),
      ("a tag in a text", whole.replace("x", "a <b> c")),
      ("an unquoted attribute", whole.replace("<response>", "<response a=b>")),
      ("a text before the root", format!("x{whole}")),
    ] {
      let mut lines = Vec::new();
      let result = getconfig_answer(Some(body.as_bytes()), CONTEXT, &mut lines);
      assert_eq!(result, Err(Failure::Invalid), "{name}");
      assert_eq!(texts(&lines)[0], "Failed to parse non-XML server response", "{name}");
    }
  }

  #[test]
  fn a_dtd_is_not_xml() {
    let amplification = include_bytes!("../../../../fuzz/corpus/gateway_xml/dtd-amplification");
    assert!(amplification.len() < 1024);
    assert!(document(amplification).is_none());
    let (result, lines) = answer(std::str::from_utf8(amplification).unwrap());
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(lines[0].text, "Failed to parse non-XML server response");
    for body in [
      "<!DOCTYPE response><response/>",
      "<?xml version=\"1.0\"?>\n<!doctype response SYSTEM \"r.dtd\"><response/>",
      "<response><!ENTITY e \"v\"></response>",
      "<!DOCTYPE html><html><body>var respStatus = \"Error\";</body></html>",
    ] {
      assert!(document(body.as_bytes()).is_none(), "{body}");
    }
    assert!(document(b"<response>&lt;!DOCTYPE</response>").is_some());
    let hidden = with_text(b"<!DOC\x01TYPE r [<!ENT\x01ITY e 'v'>]> &e;");
    assert_eq!(
      text_and_address(&hidden).as_deref(),
      Some("<!DOCTYPE r [<!ENTITY e 'v'>]> &e;"),
      "the repairs make no DTD"
    );
  }

  #[test]
  fn deep_nesting_is_refused_without_exhausting_the_stack() {
    let deep = "<a>".repeat(100_000);
    assert!(document(deep.as_bytes()).is_none());
    let fine = format!("{}{}", "<a>".repeat(100), "</a>".repeat(100));
    assert!(document(fine.as_bytes()).is_some());
  }

  #[test]
  fn namespaces_are_read_up_to_their_bound() {
    let with = |declarations: usize, members: usize| {
      let namespaces: String = (0..declarations)
        .map(|number| format!(" xmlns:n{number}=\"urn:example:namespace:{number}\""))
        .collect();
      let member = "<member xmlns=\"\">10.0.0.0/8</member>".repeat(members);
      format!("<response{namespaces}><access-routes>{member}</access-routes></response>")
    };
    let root = document(with(5, 5_000).as_bytes()).unwrap();
    assert_eq!(root.elements().next().unwrap().children.len(), 5_000);
    assert_eq!(root.attributes, [], "a declaration is no attribute");
    assert!(document(with(500, 50).as_bytes()).is_some());
    assert!(document(with(500, 500).as_bytes()).is_none());

    let mut body = String::from("<response xmlns='urn:example'><access-routes xmlns='urn:example'>");
    while body.len() < MAX_BODY - 100 {
      body += "<member xmlns='urn:example'>10.0.0.0/8</member>";
    }
    body += "</access-routes></response>";
    assert!(
      document(body.as_bytes()).is_some(),
      "one on each element of three levels"
    );
  }

  #[test]
  fn a_namespace_counts_each_time_it_is_declared() {
    let long = format!("<a xmlns:p='{}'>", "u".repeat(4000));
    for (open, innermost) in [
      ("<a xmlns:xml='http://www.w3.org/XML/1998/namespace'>", "<a>"),
      ("<a xmlns=''>", "<a>"),
      ("<a xmlns:p='u'>", "<a>"),
      (&long, "<a xmlns:p='u'>"),
    ] {
      let with = |elements: usize| {
        let (open, close) = (open.repeat(50), "</a>".repeat(51));
        format!("{open}{innermost}{}{close}", "<a/>".repeat(elements))
      };
      assert!(document(with(10).as_bytes()).is_some(), "{:.60}", open);
      assert!(document(with(4_000).as_bytes()).is_none(), "{:.60}", open);
    }
  }

  #[test]
  fn attributes_are_read_up_to_their_bounds() {
    let with = |count: usize, len: usize| {
      let attributes: String = (0..count)
        .map(|number| format!(" a{number}=\"{}\"", "x".repeat(len)))
        .collect();
      format!("<response{attributes}/>")
    };
    assert_eq!(document(with(256, 1).as_bytes()).unwrap().attributes.len(), 256);
    assert!(document(with(257, 1).as_bytes()).is_none());
    assert!(document(with(1, MAX_ATTRIBUTE).as_bytes()).is_some());
    assert!(document(with(1, MAX_ATTRIBUTE + 2).as_bytes()).is_none());
  }

  #[test]
  fn an_element_holds_no_room_for_attributes_it_does_not_have() {
    let root = document(b"<r><a/><a b=\"1\"/></r>").unwrap();
    let room: Vec<usize> = root.elements().map(|child| child.attributes.capacity()).collect();
    assert_eq!(room, [0, 1]);
  }

  #[test]
  fn content_gathers_all_descendant_text() {
    let root = document(b"<r>a<b>b<c>c</c></b><![CDATA[d]]><!-- e -->f</r>").unwrap();
    assert_eq!(root.content(), "abcdf");
  }
}
