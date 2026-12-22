//! What a gateway behind GlobalProtect's network load balancing (NLB) reads
//! and writes beside the usual requests: the control request on its UDP
//! socket, the response it seals, and the `110 ` line that answers a tunnel
//! GET. All of it follows design §3.18, which follows openconnect: no capture
//! of a real one exists.

use openssl::{
  base64,
  symm::{Cipher, encrypt_aead},
};

/// The addresses of the gateway. Each differs from every other one, so that
/// a client that takes the wrong one shows.
pub const DEFAULT_GATEWAY: &str = "10.99.0.2";
pub const CONNECTED_GW_IP: &str = "10.99.0.3";
pub const VIP: &str = "10.107.0.108";
pub const PRIVATE_GATEWAY: &str = "10.107.0.1";
pub const VIP6: &str = "fd00:107::108";
pub const PRIVATE_GATEWAY6: &str = "fd00:107::1";
/// The DNS servers of a response, which take the place of the getconfig's.
pub const DNS: [&str; 2] = ["10.107.0.53", "10.107.0.54"];

/// The checksum of the gateway's certificate, in a configuration and in the
/// `110 ` line of openconnect's tests.
pub const CERT_CHECKSUM: &str = "c057fc7f7c6b74f9ac68b639bb056732404cbacf";

/// The payload of a probe and of a keepalive once NLB is on.
pub const PROBE_PAYLOAD: [u8; 56] = *b"monitor\0\0pan ha 0123456789:;<=>? !\"#$%&'()*+,-./\
                                       \x10\x11\x12\x13\x14\x15\x16\x17";

/// The first bytes of every ESP datagram that is no ESP packet.
pub const NOT_ESP: [u8; 4] = [0; 4];

const HEADER: usize = 17;
const ENTRY: usize = 5;
const TAG: usize = 16;
const IV: usize = 12;
/// The longest request (`oc/gpst_nlb.c:31`).
const MAX_REQUEST: usize = 2048;
/// The types of a request's fields, in their order.
const REQUEST_FIELDS: [u8; 4] = [1, 2, 4, 5];
const TUNNEL_INFO: u8 = 4;
/// The same for every client.
const CLIENT_HASH: &[u8] = b"75cd47bf39517f376924a519c2355292a26ce63fd04eca117fb566aa0a222b41";
/// The characters on a line of the client info's base64 text.
const BASE64_LINE: usize = 64;

/// What a request of the client has to carry.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
  pub enc_hs_key: &'a str,
  pub tunnel_opaque: &'a str,
  /// The client's addresses in the tunnel.
  pub ip: Option<&'a str>,
  pub ipv6: Option<&'a str>,
}

/// The length of the field with the client info: all of its base64 text,
/// though the tag and twelve zero bytes stand before it.
fn client_info_len(ip: Option<&str>, ipv6: Option<&str>) -> usize {
  let plaintext = format!(
    "<client-info>\t<preferred-ip>{}</preferred-ip>\t<preferred-ipv6>{}</preferred-ipv6></client-infor>\0",
    ip.unwrap_or_default(),
    ipv6.unwrap_or_default()
  );
  let characters = plaintext.len().div_ceil(3) * 4;
  characters + (characters - 1) / BASE64_LINE
}

fn number(bytes: &[u8]) -> usize {
  bytes.iter().fold(0, |number, byte| number << 8 | usize::from(*byte))
}

/// Checks a control request byte for byte, but for what only its key could
/// tell, and gives its time. An error names the field, not what it holds.
pub fn check_request(request: &[u8], expected: &Expected<'_>) -> Result<u32, String> {
  let payload = HEADER + REQUEST_FIELDS.len() * ENTRY;
  if !(payload..=MAX_REQUEST).contains(&request.len()) {
    return Err(format!("{} bytes", request.len()));
  }
  if request[..12] != *b"\0\0\0\0GPTC\x01\x01\0\0" {
    return Err("the header's fixed bytes".into());
  }
  if usize::from(request[16]) != REQUEST_FIELDS.len() {
    return Err(format!("{} fields", request[16]));
  }
  let mut fields = Vec::new();
  let mut at = payload;
  for (entry, kind) in request[HEADER..payload].chunks(ENTRY).zip(REQUEST_FIELDS) {
    let (offset, len) = (number(&entry[1..3]), number(&entry[3..]));
    if entry[0] != kind {
      return Err(format!("a field of type {} instead of {kind}", entry[0]));
    }
    if offset != at {
      return Err(format!("field {kind} at {offset} instead of {at}"));
    }
    at += len;
    let field = request.get(offset..at);
    fields.push(field.ok_or_else(|| format!("field {kind} ends behind the datagram"))?);
  }
  if at != request.len() {
    return Err(format!("{} bytes behind the last field", request.len() - at));
  }
  if fields[0] != expected.enc_hs_key.as_bytes() {
    return Err("field 1 is not the getconfig's enc-hs-key".into());
  }
  if fields[1] != expected.tunnel_opaque.as_bytes() {
    return Err("field 2 is not the getconfig's tunnel-opaque".into());
  }
  let expected_len = client_info_len(expected.ip, expected.ipv6);
  if fields[2].len() != expected_len {
    return Err(format!(
      "field 4 has {} bytes instead of the {expected_len} for the client's addresses",
      fields[2].len()
    ));
  }
  let (sealed, text) = fields[2].split_at(TAG + IV);
  if sealed[TAG..] != [0; IV] {
    return Err("bytes 16 to 27 of field 4 are not zero".into());
  }
  let as_encoded = |(index, byte): (usize, &u8)| {
    if index % (BASE64_LINE + 1) == BASE64_LINE {
      *byte == b'\n'
    } else {
      byte.is_ascii_alphanumeric() || b"+/".contains(byte)
    }
  };
  if !text.iter().enumerate().all(as_encoded) {
    return Err("field 4 is not base64 text in lines of 64 characters".into());
  }
  if fields[3] != CLIENT_HASH {
    return Err("field 5".into());
  }
  Ok(number(&request[12..16]) as u32)
}

/// How the header of a response starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
  /// Four zero bytes and `GPTC`, as openconnect's test has it from a report
  /// about a real gateway.
  ZeroPrefix,
  /// `CTPG` behind four bytes that are not zero.
  Ctpg,
}

/// The one check that a response fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFault {
  /// A byte less than a header.
  Short,
  /// Neither form of header.
  Header,
  /// More fields than the datagram has room for in its table.
  TableCut,
  /// The tunnel info starts inside the table.
  FieldInTable,
  /// The tunnel info ends behind the datagram.
  FieldCut,
  NoTunnelInfo,
  TwoTunnelInfos,
  /// A character that base64 does not have.
  Base64,
  /// The tag, the IV and nothing sealed.
  NothingSealed,
  Tag,
  /// Sealed text that is no XML.
  Xml,
  /// `<response status="error">`.
  Status,
  /// No VIP and private gateway of IPv4, or of IPv6.
  NoIpv4,
  NoIpv6,
}

impl ResponseFault {
  pub const ALL: [ResponseFault; 14] = [
    ResponseFault::Short,
    ResponseFault::Header,
    ResponseFault::TableCut,
    ResponseFault::FieldInTable,
    ResponseFault::FieldCut,
    ResponseFault::NoTunnelInfo,
    ResponseFault::TwoTunnelInfos,
    ResponseFault::Base64,
    ResponseFault::NothingSealed,
    ResponseFault::Tag,
    ResponseFault::Xml,
    ResponseFault::Status,
    ResponseFault::NoIpv4,
    ResponseFault::NoIpv6,
  ];
}

/// The families in which the configuration gave the client an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Families {
  pub ipv4: bool,
  pub ipv6: bool,
}

/// The text a response seals for a client with `families`, up to its NUL.
pub fn tunnel_info(families: Families, fault: Option<ResponseFault>) -> Vec<u8> {
  if fault == Some(ResponseFault::Xml) {
    return b"no tunnel info\0".to_vec();
  }
  let status = if fault == Some(ResponseFault::Status) {
    "error"
  } else {
    "success"
  };
  let mut xml = format!("<response status=\"{status}\">");
  let mut element = |name: &str, value: &str| xml.push_str(&format!("<{name}>{value}</{name}>"));
  if families.ipv4 && fault != Some(ResponseFault::NoIpv4) {
    element("ip-address", VIP);
    element("in-tunnel-gw-ip", PRIVATE_GATEWAY);
  }
  if families.ipv6 && fault != Some(ResponseFault::NoIpv6) {
    element("ipv6-address", VIP6);
    element("in-tunnel-gw-ipv6", PRIVATE_GATEWAY6);
  }
  element("dns", &DNS.map(|server| format!("<member>{server}</member>")).concat());
  xml.push_str("</response>\0");
  xml.into_bytes()
}

/// The tag, the IV and `plaintext` sealed under `hs_key`, as base64 text.
pub fn seal(hs_key: &[u8], iv: &[u8; IV], plaintext: &[u8]) -> String {
  let mut tag = [0; TAG];
  let sealed = encrypt_aead(Cipher::aes_256_gcm(), hs_key, Some(iv), &[], plaintext, &mut tag).unwrap();
  base64::encode_block(&[&tag[..], iv, &sealed].concat())
}

/// A datagram with `fields`, each with its type, behind the header and the
/// table.
pub fn datagram(framing: Framing, fields: &[(u8, &[u8])]) -> Vec<u8> {
  let start: &[u8; 8] = match framing {
    Framing::ZeroPrefix => b"\0\0\0\0GPTC",
    Framing::Ctpg => b"\0\0\0\x01CTPG",
  };
  let mut datagram = start.to_vec();
  datagram.resize(HEADER, 0);
  datagram[HEADER - 1] = fields.len() as u8;
  let mut offset = HEADER + fields.len() * ENTRY;
  for (kind, field) in fields {
    datagram.push(*kind);
    datagram.extend((offset as u16).to_be_bytes());
    datagram.extend((field.len() as u16).to_be_bytes());
    offset += field.len();
  }
  for (_, field) in fields {
    datagram.extend(*field);
  }
  datagram
}

/// The response to a client with `families`, or one with `fault`.
pub fn response(
  framing: Framing,
  fault: Option<ResponseFault>,
  hs_key: &[u8],
  iv: &[u8; IV],
  families: Families,
) -> Vec<u8> {
  let mut text = seal(hs_key, iv, &tunnel_info(families, fault)).into_bytes();
  match fault {
    Some(ResponseFault::Base64) => text[40] = b'!',
    Some(ResponseFault::NothingSealed) => text = base64::encode_block(&[7; TAG + IV]).into_bytes(),
    // The first character holds the first bits of the tag.
    Some(ResponseFault::Tag) => text[0] = if text[0] == b'A' { b'B' } else { b'A' },
    _ => {}
  }
  let mut datagram = match fault {
    Some(ResponseFault::NoTunnelInfo) => datagram(framing, &[(3, &text)]),
    Some(ResponseFault::TwoTunnelInfos) => datagram(framing, &[(TUNNEL_INFO, &text), (TUNNEL_INFO, &text)]),
    _ => datagram(framing, &[(TUNNEL_INFO, &text)]),
  };
  match fault {
    Some(ResponseFault::Short) => datagram.truncate(HEADER - 1),
    Some(ResponseFault::Header) => datagram[..8].copy_from_slice(b"\0\0\0\x01GPTC"),
    Some(ResponseFault::TableCut) => datagram[HEADER - 1] = u8::MAX,
    Some(ResponseFault::FieldInTable) => datagram[HEADER + 2] -= 1,
    Some(ResponseFault::FieldCut) => {
      datagram.pop();
    }
    _ => {}
  }
  datagram
}

/// A form of the `110 ` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
  /// The IPv4 VIP and private gateway, as openconnect's fake server has it.
  Ipv4,
  /// Those of both families in 188 characters, as openconnect's
  /// `tests/gp-nlb-ssl-parse` has it.
  Both,
  /// [`Line::Ipv4`] with text behind `START_TUNNEL`, and a line end.
  Long,
}

impl Line {
  pub fn text(self) -> String {
    let ipv4 = format!("110 {VIP:<15}{PRIVATE_GATEWAY:<15}");
    match self {
      Line::Ipv4 => format!("{ipv4}{CERT_CHECKSUM} START_TUNNEL"),
      Line::Both => format!("{ipv4:<98}{VIP6:<39}{PRIVATE_GATEWAY6:<39}START_TUNNEL"),
      Line::Long => format!("{ipv4}{CERT_CHECKSUM} START_TUNNEL and more\r\n"),
    }
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use openssl::symm::decrypt_aead;

  use super::*;

  /// A request with what `expected` says, at `time`; its client info has
  /// only the shape of a sealed one.
  pub(crate) fn request_of(expected: &Expected<'_>, time: u32) -> Vec<u8> {
    let info = client_info(expected);
    let fields: [(u8, &[u8]); 4] = [
      (1, expected.enc_hs_key.as_bytes()),
      (2, expected.tunnel_opaque.as_bytes()),
      (4, &info),
      (5, CLIENT_HASH),
    ];
    request(&fields, time)
  }

  fn client_info(expected: &Expected<'_>) -> Vec<u8> {
    let mut field = vec![0x5a; TAG];
    field.extend([0; IV]);
    let len = client_info_len(expected.ip, expected.ipv6) - field.len();
    field.extend((0..len).map(|at| if at % 65 == 64 { b'\n' } else { b'Q' }));
    field
  }

  fn request(fields: &[(u8, &[u8])], time: u32) -> Vec<u8> {
    let mut request = datagram(Framing::ZeroPrefix, fields);
    request[8..10].copy_from_slice(&[1, 1]);
    request[12..16].copy_from_slice(&time.to_be_bytes());
    request
  }

  const TIME: u32 = 0x6789_1abc;
  const EXPECTED: Expected<'static> = Expected {
    enc_hs_key: "enc",
    tunnel_opaque: "opaque",
    ip: Some(VIP),
    ipv6: None,
  };
  const DUAL: Families = Families { ipv4: true, ipv6: true };

  fn whole() -> Vec<u8> {
    request_of(&EXPECTED, TIME)
  }

  /// Whatever byte changes, but in the time, the tag and the base64 text,
  /// the request is refused, and so is text that is no longer base64.
  #[test]
  fn a_request_is_checked_byte_for_byte() {
    assert_eq!(check_request(&whole(), &EXPECTED), Ok(TIME));
    let info = 37 + 9;
    let text = info + TAG + IV;
    let unchecked = [12..16, info..info + TAG, text..info + client_info(&EXPECTED).len()];
    for at in 0..whole().len() {
      let mut request = whole();
      request[at] ^= 1;
      let line_end = at >= text && whole()[at] == b'\n';
      let accepted = unchecked.iter().any(|range| range.contains(&at)) && !line_end;
      assert_eq!(check_request(&request, &EXPECTED).is_ok(), accepted, "{at}");
    }
    let mut request = whole();
    request[text] = b' ';
    assert!(check_request(&request, &EXPECTED).is_err());
  }

  #[test]
  fn a_request_of_another_shape_is_refused_by_name() {
    let info = client_info(&EXPECTED);
    let refused = |request: &[u8], expected: &Expected<'_>| check_request(request, expected).unwrap_err();
    assert_eq!(refused(&whole()[..36], &EXPECTED), "36 bytes");
    assert_eq!(refused(&[0; 2049], &EXPECTED), "2049 bytes");
    let mut cut = whole();
    cut.pop();
    assert_eq!(refused(&cut, &EXPECTED), "field 5 ends behind the datagram");
    let mut longer = whole();
    longer.push(0);
    assert_eq!(refused(&longer, &EXPECTED), "1 bytes behind the last field");
    let swapped = request(&[(2, b"opaque"), (1, b"enc"), (4, &info), (5, CLIENT_HASH)], TIME);
    assert_eq!(refused(&swapped, &EXPECTED), "a field of type 2 instead of 1");
    let other = request(&[(1, b"enc"), (2, b"opaque"), (4, &info[1..]), (5, CLIENT_HASH)], TIME);
    assert!(refused(&other, &EXPECTED).starts_with("field 4 has "));

    // The addresses count through the length of what is sealed with them.
    for expected in [
      Expected { ip: None, ..EXPECTED },
      Expected {
        ip: Some("10.0.0.2"),
        ..EXPECTED
      },
      Expected {
        ipv6: Some(VIP6),
        ..EXPECTED
      },
    ] {
      assert!(refused(&whole(), &expected).starts_with("field 4 has "));
    }
  }

  /// openconnect's requests for these addresses, which the NLB oracle of
  /// tunnel-compare builds, have fields of these lengths.
  #[test]
  fn the_client_info_has_the_length_openconnect_gives_it() {
    assert_eq!(client_info_len(None, None), 125);
    assert_eq!(client_info_len(Some("192.168.1.10"), None), 142);
    assert_eq!(client_info_len(Some("192.168.1.10"), Some("fd00::1234")), 158);
  }

  #[test]
  fn a_response_opens_to_the_tunnel_info() {
    let (key, iv) = ([9; 32], [3; IV]);
    for (framing, start) in [
      (Framing::ZeroPrefix, b"\0\0\0\0GPTC"),
      (Framing::Ctpg, b"\0\0\0\x01CTPG"),
    ] {
      let response = response(framing, None, &key, &iv, DUAL);
      assert_eq!(response[..8], *start);
      assert_eq!(response[8..18], [0, 0, 0, 0, 0, 0, 0, 0, 1, TUNNEL_INFO]);
      assert_eq!(number(&response[18..20]), 22);
      assert_eq!(number(&response[20..22]), response.len() - 22);
      let opened = base64::decode_block(std::str::from_utf8(&response[22..]).unwrap()).unwrap();
      assert_eq!(opened[TAG..TAG + IV], iv);
      let text = decrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&iv),
        &[],
        &opened[TAG + IV..],
        &opened[..TAG],
      );
      assert_eq!(text.unwrap(), tunnel_info(DUAL, None));
    }
  }

  #[test]
  fn every_fault_changes_the_response() {
    let of = |fault| response(Framing::ZeroPrefix, fault, &[9; 32], &[3; IV], DUAL);
    for (index, fault) in ResponseFault::ALL.into_iter().enumerate() {
      assert_ne!(of(Some(fault)), of(None), "{fault:?}");
      for other in &ResponseFault::ALL[..index] {
        assert_ne!(of(Some(fault)), of(Some(*other)), "{fault:?} and {other:?}");
      }
    }
  }

  #[test]
  fn the_lines_have_their_fields_where_openconnect_reads_them() {
    let field = |line: &str, from: usize, len: usize| line[from..from + len].trim_end().to_owned();
    for (line, len, start) in [(Line::Ipv4, 87, 75), (Line::Both, 188, 176), (Line::Long, 98, 75)] {
      let text = line.text();
      assert_eq!(text.len(), len, "{line:?}");
      assert_eq!(text.find("START_TUNNEL"), Some(start), "{line:?}");
      assert!(text.starts_with("110 "));
      assert_eq!(field(&text, 4, 15), VIP);
      assert_eq!(field(&text, 19, 15), PRIVATE_GATEWAY);
    }
    assert_eq!(field(&Line::Both.text(), 98, 39), VIP6);
    assert_eq!(field(&Line::Both.text(), 137, 39), PRIVATE_GATEWAY6);
  }
}
