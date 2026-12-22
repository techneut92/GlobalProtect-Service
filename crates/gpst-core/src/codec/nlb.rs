//! What a gateway behind a network load balancer (NLB) and the client tell
//! each other beyond the getconfig: the control request, its response with the
//! client's address in the tunnel, and the `110 ` line that gives it over TLS
//! (`oc/gpst_nlb.c`, design §3.18).

use std::{
  fmt,
  net::{IpAddr, Ipv4Addr},
  slice,
};

use aes::cipher::{KeyInit, array::Array};
use aes_gcm::{AeadInOut, Aes256Gcm, Tag};
use base64::{
  Engine,
  alphabet::STANDARD as ALPHABET,
  engine::{GeneralPurpose, GeneralPurposeConfig, general_purpose::STANDARD},
};
use tunnel_types::cparse::{inet_pton4, inet_pton6, is_space, until_nul};
use zeroize::Zeroizing;

use super::xml::{self, Element, Node};
use crate::{Failure, Line, Rng, esp::keys::Key};

const HEADER: usize = 17;
const ENTRY: usize = 5;
const HS_KEY: usize = 32;
const TAG: usize = 16;
const IV: usize = 12;
/// What stands before a ciphertext: its tag and its IV, or zeros for that.
const PREFIX: usize = TAG + IV;
/// The line length of the base64 text in a request.
const BASE64_LINE: usize = 64;

/// How each request begins, where ESP has its SPI.
pub const REQUEST: &[u8; 8] = b"\0\0\0\0GPTC";

/// The fields of the messages, by type.
const ENC_HS_KEY: u8 = 1;
const TUNNEL_OPAQUE: u8 = 2;
const TUNNEL_INFO: u8 = 4;
const CLIENT_HASH: u8 = 5;
/// openconnect sends these characters for every client.
const HASH: &[u8; 64] = b"75cd47bf39517f376924a519c2355292a26ce63fd04eca117fb566aa0a222b41";

const MAX_DNS: usize = 3;
const MAX_WINS: usize = 2;
/// The longest text of an IPv6 address.
const MAX_ADDRESS: usize = 45;

/// openconnect takes any trailing bits, but no other padding.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
  &ALPHABET,
  GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// What a getconfig gives a client of an NLB gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Elements {
  /// The `hs-key`, when it parses, of any length.
  pub hs_key: Option<Key>,
  pub enc_hs_key: Option<Key>,
  /// The `<val>` of the `tunnel-opaque`.
  pub tunnel_opaque: Option<Key>,
  /// How many seconds the `tunnel-opaque` is valid.
  pub valid_period: Option<i64>,
  /// The VIP candidate, which stands for the gateway until the exchange.
  pub vip: Option<Ipv4Addr>,
  /// `connected-gw-ip`, as it stands there.
  pub connected_gw: Option<String>,
}

fn length(key: Option<&Key>) -> usize {
  key.map_or(0, |key| key.0.len())
}

fn or_unknown<T: ToString>(value: Option<&T>) -> String {
  value.map_or_else(|| "unknown".to_owned(), T::to_string)
}

impl Elements {
  /// Whether they turn NLB on. A `valid-period` alone does not, nor do the
  /// addresses, which every getconfig has.
  pub fn enable(&self) -> bool {
    self.hs_key.is_some() || self.enc_hs_key.is_some() || self.tunnel_opaque.is_some()
  }

  /// openconnect's line about them, without a secret.
  pub fn line(&self) -> Line {
    let given = |text: &Option<Key>| if text.is_some() { "present" } else { "missing" };
    Line::info(format!(
      "NLB enabled: hs_key={} bytes enc_hs_key={}({} bytes b64) tunnel_opaque={}({} bytes b64) vip={} connected_gw={} \
       opaque_valid_for={}s",
      length(self.hs_key.as_ref()),
      given(&self.enc_hs_key),
      length(self.enc_hs_key.as_ref()),
      given(&self.tunnel_opaque),
      length(self.tunnel_opaque.as_ref()),
      or_unknown(self.vip.as_ref()),
      or_unknown(self.connected_gw.as_ref()),
      self.valid_period.unwrap_or(0),
    ))
  }

  /// What the control exchange takes from them (`gpst_nlb_prepare`), or None
  /// with openconnect's line when something is missing.
  pub fn exchange(self, lines: &mut Vec<Line>) -> Option<Exchange> {
    let Some(hs_key) = self.hs_key.filter(|key| key.0.len() == HS_KEY) else {
      lines.push(Line::error(
        "NLB requires a 256-bit hs-key for the tunnel-control exchange",
      ));
      return None;
    };
    let given = |key: &Key| !key.0.is_empty();
    let (Some(enc_hs_key), Some(tunnel_opaque)) = (self.enc_hs_key.filter(given), self.tunnel_opaque.filter(given))
    else {
      lines.push(Line::error(
        "NLB requires enc-hs-key and tunnel-opaque for the tunnel-control exchange",
      ));
      return None;
    };
    lines.push(Line::debug(format!(
      "NLB tunnel control ready: vip={} connected_gw={} hs_key={HS_KEY} bytes enc_hs_key={} bytes tunnel_opaque={} \
       bytes opaque_valid_for={}s",
      or_unknown(self.vip.as_ref()),
      or_unknown(self.connected_gw.as_ref()),
      enc_hs_key.0.len(),
      tunnel_opaque.0.len(),
      self.valid_period.unwrap_or(0),
    )));
    Some(Exchange {
      hs_key,
      enc_hs_key,
      tunnel_opaque,
    })
  }
}

/// Why there is no request, in the words of openconnect's `strerror`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
  /// The random source failed.
  Rng,
  /// The random numbers gave too few digits for an IV.
  Iv,
  /// It would never fit.
  TooLong,
}

impl fmt::Display for RequestError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      RequestError::Rng => "Input/output error",
      RequestError::Iv => "Invalid argument",
      RequestError::TooLong => "Argument list too long",
    })
  }
}

/// The families in which the client has an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Families {
  pub ipv4: bool,
  pub ipv6: bool,
}

/// What the load balancer gave the client: virtual IPs (VIPs) for its own
/// addresses, and the private gateway of each family. Every value is an
/// address other than the family's all zeros.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Assigned {
  pub vip: Option<String>,
  pub gateway: Option<String>,
  pub vip6: Option<String>,
  pub gateway6: Option<String>,
  /// The lists that replace those of the getconfig.
  pub dns: Option<Vec<String>>,
  pub wins: Option<Vec<String>>,
}

impl Assigned {
  /// Where keepalives and probes go: the private gateway of IPv4, or that of
  /// IPv6 for a client with IPv6 alone.
  pub fn target(&self, client: Families) -> Option<IpAddr> {
    if client.ipv4 {
      inet_pton4(self.gateway.as_ref()?.as_bytes()).map(IpAddr::V4)
    } else {
      inet_pton6(self.gateway6.as_ref()?.as_bytes()).map(IpAddr::V6)
    }
  }

  /// The IPv4 addresses as openconnect's lines show them.
  pub fn shown(&self) -> String {
    format!(
      "vip={} inner_gw={}",
      or_unknown(self.vip.as_ref()),
      or_unknown(self.gateway.as_ref())
    )
  }

  /// The line of a tunnel GET answered with these. `checksum`: the getconfig
  /// had one of the private gateway's certificate.
  pub fn line(&self, checksum: bool) -> Line {
    let ipv6 = self.vip6.is_some() && self.gateway6.is_some();
    Line::info(format!(
      "NLB SSL tunnel response: {} ipv6={} cert_hash={}",
      self.shown(),
      if ipv6 { "present" } else { "absent" },
      if checksum { "present" } else { "missing" },
    ))
  }
}

fn usable4(text: &str) -> bool {
  inet_pton4(text.as_bytes()).is_some_and(|addr| !addr.is_unspecified())
}

fn usable6(text: &str) -> bool {
  inet_pton6(text.as_bytes()).is_some_and(|addr| !addr.is_unspecified())
}

/// Whether `datagram` is a response to a control request, going by its header.
pub fn is_response(datagram: &[u8]) -> bool {
  datagram.len() >= HEADER && (datagram.starts_with(&[0; 4]) || datagram.get(4..8) == Some(b"CTPG"))
}

/// openconnect's line for a datagram that is none.
pub fn stray(datagram: &[u8]) -> Line {
  let len = datagram.len();
  Line::error(match datagram.as_chunks::<4>().0 {
    [spi, [a, b, c, d], ..] => format!(
      "NLB tunnel-control received unexpected datagram: len={len} word0=0x{:08x} marker={a:02x}{b:02x}{c:02x}{d:02x}",
      u32::from_be_bytes(*spi)
    ),
    _ => format!("NLB tunnel-control received a truncated datagram: len={len}"),
  })
}

/// The secrets of a control exchange, which hide in its `Debug` and are
/// cleared on drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
  /// 32 bytes.
  hs_key: Key,
  enc_hs_key: Key,
  tunnel_opaque: Key,
}

impl Exchange {
  /// The control request of a client with these addresses
  /// (`gp_nlb_build_tunnel_request`), at `time` in seconds since the epoch
  /// and of at most `limit` bytes.
  pub fn request(
    &self,
    (addr, addr6): (Option<&str>, Option<&str>),
    time: u32,
    rng: &mut dyn Rng,
    limit: usize,
  ) -> Result<Zeroizing<Vec<u8>>, RequestError> {
    let client_info = self.client_info(addr.unwrap_or_default(), addr6.unwrap_or_default(), rng)?;
    let fields: [(u8, &[u8]); 4] = [
      (ENC_HS_KEY, &self.enc_hs_key.0),
      (TUNNEL_OPAQUE, &self.tunnel_opaque.0),
      (TUNNEL_INFO, &client_info),
      (CLIENT_HASH, HASH),
    ];
    let mut request = Zeroizing::new(Vec::with_capacity(limit.min(usize::from(u16::MAX))));
    request.extend_from_slice(REQUEST);
    request.extend_from_slice(&[1, 1, 0, 0]);
    request.extend_from_slice(&time.to_be_bytes());
    request.push(4);
    let mut offset = HEADER + ENTRY * 4;
    for (kind, field) in fields {
      let end = offset.saturating_add(field.len());
      let (Ok(at), Ok(len)) = (u16::try_from(offset), u16::try_from(field.len())) else {
        return Err(RequestError::TooLong);
      };
      if end > limit {
        return Err(RequestError::TooLong);
      }
      request.push(kind);
      request.extend_from_slice(&at.to_be_bytes());
      request.extend_from_slice(&len.to_be_bytes());
      offset = end;
    }
    for (_, field) in fields {
      request.extend_from_slice(field);
    }
    Ok(request)
  }

  /// openconnect gives the field the length of its base64 text, though the
  /// tag and zeros for the IV stand before that, so its end is missing.
  fn client_info(&self, addr: &str, addr6: &str, rng: &mut dyn Rng) -> Result<Vec<u8>, RequestError> {
    let mut random = Zeroizing::new([0u8; 32]);
    rng.fill(&mut random[..]).map_err(|_| RequestError::Rng)?;
    let iv = iv(&random)?;
    let mut text = format!(
      "<client-info>\t<preferred-ip>{addr}</preferred-ip>\t<preferred-ipv6>{addr6}</preferred-ipv6></client-infor>\0"
    )
    .into_bytes();
    let tag = self
      .cipher()
      .and_then(|cipher| {
        cipher
          .encrypt_inout_detached(&Array::from(iv), b"", text.as_mut_slice().into())
          .ok()
      })
      .ok_or(RequestError::Iv)?;
    let encoded = STANDARD.encode(&text);
    let mut field = tag.to_vec();
    field.resize(PREFIX, 0);
    for (index, line) in encoded.as_bytes().chunks(BASE64_LINE).enumerate() {
      if index > 0 {
        field.push(b'\n');
      }
      field.extend_from_slice(line);
    }
    field.truncate(field.len().saturating_sub(PREFIX));
    Ok(field)
  }

  fn cipher(&self) -> Option<Aes256Gcm> {
    Aes256Gcm::new_from_slice(&self.hs_key.0).ok()
  }

  /// What a response gives a client with addresses of these families
  /// (`gpst_nlb_handle_tunnel_response`), or None with the line of the check
  /// that failed.
  pub fn response(&self, datagram: &[u8], client: Families, lines: &mut Vec<Line>) -> Option<Assigned> {
    let len = datagram.len();
    let count = usize::from(*datagram.get(HEADER.checked_sub(1)?)?);
    let start = HEADER.saturating_add(count.saturating_mul(ENTRY));
    let Some(table) = datagram.get(HEADER..start) else {
      lines.push(Line::error(format!(
        "NLB tunnel-control response has truncated TOC: len={len} count={count}"
      )));
      return None;
    };
    lines.push(Line::debug(format!(
      "Received NLB tunnel-control response: len={len} framing={} toc_count={count}",
      if datagram.starts_with(&[0; 4]) {
        "zero-prefix"
      } else {
        "CTPG"
      },
    )));
    let mut found = None;
    for (index, [kind, a, b, c, d]) in table.as_chunks::<ENTRY>().0.iter().enumerate() {
      let offset = usize::from(u16::from_be_bytes([*a, *b]));
      let field_len = usize::from(u16::from_be_bytes([*c, *d]));
      let field = datagram
        .get(offset..offset.saturating_add(field_len))
        .filter(|_| offset >= start);
      let Some(field) = field else {
        lines.push(Line::error(format!(
          "NLB tunnel-control TOC entry {index} is out of bounds: payload_start={start} offset={offset} \
           len={field_len} datagram={len}"
        )));
        return None;
      };
      if *kind != TUNNEL_INFO {
        continue;
      }
      if found.is_some() {
        lines.push(Line::error(
          "NLB tunnel-control response contains duplicate tunnel-info fields",
        ));
        return None;
      }
      found = Some(self.open(field, lines)?);
    }
    let Some(assigned) = found else {
      lines.push(Line::error("NLB tunnel-control response does not contain tunnel info"));
      return None;
    };
    let families = [
      ("IPv4", client.ipv4, &assigned.vip, &assigned.gateway),
      ("IPv6", client.ipv6, &assigned.vip6, &assigned.gateway6),
    ];
    for (family, has, vip, gateway) in families {
      if has && (vip.is_none() || gateway.is_none()) {
        lines.push(Line::error(format!(
          "NLB tunnel-control response is missing the {family} VIP or private gateway"
        )));
        return None;
      }
    }
    Some(assigned)
  }

  /// The tunnel info of field 4 (`gp_nlb_parse_tunnel_info`). Its plaintext
  /// never reaches a line, but for the text of an error the gateway sends.
  fn open(&self, field: &[u8], lines: &mut Vec<Line>) -> Option<Assigned> {
    let encoded: Zeroizing<Vec<u8>> = Zeroizing::new(field.iter().copied().filter(|byte| !is_space(*byte)).collect());
    let decoded = LENIENT.decode(until_nul(&encoded)).map(Zeroizing::new);
    let mut sealed = match decoded {
      Ok(sealed) if sealed.len() > PREFIX => sealed,
      other => {
        // openconnect shows -EINVAL for a text that does not decode.
        let decoded = other.map_or("-22".to_owned(), |sealed| sealed.len().to_string());
        lines.push(Line::error(format!(
          "NLB tunnel-control response has invalid base64 tunnel info: encoded={} decoded={decoded}",
          encoded.len()
        )));
        return None;
      }
    };
    let (prefix, text) = sealed.split_at_mut_checked(PREFIX)?;
    let (tag, iv) = prefix.split_at_checked(TAG)?;
    let (tag, iv) = (Tag::try_from(tag).ok()?, Array::try_from(iv).ok()?);
    if self
      .cipher()?
      .decrypt_inout_detached(&iv, b"", (&mut *text).into(), &tag)
      .is_err()
    {
      lines.push(Line::error(format!(
        "NLB tunnel-control response failed AES-256-GCM authentication: cipher={} bytes",
        text.len()
      )));
      return None;
    }
    let result = xml::xml_or_error(Some(text), lines, |root, lines| {
      if root.name != "response" || root.attribute("status") != Some("success") {
        return Err(Failure::Invalid);
      }
      Ok(tunnel_info(root, lines))
    });
    if result.is_err() {
      lines.push(Line::error(
        "NLB tunnel-control response contains invalid tunnel-info XML",
      ));
    }
    result.ok()
  }
}

/// The first 12 digits of eight random numbers below 2^31, written one after
/// another.
fn iv(random: &[u8; 32]) -> Result<[u8; IV], RequestError> {
  let digits = Zeroizing::new(
    random
      .as_chunks::<4>()
      .0
      .iter()
      .map(|number| (u32::from_le_bytes(*number) & 0x7fff_ffff).to_string())
      .collect::<String>(),
  );
  digits.as_bytes().first_chunk().copied().ok_or(RequestError::Iv)
}

/// An element that [`tunnel_info`] is in.
struct Open<'a> {
  element: &'a Element,
  children: slice::Iter<'a, Node>,
  /// Where its text starts, and how many elements came before it.
  text: usize,
  order: usize,
}

/// The tunnel info under `root`, at any depth: the last valid value of each
/// name, and the last list, a `-v6` one before a plain one
/// (`gp_nlb_parse_tunnel_info_nodes`). It walks the document once, whatever
/// is nested in what.
fn tunnel_info<'a>(root: &'a Element, lines: &mut Vec<Line>) -> Assigned {
  const ADDRESSES: [&str; 4] = ["ip-address", "in-tunnel-gw-ip", "ipv6-address", "in-tunnel-gw-ipv6"];
  const LISTS: [&str; 4] = ["dns", "dns-v6", "wins", "wins-v6"];
  let mut found: [Option<(usize, String)>; 4] = Default::default();
  let mut lists: [Option<&Element>; 4] = [None; 4];
  let mut text = String::new();
  let mut order = 0usize;
  let enter = |element: &'a Element, text, order| Open {
    element,
    children: element.children.iter(),
    text,
    order,
  };
  let mut stack = vec![enter(root, 0, 0)];
  while let Some(open) = stack.last_mut() {
    match open.children.next() {
      Some(Node::Text(part)) => text.push_str(part),
      Some(Node::Element(child)) => {
        let list = LISTS.iter().position(|list| *list == child.name);
        if let Some(list) = list.and_then(|list| lists.get_mut(list)) {
          *list = Some(child);
        }
        order = order.saturating_add(1);
        stack.push(enter(child, text.len(), order));
      }
      None => {
        // One element's text can hold another's, whose end comes first.
        let name = ADDRESSES.iter().position(|name| *name == open.element.name);
        let value = text.get(open.text..).filter(|value| value.len() <= MAX_ADDRESS);
        if let (Some(name), Some(value)) = (name, value)
          && let Some(before) = found.get_mut(name)
          && before.as_ref().is_none_or(|(order, _)| *order < open.order)
          && (if name < 2 { usable4(value) } else { usable6(value) })
        {
          *before = Some((open.order, value.to_owned()));
        }
        stack.pop();
      }
    }
  }
  let [vip, gateway, vip6, gateway6] = found.map(|value| value.map(|(_, value)| value));
  let [dns, dns6, wins, wins6] = lists;
  let assigned = Assigned {
    vip,
    gateway,
    vip6,
    gateway6,
    dns: dns6.or(dns).map(|list| servers(list, MAX_DNS)),
    wins: wins6.or(wins).map(|list| servers(list, MAX_WINS)),
  };
  let given = |vip: &Option<String>, gateway: &Option<String>| {
    if vip.is_some() && gateway.is_some() {
      "yes"
    } else {
      "no"
    }
  };
  let number = |list: &Option<Vec<String>>, v6: Option<&Element>| {
    let count = list.as_ref().map_or(0, Vec::len);
    format!("{count}{}", if v6.is_some() { " (IPv6)" } else { "" })
  };
  lines.push(Line::debug(format!(
    "NLB tunnel-info verified: ipv4={} ipv6={} dns={} wins={}",
    given(&assigned.vip, &assigned.gateway),
    given(&assigned.vip6, &assigned.gateway6),
    number(&assigned.dns, dns6),
    number(&assigned.wins, wins6),
  )));
  assigned
}

/// The first `most` servers of a list that are addresses.
fn servers(list: &Element, most: usize) -> Vec<String> {
  list
    .elements()
    .filter(|member| member.name == "member")
    .map(Element::content)
    .filter(|server| inet_pton4(server.as_bytes()).is_some() || inet_pton6(server.as_bytes()).is_some())
    .take(most)
    .collect()
}

/// The addresses in the text of a `110 ` line before its `START_TUNNEL`
/// (`gpst_nlb_parse_ssl_response`), or None when the IPv4 ones do not parse.
/// Those of IPv6 count only where openconnect's sample has them.
pub fn line(text: &[u8]) -> Option<Assigned> {
  const IPV6_LINE: usize = 176;
  let field = |from: usize, to: usize| {
    let text = str::from_utf8(text.get(from..to)?).ok()?;
    Some(text.trim_end_matches(|c| u8::try_from(c).is_ok_and(is_space)))
  };
  let field4 = |from, to| field(from, to).filter(|text| inet_pton4(text.as_bytes()).is_some());
  let field6 = |from, to| field(from, to).filter(|text| inet_pton6(text.as_bytes()).is_some());
  let (vip, gateway) = (field4(4, 19)?, field4(19, 34)?);
  let ipv6 = field6(98, 137)
    .zip(field6(137, IPV6_LINE))
    .filter(|_| text.len() == IPV6_LINE);
  let owned = |text: &str, usable: fn(&str) -> bool| usable(text).then(|| text.to_owned());
  Some(Assigned {
    vip: owned(vip, usable4),
    gateway: owned(gateway, usable4),
    vip6: ipv6.and_then(|(vip, _)| owned(vip, usable6)),
    gateway6: ipv6.and_then(|(_, gateway)| owned(gateway, usable6)),
    dns: None,
    wins: None,
  })
}

#[cfg(test)]
#[allow(
  clippy::unwrap_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]
mod tests {
  use gp_testgw::nlb::{Framing, datagram, seal};
  use zeroize::ZeroizeOnDrop;

  use super::*;
  use crate::{RngError, fuzzing::CountingRng, line::Level};

  const HS_KEY_BYTES: [u8; 32] = [0x5a; 32];
  const IV4: Families = Families {
    ipv4: true,
    ipv6: false,
  };
  const DUAL: Families = Families { ipv4: true, ipv6: true };
  const ADDRESSES: &str = "<ip-address>10.107.0.108</ip-address><in-tunnel-gw-ip>10.107.0.1</in-tunnel-gw-ip>\
     <ipv6-address>fd00:107::108</ipv6-address><in-tunnel-gw-ipv6>fd00:107::1</in-tunnel-gw-ipv6>";

  fn secret(text: &[u8]) -> Option<Key> {
    Some(Key(text.to_vec()))
  }

  fn elements() -> Elements {
    Elements {
      hs_key: secret(&HS_KEY_BYTES),
      enc_hs_key: secret(b"ZW5j"),
      tunnel_opaque: secret(b"b3BhcXVl"),
      ..Elements::default()
    }
  }

  fn exchange() -> Exchange {
    elements().exchange(&mut Vec::new()).unwrap()
  }

  /// A response with one field 4, sealed text and all.
  fn sealed(plaintext: &[u8]) -> Vec<u8> {
    datagram(
      Framing::ZeroPrefix,
      &[(4, seal(&HS_KEY_BYTES, &[1; 12], plaintext).as_bytes())],
    )
  }

  fn success(elements: &str) -> Vec<u8> {
    sealed(format!("<response status=\"success\">{elements}</response>\0").as_bytes())
  }

  fn read(datagram: &[u8], client: Families) -> (Option<Assigned>, Vec<String>) {
    let mut lines = Vec::new();
    let assigned = exchange().response(datagram, client, &mut lines);
    let causes = lines.into_iter().filter(|line| line.level == Level::Error);
    (assigned, causes.map(|line| line.text).collect())
  }

  fn accepted(elements: &str) -> Assigned {
    let (assigned, errors) = read(&success(elements), IV4);
    assert_eq!(errors, [""; 0], "{elements}");
    assigned.unwrap()
  }

  /// Compiles only while every secret is of a type that clears itself on
  /// drop, and each new field has to be named here.
  #[test]
  fn the_secrets_are_cleared_on_drop() {
    fn cleared<T: ZeroizeOnDrop>(_: &T) {}
    let Elements {
      hs_key: Some(hs_key),
      enc_hs_key: Some(enc_hs_key),
      tunnel_opaque: Some(tunnel_opaque),
      valid_period: _,
      vip: _,
      connected_gw: _,
    } = &elements()
    else {
      panic!("no elements");
    };
    for secret in [hs_key, enc_hs_key, tunnel_opaque] {
      cleared(secret);
    }
    let Exchange {
      hs_key,
      enc_hs_key,
      tunnel_opaque,
    } = &exchange();
    for secret in [hs_key, enc_hs_key, tunnel_opaque] {
      cleared(secret);
    }
    let request = exchange().request((None, None), 0, &mut CountingRng(1), 2048);
    cleared(&request.unwrap());
  }

  #[test]
  fn an_exchange_needs_a_key_of_32_bytes_and_both_texts() {
    let key = "NLB requires a 256-bit hs-key for the tunnel-control exchange";
    let texts = "NLB requires enc-hs-key and tunnel-opaque for the tunnel-control exchange";
    let cases = [
      (
        Elements {
          hs_key: None,
          ..elements()
        },
        key,
      ),
      (
        Elements {
          hs_key: secret(&[1; 31]),
          ..elements()
        },
        key,
      ),
      (
        Elements {
          hs_key: secret(&[1; 64]),
          ..elements()
        },
        key,
      ),
      (
        Elements {
          enc_hs_key: None,
          ..elements()
        },
        texts,
      ),
      (
        Elements {
          enc_hs_key: secret(b""),
          ..elements()
        },
        texts,
      ),
      (
        Elements {
          tunnel_opaque: None,
          ..elements()
        },
        texts,
      ),
      (
        Elements {
          tunnel_opaque: secret(b""),
          ..elements()
        },
        texts,
      ),
    ];
    for (elements, expected) in cases {
      let mut lines = Vec::new();
      assert_eq!(elements.clone().exchange(&mut lines), None, "{elements:?}");
      assert_eq!(lines, [Line::error(expected)]);
    }
    let mut lines = Vec::new();
    let elements = Elements {
      vip: Some(Ipv4Addr::new(10, 99, 0, 1)),
      valid_period: Some(-5),
      ..elements()
    };
    assert!(elements.exchange(&mut lines).is_some());
    let ready = "NLB tunnel control ready: vip=10.99.0.1 connected_gw=unknown hs_key=32 bytes enc_hs_key=4 bytes \
                 tunnel_opaque=8 bytes opaque_valid_for=-5s";
    assert_eq!(lines, [Line::debug(ready)]);
  }

  #[test]
  fn no_debug_form_shows_a_secret() {
    let shown = format!("{:?} {:?}", elements(), exchange());
    for secret in ["ZW5j", "b3Bh", "90, 90", "5a5a", "ZZZZ", "[90"] {
      assert!(!shown.contains(secret), "{secret} in {shown}");
    }
  }

  #[test]
  fn without_random_numbers_there_is_no_request() {
    struct Failing;
    impl Rng for Failing {
      fn fill(&mut self, _: &mut [u8]) -> Result<(), RngError> {
        Err(RngError)
      }
    }
    let request = exchange().request((Some("10.0.0.2"), None), 1, &mut Failing, 2048);
    assert_eq!(request.unwrap_err(), RequestError::Rng);
    assert_eq!(RequestError::Rng.to_string(), "Input/output error");
    assert_eq!(RequestError::Iv.to_string(), "Invalid argument");
    assert_eq!(RequestError::TooLong.to_string(), "Argument list too long");
  }

  #[test]
  fn a_request_keeps_to_its_limit_to_the_byte() {
    let request = |text: usize, limit| {
      let elements = Elements {
        enc_hs_key: secret(&vec![b'x'; text]),
        ..elements()
      };
      let exchange = elements.exchange(&mut Vec::new()).unwrap();
      let request = exchange.request((Some("10.0.0.2"), None), 1, &mut CountingRng(1), limit);
      request.map(|request| request.len())
    };
    let rest = request(1, 2048).unwrap() - 1;
    assert_eq!(request(2048 - rest, 2048), Ok(2048));
    assert_eq!(request(2049 - rest, 2048), Err(RequestError::TooLong));
    assert_eq!(request(1 << 20, 2048), Err(RequestError::TooLong));
    // No limit makes a field longer than its length says.
    assert_eq!(request(1 << 16, usize::MAX), Err(RequestError::TooLong));
  }

  #[test]
  fn the_iv_is_the_first_12_digits_of_the_numbers() {
    let random = |numbers: [u32; 8]| {
      let bytes: Vec<u8> = numbers.iter().flat_map(|number| number.to_le_bytes()).collect();
      iv(&bytes.try_into().unwrap())
    };
    assert_eq!(
      random([123, 0x8000_0004, 567_890_123, 9, 0, 0, 0, 0]),
      Ok(*b"123456789012")
    );
    assert_eq!(random([u32::MAX; 8]), Ok(*b"214748364721"));
    assert_eq!(random([10, 10, 10, 10, 1, 1, 1, 1]), Ok(*b"101010101111"));
    assert_eq!(random([10, 10, 10, 1, 1, 1, 1, 1]), Err(RequestError::Iv), "11 digits");
  }

  /// `oc/tests/gp-nlb-control:241-282`.
  #[test]
  fn the_response_of_openconnects_own_test_opens() {
    let key: Vec<u8> = (0..32).collect();
    let iv: [u8; 12] = std::array::from_fn(|index| 0xa0 + index as u8);
    let xml = b"<response status=\"success\"><ip-address>10.0.0.8</ip-address>\
                <in-tunnel-gw-ip>10.0.0.1</in-tunnel-gw-ip></response>\0";
    let mut response = datagram(Framing::ZeroPrefix, &[(4, seal(&key, &iv, xml).as_bytes())]);
    // Its buffer has room for the NUL of the base64 text.
    response.push(0);
    let elements = Elements {
      hs_key: Some(Key(key)),
      ..elements()
    };
    let exchange = elements.exchange(&mut Vec::new()).unwrap();
    let mut lines = Vec::new();
    let assigned = exchange.response(&response, IV4, &mut lines).unwrap();
    assert_eq!(assigned.vip.as_deref(), Some("10.0.0.8"));
    assert_eq!(assigned.gateway.as_deref(), Some("10.0.0.1"));
    let told: Vec<&str> = lines.iter().map(|line| line.text.as_str()).collect();
    assert_eq!(
      told,
      [
        &format!(
          "Received NLB tunnel-control response: len={} framing=zero-prefix toc_count=1",
          response.len()
        ),
        "NLB tunnel-info verified: ipv4=yes ipv6=no dns=0 wins=0"
      ]
    );
    assert!(lines.iter().all(|line| line.level == Level::Debug));
  }

  #[test]
  fn a_response_shows_in_its_header() {
    let response = |start: &[u8], len: usize| {
      let mut datagram = start.to_vec();
      datagram.resize(len, 0);
      is_response(&datagram)
    };
    assert!(response(b"\0\0\0\0GPTC", 17));
    assert!(response(b"\0\0\0\0ABCD", 17), "zeros alone");
    assert!(response(b"\x01\x02\x03\x04CTPG", 17), "the marker alone");
    assert!(!response(b"\0\0\0\0CTPG", 16), "too short");
    assert!(!response(b"\0\0\0\x01GPTC", 17), "the client's own marker");
    assert!(!is_response(b""));
    assert_eq!(
      stray(b"\x12\x34\x56\x78\x01\x02\x03\xffx").text,
      "NLB tunnel-control received unexpected datagram: len=9 word0=0x12345678 marker=010203ff"
    );
    assert_eq!(
      stray(b"\0\0\0\0GPT").text,
      "NLB tunnel-control received a truncated datagram: len=7"
    );
  }

  #[test]
  fn the_table_and_its_fields_must_lie_in_the_datagram() {
    let mut empty = datagram(Framing::Ctpg, &[]);
    assert_eq!(
      read(&empty, IV4),
      (
        None,
        vec!["NLB tunnel-control response does not contain tunnel info".into()]
      )
    );
    empty[16] = 1;
    assert_eq!(
      read(&empty, IV4).1,
      ["NLB tunnel-control response has truncated TOC: len=17 count=1"]
    );
    // A field may be empty and stand right behind the last byte, but no
    // further.
    let field = |offset: u16, len: u16| {
      let good = success(ADDRESSES);
      let mut datagram = datagram(Framing::Ctpg, &[(4, &good[22..]), (9, b"")]);
      datagram[23..25].copy_from_slice(&offset.to_be_bytes());
      datagram[25..27].copy_from_slice(&len.to_be_bytes());
      (datagram.len() as u16, datagram)
    };
    let (len, _) = field(27, 0);
    for (offset, field_len, fits) in [
      (27, 0, true),
      (len, 0, true),
      (len - 1, 1, true),
      (26, 0, false),
      (0, 0, false),
      (len + 1, 0, false),
      (len, 1, false),
      (u16::MAX, u16::MAX, false),
    ] {
      let (assigned, errors) = read(&field(offset, field_len).1, IV4);
      assert_eq!(assigned.is_some(), fits, "{offset} {field_len}");
      if !fits {
        let line = format!(
          "NLB tunnel-control TOC entry 1 is out of bounds: payload_start=27 offset={offset} len={field_len} \
           datagram={len}"
        );
        assert_eq!(errors, [line]);
      }
    }
  }

  #[test]
  fn every_changed_byte_of_the_sealed_text_is_refused() {
    let good = success(ADDRESSES);
    assert!(read(&good, DUAL).0.is_some());
    // The last characters may hold spare bits, so they are left.
    for at in 22..good.len() - 4 {
      let mut datagram = good.clone();
      datagram[at] = if datagram[at] == b'A' { b'B' } else { b'A' };
      let (assigned, errors) = read(&datagram, DUAL);
      assert_eq!(assigned, None, "{at}");
      assert!(errors[0].starts_with("NLB tunnel-control response failed AES-256-GCM authentication: cipher="));
    }
  }

  #[test]
  fn the_last_valid_value_at_any_depth_counts() {
    let gateway = "<in-tunnel-gw-ip>10.0.0.1</in-tunnel-gw-ip>";
    let vip = |elements: &str| accepted(&format!("{gateway}{elements}")).vip.unwrap();
    assert_eq!(
      vip("<ip-address>10.1.0.1</ip-address><ip-address>10.1.0.2</ip-address>"),
      "10.1.0.2"
    );
    assert_eq!(
      vip("<ip-address>10.1.0.1</ip-address><ip-address>10.1.0.256</ip-address>"),
      "10.1.0.1"
    );
    assert_eq!(
      vip("<ip-address>10.1.0.1</ip-address><ip-address> 10.1.0.2</ip-address>"),
      "10.1.0.1"
    );
    assert_eq!(
      vip("<ip-address>10.1.0.1</ip-address><ip-address>0.0.0.0</ip-address>"),
      "10.1.0.1"
    );
    assert_eq!(
      vip("<ip-address>10.1.0.1</ip-address><ip-address>fd00::1</ip-address>"),
      "10.1.0.1"
    );
    assert_eq!(vip("<a><b><ip-address>10.1.0.1</ip-address></b></a>"), "10.1.0.1");
    assert_eq!(
      vip("<ip-address>10.<b>1.0</b>.1</ip-address>"),
      "10.1.0.1",
      "text in children"
    );
    // The one inside begins later, though it ends first.
    let inside = "<ip-address><ip-address>10.1.0.1</ip-address></ip-address>";
    assert_eq!(vip(inside), "10.1.0.1");
    let both = "<ip-address>1<ip-address>0.1.0.1</ip-address></ip-address>";
    assert_eq!(vip(both), "0.1.0.1");
    assert_eq!(
      vip("<ip-address>10.1.0.1<!-- 2 --></ip-address><ip-address/>"),
      "10.1.0.1"
    );
  }

  /// N15 of design §3.18: openconnect crashes at such a section, wherever it
  /// stands.
  #[test]
  fn a_cdata_section_is_text_as_any_other() {
    let assigned = accepted(
      "<![CDATA[ & ]]><ip-address><![CDATA[10.1.0.1]]></ip-address>\
       <in-tunnel-gw-ip>10.<![CDATA[0.0]]>.1</in-tunnel-gw-ip>\
       <dns><![CDATA[10.0.0.52]]><member><![CDATA[10.0.0.53]]></member></dns>",
    );
    assert_eq!(assigned.shown(), "vip=10.1.0.1 inner_gw=10.0.0.1");
    assert_eq!(assigned.dns, Some(vec!["10.0.0.53".to_owned()]));
  }

  #[test]
  fn an_address_of_the_other_family_or_of_zeros_is_none() {
    let info = |elements: &str| {
      let datagram = success(elements);
      let none = Families {
        ipv4: false,
        ipv6: false,
      };
      read(&datagram, none).0.unwrap()
    };
    let wrong = "<ip-address>fd00::1</ip-address><in-tunnel-gw-ip>0.0.0.0</in-tunnel-gw-ip>\
                 <ipv6-address>10.0.0.1</ipv6-address><in-tunnel-gw-ipv6>::</in-tunnel-gw-ipv6>";
    assert_eq!(info(wrong), Assigned::default());
    let long = format!("<ipv6-address>{}fd00::1</ipv6-address>", " ".repeat(1 << 10));
    assert_eq!(info(&long), Assigned::default());
    let longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255";
    assert_eq!(longest.len(), MAX_ADDRESS);
    let taken = info(&format!("<ipv6-address>{longest}</ipv6-address>"));
    assert_eq!(taken.vip6.as_deref(), Some(longest));
  }

  #[test]
  fn each_family_of_the_client_needs_both_addresses() {
    let missing = |family| format!("NLB tunnel-control response is missing the {family} VIP or private gateway");
    let without = |name: &str| {
      let element = ADDRESSES.split_inclusive('>').collect::<Vec<_>>();
      let pairs = element.chunks(2).filter(|pair| pair[0] != format!("<{name}>"));
      success(&pairs.map(|pair| pair.concat()).collect::<String>())
    };
    let ipv6 = Families {
      ipv4: false,
      ipv6: true,
    };
    for (name, family, of) in [
      ("ip-address", "IPv4", IV4),
      ("in-tunnel-gw-ip", "IPv4", IV4),
      ("ipv6-address", "IPv6", ipv6),
      ("in-tunnel-gw-ipv6", "IPv6", ipv6),
    ] {
      let datagram = without(name);
      assert_eq!(read(&datagram, of), (None, vec![missing(family)]), "{name}");
      assert_eq!(read(&datagram, DUAL), (None, vec![missing(family)]), "{name}");
      let other = Families {
        ipv4: !of.ipv4,
        ipv6: !of.ipv6,
      };
      assert!(read(&datagram, other).0.is_some(), "{name} is not the client's");
    }
  }

  #[test]
  fn a_list_of_servers_takes_the_addresses_among_its_members() {
    let lists = |elements: &str| {
      let assigned = accepted(&format!("{ADDRESSES}{elements}"));
      (assigned.dns, assigned.wins)
    };
    let list = |name: &str, members: &[&str]| {
      let members: String = members
        .iter()
        .map(|member| format!("<member>{member}</member>"))
        .collect();
      format!("<{name}>{members}</{name}>")
    };
    let given = |servers: &[&str]| Some(servers.iter().map(|server| (*server).to_owned()).collect::<Vec<_>>());
    assert_eq!(lists(""), (None, None), "the getconfig's stay");
    let five = ["10.0.0.1", "name", "10.0.0.2", "fd00::3", "10.0.0.4"];
    assert_eq!(
      lists(&(list("dns", &five) + &list("wins", &five))),
      (
        given(&["10.0.0.1", "10.0.0.2", "fd00::3"]),
        given(&["10.0.0.1", "10.0.0.2"])
      )
    );
    assert_eq!(lists("<dns/>"), (given(&[]), None), "an empty list replaces them too");
    assert_eq!(
      lists(&list("dns", &["10.0.0.1\n"])).0,
      given(&[]),
      "no line end in an address"
    );
    let twice = list("dns", &["10.0.0.1"]) + &list("dns", &["10.0.0.2"]);
    assert_eq!(lists(&twice).0, given(&["10.0.0.2"]), "the last list");
    let v6 = list("dns-v6", &["fd00::1"]) + &list("dns", &["10.0.0.2"]);
    assert_eq!(lists(&v6).0, given(&["fd00::1"]), "a -v6 list in any order");
    let v6 = list("wins", &["10.0.0.2"]) + &list("wins-v6", &["fd00::1"]);
    assert_eq!(lists(&v6).1, given(&["fd00::1"]));
  }

  #[test]
  fn no_line_of_a_refused_response_shows_what_was_sealed() {
    let plaintexts = [
      "secret".to_owned(),
      "<response status=\"success\"><ip-address>secret</ip-address></response>".into(),
      "<response status=\"secret\"/>".into(),
      "<secret/>".into(),
    ];
    for plaintext in plaintexts {
      let mut lines = Vec::new();
      let response = sealed(plaintext.as_bytes());
      assert_eq!(exchange().response(&response, IV4, &mut lines), None);
      assert!(
        !lines.is_empty() && !format!("{lines:?}").contains("secret"),
        "{lines:?}"
      );
    }
    // The text of an error is for the user, without its control characters.
    let error = sealed(b"<response status=\"error\"><error>No &#13;&#10;\x1b[2Jlicence</error></response>");
    let (_, errors) = read(&error, IV4);
    assert!(errors[0].contains("licence"), "{errors:?}");
    assert!(!errors.concat().contains(|c: char| c.is_control()), "{errors:?}");
  }

  #[test]
  fn the_110_line_needs_both_addresses_of_ipv4_in_their_columns() {
    let of = |text: &str| line(text.as_bytes()).map(|assigned| (assigned.vip, assigned.gateway));
    let given = |vip: &str, gateway: &str| Some((Some(vip.to_owned()), Some(gateway.to_owned())));
    assert_eq!(of("110 10.1.0.2       10.1.0.1       "), given("10.1.0.2", "10.1.0.1"));
    assert_eq!(
      of("110 100.100.100.100200.200.200.200"),
      given("100.100.100.100", "200.200.200.200")
    );
    assert_eq!(
      of("110 10.1.0.2\t\r\x0b\x0c   10.1.0.1       "),
      given("10.1.0.2", "10.1.0.1")
    );
    for refused in [
      "110 10.1.0.2       10.1.0.1",
      "110  10.1.0.2      10.1.0.1       ",
      "110 10.1.0.2       10.1.0.1 x     ",
      "110 10.1.0.2                      ",
      "110 fd00::1        10.1.0.1       ",
      "110 10.1.0.2\u{a0}     10.1.0.1       ",
      "110 ",
    ] {
      assert_eq!(of(refused), None, "{refused:?}");
    }
    let zeros = line(b"110 0.0.0.0        0.0.0.0        ").unwrap();
    assert_eq!(zeros, Assigned::default());
    assert_eq!(
      zeros.line(true).text,
      "NLB SSL tunnel response: vip=unknown inner_gw=unknown ipv6=absent cert_hash=present"
    );
  }

  #[test]
  fn the_110_line_has_ipv6_only_at_its_place() {
    let of = |vip6: &str, gateway6: &str, len: usize| {
      let text = format!("{:<98}{vip6:<39}{gateway6:<39}", "110 10.1.0.2       10.1.0.1");
      let assigned = line(format!("{text:<len$}").as_bytes()).unwrap();
      assert_eq!(assigned.vip.as_deref(), Some("10.1.0.2"));
      let present = assigned.line(false).text.contains("ipv6=present");
      assert_eq!(present, assigned.vip6.is_some() && assigned.gateway6.is_some());
      (assigned.vip6, assigned.gateway6)
    };
    let given = (Some("fd00::2".to_owned()), Some("fd00::1".to_owned()));
    assert_eq!(of("fd00::2", "fd00::1", 176), given);
    assert_eq!(of("fd00::2", "fd00::1", 177), (None, None));
    assert_eq!(of("fd00::x", "fd00::1", 176), (None, None), "both or none");
    assert_eq!(of("fd00::2", "", 176), (None, None));
    assert_eq!(of("::", "fd00::1", 176), (None, given.1), "zeros are left out");
  }
}
