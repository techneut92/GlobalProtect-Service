//! The control exchange and the `110 ` line against openconnect's
//! `gpst_nlb.c`, over generated input. What falls under a difference of
//! design §3.18 is left out here, by its name; the captured vectors have a
//! case of each (`crates/gpst-core/tests/nlb.rs`).

use std::{collections::BTreeMap, net::Ipv6Addr};

use gp_testgw::nlb::{Framing, datagram, seal};
use gpst_core::{
  Level, Line, Rng, RngError,
  codec::{
    nlb::{self, Elements, Exchange, Families, RequestError},
    tunnel_get::{AnswerDecoder, Progress},
  },
  esp::keys::Key,
  settings::Settings,
};
use tunnel_compare::oracle::nlb::{Given, NlbClient, State, Taken};

use super::SplitMix64;

const VIP: &str = "10.99.0.1";
const DNS: &str = "10.0.0.53";
/// One for each family, so that N6 stays out: a route to the private gateway
/// comes with either engine.
const ROUTES: [&str; 2] = ["10.1.0.0/16", "fd00:1::/64"];
const TIME: u32 = 0x6789_0abc;
const RANDOM: [u8; 32] = [0x81; 32];
/// Valid as they stand. `0.0.0.0` and `::` fall under N8.
const IPV4: [&str; 5] = [
  "10.107.0.108",
  "10.107.0.1",
  "192.0.2.255",
  "1.2.3.4",
  "255.255.255.255",
];
const IPV6: [&str; 5] = [
  "fd00:107::108",
  "fd00:107::1",
  "::1",
  "::ffff:192.0.2.1",
  "2001:db8:0:0:1:2:3:4",
];
const NO_ADDRESS: [&str; 9] = [
  "",
  " ",
  "name",
  "10.107.0.256",
  "10.107.0",
  " 10.107.0.7",
  "10.107.0.7\n",
  "fd00:107:::8",
  "010.107.0.9",
];

/// Random bytes given beforehand, or a source that fails.
struct Given32(Option<[u8; 32]>);

impl Rng for Given32 {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    out.copy_from_slice(&self.0.ok_or(RngError)?);
    Ok(())
  }
}

/// A gateway with these elements, for each engine.
fn elements(hs_key: &[u8], enc_hs_key: &str, tunnel_opaque: &str) -> Elements {
  let key = |bytes: &[u8]| Some(Key(bytes.to_vec()));
  Elements {
    hs_key: key(hs_key),
    enc_hs_key: key(enc_hs_key.as_bytes()),
    tunnel_opaque: key(tunnel_opaque.as_bytes()),
    vip: Some(VIP.parse().unwrap()),
    ..Elements::default()
  }
}

/// Lines in the oracle's form, but for the one with the length of a refused
/// text (N12).
fn told(lines: &[Line]) -> Vec<(u8, String)> {
  let lines = lines.iter().filter(|line| !line.text.starts_with("The response was "));
  lines.map(|line| (line.level as u8, line.text.clone())).collect()
}

/// What openconnect logged after `before` lines, but for the text of a
/// response it refused (N12) and its trace lines, of which it has one per
/// field of a response.
fn logged(client: &NlbClient, before: usize) -> Vec<(u8, String)> {
  let log = client.log().into_iter().skip(before);
  let kept = |(level, line): &(u8, String)| *level < Level::Trace as u8 && !line.starts_with("Response was: ");
  log.filter(kept).collect()
}

/// Printable text and a few characters that XML or a form would escape.
fn text(rng: &mut SplitMix64, len: usize) -> String {
  let special = ['\n', '\t', '&', '<', 'é', '\u{1f}'];
  (0..len)
    .map(|_| match rng.next() % 40 {
      0 => special[rng.within(0..=special.len() - 1)],
      n => char::from(b'A' + (n + rng.next() % 20) as u8),
    })
    .collect()
}

#[test]
fn the_nlb_request_equals_openconnects() {
  let mut rng = SplitMix64(21);
  let mut seen = [0; 6];
  for run in 0..6_000 {
    let hs_key = match rng.next() % 20 {
      0 => rng.bytes(16),
      1 => Vec::new(),
      _ => rng.bytes(32),
    };
    // A request can have 2048 bytes, of which 190 or so are not these.
    let len = |rng: &mut SplitMix64| match rng.next() % 10 {
      0 => 0,
      1..=3 => rng.within(850..=1_050),
      _ => rng.within(1..=200),
    };
    let (enc_hs_key, tunnel_opaque) = (len(&mut rng), len(&mut rng));
    let (enc_hs_key, tunnel_opaque) = (text(&mut rng, enc_hs_key), text(&mut rng, tunnel_opaque));
    let ip = (!rng.one_in(4)).then(|| rng.pick(&IPV4));
    let ipv6 = rng.one_in(2).then(|| rng.pick(&IPV6));
    let time = rng.next() as u32;
    let random = (!rng.one_in(20)).then(|| {
      let mut random: [u8; 32] = rng.bytes(32).try_into().unwrap();
      if rng.one_in(3) {
        // Numbers of one digit, and with luck too few digits for an IV.
        let from = rng.within(0..=7);
        for number in random.chunks_mut(4).skip(from) {
          number.copy_from_slice(&[number[0] % 10, 0, 0, 0]);
        }
      }
      random
    });

    let mut theirs = NlbClient::new(Given {
      elements: Some((&hs_key, &enc_hs_key, &tunnel_opaque)),
      vip: Some(VIP),
      ip,
      ipv6,
      dns: Some(DNS),
      routes: &ROUTES,
    });
    let prepared = theirs.prepare();
    let mut lines = Vec::new();
    let ours = elements(&hs_key, &enc_hs_key, &tunnel_opaque).exchange(&mut lines);
    assert_eq!(told(&lines), logged(&theirs, 0), "run {run}");
    assert_eq!(ours.is_some(), prepared.is_ok(), "run {run}");
    let Some(ours) = ours else {
      seen[0] += 1;
      continue;
    };
    let errno = |error| match error {
      RequestError::Rng => -libc::EIO,
      RequestError::Iv => -libc::EINVAL,
      RequestError::TooLong => -libc::E2BIG,
    };
    let ours = ours.request((ip, ipv6), time, &mut Given32(random), 2048);
    let theirs = theirs.request(time, random.as_ref());
    seen[match &ours {
      Err(RequestError::Rng) => 1,
      Err(RequestError::Iv) => 2,
      Err(RequestError::TooLong) => 3,
      Ok(request) if request.len() > 1_900 => 4,
      Ok(_) => 5,
    }] += 1;
    let ours = ours.map(|request| Some(request.to_vec())).map_err(errno);
    assert_eq!(ours, theirs, "run {run}");
  }
  assert!(seen.iter().all(|count| *count > 20), "{seen:?}");
}

/// The client's settings after its getconfig, latest option first.
fn settings(ip: Option<&str>, ipv6: Option<&str>) -> Settings {
  let mut settings = Settings {
    addr: ip.map(str::to_owned),
    addr6: ipv6.map(str::to_owned),
    dns: vec![DNS.to_owned()],
    ..Settings::default()
  };
  let given = [("ipaddr", ip), ("ipaddr6", ipv6), ("DNS", Some(DNS))];
  for (name, value) in given {
    if let Some(value) = value {
      settings.options.insert(0, (name.to_owned(), value.to_owned()));
    }
  }
  for route in ROUTES {
    settings
      .options
      .insert(0, ("split-include".to_owned(), route.to_owned()));
    settings.split_includes.insert(0, route.to_owned());
  }
  settings
}

#[track_caller]
fn same_settings(ours: &Settings, theirs: &NlbClient, run: u32) {
  let theirs = theirs.settings();
  assert_eq!(ours.addr, theirs.ip, "run {run}");
  assert_eq!(ours.addr6, theirs.ipv6, "run {run}");
  assert_eq!(ours.dns, theirs.dns, "run {run}");
  let wins: Vec<String> = ours.nbns.iter().flatten().cloned().collect();
  assert_eq!(wins, theirs.wins, "run {run}");
  assert_eq!(ours.split_includes, theirs.routes, "run {run}");
}

/// An address of a random kind, or a text that is none.
fn address(rng: &mut SplitMix64) -> &'static str {
  match rng.next() % 8 {
    0 => rng.pick(&NO_ADDRESS),
    1..=4 => rng.pick(&IPV4),
    _ => rng.pick(&IPV6),
  }
}

/// `text` as XML can write it, but for a CDATA section, at which openconnect
/// crashes (N15).
fn written(rng: &mut SplitMix64, text: &str) -> String {
  match rng.next() % 12 {
    0 => text.chars().map(|c| format!("&#{};", u32::from(c))).collect(),
    1 => {
      let (start, end) = text.split_at(text.len() / 2);
      format!("{start}<!-- 10.9.9.9 -->{end}")
    }
    2 => {
      let (start, end) = text.split_at(text.len() / 2);
      format!("{start}<b>{end}</b>")
    }
    _ => text.to_owned(),
  }
}

/// Some elements of a tunnel info. `ipv4`: also those of IPv4.
fn tunnel_info(rng: &mut SplitMix64, ipv4: bool, depth: u32) -> String {
  let mut xml = String::new();
  for _ in 0..rng.within(0..=5) {
    let name = rng.pick(&[
      "ip-address",
      "in-tunnel-gw-ip",
      "ipv6-address",
      "in-tunnel-gw-ipv6",
      "dns",
      "dns-v6",
      "wins",
      "wins-v6",
      "other",
      "IP-address",
    ]);
    let content = match name {
      "ip-address" | "in-tunnel-gw-ip" if !ipv4 => continue,
      "dns" | "dns-v6" | "wins" | "wins-v6" => {
        let members = (0..rng.within(0..=5)).map(|_| {
          let list = if rng.one_in(2) { IPV4 } else { IPV6 };
          let address = rng.pick(&list);
          let name = rng.pick(&["member", "member", "member", "entry"]);
          format!("<{name}>{}</{name}>", written(rng, address))
        });
        members.collect::<Vec<_>>().join(" ")
      }
      _ if depth > 0 && rng.one_in(4) => tunnel_info(rng, ipv4, depth - 1),
      _ => {
        let address = address(rng);
        written(rng, address)
      }
    };
    xml += &format!("<{name}>{content}</{name}>");
    if rng.one_in(3) {
      xml += "\n\t";
    }
  }
  xml
}

/// The text of a response, most often one that openconnect accepts. A broken
/// structure falls under row 27 of §3.17.
fn plaintext(rng: &mut SplitMix64, client: Families) -> Vec<u8> {
  let mut info = tunnel_info(rng, client.ipv4, 2);
  if !rng.one_in(6) {
    let v4 = [("ip-address", IPV4), ("in-tunnel-gw-ip", IPV4)];
    let v6 = [("ipv6-address", IPV6), ("in-tunnel-gw-ipv6", IPV6)];
    let wanted = [(client.ipv4, v4), (client.ipv6, v6)];
    for (name, addresses) in wanted.into_iter().filter(|(has, _)| *has).flat_map(|(_, names)| names) {
      info += &format!("<{name}>{}</{name}>", rng.pick(&addresses));
    }
  }
  let mut text = match rng.next() % 24 {
    0 => format!("<response>{info}</response>"),
    1 => format!("<answer status=\"success\">{info}</answer>"),
    2 => "<response status=\"error\"><error>Not now</error></response>".to_owned(),
    3 => format!("<response status=\"success\">{info} a & b < c</response>"),
    4 => String::new(),
    5 => format!("<?xml version=\"1.0\"?>\n<response a='b' status='success'>{info}</response>\n"),
    _ => format!("<response status=\"success\">{info}</response>"),
  }
  .into_bytes();
  if !rng.one_in(4) {
    text.push(0);
    if rng.one_in(4) {
      text.extend_from_slice(b"<response>");
    }
  }
  text
}

/// The base64 text of field 4, as `sealed` is or with a flaw that openconnect
/// may or may not mind.
fn encoded(rng: &mut SplitMix64, sealed: String) -> Vec<u8> {
  let mut field = sealed.into_bytes();
  let at = rng.within(0..=field.len() - 1);
  match rng.next() % 20 {
    0 => field[at] = b"!\0-_=\xff"[rng.within(0..=5)],
    1 => field[at] = b'A',
    2 => field.truncate(at),
    3 => field = field.chunks(64).collect::<Vec<_>>().join(&b"\r\n"[..]),
    4 => field.insert(at, b" \t\n\x0b\x0c\r"[rng.within(0..=5)]),
    5 => field.extend_from_slice(b"\0!"),
    6 => field.push(b'='),
    7 => field.clear(),
    _ => {}
  }
  field
}

/// A response with one field of tunnel info at most: a fault behind a valid
/// one falls under N7. So does a JavaScript error, which none has.
fn response(rng: &mut SplitMix64, hs_key: &[u8; 32], client: Families) -> (Vec<u8>, String) {
  let iv: [u8; 12] = rng.bytes(12).try_into().unwrap();
  let plaintext = plaintext(rng, client);
  let sealed = seal(hs_key, &iv, &plaintext);
  let field = encoded(rng, sealed);
  let other = rng.bytes(9);
  let mut fields: Vec<(u8, &[u8])> = Vec::new();
  for _ in 0..rng.within(0..=2) {
    fields.push((5 + rng.next() as u8 % 200, &other));
  }
  if !rng.one_in(20) {
    fields.push((4, &field));
  }
  if rng.one_in(4) {
    fields.push((1, b""));
  }
  let framing = if rng.one_in(3) {
    Framing::Ctpg
  } else {
    Framing::ZeroPrefix
  };
  let mut datagram = datagram(framing, &fields);
  match rng.next() % 20 {
    // Cut in the header, in the table or behind it.
    0 => datagram.truncate(rng.within(0..=60)),
    1 => datagram[16] = rng.next() as u8,
    2 => datagram[0] = 1,
    // The first entry: its offset or its length.
    3 if fields.first().is_some_and(|(kind, _)| *kind != 4) => datagram[18] = rng.next() as u8,
    _ => {}
  }
  (datagram, String::from_utf8_lossy(&plaintext).into_owned())
}

#[test]
fn the_nlb_response_reads_as_openconnect_reads_it() {
  let mut rng = SplitMix64(22);
  let (mut accepted, mut stray) = (0, 0);
  let mut refusals = BTreeMap::<String, u32>::new();
  for run in 0..20_000 {
    let hs_key: [u8; 32] = rng.bytes(32).try_into().unwrap();
    let (ip, ipv6) = match rng.next() % 3 {
      0 => (Some("10.0.0.2"), None),
      1 => (None, Some("fd00::2")),
      _ => (Some("10.0.0.2"), Some("fd00::2")),
    };
    let client = Families {
      ipv4: ip.is_some(),
      ipv6: ipv6.is_some(),
    };
    let (datagram, text) = response(&mut rng, &hs_key, client);

    let mut theirs = NlbClient::new(Given {
      elements: Some((&hs_key, "enc", "opaque")),
      vip: Some(VIP),
      ip,
      ipv6,
      dns: Some(DNS),
      routes: &ROUTES,
    });
    theirs.prepare().unwrap();
    theirs.request(TIME, Some(&RANDOM)).unwrap().unwrap();
    let before = theirs.log().len();
    let taken = theirs.response(&datagram);

    let ours: Exchange = elements(&hs_key, "enc", "opaque").exchange(&mut Vec::new()).unwrap();
    let (mut settings, mut lines) = (settings(ip, ipv6), Vec::new());
    if !nlb::is_response(&datagram) {
      stray += 1;
      assert_eq!(told(&[nlb::stray(&datagram)]), logged(&theirs, before), "run {run}");
      assert!(matches!(taken, Taken::Refused(_)), "run {run}: {taken:?}");
      continue;
    }
    match ours.response(&datagram, client, &mut lines) {
      Some(assigned) => {
        accepted += 1;
        assert_eq!(taken, Taken::Accepted, "run {run}: {text}: {:?}", theirs.log());
        assert_eq!(theirs.state(), Some(State::Ready), "run {run}");
        settings.assign(&assigned, &mut lines);
        lines.push(Line::info(format!(
          "NLB tunnel-control established: {}",
          assigned.shown()
        )));
        assert_eq!(assigned.target(client), theirs.settings().esp_target, "run {run}");
      }
      None => {
        assert!(
          matches!(taken, Taken::Refused(_)),
          "run {run}: {text}: {taken:?}, {lines:?}"
        );
        assert_eq!(theirs.state(), Some(State::Waiting), "run {run}");
        let reason = lines.last().unwrap().text.split(':').next().unwrap();
        let reason = reason.split(|c: char| c.is_ascii_digit()).next().unwrap();
        *refusals.entry(reason.to_owned()).or_default() += 1;
      }
    }
    assert_eq!(told(&lines), logged(&theirs, before), "run {run}: {text}");
    same_settings(&settings, &theirs, run);
  }
  assert!(accepted > 5_000 && stray > 100, "{accepted} and {stray}");
  // Every check of §3.18, but for the duplicate field of N7.
  assert_eq!(refusals.len(), 7, "{refusals:#?}");
  assert!(refusals.values().all(|count| *count > 20), "{refusals:#?}");
}

/// A `110 ` line, or what is almost one. Without the parts that fall under
/// N13: bytes behind the line, a `START_TUNNEL` behind its end, and IPv6
/// fields that do not parse or that only the length of the line gives away.
/// A plain `START_TUNNEL` falls under N4.
fn answer(rng: &mut SplitMix64) -> String {
  let field = |rng: &mut SplitMix64, addresses: &[&'static str], width: usize| {
    let address = if rng.one_in(12) {
      rng.pick(&NO_ADDRESS)
    } else {
      rng.pick(addresses)
    };
    let pad = if rng.one_in(10) { "\t" } else { " " };
    // Not over the width, and on one line.
    let address = address.trim_end_matches('\n');
    format!("{address}{}", pad.repeat(width.saturating_sub(address.len())))
  };
  let digits = "c057fc7f7c6b74f9ac68b639bb056732404cbacf";
  let mut line = format!("110 {}{}", field(rng, &IPV4, 15), field(rng, &IPV4, 15));
  if rng.one_in(3) {
    line += &format!("{digits:<64}{:<39}{:<39}START_TUNNEL", rng.pick(&IPV6), rng.pick(&IPV6));
  } else {
    line += match rng.next() % 3 {
      0 => "",
      1 => digits,
      _ => "some words",
    };
    line += &" ".repeat(rng.within(0..=300));
    if !rng.one_in(10) {
      line += "START_TUNNEL";
    }
    line += rng.pick(&["", "", " and more", "START_TUNNEL"]);
  }
  match rng.next() % 30 {
    0 => line = line.replacen("110", rng.pick(&["111", "11", " 110", ""]), 1),
    1 => line.truncate(rng.within(0..=line.len())),
    2 => line = line.replace("START", "start"),
    _ => {}
  }
  line + rng.pick(&["", "", "\n", "\r\n"])
}

#[test]
fn the_110_line_reads_as_openconnect_reads_it() {
  let mut rng = SplitMix64(23);
  let (mut accepted, mut both, mut refused) = (0, 0, 0);
  for run in 0..20_000 {
    let answer = answer(&mut rng);
    let line = answer.trim_end();
    let at = line.find("START_TUNNEL");
    // N13 once more: 188 characters, or the word at 176, or two addresses of
    // IPv6, but not all of them.
    let ipv6 = [98..137, 137..176].map(|at| {
      line
        .get(at)
        .is_some_and(|text| text.trim_end().parse::<Ipv6Addr>().is_ok())
    });
    let long = [line.len() == 188, at == Some(176)];
    if long[0] != long[1] || long[0] && ipv6 != [true; 2] || at == Some(0) {
      continue;
    }
    let (ip, ipv6) = (Some("10.0.0.2"), Some("fd00::2"));
    let mut theirs = NlbClient::new(Given {
      vip: Some(VIP),
      ip,
      ipv6,
      dns: Some(DNS),
      routes: &ROUTES,
      ..Given::default()
    });
    let taken = theirs.tunnel_answer(answer.as_bytes());

    let mut lines = Vec::new();
    let mut decoder = AnswerDecoder::new();
    let started = match decoder.feed(answer.as_bytes(), &mut lines) {
      Progress::Started(started) => Some(started),
      Progress::Pending => None,
      Progress::Failed(_) => None,
    };
    let mut settings = settings(ip, ipv6);
    let Some(started) = started else {
      refused += 1;
      assert!(taken.is_err(), "run {run}: {answer:?}");
      same_settings(&settings, &theirs, run);
      continue;
    };
    assert_eq!(taken, Ok(()), "run {run}: {answer:?}");
    let assigned = started.assigned.expect("the addresses of the line");
    accepted += 1;
    both += u32::from(assigned.vip6.is_some());
    lines.push(assigned.line(false));
    settings.assign(&assigned, &mut lines);
    assert_eq!(told(&lines), logged(&theirs, 0), "run {run}: {answer:?}");
    same_settings(&settings, &theirs, run);
    assert!(started.first.is_empty(), "run {run}: {answer:?}");
  }
  assert!(
    accepted > 8_000 && both > 1_000 && refused > 1_000,
    "{accepted}, {both} and {refused}"
  );
}
