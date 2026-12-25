//! A gateway's document, the HTTP answer it comes in, the tunnel's frames and
//! its datagrams, those of a load balancer included, are read in time linear
//! in their size, whatever shape a body's 1 MiB takes and however the reads
//! cut it (design §7.1).
//!
//! The clock only compares: one body against eight runs of a body an eighth
//! as long. A linear reader takes as long for both, a quadratic one eight
//! times as long for the first. It counts the thread's own CPU time, so that
//! a slow machine slows both alike and other work on it counts for neither.

use std::{hint::black_box, iter::once, net::SocketAddr, time::Duration};

use gp_testgw::nlb;
use gpst_core::{
  Action, Bytes, ConnId, Cookie, Core, CoreConfig, Event, Input, Limits, Packet, Rng, RngError, TaskId, Time,
  codec::{
    gpst,
    http::{MAX_BODY, MAX_HEAD, ResponseParser},
    nlb::{Elements, Exchange, Families, is_response},
    proxy::{Handshake, MAX_SKIPPED, Step},
    tunnel_get::{AnswerDecoder, Progress},
    xml::{Context, Element, document, getconfig, getconfig_answer},
  },
  core::{ScriptReason, ScriptStatus},
  esp::{
    PathInfo, Probe, Suite,
    keys::{DirectionKeys, EspKeys, Key},
    sa,
  },
  script_env,
  settings::{self, Attempt, Inputs},
  verify::Acceptance,
};
use tunnel_types::{Proxy, ProxyLogin};

const STEP: usize = 8;
const SIZES: [usize; 4] = [MAX_BODY / 512, MAX_BODY / 64, MAX_BODY / 8, MAX_BODY];
/// Between the 1 of a linear reader and the 8 of a quadratic one.
const MOST: u32 = 3;
const TRIES: usize = 5;

const CONTEXT: Context<'static> = Context {
  ipv6: true,
  esp: true,
  peer: Some("192.0.2.10"),
};

#[cfg(unix)]
fn cpu_time() -> Duration {
  let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
  // SAFETY: `time` is a timespec that the call may write.
  let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut time) };
  assert_eq!(result, 0);
  Duration::new(time.tv_sec.try_into().unwrap(), time.tv_nsec.try_into().unwrap())
}

/// In cycles, each as a nanosecond: the thread times of Windows move in steps
/// of 15 ms.
#[cfg(windows)]
fn cpu_time() -> Duration {
  use windows_sys::Win32::System::{Threading::GetCurrentThread, WindowsProgramming::QueryThreadCycleTime};

  let mut cycles = 0;
  // SAFETY: `cycles` is a number that the call may write.
  let result = unsafe { QueryThreadCycleTime(GetCurrentThread(), &raw mut cycles) };
  assert_ne!(result, 0);
  Duration::from_nanos(cycles)
}

fn time(runs: usize, run: impl Fn()) -> Duration {
  let started = cpu_time();
  (0..runs).for_each(|_| run());
  cpu_time() - started
}

fn assert_linear<T>(make: impl Fn(usize) -> T, run: impl Fn(&T)) {
  assert_linear_over(&SIZES, make, run);
}

/// Compares each size with the next, [`STEP`] times as long, so that a reader
/// that is not linear fails on a short body instead of running for minutes on
/// the longest.
fn assert_linear_over<T>(sizes: &[usize], make: impl Fn(usize) -> T, run: impl Fn(&T)) {
  for sizes in sizes.windows(2) {
    let (short, long) = (make(sizes[0]), make(sizes[1]));
    let mut best = (Duration::MAX, Duration::MAX);
    let linear = (0..TRIES).any(|_| {
      best.0 = best.0.min(time(STEP, || run(&short)));
      best.1 = best.1.min(time(1, || run(&long)));
      best.1 < best.0 * MOST
    });
    assert!(
      linear,
      "{} bytes took {:?}, {STEP} times {} bytes only {:?}",
      sizes[1], best.1, sizes[0], best.0
    );
  }
}

#[test]
#[should_panic(expected = "bytes took")]
fn a_reader_that_starts_over_at_every_byte_fails() {
  assert_linear_over(
    &[MAX_HEAD / 64, MAX_HEAD / 8],
    |len| vec![b'x'; len],
    |body: &Vec<u8>| {
      for end in 0..body.len() {
        black_box(body[..end].iter().position(|byte| *byte == b'\n'));
      }
    },
  );
}

/// `unit` over and over between `open` and `close`, `len` bytes in all.
fn filled(open: &[u8], unit: &[u8], close: &[u8], len: usize) -> Vec<u8> {
  let mut body = open.to_vec();
  while body.len() + unit.len() + close.len() <= len {
    body.extend_from_slice(unit);
  }
  body.extend_from_slice(close);
  body
}

/// From the body to the settings, or to the refusal.
fn read(body: &[u8]) {
  let _ = black_box(getconfig_answer(Some(body), CONTEXT, &mut Vec::new()));
}

/// Bodies the reader takes, by name: what they repeat, and between what.
macro_rules! read_in_linear_time {
  ($($name:ident: $open:expr, $unit:expr, $close:expr;)*) => {$(
    #[test]
    fn $name() {
      let make = |len| filled($open.as_ref(), $unit.as_ref(), $close.as_ref(), len);
      assert!(document(&make(SIZES[1])).is_some(), "the shape is not read");
      assert_linear(make, |body| read(body));
    }
  )*};
}

/// Bodies the reader refuses, though each needs both parses.
macro_rules! refused_in_linear_time {
  ($($name:ident: $open:expr, $unit:expr, $close:expr;)*) => {$(
    #[test]
    fn $name() {
      let make = |len| filled($open.as_ref(), $unit.as_ref(), $close.as_ref(), len);
      assert!(document(&make(SIZES[1])).is_none(), "the shape is read");
      assert_linear(make, |body| read(body));
    }
  )*};
}

const DEEP: usize = 100;

read_in_linear_time! {
  elements: "<r>", "<a/>", "</r>";
  elements_with_text: "<r>", "<a>x</a>", "</r>";
  nested_elements: "<r>", "<a>".repeat(DEEP) + &"</a>".repeat(DEEP), "</r>";
  elements_deep_down: "<a>".repeat(DEEP), "<a/>", "</a>".repeat(DEEP);
  attributes: "<r>", "<a b='' c='' d='' e='' f='' g='' h='' i='' j=''/>", "</r>";
  attributes_deep_down: "<a>".repeat(DEEP), "<a xml:b='' xml:c='' xml:d=''/>", "</a>".repeat(DEEP);
  long_attributes: "<r>", format!("<a b='{}'/>", "x".repeat(1000)), "</r>";
  namespaces_of_each_element: "<r>", "<a xmlns='u' xmlns:p='v' p:b=''/>", "</r>";
  long_names: "<r>", format!("<{0}></{0}>", "a".repeat(700)), "</r>";
  text: "<r>", "x", "</r>";
  white_space: "<r>", " \r\n", "</r>";
  characters_beyond_ascii: "<r>", "\u{20ac}\u{1f600}", "</r>";
  entities: "<r>", "&amp;", "</r>";
  character_references: "<r>", "&#65;&#x42;", "</r>";
  sections: "<r>", "<![CDATA[x]]>", "</r>";
  comments: "<r>", "<!--x-->", "</r>";
  instructions: "<r>", "<?a b?>", "</r>";
  bare_ampersands: "<r>", "&", "</r>";
  ampersands_before_a_name: "<r>", "&a", "</r>";
  unknown_entities: "<r>", "&nbsp;", "</r>";
  numbers_of_no_character: "<r>", "&#0;&#xD800;", "</r>";
  a_number_without_an_end: "<r>&#", "1", "</r>";
  less_than_signs: "<r>", "<", "</r>";
  tags_without_an_end: "<r>", "<a ", "</r>";
  end_tags_without_an_end: "<r>", "</a ", "</r>";
  attributes_without_an_end: "<r>", "<a b='", "</r>";
  a_tag_of_attributes_without_an_end: "<r><a", " b='c'", "</r>";
  quotes_after_a_tag: "<r><a b=", "\"'", "</r>";
  declarations: "<r>", "<!", "</r>";
  almost_a_dtd: "<r>", "<!doctyp", "</r>";
  control_characters: "<r>", "\x01", "</r>";
  bytes_that_are_not_utf8: "<r>", b"x\xe9x", "</r>";
  ends_of_a_section: "<r>", "]]>", "</r>";
  repaired_sections: "<r>&", "<![CDATA[<]]>", "</r>";
  repaired_comments: "<r>&", "<!--<-->", "</r>";
  repaired_instructions: "<r>&", "<?a <?>", "</r>";
  repaired_elements: "<r>&", "<a b='&'>]</a>", "</r>";
  latin_1: "<?xml version='1.0' encoding='ISO-8859-1'?><r>&", b"\xe9", "</r>";
}

refused_in_linear_time! {
  comments_without_an_end: "<r>", "<!-", "-</r>";
  a_comment_without_an_end: "<r>&<!--", "<!--", "</r>";
  a_section_without_an_end: "<r>&<![CDATA[", "<![CDATA[]]", "</r>";
  an_instruction_without_an_end: "<r>&<?a", "<?a ?", "</r>";
  elements_without_an_end: "<r>", "<a>", "</r>";
  end_tags: "<r>", "</a>", "</r>";
  nothing_but_less_than_signs: "", "<", "";
  javascript: "var respStatus = \"Error\";\nvar respMsg = \"", "\\\"<b>&", "\";\nthisForm.inputStr.value = \"\";\n";
}

/// The parser after an answer, which must complete in these reads.
fn receive<'a>(mut reads: impl Iterator<Item = &'a [u8]>) -> ResponseParser {
  let mut parser = ResponseParser::new();
  let lines = &mut Vec::new();
  let whole = reads.try_fold(None, |_, read| parser.feed(read, lines)).unwrap();
  assert!(whole.is_some(), "the answer is not whole");
  parser
}

/// Answers in one read, and in reads of a byte.
macro_rules! received_in_linear_time {
  ($($name:ident: $open:expr, $unit:expr, $close:expr;)*) => {$(
    #[test]
    fn $name() {
      let make = |len| filled($open.as_ref(), $unit.as_ref(), $close.as_ref(), len);
      assert_linear(make, |answer| drop(black_box(receive(once(&answer[..])))));
      assert_linear(make, |answer| drop(black_box(receive(answer.chunks(1)))));
    }
  )*};
}

const CHUNKED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

received_in_linear_time! {
  chunks_of_a_byte: CHUNKED, "1\r\nx\r\n", "0\r\n\r\n";
  chunks_with_short_line_ends: CHUNKED, "1\nx\n", "0\n\n";
  chunks_with_extensions: CHUNKED, format!("1;{}\r\nx\r\n", "e".repeat(1000)), "0\r\n\r\n";
  continues: "", "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
}

const EMPTY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n";

/// One head of up to the 16 KiB it may have, in reads of a byte, and the same
/// head as an interim answer.
macro_rules! head_received_in_linear_time {
  ($($name:ident: $open:expr, $unit:expr, $close:expr;)*) => {$(
    #[test]
    fn $name() {
      let sizes = [MAX_HEAD / STEP, MAX_HEAD];
      let head = |len| filled($open.as_ref(), $unit.as_ref(), $close.as_ref(), len);
      let interim = |len| {
        let head = String::from_utf8(head(len)).unwrap();
        (head.replacen(" 200 ", " 100 ", 1) + EMPTY + "\r\n").into_bytes()
      };
      assert_linear_over(&sizes, head, |head| drop(black_box(receive(head.chunks(1)))));
      assert_linear_over(&sizes, interim, |answer| drop(black_box(receive(answer.chunks(1)))));
    }
  )*};
}

head_received_in_linear_time! {
  a_long_status_line: "HTTP/1.1 200 ", "x", "\r\nContent-Length: 0\r\n\r\n";
  a_long_header: format!("{EMPTY}X: "), "x", "\r\n\r\n";
  a_long_header_name: format!("{EMPTY}X"), "x", ": x\r\n\r\n";
  a_header_of_many_lines: format!("{EMPTY}X: x"), "\r\n x", "\r\n\r\n";
  a_header_of_control_characters: format!("{EMPTY}X: "), "\x01", "\r\n\r\n";
  many_lines_that_are_no_header: EMPTY, "x\n", "\n";
  many_lines_of_white_space: EMPTY, " \r\n", "\r\n";
  line_breaks_before_a_head: "", "\r\n", format!("{EMPTY}\r\n");
}

/// What a proxy sends on the one connection of its handshake, up to where it
/// leads to the gateway.
fn through_a_proxy<'a>(reads: impl Iterator<Item = &'a [u8]>) {
  let proxy = Proxy::parse("http://proxy.example.com:3128").unwrap();
  let proxy = proxy.with_login(ProxyLogin::new("jdoe", "amber".to_owned())).unwrap();
  let mut handshake = Handshake::new(&proxy, "gw.example.com", 443, "PAN GlobalProtect").unwrap();
  let mut step = handshake.connected();
  let mut reads = reads.peekable();
  loop {
    step = match step {
      Step::Write(_) => handshake.read(&[]).unwrap(),
      Step::Read => handshake.read(reads.next().expect("the answer is not whole")).unwrap(),
      Step::Again => panic!("a second connection"),
      Step::Open(rest) => return drop(black_box(rest)),
    };
  }
}

const TAKEN: &str = "HTTP/1.1 200 OK\r\n\r\n";
/// The login goes on the same connection, behind a body of this length.
fn asks(headers: &str, len: usize) -> String {
  format!("HTTP/1.1 407 x\r\nContent-Length: {len}\r\nProxy-Authenticate: Basic\r\n{headers}")
}

/// A head of up to the 16 KiB it may have, in reads of a byte.
macro_rules! proxy_answers_in_linear_time {
  ($($name:ident: $open:expr, $unit:expr, $close:expr;)*) => {$(
    #[test]
    fn $name() {
      assert_linear_over(
        &[MAX_HEAD / STEP, MAX_HEAD],
        |len| [filled($open.as_ref(), $unit.as_ref(), $close.as_ref(), len), TAKEN.into()].concat(),
        |answers| through_a_proxy(answers.chunks(1)),
      );
    }
  )*};
}

proxy_answers_in_linear_time! {
  a_proxys_long_status_line: "HTTP/1.1 100 ", "x", "\r\n\r\n";
  a_proxys_long_header: "HTTP/1.1 100 x\r\nX: ", "x", "\r\n\r\n";
  a_proxys_header_of_many_lines: asks("Proxy-Authenticate: x", 0), "\r\n x", "\r\n\r\n";
  a_proxys_many_lines: asks("", 0), "x\n", "\n";
  a_proxys_many_headers: asks("", 0), "Proxy-Authenticate: NTLM\r\n", "\r\n";
  a_proxys_many_schemes: asks("Proxy-Authenticate: ", 0), "a,", "\r\n\r\n";
  a_proxys_open_quotes: asks("Proxy-Authenticate: a=\"", 0), "\\\"a,", "\r\n\r\n";
  a_proxys_many_options: asks("Connection: ", 0), "a,", "\r\n\r\n";
}

/// Answers without end are read as long as the exchange lasts, and so is the
/// body behind a 407.
#[test]
fn a_proxys_interim_answers() {
  let make = |len| filled(b"", b"HTTP/1.1 100\n\n", TAKEN.as_bytes(), len);
  assert_linear(make, |answers| through_a_proxy(once(&answers[..])));
  assert_linear(make, |answers| through_a_proxy(answers.chunks(1)));
}

#[test]
fn a_proxys_skipped_body() {
  let make = |len| [asks("\r\n", len).into_bytes(), vec![b'x'; len], TAKEN.into()].concat();
  assert_linear_over(&[MAX_SKIPPED / STEP, MAX_SKIPPED], make, |answers| {
    through_a_proxy(answers.chunks(1));
  });
}

/// Eight chunks after a line of up to the 1024 bytes it may have, in reads of
/// a byte.
#[test]
fn long_chunk_lines() {
  assert_linear_over(
    &[1024 / STEP, 1024],
    |len| [&filled(b"1;", b"e", b"\r\nx\r\n", len).repeat(8)[..], b"0\r\n\r\n"].concat(),
    |body| drop(black_box(receive(once(CHUNKED.as_bytes()).chain(body.chunks(1))))),
  );
}

/// Half of the body declares namespaces, the other half has elements in
/// their scope.
#[test]
fn namespaces_in_scope_of_every_element() {
  assert_linear(
    |len| {
      let mut body = String::from("<r");
      for number in 0.. {
        body += &format!(" xmlns:n{number}='u'");
        if body.len() > len / 2 {
          break;
        }
      }
      filled((body + ">").as_bytes(), b"<a/>", b"</r>", len)
    },
    |body| read(body),
  );
}

#[test]
fn a_long_namespace_in_scope_of_every_element() {
  assert_linear(
    |len| {
      let open = format!("<r xmlns='{}'>", "u".repeat(len / 2));
      filled(open.as_bytes(), b"<a/>", b"</r>", len)
    },
    |body| read(body),
  );
}

#[test]
fn a_long_namespace_of_every_attribute() {
  assert_linear(
    |len| {
      let open = format!("<r xmlns:p='{}'>", "u".repeat((len / 2).min(4000)));
      filled(open.as_bytes(), b"<a p:b='' p:c='' p:d=''/>", b"</r>", len)
    },
    |body| read(body),
  );
}

/// A value written as references passes xml-rs' limit for one.
#[test]
fn a_namespace_of_references_of_every_attribute() {
  let attributes: String = (0..250).map(|number| format!(" p:a{number}=''")).collect();
  assert_linear(
    |len| {
      let open = format!("<r xmlns:p='{}'>", "&#65;".repeat(len / 10));
      filled(
        open.as_bytes(),
        format!("<a{attributes}/>").as_bytes(),
        b"</r>",
        len.max(8192),
      )
    },
    |body| read(body),
  );
}

/// What follows the XML: the settings, the reported configuration and the
/// script's environment.
fn apply(root: &Element) {
  let lines = &mut Vec::new();
  let config = getconfig(root, CONTEXT, lines).unwrap();
  let inputs = Inputs {
    peer: "192.0.2.10".parse().unwrap(),
    esp: true,
    user_mtu: None,
    path: PathInfo::default(),
    dpd: None,
    default_dpd: Limits::DEFAULT.dpd,
  };
  let settings = settings::apply(&mut Attempt::default(), config, &inputs, lines)
    .unwrap()
    .settings;
  black_box(settings.configuration("tun0", None));
  let inputs = script_env::Inputs {
    gateway_ip: None,
    pid: 1,
    tundev: None,
    dns_domains: None,
  };
  black_box(script_env::build(&settings, &inputs, lines));
}

macro_rules! applied_in_linear_time {
  ($($name:ident: $open:literal, $unit:expr, $close:literal;)*) => {$(
    #[test]
    fn $name() {
      let open = concat!("<response><ip-address>10.0.0.2</ip-address>", $open);
      let close = concat!($close, "</response>");
      let make = |len| document(&filled(open.as_bytes(), $unit.as_ref(), close.as_bytes(), len)).unwrap();
      assert_linear(make, apply);
    }
  )*};
}

applied_in_linear_time! {
  empty_routes: "<access-routes>", "<member/>", "</access-routes>";
  ipv4_routes: "<access-routes>", "<member>1</member>", "</access-routes>";
  ipv6_routes: "<exclude-access-routes-v6>", "<member>::/8</member>", "</exclude-access-routes-v6>";
  ipv6_routes_with_a_bad_mask: "<access-routes-v6>", "<member>::/x</member>", "</access-routes-v6>";
  route_lists: "", "<access-routes><member>1</member></access-routes>", "";
  suffixes: "<dns-suffix>", "<member>a.b;c</member>", "</dns-suffix>";
  suffix_lists: "", "<dns-suffix><member>a.b;c</member></dns-suffix>", "";
  servers: "<dns>", "<member>1</member>", "</dns>";
  addresses: "", "<ip-address>10.0.0.2</ip-address>", "";
  keys: "", "<ipsec><ekey-c2s><bits>8</bits><val>00</val></ekey-c2s></ipsec>", "";
  unknown_elements: "", "<a>b</a>", "";
}

const HS_KEY: [u8; 32] = [7; 32];

/// The secrets of a client that waits for an NLB gateway's response.
fn exchange() -> Exchange {
  let key = |bytes: &[u8]| Some(Key(bytes.to_vec()));
  let elements = Elements {
    hs_key: key(&HS_KEY),
    enc_hs_key: key(b"enc"),
    tunnel_opaque: key(b"opaque"),
    ..Elements::default()
  };
  elements.exchange(&mut Vec::new()).unwrap()
}

/// A response that gives nobody anything, which the client reads all the
/// same. `len` is that of the text before it is sealed.
fn nlb_response(len: usize, open: &[u8], unit: &[u8], close: &[u8]) -> Vec<u8> {
  let open = [b"<response status=\"success\">", open].concat();
  let close = [close, b"</response>"].concat();
  let field = nlb::seal(&HS_KEY, &[1; 12], &filled(&open, unit, &close, len));
  nlb::datagram(nlb::Framing::ZeroPrefix, &[(4, field.as_bytes())])
}

/// The longest text that a datagram holds as base64.
const MAX_TEXT: usize = 48_000;
const TEXTS: [usize; 3] = [MAX_TEXT / 64, MAX_TEXT / 8, MAX_TEXT];

/// Whether it opened, and the client only missed its addresses.
fn opens(datagram: &[u8]) -> bool {
  let client = Families { ipv4: true, ipv6: true };
  let mut lines = Vec::new();
  assert!(is_response(datagram));
  assert_eq!(black_box(exchange().response(datagram, client, &mut lines)), None);
  assert!(lines.len() < 5, "{} lines", lines.len());
  lines.last().unwrap().text.contains("missing the IPv4 VIP")
}

macro_rules! nlb_responses_in_linear_time {
  ($($name:ident: $open:expr, $unit:expr, $close:expr;)*) => {$(
    #[test]
    fn $name() {
      let make = |len| nlb_response(len, $open.as_ref(), $unit.as_ref(), $close.as_ref());
      assert!(opens(&make(MAX_TEXT)), "the shape is not read");
      assert_linear_over(&TEXTS, make, |datagram: &Vec<u8>| {
        black_box(opens(datagram));
      });
    }
  )*};
}

nlb_responses_in_linear_time! {
  nlb_addresses: "", "<ip-address>10.0.0.1</ip-address>", "";
  nlb_addresses_in_each_other: "<ip-address>".repeat(200), "<a>1</a>", "</ip-address>".repeat(200);
  nlb_an_address_of_many_parts: "<ip-address>", "1<!---->", "</ip-address>";
  nlb_a_long_address: "<ipv6-address>", "f", "</ipv6-address>";
  nlb_server_lists: "", "<dns><member>10.0.0.1</member></dns>", "";
  nlb_servers: "<dns-v6>", "<member>no</member>", "</dns-v6>";
  nlb_repairs: "", "&<", "";
}

/// Refused ones too, of any size a datagram can have.
#[test]
fn nlb_responses_that_do_not_open() {
  type Make = fn(usize) -> Vec<u8>;
  let shapes: [Make; 4] = [
    |len| nlb::datagram(nlb::Framing::Ctpg, &[(4, &filled(b"", b"QUFB", b"", len))]),
    |len| nlb::datagram(nlb::Framing::Ctpg, &[(4, &filled(b"", b" \n\t", b"", len))]),
    |len| nlb::datagram(nlb::Framing::Ctpg, &[(4, &filled(b"QUFB", b"\0", b"", len))]),
    |len| nlb::datagram(nlb::Framing::Ctpg, &[(1, &filled(b"", b"QUFB", b"", len))]),
  ];
  for make in shapes {
    assert!(!opens(&make(MAX_TEXT)));
    assert_linear_over(&TEXTS, make, |datagram| {
      black_box(opens(datagram));
    });
  }
}

/// The answer to a tunnel GET ends at byte 512, however few come at a time.
#[test]
fn a_110_line_in_reads_of_one_byte() {
  let make = |len| filled(b"110 10.107.0.108   10.107.0.1     ", b" ", b"", len);
  let feed = |answer: &[u8]| {
    let mut decoder = AnswerDecoder::new();
    let mut lines = Vec::new();
    let mut read = answer.chunks(1).map(|byte| decoder.feed(byte, &mut lines));
    read.position(|progress| !matches!(progress, Progress::Pending))
  };
  assert_eq!(feed(&make(511)), None);
  assert_eq!(feed(&make(100_000)), Some(511));
  assert_linear_over(&[64, 512], make, |answer| {
    black_box(feed(answer));
  });
}

struct NoRng;

impl Rng for NoRng {
  fn fill(&mut self, _: &mut [u8]) -> Result<(), RngError> {
    unreachable!("the TLS mode needs no random numbers")
  }
}

struct Zeros;

impl Rng for Zeros {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    out.fill(0);
    Ok(())
  }
}

/// A core that waits for the answer to its first request, on the connection.
fn asking() -> (Core, ConnId) {
  asking_with(NoRng)
}

fn asking_with(rng: impl Rng + Send + 'static) -> (Core, ConnId) {
  let config = CoreConfig::new("192.0.2.10", Cookie::new("authcookie=x"));
  let mut core = Core::new(config, Box::new(rng));
  core.handle(Time::ZERO, Input::Start { unix: 0 });
  loop {
    match core.poll_action().unwrap() {
      Action::Resolve { task, .. } => {
        let addrs = vec!["192.0.2.10:443".parse().unwrap()];
        core.handle(Time::ZERO, Input::Resolved { task, addrs });
      }
      Action::Connect { conn, addr, .. } => core.handle(Time::ZERO, connected(conn, addr)),
      Action::SendTls { conn, .. } => return (core, conn),
      _ => {}
    }
  }
}

fn connected(conn: ConnId, peer: SocketAddr) -> Input {
  Input::Connected {
    conn,
    local: "192.0.2.7:50000".parse().unwrap(),
    peer,
    spki: [0; 32],
    path: PathInfo::default(),
    accepted: Acceptance::WebPki,
  }
}

fn feed(core: &mut Core, conn: ConnId, data: &[u8]) {
  feed_at(Time::ZERO, core, conn, data);
}

fn feed_at(now: Time, core: &mut Core, conn: ConnId, data: &[u8]) {
  let data = Bytes(data.to_vec());
  core.handle(now, Input::TlsData { conn, data });
}

fn script_done(core: &mut Core, task: TaskId) {
  let status = ScriptStatus::Exited(0);
  core.handle(Time::ZERO, Input::ScriptDone { task, status });
}

/// Answers the getconfig, whose configuration has `elements`, and the HIP
/// check.
fn configure(core: &mut Core, conn: ConnId, elements: &str) {
  let answer = |body: &str| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
  let configuration = format!("<response><ip-address>10.0.0.2</ip-address>{elements}</response>");
  feed(core, conn, answer(&configuration).as_bytes());
  let no_report = "<response><hip-report-needed>no</hip-report-needed></response>";
  feed(core, conn, answer(no_report).as_bytes());
}

/// Brings the device up as far as the connect script; its task.
fn connect_script(core: &mut Core) -> TaskId {
  loop {
    match core.poll_action().unwrap() {
      Action::RunScript {
        task,
        reason: ScriptReason::Connect,
        ..
      } => return task,
      Action::RunScript { task, .. } => script_done(core, task),
      Action::CreateTun => core.handle(Time::ZERO, Input::TunUp { name: "tun0".into() }),
      _ => {}
    }
  }
}

/// A core whose tunnel is up over TLS, while the connect script runs.
fn coming_up() -> (Core, ConnId, TaskId) {
  let (mut core, conn) = asking();
  configure(&mut core, conn, "");
  feed(&mut core, conn, b"START_TUNNEL");
  let script = connect_script(&mut core);
  (core, conn, script)
}

/// A core whose tunnel is up over TLS, with its device.
fn tunnelling() -> (Core, ConnId) {
  let (mut core, conn, script) = coming_up();
  script_done(&mut core, script);
  while !matches!(core.poll_action().unwrap(), Action::Event(Event::TunnelUp(_))) {}
  (core, conn)
}

fn written(core: &mut Core) -> usize {
  let actions = std::iter::from_fn(|| core.poll_action());
  actions.filter(|action| matches!(action, Action::WriteTun(_))).count()
}

/// Feeds `stream` in reads of `cut` bytes; the packets for the device.
fn through_the_tunnel(stream: &[u8], cut: usize) -> usize {
  let (mut core, conn) = tunnelling();
  let mut packets = 0;
  for read in stream.chunks(cut) {
    feed(&mut core, conn, read);
    packets += written(&mut core);
  }
  packets
}

/// Feeds `stream` in one read before the device is up; the packets for it.
fn before_the_device(stream: &[u8]) -> usize {
  let (mut core, conn, script) = coming_up();
  feed(&mut core, conn, stream);
  assert_eq!(written(&mut core), 0);
  script_done(&mut core, script);
  written(&mut core)
}

/// Frames with packets of `len` bytes, `total` bytes in all.
fn frames(len: usize, total: usize) -> Vec<u8> {
  let mut packet = vec![0; len];
  packet[0] = 0x45;
  let frame = gpst::encode(Packet::new(&packet)).to_vec();
  frame.repeat(total / frame.len())
}

#[test]
fn many_small_frames_in_one_read_of_the_tunnel() {
  assert_eq!(through_the_tunnel(&frames(1, 1700), usize::MAX), 100);
  assert_linear(
    |len| frames(1, len),
    |stream| {
      black_box(through_the_tunnel(stream, usize::MAX));
    },
  );
}

#[test]
fn many_small_frames_before_the_device_is_up() {
  assert_eq!(before_the_device(&frames(1, 1700)), 100);
  assert_linear(
    |len| frames(1, len),
    |stream| {
      black_box(before_the_device(stream));
    },
  );
}

const GATEWAY: [u8; 4] = [10, 99, 0, 1];

/// Datagrams of the gateway: the answer to a probe and `count` small packets.
fn datagrams(count: usize) -> Vec<Packet> {
  let suite = Suite::Aes128CbcSha1;
  let keys = || DirectionKeys {
    enc: vec![0; 16],
    salt: [0; 4],
    mac: vec![0; 20],
  };
  let keys = EspKeys {
    suite,
    spi_out: 2,
    spi_in: 1,
    outbound: keys(),
    inbound: keys(),
  };
  let (mut gateway, _) = sa::install(&keys, &mut Zeros).unwrap();
  let mut answer = Probe::new(suite, GATEWAY.into(), [10, 0, 0, 2].into())
    .unwrap()
    .packet(0, &mut Zeros);
  answer.data_mut()[20] = 0;
  let packets = once(answer).chain((0..count).map(|_| Packet::new(&[0x45])));
  packets
    .map(|packet| gateway.seal(packet, None, &mut Zeros, &mut Vec::new()).unwrap())
    .collect()
}

/// Feeds what [`datagrams`] gave before the device is up; the packets for it.
fn over_esp_before_the_device(datagrams: &[Packet]) -> usize {
  let (mut core, conn) = asking_with(Zeros);
  let zeros = |len: usize| "00".repeat(len);
  let keys: String = ["c2s", "s2c"]
    .map(|way| {
      format!(
        "<ekey-{way}><bits>128</bits><val>{}</val></ekey-{way}><akey-{way}><bits>160</bits><val>{}</val></akey-{way}>",
        zeros(16),
        zeros(20)
      )
    })
    .concat();
  let elements = format!(
    "<gw-address>10.99.0.1</gw-address><ipsec><udp-port>4501</udp-port><enc-algo>aes-128-cbc</enc-algo>\
     <hmac-algo>sha1</hmac-algo><c2s-spi>0x1</c2s-spi><s2c-spi>0x2</s2c-spi>{keys}</ipsec>"
  );
  configure(&mut core, conn, &elements);
  let socket = loop {
    if let Action::OpenUdp { socket, .. } = core.poll_action().unwrap() {
      break socket;
    }
  };
  let receive_datagram = |core: &mut Core, datagram: &Packet| {
    let datagram = datagram.clone();
    core.handle(Time::ZERO, Input::Udp { socket, datagram });
  };
  receive_datagram(&mut core, &datagrams[0]);
  let script = connect_script(&mut core);
  for datagram in &datagrams[1..] {
    receive_datagram(&mut core, datagram);
  }
  assert_eq!(written(&mut core), 0);
  script_done(&mut core, script);
  written(&mut core)
}

/// Also from a driver that reads on past the core's bound.
#[test]
fn many_small_datagrams_before_the_device_is_up() {
  assert_eq!(over_esp_before_the_device(&datagrams(100)), 100);
  assert_linear_over(&[128, 1024, 8192], datagrams, |datagrams| {
    black_box(over_esp_before_the_device(datagrams));
  });
}

#[test]
fn a_long_frame_in_reads_of_a_few_bytes() {
  let whole = frames(60_000, 60_016);
  assert_eq!(through_the_tunnel(&whole, 3), 1);
  assert_linear_over(
    &[1_000, 8_000, 64_000],
    |len| frames(len - 16, len),
    |stream| {
      black_box(through_the_tunnel(stream, 3));
    },
  );
}

/// An answer of `len` bytes without its last one.
fn unfinished_answer(len: usize) -> Vec<u8> {
  let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
  answer.resize(answer.len() + len - 1, b'x');
  answer
}

#[test]
fn an_answer_in_reads_of_a_few_bytes() {
  assert_linear(unfinished_answer, |answer| {
    let (mut core, conn) = asking();
    for read in answer.chunks(5) {
      feed(&mut core, conn, read);
    }
    assert!(core.poll_deadline().is_some(), "it waits for the last byte");
  });
}

/// The same for the HIP check beside the tunnel, whose packets come between
/// the reads.
#[test]
fn an_answer_beside_the_tunnel_in_reads_of_a_few_bytes() {
  let hour = Time::from_secs(3600);
  let packet = frames(100, 116);
  assert_linear(unfinished_answer, |answer| {
    let (mut core, main) = tunnelling();
    feed_at(hour, &mut core, main, &packet);
    let actions: Vec<Action> = std::iter::from_fn(|| core.poll_action()).collect();
    let beside = actions.iter().find_map(|action| match action {
      Action::Connect { conn, addr, .. } => Some((*conn, *addr)),
      _ => None,
    });
    let (conn, addr) = beside.expect("a HIP check beside the tunnel");
    core.handle(hour, connected(conn, addr));
    assert_eq!(written(&mut core), 0);
    for read in answer.chunks(50) {
      feed_at(hour, &mut core, conn, read);
      feed_at(hour, &mut core, main, &packet);
      assert_eq!(written(&mut core), 1);
    }
    let failed = |action| matches!(action, Action::Log(line) if line.text.contains("failed"));
    feed_at(hour, &mut core, conn, b"x");
    assert!(
      std::iter::from_fn(|| core.poll_action()).any(failed),
      "the answer ended"
    );
  });
}
