//! A gateway's document is read in time linear in its size, whatever shape
//! the body's 1 MiB takes (design §7.1).
//!
//! The clock only compares: one body against eight runs of a body an eighth
//! as long. A linear reader takes as long for both, a quadratic one eight
//! times as long for the first. It counts the thread's own CPU time, so that
//! a slow machine slows both alike and other work on it counts for neither.

use std::{hint::black_box, time::Duration};

use gpst_core::{
  codec::{
    http::MAX_BODY,
    xml::{Context, Element, document, getconfig, getconfig_answer},
  },
  esp::PathInfo,
  script_env,
  settings::{self, Attempt, Inputs},
};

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

fn cpu_time() -> Duration {
  let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
  // SAFETY: `time` is a timespec that the call may write.
  let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut time) };
  assert_eq!(result, 0);
  Duration::new(time.tv_sec.try_into().unwrap(), time.tv_nsec.try_into().unwrap())
}

fn time(runs: usize, run: impl Fn()) -> Duration {
  let started = cpu_time();
  (0..runs).for_each(|_| run());
  cpu_time() - started
}

/// Compares each size with the next, so that a reader that is not linear
/// fails on a short body instead of running for minutes on the longest.
fn assert_linear<T>(make: impl Fn(usize) -> T, run: impl Fn(&T)) {
  for sizes in SIZES.windows(2) {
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
