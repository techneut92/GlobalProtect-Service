//! The engine's ports against openconnect's own code, in default
//! `cargo test`: the MTU, the replay window and the LZO decoder against the
//! C oracles, and the route normalisation of tunnel-types against the
//! openconnect crate's C. [`nlb`] has the messages of design §3.18.

mod nlb;

use gp_testgw::{Suite as TestSuite, device};
use gpst_core::esp::{PathInfo, ReplayWindow, Suite, lzo, mtu};
use tunnel_compare::oracle::{self, Family};

const USER_MTUS: [u32; 9] = [1, 100, 576, 1000, 1279, 1280, 1300, 1400, 9000];

fn suite(test: TestSuite) -> Suite {
  Suite::from_names(test.enc_algo(), test.hmac_algo()).unwrap_or_else(|| panic!("{test:?}"))
}

/// openconnect's answer in the oracle's form: a negative MTU is an `Err`.
fn as_oracle(mtu: i32) -> Result<u32, i32> {
  u32::try_from(mtu).map_err(|_| mtu)
}

fn path(path_mtu: u32) -> PathInfo {
  PathInfo {
    path_mtu: Some(path_mtu),
    mss: None,
  }
}

#[test]
fn the_esp_mtu_equals_openconnects() {
  for test in TestSuite::ALL {
    let ours = suite(test);
    for family in [Family::V4, Family::V6] {
      let v6 = family == Family::V6;
      for path_mtu in std::iter::once(0).chain(576..=9000) {
        assert_eq!(
          as_oracle(mtu::esp_mtu(ours, v6, None, path(path_mtu))),
          oracle::esp_mtu(test, family, path_mtu, None),
          "{test:?} {family:?} path {path_mtu}"
        );
      }
      for user in USER_MTUS {
        assert_eq!(
          as_oracle(mtu::esp_mtu(ours, v6, Some(user), path(1500))),
          oracle::esp_mtu(test, family, 1500, Some(user)),
          "{test:?} {family:?} user {user}"
        );
      }
    }
  }
}

#[test]
fn the_tls_mtu_equals_openconnects() {
  for family in [Family::V4, Family::V6] {
    let v6 = family == Family::V6;
    for path_mtu in std::iter::once(0).chain(576..=9000) {
      assert_eq!(
        as_oracle(mtu::tls_mtu(v6, None, path(path_mtu))),
        oracle::tls_mtu(family, path_mtu, None),
        "{family:?} path {path_mtu}"
      );
    }
    for user in USER_MTUS {
      assert_eq!(
        as_oracle(mtu::tls_mtu(v6, Some(user), path(1500))),
        oracle::tls_mtu(family, 1500, Some(user)),
        "{family:?} user {user}"
      );
    }
  }
}

/// An in-tree splitmix64, as gpst-core's fuzz-lite has it.
struct SplitMix64(u64);

impl SplitMix64 {
  fn next(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
    items[(self.next() % items.len() as u64) as usize]
  }

  /// A number from `range`.
  fn within(&mut self, range: std::ops::RangeInclusive<usize>) -> usize {
    range.start() + self.next() as usize % (range.end() - range.start() + 1)
  }

  fn one_in(&mut self, n: u64) -> bool {
    self.next().is_multiple_of(n)
  }

  fn bytes(&mut self, len: usize) -> Vec<u8> {
    (0..len).map(|_| self.next() as u8).collect()
  }
}

/// Runs of sequence numbers as a gateway's ESP gives them: in order, late,
/// repeated, far ahead, or near the end of the space, wrap included.
fn sequence(rng: &mut SplitMix64, len: usize) -> Vec<u32> {
  let mut highest: u32 = match rng.next() % 4 {
    0 => 0,
    1 => 0xffff_ff00,
    _ => rng.next() as u32 % 10_000,
  };
  let mut sequence = Vec::with_capacity(len);
  for _ in 0..len {
    let roll = rng.next();
    let seq = match roll % 16 {
      0..6 => highest.wrapping_add(1),
      6..9 => highest.wrapping_sub((roll >> 8) as u32 % 70),
      9..11 => highest.wrapping_add((roll >> 8) as u32 % 140),
      11 => highest,
      12 => (roll >> 8) as u32 % 140,
      13 => u32::MAX - (roll >> 8) as u32 % 140,
      14 => highest.wrapping_sub(64 + (roll >> 8) as u32 % 3),
      _ => (roll >> 16) as u32,
    };
    sequence.push(seq);
    highest = highest.max(seq);
  }
  sequence
}

#[test]
fn the_replay_window_equals_openconnects() {
  let mut rng = SplitMix64(5);
  for run in 0..2_000 {
    let mut ours = ReplayWindow::new();
    let mut theirs = oracle::ReplayWindow::default();
    for seq in sequence(&mut rng, 300) {
      assert_eq!(
        ours.accept(seq),
        theirs.check(seq),
        "run {run}, sequence number {seq:#x}"
      );
      assert_eq!(
        (ours.next(), ours.backlog()),
        (theirs.next, theirs.backlog),
        "run {run}"
      );
    }
  }
}

/// Writes an LZO instruction with a length: in the bits below `most`, or in
/// the bytes that follow.
fn lzo_length(stream: &mut Vec<u8>, instruction: u8, len: usize, most: usize) {
  if len <= most {
    stream.push(instruction | len as u8);
    return;
  }
  stream.push(instruction);
  stream.extend(vec![0; (len - most - 1) / 255]);
  stream.push(((len - most - 1) % 255 + 1) as u8);
}

/// A valid LZO stream and the length of its output. `kinds` counts its
/// instructions: both runs of literals, both short back references, the
/// near, the middle and the far one.
fn lzo_stream(rng: &mut SplitMix64, kinds: &mut [usize; 7]) -> (Vec<u8>, usize) {
  /// What came before an instruction decides what it means below 16.
  enum Before {
    Reference,
    Literals,
    Run,
    FirstRun,
  }
  let mut stream = Vec::new();
  let mut len = 0;
  let mut before = Before::Reference;
  if rng.one_in(2) {
    len = rng.within(1..=238);
    stream.push(17 + len as u8);
    stream.extend(rng.bytes(len));
    before = Before::FirstRun;
    kinds[0] += 1;
  }
  let far = rng.one_in(8);
  for _ in 0..rng.within(0..=20) {
    if len > 60_000 {
      break;
    }
    let count = match rng.next() % 8 {
      0 if far => rng.within(1_000..=20_000),
      0..3 => rng.within(4..=600),
      _ => rng.within(4..=40),
    };
    let nearest = |rng: &mut SplitMix64, most: usize| {
      let most = most.min(if rng.one_in(2) { 8 } else { usize::MAX });
      rng.within(1..=most) - 1
    };
    let (kind, copied) = match (&before, rng.next() % 4) {
      (Before::Reference, _) if len == 0 || rng.one_in(2) => {
        lzo_length(&mut stream, 0, count - 3, 15);
        stream.extend(rng.bytes(count));
        len += count;
        before = Before::Run;
        kinds[1] += 1;
        continue;
      }
      (Before::Run, 0..3) if len >= 2049 => {
        let back = rng.within(0..=(len - 2049).min(1023));
        stream.extend([(back << 2 & 12) as u8, (back >> 2) as u8]);
        (2, 3)
      }
      (Before::Literals, 0) => {
        let back = nearest(rng, len.min(1024));
        stream.extend([(back << 2 & 12) as u8, (back >> 2) as u8]);
        (3, 2)
      }
      (_, 1) => {
        let (count, back) = (rng.within(3..=8), nearest(rng, len.min(2048)));
        stream.extend([((count - 1) << 5 | (back & 7) << 2) as u8, (back >> 3) as u8]);
        (4, count)
      }
      (_, 2 | 3) if len > 16_384 => {
        let back = rng.within(16_385..=len.min(49_151)) - 16_384;
        lzo_length(&mut stream, 16 | (back >> 14 << 3) as u8, count - 2, 7);
        stream.extend([(back << 2) as u8, (back >> 6) as u8]);
        (6, count)
      }
      _ => {
        let back = nearest(rng, len.min(16_384));
        lzo_length(&mut stream, 32, count - 2, 31);
        stream.extend([(back << 2) as u8, (back >> 6) as u8]);
        (5, count)
      }
    };
    kinds[kind] += 1;
    let literals = rng.within(0..=3);
    let at = stream.len() - 2;
    stream[at] |= literals as u8;
    stream.extend(rng.bytes(literals));
    len += copied + literals;
    before = if literals == 0 {
      Before::Reference
    } else {
      Before::Literals
    };
  }
  stream.extend([17, 0, 0]);
  (stream, len)
}

/// Decodes `stream` with the engine and with openconnect, which have to
/// agree, and gives the errors.
fn both_decode(stream: &[u8], after: &[u8], limit: usize) -> u8 {
  let ours = lzo::decode(stream, after, limit);
  let theirs = oracle::lzo_decode(stream, after, limit);
  let at = || format!("{stream:?}, then {after:?}, limit {limit}");
  assert_eq!(
    (i32::from(ours.errors), ours.unread),
    (theirs.errors, theirs.unread),
    "{}",
    at()
  );
  assert!(ours.output == theirs.output, "{}", at());
  ours.errors
}

#[test]
fn the_lzo_decoder_equals_openconnects() {
  let mut rng = SplitMix64(55);
  let mut kinds = [0; 7];
  let mut seen = [0; 16];
  let mut completed = 0;
  for _ in 0..4_000 {
    let (stream, len) = lzo_stream(&mut rng, &mut kinds);
    let behind = rng.bytes(8);
    let more = len + rng.within(1..=3_000);
    assert_eq!(both_decode(&stream, &behind, len.max(1)), 0, "{stream:?}");
    assert_eq!(both_decode(&stream, &[], more), 0, "{stream:?}");
    if len > 0 {
      assert_ne!(
        both_decode(&stream, &behind, len - 1) & lzo::OUTPUT_FULL,
        0,
        "{stream:?}"
      );
      seen[usize::from(both_decode(&stream, &behind, rng.within(0..=len)))] += 1;
    }

    let cut = &stream[..rng.within(0..=stream.len() - 1)];
    seen[usize::from(both_decode(cut, &behind, more))] += 1;
    let near_end = &stream[..stream.len() - rng.within(1..=3)];
    if both_decode(near_end, &stream[near_end.len()..], more) == 0 {
      completed += 1;
    }
    let followed = [&stream[..], &behind].concat();
    assert_eq!(both_decode(&followed, &behind, more), 0, "{stream:?}");

    for _ in 0..4 {
      let mut broken = stream.clone();
      for _ in 0..rng.within(1..=3) {
        let at = rng.within(0..=broken.len() - 1);
        match rng.next() % 4 {
          0 => broken[at] ^= 1 << (rng.next() % 8),
          1 => broken[at] = rng.within(0..=70) as u8,
          2 => broken.insert(at, rng.next() as u8),
          _ if broken.len() > 1 => {
            broken.remove(at);
          }
          _ => {}
        }
      }
      let behind = if rng.one_in(2) { vec![0; 3] } else { rng.bytes(3) };
      seen[usize::from(both_decode(&broken, &behind, more))] += 1;
    }
  }
  for _ in 0..50_000 {
    // Small bytes, as most random ones ask for a reference beyond the start.
    let most = [4, 40, 255][rng.within(0..=2)];
    let stream: Vec<u8> = (0..rng.within(0..=40)).map(|_| rng.within(0..=most) as u8).collect();
    let (behind, limit) = (rng.bytes(3), rng.within(0..=600));
    seen[usize::from(both_decode(&stream, &behind, limit))] += 1;
  }
  assert!(kinds.iter().all(|count| *count > 100), "the kinds generated: {kinds:?}");
  for errors in [
    0,
    lzo::INPUT_DEPLETED,
    lzo::OUTPUT_FULL,
    lzo::INVALID_BACKPTR,
    lzo::ERROR,
  ] {
    assert!(seen[usize::from(errors)] > 100, "errors {errors}: {seen:?}");
  }
  assert!(completed > 1_000, "completed by the bytes behind: {completed}");
}

/// A length that C's `int` cannot hold is an error in both, before a run and
/// before a back reference.
#[test]
fn an_lzo_length_beyond_an_int_is_openconnects_error() {
  let zeros = vec![0; i32::MAX as usize / 255 + 10];
  for start in [&b"\0"[..], b"\x15abcd\x20", b"\x15abcd\x10"] {
    let errors = both_decode(&[start, &zeros].concat(), &[], 2048);
    assert_eq!(errors & lzo::ERROR, lzo::ERROR, "{start:?}: {errors}");
    let shorter = [start, &zeros[20..], &[1, 4, 0]].concat();
    assert_eq!(both_decode(&shorter, &[], 2048) & lzo::ERROR, 0, "{start:?}");
  }
}

/// The streams of gp-testgw's encoder are LZO as both decoders read it.
#[test]
fn the_test_gateways_lzo_streams_decode_to_the_packet() {
  let mut rng = SplitMix64(9);
  let mut packets: Vec<Vec<u8>> = (0..50).map(|ping| device::ping(ping).reply().packet()).collect();
  for _ in 0..600 {
    let (len, most) = (rng.within(0..=700), [1, 3, 20, 255][rng.within(0..=3)]);
    packets.push((0..len).map(|_| rng.within(0..=most) as u8).collect());
  }
  let mut smaller = 0;
  for packet in packets {
    let stream = gp_testgw::lzo::compress(&packet);
    let limit = packet.len().max(1);
    assert_eq!(both_decode(&stream, &rng.bytes(3), limit), 0, "{packet:?}");
    let decoded = lzo::decode(&stream, &[], limit);
    assert!(decoded.output == packet && decoded.unread == 0, "{packet:?}");
    smaller += usize::from(stream.len() < packet.len());
  }
  assert!(smaller > 300, "only {smaller} have back references that pay");
}

const ADDRESSES: [&str; 22] = [
  "10.1.2.3",
  "0.0.0.0",
  "255.255.255.255",
  "192.168.1.77",
  "10",
  "10.1",
  "0x0a.0x01.0.1",
  "012.1.2.3",
  "1.2.3.4.5",
  "1.2.3.4.5.6.7.8.9.10.11",
  "256.1.1.1",
  " 10.0.0.1",
  "10.0.0.1 ",
  "",
  "x",
  "fd00::1",
  "fd00:20::",
  "::",
  "::ffff:10.0.0.1",
  "fe80::1%eth0",
  "fd00::1::2",
  "2001:db8:0:0:0:0:0:1",
];

const MASKS: [&str; 30] = [
  "",
  "/",
  "/0",
  "/1",
  "/8",
  "/31",
  "/32",
  "/33",
  "/64",
  "/127",
  "/128",
  "/129",
  "/-1",
  "/-99999999999999999999",
  "/4294967312",
  "/ 16",
  "/16 ",
  "/16x",
  "/16.",
  "/+24",
  "/0x10",
  "/255.255.0.0",
  "/255.0.255.0",
  "/0.0.0.0",
  "/255.255.255.255",
  "/ffff:ffff::",
  "/ffff:fe00::",
  "/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
  "/::1",
  "//8",
];

#[test]
fn split_routes_equal_openconnects() {
  let mut routes: Vec<String> = Vec::new();
  for address in ADDRESSES {
    for mask in MASKS {
      routes.push(format!("{address}{mask}"));
    }
  }
  let mut rng = SplitMix64(86);
  let alphabet = b"0123456789abcdefx.:/ -+\t%";
  for _ in 0..20_000 {
    let route = match rng.next() % 3 {
      0 => format!("{}{}{}", rng.pick(&ADDRESSES), rng.pick(&MASKS), rng.pick(&MASKS)),
      1 => format!("{}{}", rng.pick(&ADDRESSES), rng.pick(&ADDRESSES)),
      _ => {
        let len = rng.next() % 32;
        (0..len)
          .map(|_| char::from(alphabet[(rng.next() % alphabet.len() as u64) as usize]))
          .collect()
      }
    };
    routes.push(route);
  }
  for route in &routes {
    assert_eq!(
      tunnel_types::configuration::split_route(route),
      openconnect::testing::split_route(route),
      "{route:?}"
    );
  }
}
