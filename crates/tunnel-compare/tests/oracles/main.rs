//! The engine's ports against openconnect's own code, in default
//! `cargo test`: the MTU and the replay window against the C oracles, and the
//! route normalisation of tunnel-types against the openconnect crate's C.
//! [`nlb`] has the messages of design §3.18.

mod nlb;

use gp_testgw::Suite as TestSuite;
use gpst_core::esp::{PathInfo, ReplayWindow, Suite, mtu};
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
