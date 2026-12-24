//! The MTUs and the split routes of openconnect's C code, for `mtu.txt` and
//! `routes.txt`.

use std::fmt::Write as _;

use gp_testgw::Suite;

use super::{escape_line, suite_name};
use crate::oracle::{self, Family};

/// Each on a path of [`USER_PATH_MTU`] bytes.
pub const USER_MTUS: [u32; 9] = [1, 100, 576, 1000, 1279, 1280, 1300, 1400, 9000];
const USER_PATH_MTU: u32 = 1500;

/// None, small ones, the limit of 1280 with two blocks of ESP after it, the
/// usual ones, and that of loopback.
fn path_mtus() -> impl Iterator<Item = u32> {
  const OTHERS: [u32; 28] = [
    1360, 1380, 1392, 1400, 1405, 1406, 1407, 1420, 1428, 1430, 1440, 1450, 1454, 1460, 1472, 1480, 1488, 1492, 1496,
    1498, 1499, 1500, 1501, 1508, 2000, 8999, 9000, 65_536,
  ];
  [0, 576, 1000, 1279].into_iter().chain(1280..=1312).chain(OTHERS)
}

pub const ADDRESSES: [&str; 22] = [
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

pub const MASKS: [&str; 30] = [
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

/// Every address with every mask.
pub fn routes() -> impl Iterator<Item = String> {
  let with_masks = |address| MASKS.iter().map(move |mask| format!("{address}{mask}"));
  ADDRESSES.iter().flat_map(with_masks)
}

/// The blocks of `mtu.txt`.
pub fn mtu_blocks() -> String {
  let mut text = String::new();
  let suites = Suite::ALL.into_iter().map(Some);
  for suite in suites.chain([None]) {
    for family in [Family::V4, Family::V6] {
      let mtu = |path_mtu: u32, user_mtu: Option<u32>| {
        let mtu = match suite {
          Some(suite) => oracle::esp_mtu(suite, family, path_mtu, user_mtu),
          None => oracle::tls_mtu(family, path_mtu, user_mtu),
        };
        mtu.map_or_else(|errno| errno.to_string(), |mtu| mtu.to_string())
      };
      let carrier = suite.map_or_else(|| "tls".to_owned(), suite_name);
      let _ = writeln!(text, "\ncarrier {carrier}\ngateway {family:?}");
      for path_mtu in path_mtus() {
        let _ = writeln!(text, "path {path_mtu} {}", mtu(path_mtu, None));
      }
      for user_mtu in USER_MTUS {
        let _ = writeln!(text, "user {user_mtu} {}", mtu(USER_PATH_MTU, Some(user_mtu)));
      }
    }
  }
  text
}

/// The block of `routes.txt`: what the script gets, and the route it is of.
pub fn route_blocks() -> String {
  let escaped = |route: &str| escape_line(route.as_bytes()).replace(' ', "\\x20");
  let mut text = "\n".to_owned();
  for route in routes() {
    let normalised = openconnect::testing::split_route(&route);
    let normalised = normalised.map_or_else(|| "none".to_owned(), |route| escaped(&route));
    let line = format!("{normalised} {}", escaped(&route));
    let _ = writeln!(text, "{}", line.trim_end());
  }
  text
}
