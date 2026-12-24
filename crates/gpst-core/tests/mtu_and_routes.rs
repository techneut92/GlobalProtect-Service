//! The MTU of the tunnel and the split routes of the script against what the
//! reference engine gave, in `tests/vectors/mtu.txt` and
//! `tests/vectors/routes.txt` (design §8.7).

mod common;

use std::path::Path;

use common::field;
use gpst_core::esp::{PathInfo, Suite, mtu};
use tunnel_types::configuration::split_route;

fn vectors(file: &str) -> String {
  common::read(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(file))
}

#[test]
fn the_mtu_equals_the_golden_vectors() {
  /// The path of every user MTU in the file.
  const USER_PATH: u32 = 1500;
  let text = vectors("mtu.txt");
  let blocks = common::blocks(&text);
  let mut carriers = Vec::new();
  for block in &blocks {
    let carrier = field(block, "carrier");
    let suite = Suite::ALL.into_iter().find(|suite| suite.name() == carrier);
    assert!(suite.is_some() || carrier == "tls", "{carrier}");
    let peer_v6 = match field(block, "gateway") {
      "V4" => false,
      "V6" => true,
      other => panic!("{other}"),
    };
    carriers.push((carrier, peer_v6));
    let (mut paths, mut users) = (0, 0);
    for line in &block[2..] {
      let fields: Vec<&str> = line.split(' ').collect();
      let [kind, given, expected] = fields[..] else {
        panic!("{line}");
      };
      let given = given.parse().unwrap();
      let (user_mtu, path_mtu) = match kind {
        "path" => {
          paths += 1;
          (None, given)
        }
        "user" => {
          users += 1;
          (Some(given), USER_PATH)
        }
        _ => panic!("{line}"),
      };
      let path = PathInfo {
        path_mtu: Some(path_mtu),
        mss: None,
      };
      let ours = match suite {
        Some(suite) => mtu::esp_mtu(suite, peer_v6, user_mtu, path),
        None => mtu::tls_mtu(peer_v6, user_mtu, path),
      };
      assert_eq!(ours.to_string(), expected, "{carrier}, IPv6 {peer_v6}: {line}");
    }
    assert_eq!((paths, users), (65, 9), "{carrier}");
  }
  let suites = Suite::ALL.iter().map(|suite| suite.name()).chain(["tls".to_owned()]);
  let expected: Vec<_> = suites.flat_map(|name| [(name.clone(), false), (name, true)]).collect();
  let carriers: Vec<_> = carriers.into_iter().map(|(name, v6)| (name.to_owned(), v6)).collect();
  assert_eq!(carriers, expected);
}

#[test]
fn split_routes_equal_the_golden_vectors() {
  let text = vectors("routes.txt");
  let routes = common::blocks(&text).concat();
  assert_eq!(routes.len(), 660);
  let mut left_out = 0;
  for line in routes {
    let (expected, given) = line.split_once(' ').unwrap_or((line, ""));
    let [expected, given] = [expected, given].map(|text| String::from_utf8(common::unescape(text)).unwrap());
    let ours = split_route(&given);
    left_out += usize::from(ours.is_none());
    assert_eq!(ours.as_deref().unwrap_or("none"), expected, "{given:?}");
  }
  assert!((100..560).contains(&left_out), "{left_out} left out");
}
