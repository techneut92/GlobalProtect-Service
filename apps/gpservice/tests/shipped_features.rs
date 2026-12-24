//! No test-only feature may reach a build of the shipped crates.

use std::path::Path;
use std::process::Command;

const TEST_FEATURES: [&str; 5] = [
  r#"openconnect feature "testing""#,
  r#"gpapi feature "test-support""#,
  r#"gpst feature "testing""#,
  r#"gpst-windows feature "testing""#,
  r#"tunnel-types feature "testing""#,
];

/// The crates and features of a normal build, from `cargo tree` with `args`.
fn tree(args: &[&str]) -> String {
  edges("normal,build,features", args)
}

fn edges(kinds: &str, args: &[&str]) -> String {
  let output = Command::new(env!("CARGO"))
    .args(["tree", "-e", kinds, "--locked"])
    .args(args)
    .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
    .output()
    .unwrap();
  assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
  String::from_utf8(output.stdout).unwrap()
}

/// Without `-p`, cargo takes the default members, as a package build does. A
/// crate for one system is only in the tree of that one, and cargo fetches what
/// it does not have of the other.
#[test]
fn the_shipped_crates_have_no_test_features() {
  for (target, own) in [
    ("x86_64-unknown-linux-gnu", "openconnect v"),
    ("x86_64-pc-windows-msvc", "gpst-windows v"),
  ] {
    let shipped = tree(&["--target", target]);
    for name in [
      own,
      "gpclient v",
      "gpservice v",
      "gpauth v",
      "gpst v",
      "gpapi v",
      "tunnel-types v",
    ] {
      assert!(shipped.contains(name), "{name} is not in the tree of {target}");
    }
    for feature in TEST_FEATURES {
      assert!(!shipped.contains(feature), "a build for {target} has {feature}");
    }
  }
}

/// The names above are the ones cargo prints: tunnel-compare turns
/// openconnect's testing on, gp-testgw gpapi's test-support, gpst's and
/// gpst-windows's own tests their testing, and gpservice's tests that of tunnel-types.
#[test]
fn a_build_of_every_member_shows_every_test_feature() {
  let workspace = edges("all", &["--workspace"]);
  for feature in TEST_FEATURES {
    assert!(workspace.contains(feature), "no {feature} in the workspace");
  }
}

/// The core runs in virtual time and in fuzzers: no runtime, no TLS, no C.
#[test]
fn the_tunnel_core_has_no_runtime_and_no_tls() {
  let has = |package: &str, name: &str| {
    let tree = edges("normal", &["-p", package, "--prefix", "none"]);
    tree.lines().any(|line| line.split(' ').next() == Some(name))
  };
  for name in ["tokio", "rustls", "openssl"] {
    assert!(!has("gpst-core", name), "gpst-core has {name}");
    assert!(has("gpst", name), "gpst has no {name}");
  }
}
