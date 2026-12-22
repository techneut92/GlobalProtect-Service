//! No test-only feature may reach a build of the shipped crates.

use std::path::Path;
use std::process::Command;

const TEST_FEATURES: [&str; 2] = [r#"openconnect feature "testing""#, r#"gpapi feature "test-support""#];

/// The crates and features of a normal build, from `cargo tree` with `args`.
fn tree(args: &[&str]) -> String {
  let output = Command::new(env!("CARGO"))
    .args(["tree", "-e", "normal,build,features", "--locked", "--offline"])
    .args(args)
    .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
    .output()
    .unwrap();
  assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
  String::from_utf8(output.stdout).unwrap()
}

/// Without `-p`, cargo takes the default members, as a package build does.
#[test]
fn the_shipped_crates_have_no_test_features() {
  let shipped = tree(&[]);
  for name in ["gpclient v", "gpservice v", "gpauth v", "openconnect v", "gpapi v"] {
    assert!(shipped.contains(name), "{name} is not in the tree");
  }
  for feature in TEST_FEATURES {
    assert!(!shipped.contains(feature), "a normal build has {feature}");
  }
}

/// The names above are the ones cargo prints: tunnel-compare turns
/// openconnect's testing on, and gp-testgw gpapi's test-support.
#[test]
fn a_build_of_every_member_shows_every_test_feature() {
  let workspace = tree(&["--workspace"]);
  for feature in TEST_FEATURES {
    assert!(workspace.contains(feature), "no {feature} in the workspace");
  }
}
