//! What `gpclient` does with a HIP report on Windows.
#![cfg(windows)]

use std::{
  fs,
  process::{Command, Output},
};

use gpapi::utils::host_utils;

const PROGRAM: &str = env!("CARGO_BIN_EXE_gpclient");

/// The template for another system describes a Windows that is made up.
#[test]
fn the_program_does_not_hold_the_invented_report() {
  let program = fs::read(PROGRAM).unwrap();
  let holds = |text: &str| program.windows(text.len()).any(|part| part == text.as_bytes());
  let template = include_str!("../../../crates/hip-report/templates/hip_report.xml");
  let (_, invented) = template.split_once(r#"host_info.os_vendor == "Microsoft""#).unwrap();
  let (invented, _) = invented.split_once("{% elif").unwrap();
  let values = |before: &str| -> Vec<&str> {
    let parts = invented.split(before).skip(1);
    parts.map(|part| part.split('"').next().unwrap()).collect()
  };
  let (products, versions) = (values("<Prod name=\""), values(" version=\""));
  assert_eq!((products.len(), versions.len()), (9, 9));
  // That product is there, and the version tells it from the invented one.
  let products = products.into_iter().filter(|name| *name != "Windows Defender");
  let versions = versions.into_iter().filter(|version| !version.contains("{{"));
  for part in products.chain(versions) {
    assert!(!holds(part), "{part}");
  }
  // A text of the program is found this way.
  assert!(holds("Generate HIP report"));
}

fn hip(options: &[&str]) -> Output {
  Command::new(PROGRAM).arg("hip").args(options).output().unwrap()
}

fn text(bytes: Vec<u8>) -> String {
  String::from_utf8(bytes).unwrap()
}

/// What it says of this machine is no matter for a test.
#[test]
fn the_command_prints_a_report_with_what_the_tunnel_gives() {
  let output = hip(&[
    "-vv",
    "--client-version",
    "6.3.0-33",
    "--client-os",
    "Windows",
    "--os-version",
    "Example 1",
    "--host-id",
    "host-1",
    "--cookie",
    "portal=portal.example.com&user=alice%20b&domain=EXAMPLE",
    "--md5",
    "0123456789abcdef0123456789abcdef",
  ]);
  let (report, log) = (text(output.stdout), text(output.stderr));
  assert!(output.status.success(), "{log}");
  for part in [
    "<md5-sum>0123456789abcdef0123456789abcdef</md5-sum>",
    "<user-name>alice b</user-name>",
    "<host-id>host-1</host-id>",
    "<client-version>6.3.0-33</client-version>",
    "<os-vendor>Microsoft</os-vendor>",
  ] {
    assert!(report.contains(part), "{part}");
  }
  // The system is that of the machine, and the domain that it is in.
  assert!(!report.contains("Example 1") && !report.contains("EXAMPLE"));
  // Nobody has looked for them, and the log says so.
  assert!(!report.contains("missing-patches"));
  assert!(log.contains("leaves out the missing updates"));
  for part in ["<md5-sum>", "alice", "host-1", "0123456789abcdef"] {
    assert!(!log.contains(part), "the log has {part}");
  }
}

#[test]
fn a_report_needs_no_tunnel() {
  let output = hip(&[]);
  assert!(output.status.success());
  let report = text(output.stdout);
  for name in ["<md5-sum>", "<user-name>", "<client-version>"] {
    assert!(!report.contains(name), "{name} is not known");
  }
  let of_a_sign_in = format!("<host-id>{}</host-id>", host_utils::derive_uuid(&[]));
  assert!(report.contains(&of_a_sign_in), "the host ID is not that of a sign-in");
}
