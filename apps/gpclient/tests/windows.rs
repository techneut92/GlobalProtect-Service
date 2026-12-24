//! What `gpclient` does with a HIP report on Windows.
#![cfg(windows)]

use std::{fs, process::Command};

const PROGRAM: &str = env!("CARGO_BIN_EXE_gpclient");

/// The template for another system describes a Windows that is made up.
#[test]
fn the_program_does_not_hold_the_invented_report() {
  let program = fs::read(PROGRAM).unwrap();
  let holds = |text: &str| program.windows(text.len()).any(|part| part == text.as_bytes());
  let template = include_str!("../../../crates/hip-report/templates/hip_report.xml");
  let (_, invented) = template.split_once(r#"host_info.os_vendor == "Microsoft""#).unwrap();
  let (invented, _) = invented.split_once("{% elif").unwrap();
  let products: Vec<_> = invented
    .split("<Prod name=\"")
    .skip(1)
    .map(|product| product.split('"').next().unwrap())
    .collect();
  assert_eq!(products.len(), 9);
  for product in products {
    assert!(!holds(product), "{product}");
  }
  // A text of the program is found this way.
  assert!(holds("Generate HIP report"));
}

#[test]
fn the_command_says_that_there_is_no_report() {
  let output = Command::new(PROGRAM).arg("hip").output().unwrap();
  assert_eq!(output.status.code(), Some(1));
  assert!(output.stdout.is_empty());
  let error = String::from_utf8(output.stderr).unwrap();
  assert!(error.contains("no HIP report for Windows"), "{error}");
}
