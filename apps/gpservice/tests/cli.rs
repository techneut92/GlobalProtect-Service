//! What GP Client reads from the command line of gpservice, in the words of
//! 1.6.1 on Linux.

use std::process::Command;

fn run(arg: &str) -> String {
  let output = Command::new(env!("CARGO_BIN_EXE_gpservice"))
    .arg(arg)
    .env_clear()
    .output()
    .unwrap();
  assert!(output.status.success(), "{arg}: {output:?}");
  String::from_utf8(output.stdout).unwrap()
}

/// GP Client 1.6.1, `src-tauri/src/system.rs`: the version it reads from
/// `gpservice --version`.
fn parse_version(text: &str) -> Option<String> {
  text
    .split_whitespace()
    .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()) && t.contains('.'))
    .map(|t| t.trim_matches(|c: char| !c.is_ascii_digit() && c != '.').to_string())
}

/// GP Client 1.6.1, `src-tauri/src/system.rs`: how it compares versions.
#[allow(clippy::manual_pattern_char_comparison, reason = "kept as GP Client 1.6.1 has it")]
fn version_parts(s: &str) -> Vec<u64> {
  s.trim_start_matches('v')
    .split(|c: char| c == '.' || c == '-')
    .map(|p| {
      p.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
    })
    .collect()
}

/// GP Client 1.6.1, `src-tauri/src/system.rs`: the range it reads from
/// `gpservice --protocol`.
fn backend_protocol(text: &str) -> Option<(u32, u32)> {
  let mut nums = text.split_whitespace().filter_map(|t| t.parse::<u32>().ok());
  Some((nums.next()?, nums.next()?))
}

/// Windows never had a client of protocol 5.
#[test]
fn protocol_prints_the_range() {
  let (text, range) = if cfg!(windows) {
    ("6 6\n", (6, 6))
  } else {
    ("5 6\n", (5, 6))
  };
  let output = run("--protocol");
  assert_eq!(output, text);
  assert_eq!(backend_protocol(&output), Some(range));
}

/// The one that the app gets beside the commit. The programs of a tag `vX.Y.Z-rc.N`
/// say the rc.N too.
const VERSION: &str = common::constants::VERSION;

#[test]
fn gp_client_1_6_1_reads_the_version() {
  let expected = VERSION;
  let output = run("--version");
  let prefix = format!("gpservice {expected} (");
  let commit = output
    .trim_end()
    .strip_prefix(prefix.as_str())
    .and_then(|rest| rest.strip_suffix(')'))
    .unwrap_or_else(|| panic!("{output}"));
  assert!(
    commit == "unknown" || (commit.len() >= 7 && commit.chars().all(|c| c.is_ascii_hexdigit())),
    "{output}"
  );
  let version = parse_version(&output).unwrap();
  assert_eq!(version, expected);
  let parts = [
    env!("CARGO_PKG_VERSION_MAJOR"),
    env!("CARGO_PKG_VERSION_MINOR"),
    env!("CARGO_PKG_VERSION_PATCH"),
  ];
  let parts = parts.map(|part| part.parse::<u64>().unwrap());
  assert_eq!(version_parts(&version)[..3], parts);

  let candidate = parse_version("gpservice 1.9.0-rc.1 (abcdef123)").unwrap();
  assert_eq!(candidate, "1.9.0-rc.1");
  assert!(version_parts(&candidate) > version_parts("1.8.0"));
  assert!(version_parts(&candidate) < version_parts("1.9.1"));
}
