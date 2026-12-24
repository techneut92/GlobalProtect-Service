//! The programs that a tunnel runs: the vpnc-script and the one that writes
//! the HIP report. `flake.nix` rewrites the paths of the package in this file.

use std::{
  fs::{self, Metadata},
  os::unix::fs::PermissionsExt as _,
  path::Path,
};

use crate::spec::SpecError;

const VPNC_SCRIPTS: &[&str] = &[
  "/usr/libexec/gpclient/vpnc-script",
  "/usr/lib/gpclient/vpnc-script",
  "/usr/local/share/vpnc-scripts/vpnc-script",
  "/usr/local/sbin/vpnc-script",
  "/usr/share/vpnc-scripts/vpnc-script",
  "/usr/sbin/vpnc-script",
  "/etc/vpnc/vpnc-script",
  "/etc/openconnect/vpnc-script",
  "/usr/libexec/vpnc-scripts/vpnc-script",
];

const CSD_WRAPPERS: &[&str] = &[
  "/usr/libexec/gpclient/hipreport.sh",
  #[cfg(target_arch = "x86_64")]
  "/usr/lib/x86_64-linux-gnu/openconnect/hipreport.sh",
  #[cfg(target_arch = "aarch64")]
  "/usr/lib/aarch64-linux-gnu/openconnect/hipreport.sh",
  "/usr/lib/openconnect/hipreport.sh",
  "/usr/libexec/openconnect/hipreport.sh",
];

pub fn find_vpnc_script() -> Option<&'static str> {
  find(VPNC_SCRIPTS)
}

pub fn find_csd_wrapper() -> Option<&'static str> {
  find(CSD_WRAPPERS)
}

/// `script`, or the installed vpnc-script without one.
pub fn vpnc_script(script: Option<&str>) -> Result<&str, SpecError> {
  given_or_installed(script, find_vpnc_script, "vpnc-script")
}

/// The program that writes the HIP report: `wrapper`, or the installed one
/// when it is absent or empty.
pub fn csd_wrapper(wrapper: Option<&str>) -> Result<&str, SpecError> {
  let wrapper = wrapper.filter(|wrapper| !wrapper.is_empty());
  given_or_installed(wrapper, find_csd_wrapper, "csd wrapper")
}

fn given_or_installed<'a>(
  given: Option<&'a str>,
  installed: fn() -> Option<&'static str>,
  what: &str,
) -> Result<&'a str, SpecError> {
  let Some(given) = given else {
    return installed().ok_or_else(|| SpecError::new(format!("Failed to find {what}")));
  };
  check_executable(Path::new(given))?;
  Ok(given)
}

/// A program that is there must be executable. One that is not fails when it
/// runs, and may be a command line.
pub(crate) fn check_executable(path: &Path) -> Result<(), SpecError> {
  if fs::metadata(path).is_ok_and(|meta| !is_executable(&meta)) {
    return Err(SpecError::new(format!("{} is not executable", path.display())));
  }
  Ok(())
}

/// The first program of `paths` that is installed.
fn find<'a>(paths: &[&'a str]) -> Option<&'a str> {
  let mut paths = paths.iter().copied();
  paths.find(|path| fs::metadata(path).is_ok_and(|meta| is_executable(&meta)))
}

fn is_executable(meta: &Metadata) -> bool {
  meta.is_file() && meta.permissions().mode() & 0o111 != 0
}

#[cfg(test)]
mod tests {
  use std::fs::Permissions;

  use tempfile::TempDir;

  use super::*;

  /// A file of `mode` in `directory`.
  fn file(directory: &TempDir, name: &str, mode: u32) -> String {
    let path = directory.path().join(name);
    fs::write(&path, "").unwrap();
    fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    path.to_str().unwrap().to_owned()
  }

  #[test]
  fn the_first_path_with_a_program_is_found() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing").to_str().unwrap().to_owned();
    let not_executable = file(&directory, "not-executable", 0o644);
    let first = file(&directory, "first", 0o755);
    let second = file(&directory, "second", 0o755);
    let folder = directory.path().to_str().unwrap();

    assert_eq!(find(&[&first, &second]), Some(first.as_str()));
    assert_eq!(find(&[&second, &first]), Some(second.as_str()));
    assert_eq!(
      find(&[&missing, &not_executable, folder, &second, &first]),
      Some(second.as_str())
    );
    assert_eq!(find(&[&missing, &not_executable, folder]), None);
    assert_eq!(find(&[]), None);
  }

  #[test]
  fn the_programs_of_the_package_go_first() {
    for paths in [VPNC_SCRIPTS, CSD_WRAPPERS] {
      assert!(paths[0].contains("/libexec/gpclient/"), "{paths:?}");
    }
  }

  #[test]
  fn a_given_program_goes_before_the_installed_one() {
    let given = |given| given_or_installed(given, || Some("/installed"), "program");
    assert_eq!(given(Some("/bin/sh")), Ok("/bin/sh"));
    assert_eq!(given(None), Ok("/installed"));
    // It may be a command line.
    assert_eq!(vpnc_script(Some("A=1 exec ./program")), Ok("A=1 exec ./program"));
    assert_eq!(csd_wrapper(Some("/bin/sh")), Ok("/bin/sh"));
    assert_eq!(csd_wrapper(Some("")), csd_wrapper(None));
  }

  #[test]
  fn without_an_installed_program_the_error_names_it() {
    for (what, expected) in [
      ("vpnc-script", "Failed to find vpnc-script"),
      ("csd wrapper", "Failed to find csd wrapper"),
    ] {
      let error = given_or_installed(None, || None, what).unwrap_err();
      assert_eq!(error.to_string(), expected);
    }
  }

  #[test]
  fn a_given_file_that_is_not_executable_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = file(&directory, "script", 0o644);
    let expected = format!("{path} is not executable");
    for refused in [vpnc_script(Some(&path)), csd_wrapper(Some(&path))] {
      assert_eq!(refused.unwrap_err().to_string(), expected);
    }
  }
}
