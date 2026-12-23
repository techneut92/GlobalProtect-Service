use std::{io, path::Path};

use is_executable::IsExecutable;

use crate::vpn::VpnError;

const VPNC_SCRIPT_LOCATIONS: &[&str] = &[
  "/usr/libexec/gpclient/vpnc-script",
  "/usr/lib/gpclient/vpnc-script",
  "/usr/local/share/vpnc-scripts/vpnc-script",
  "/usr/local/sbin/vpnc-script",
  "/usr/share/vpnc-scripts/vpnc-script",
  "/usr/sbin/vpnc-script",
  "/etc/vpnc/vpnc-script",
  "/etc/openconnect/vpnc-script",
  "/usr/libexec/vpnc-scripts/vpnc-script",
  #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
  "/opt/homebrew/etc/vpnc/vpnc-script",
  #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
  "/usr/local/etc/vpnc/vpnc-script",
];

const CSD_WRAPPER_LOCATIONS: &[&str] = &[
  "/usr/libexec/gpclient/hipreport.sh",
  #[cfg(target_arch = "x86_64")]
  "/usr/lib/x86_64-linux-gnu/openconnect/hipreport.sh",
  #[cfg(target_arch = "aarch64")]
  "/usr/lib/aarch64-linux-gnu/openconnect/hipreport.sh",
  "/usr/lib/openconnect/hipreport.sh",
  "/usr/libexec/openconnect/hipreport.sh",
  #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
  "/opt/homebrew/opt/openconnect/libexec/openconnect/hipreport.sh",
  #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
  "/usr/local/opt/openconnect/libexec/openconnect/hipreport.sh",
];

fn find_executable(locations: &[&'static str]) -> Option<&'static str> {
  for location in locations.iter() {
    let path = Path::new(location);
    if path.is_executable() {
      return Some(*location);
    }
  }

  None
}

pub fn find_vpnc_script() -> Option<&'static str> {
  find_executable(VPNC_SCRIPT_LOCATIONS)
}

pub fn find_csd_wrapper() -> Option<&'static str> {
  find_executable(CSD_WRAPPER_LOCATIONS)
}

/// `script`, or the installed vpnc-script without one.
pub fn vpnc_script(script: Option<&str>) -> Result<&str, VpnError> {
  match script {
    Some(script) => checked(script),
    None => find_vpnc_script().ok_or_else(|| VpnError::new("Failed to find vpnc-script".into())),
  }
}

/// The program that writes the HIP report: `wrapper`, or the installed one
/// when it is absent or empty.
pub fn csd_wrapper(wrapper: Option<&str>) -> Result<&str, VpnError> {
  match wrapper {
    Some(wrapper) if !wrapper.is_empty() => checked(wrapper),
    _ => find_csd_wrapper().ok_or_else(|| VpnError::new("Failed to find csd wrapper".into())),
  }
}

fn checked(file: &str) -> Result<&str, VpnError> {
  check_executable(file).map_err(|err| VpnError::new(err.to_string()))?;
  Ok(file)
}

/// If file exists, check if it is executable
pub fn check_executable(file: &str) -> Result<(), io::Error> {
  let path = Path::new(file);

  if path.exists() && !path.is_executable() {
    return Err(io::Error::new(
      io::ErrorKind::PermissionDenied,
      format!("{} is not executable", file),
    ));
  }

  Ok(())
}
