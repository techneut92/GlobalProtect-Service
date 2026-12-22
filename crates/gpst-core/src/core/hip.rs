//! The HIP check of a setup: the wrapper's arguments, its result and what
//! each of its failures means (design §3.9).

use super::io::HipError;
use crate::{Bytes, CoreConfig, Failure, Line, settings::Settings};

/// The wrapper's arguments (`oc/gpst.c:1465-1469`, `:1563-1588`). A command
/// line is no place for a secret, so of the cookie only the fields a report
/// uses go there.
pub(super) fn args(config: &CoreConfig, csd_token: &str, settings: &Settings) -> Vec<String> {
  let mut cookie = Vec::new();
  config.cookie.filter(
    &mut cookie,
    "portal,user,domain,computer,preferred-ip,preferred-ipv6",
    true,
  );
  let cookie = String::from_utf8_lossy(&cookie).into_owned();
  let options = [
    ("--client-version", Some(config.app_version.as_str())),
    ("--client-os", Some(config.client_os.name())),
    ("--os-version", Some(config.os_version.as_str())),
    ("--host-id", config.host_id.as_deref()),
    ("--cookie", Some(cookie.as_str())),
    ("--client-ip", settings.addr.as_deref()),
    ("--client-ipv6", settings.addr6.as_deref()),
    ("--md5", Some(csd_token)),
  ];
  options
    .into_iter()
    .filter_map(|(name, value)| Some([name, value?]))
    .flatten()
    .map(str::to_owned)
    .collect()
}

/// The report, or what the wrapper's failure means for the setup. None of
/// them says anything about the gateway, so none is `OutOfReach`.
pub(super) fn report(result: Result<Bytes, HipError>, most: usize, lines: &mut Vec<Line>) -> Result<Bytes, Failure> {
  let (line, failure) = match result {
    Ok(report) if report.0.len() > most => (too_big(most), Failure::HipTooBig),
    Ok(report) if report.0.is_empty() => ("HIP report is empty.".into(), Failure::Invalid),
    Ok(report) if report.0.contains(&0) => ("HIP report contains an embedded NUL byte.".into(), Failure::Invalid),
    Ok(report) => {
      lines.push(Line::info(format!(
        "HIP script completed successfully (report is {} bytes).",
        report.0.len()
      )));
      return Ok(report);
    }
    Err(HipError::TooBig) => (too_big(most), Failure::HipTooBig),
    Err(HipError::Exited(status)) => (
      format!("HIP script returned non-zero status: {status}"),
      Failure::Invalid,
    ),
    Err(HipError::Killed(signal)) => (
      format!("HIP script exited abnormally (signal {signal})"),
      Failure::Invalid,
    ),
    Err(HipError::NotStarted(error)) => (format!("Failed to run the HIP script: {error}"), Failure::Invalid),
  };
  lines.push(Line::error(line));
  Err(failure)
}

fn too_big(most: usize) -> String {
  format!("HIP report exceeds the {most}-byte output limit.")
}
