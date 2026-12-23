use clap_verbosity_flag::{LogLevel, Verbosity, VerbosityFilter};
use log::Level;

use crate::error::{ServerTlsErrorKind, is_legacy_renegotiation};

pub mod args;

pub trait Args {
  fn fix_openssl(&self) -> bool;
  fn ignore_tls_errors(&self) -> bool;
}

pub fn handle_error(err: anyhow::Error, args: &impl Args) {
  eprintln!("\nError: {:?}", err);

  if is_legacy_renegotiation(&err) && !args.fix_openssl() {
    suggest("--fix-openssl", "to work around this issue");
  }

  let server_certificate = matches!(
    ServerTlsErrorKind::from_error(&err),
    Some(ServerTlsErrorKind::ServerCertificate(_))
  );
  if server_certificate && !args.ignore_tls_errors() {
    suggest("--ignore-tls-errors", "to ignore the certificate error");
  }
}

/// Repeats none of the arguments: they can hold a password, a PIN or a cookie.
fn suggest(option: &str, purpose: &str) {
  let program = std::env::args_os().next().unwrap_or_default();
  let program = program.to_string_lossy();
  eprintln!("\nRe-run it with the `{option}` option before the other arguments {purpose}:\n");
  eprintln!("{program} {option} ...\n");
}

#[derive(Debug)]
pub struct InfoLevel;

pub type InfoLevelVerbosity = Verbosity<InfoLevel>;

impl LogLevel for InfoLevel {
  fn default_filter() -> VerbosityFilter {
    VerbosityFilter::Info
  }

  fn verbose_help() -> Option<&'static str> {
    Some("Enable verbose output, -v for debug, -vv for trace")
  }

  fn quiet_help() -> Option<&'static str> {
    Some("Decrease logging verbosity, -q for warnings, -qq for errors")
  }
}

pub trait ToVerboseArg {
  fn to_verbose_arg(&self) -> Option<&'static str>;
}

/// Convert the verbosity to the CLI argument value
/// The default verbosity is `Info`, which means no argument is needed
impl ToVerboseArg for InfoLevelVerbosity {
  fn to_verbose_arg(&self) -> Option<&'static str> {
    match self.filter() {
      VerbosityFilter::Off => Some("-qqq"),
      VerbosityFilter::Error => Some("-qq"),
      VerbosityFilter::Warn => Some("-q"),
      VerbosityFilter::Info => None,
      VerbosityFilter::Debug => Some("-v"),
      VerbosityFilter::Trace => Some("-vv"),
    }
  }
}

impl ToVerboseArg for Level {
  fn to_verbose_arg(&self) -> Option<&'static str> {
    match self {
      Level::Error => Some("-qq"),
      Level::Warn => Some("-q"),
      Level::Info => None,
      Level::Debug => Some("-v"),
      Level::Trace => Some("-vv"),
    }
  }
}
