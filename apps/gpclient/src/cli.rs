use std::{
  env::{args_os, temp_dir},
  ffi::OsString,
  fs::File,
  path::{Path, PathBuf},
  str::FromStr,
  sync::LazyLock,
};

use anyhow::bail;
use clap::{Parser, Subcommand};
use gpapi::{
  clap::{Args, InfoLevelVerbosity, handle_error},
  logger,
  utils::openssl,
};
use hip_report::HipArgs;
use log::info;
use sysinfo::{Pid, System};
use tempfile::NamedTempFile;
use tokio::fs;
#[cfg(target_os = "linux")]
use tunnel_types::settings_file::Anchor;

use crate::{
  GP_CLIENT_LOCK_FILE,
  hip::HipHandler,
  launch_gui::{LaunchGuiArgs, LaunchGuiHandler},
};
#[cfg(target_os = "linux")]
use crate::{
  connect::{ConnectArgs, ConnectHandler},
  disconnect::{DisconnectArgs, DisconnectHandler},
};

static VERSION: LazyLock<String> =
  LazyLock::new(|| format!("{} ({})", common::constants::VERSION, compile_time::date_str!()));

#[cfg(target_os = "linux")]
pub(crate) struct SharedArgs<'a> {
  pub(crate) fix_openssl: bool,
  pub(crate) ignore_tls_errors: bool,
  pub(crate) verbose: &'a InfoLevelVerbosity,
}

/// The files of the machine that the commands use.
pub(crate) struct Files {
  /// Holds the PID while the tunnel is up.
  pub(crate) lock: PathBuf,
  /// Where `tunnel.conf` is.
  #[cfg(target_os = "linux")]
  pub(crate) settings: Anchor,
}

impl Default for Files {
  fn default() -> Self {
    Self {
      lock: PathBuf::from(GP_CLIENT_LOCK_FILE),
      #[cfg(target_os = "linux")]
      settings: Anchor::system(),
    }
  }
}

#[derive(Subcommand)]
enum CliCommand {
  #[cfg(target_os = "linux")]
  #[command(about = "Connect to a portal server")]
  Connect(Box<ConnectArgs>),
  #[cfg(target_os = "linux")]
  #[command(about = "Disconnect from the server")]
  Disconnect(DisconnectArgs),
  #[command(about = "Launch the GUI")]
  LaunchGui(LaunchGuiArgs),
  #[command(about = "Generate HIP report")]
  Hip(HipArgs),
}

#[derive(Parser)]
#[command(
  version = VERSION.as_str(),
  author,
  about = "A GlobalProtect VPN client that supports the SSO authentication method.",
  help_template = "\
{before-help}{name} {version}
{author}

{about}

{usage-heading} {usage}

{all-args}{after-help}

See 'gpclient help <command>' for more information on a specific command.
"
)]
struct Cli {
  #[command(subcommand)]
  command: CliCommand,

  #[arg(
    long,
    help = "Uses extended compatibility mode for OpenSSL operations to support a broader range of systems and formats."
  )]
  fix_openssl: bool,
  #[arg(long, help = "Ignore the TLS errors")]
  ignore_tls_errors: bool,

  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

impl Args for Cli {
  fn fix_openssl(&self) -> bool {
    self.fix_openssl
  }

  fn ignore_tls_errors(&self) -> bool {
    self.ignore_tls_errors
  }
}

impl Cli {
  /// Whether the command may run while a CLI connection holds the lock: `hip`
  /// runs inside that connection, `disconnect` ends it and the SSO callback
  /// serves its sign-in.
  fn can_run_alongside_client(&self) -> bool {
    match &self.command {
      #[cfg(target_os = "linux")]
      CliCommand::Connect(_) => false,
      #[cfg(target_os = "linux")]
      CliCommand::Disconnect(_) => true,
      CliCommand::LaunchGui(args) => args.auth_data.as_deref().is_some_and(|data| !data.is_empty()),
      CliCommand::Hip(_) => true,
    }
  }

  async fn is_running(&self, lock_file: &Path) -> bool {
    let Ok(c) = fs::read_to_string(lock_file).await else {
      return false;
    };

    let Ok(pid) = Pid::from_str(c.trim()) else {
      return false;
    };

    let Ok(s) = System::new_all() else {
      return false;
    };
    let Some(p) = s.process(pid) else {
      return false;
    };

    p.exe()
      .map(|exe| exe.to_string_lossy().contains("gpclient"))
      .unwrap_or(false)
  }

  fn fix_openssl(&self) -> anyhow::Result<Option<NamedTempFile>> {
    if self.fix_openssl {
      let file = openssl::fix_openssl_env()?;
      return Ok(Some(file));
    }

    Ok(None)
  }

  async fn run(&self, files: &Files) -> anyhow::Result<()> {
    // check if an instance is running
    if !self.can_run_alongside_client() && self.is_running(&files.lock).await {
      bail!("Another instance of the client is already running");
    }

    // The temp file will be dropped automatically when the file handle is dropped
    // So, declare it here to ensure it's not dropped
    let _file = self.fix_openssl()?;

    if self.ignore_tls_errors {
      info!("TLS errors will be ignored");
    }

    match &self.command {
      #[cfg(target_os = "linux")]
      CliCommand::Connect(args) => {
        let shared_args = SharedArgs {
          fix_openssl: self.fix_openssl,
          ignore_tls_errors: self.ignore_tls_errors,
          verbose: &self.verbose,
        };
        ConnectHandler::new(args, &shared_args, files).handle().await
      }
      #[cfg(target_os = "linux")]
      CliCommand::Disconnect(args) => DisconnectHandler::new(args).handle().await,
      CliCommand::LaunchGui(args) => LaunchGuiHandler::new(args).handle().await,
      CliCommand::Hip(args) => HipHandler::new(args).handle().await,
    }
  }
}

fn init_logger(cli: &Cli) {
  let mut builder = logger::redacting_builder();
  builder.filter_level(cli.verbose.log_level_filter());

  // Output the log messages to a file if the command is the auth callback
  if let CliCommand::LaunchGui(args) = &cli.command {
    let auth_data = args.auth_data.as_deref().unwrap_or_default();
    if !auth_data.is_empty()
      && let Ok(log_file) = File::create(temp_dir().join("gpcallback.log"))
    {
      let target = Box::new(log_file);
      builder.target(env_logger::Target::Pipe(target));
    }
  }

  builder.init();
}

pub(crate) async fn run() {
  run_with(args_os(), &Files::default()).await;
}

/// Runs the command in `args`, behind the name of the program.
pub(crate) async fn run_with(args: impl IntoIterator<Item = OsString>, files: &Files) {
  let cli = Cli::parse_from(args);

  init_logger(&cli);

  info!("gpclient started: {}", *VERSION);

  if let Err(err) = cli.run(files).await {
    handle_error(err, &cli);
    std::process::exit(1);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from([&["gpclient"], args].concat()).unwrap()
  }

  #[test]
  fn hip_and_the_sso_callback_run_beside_a_connection() {
    let hip = [
      "hip",
      "--client-version",
      "6.3.0-33",
      "--client-os",
      "Linux",
      "--os-version",
      "Linux Fedora 44",
      "--host-id",
      "host-1",
      "--cookie",
      "user=alice",
      "--md5",
      "0123",
    ];
    assert!(parse(&hip).can_run_alongside_client());
    assert!(parse(&["launch-gui", "globalprotectcallback:abc"]).can_run_alongside_client());

    assert!(!parse(&["launch-gui"]).can_run_alongside_client());
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn a_disconnect_runs_beside_a_connection_and_another_connect_does_not() {
    assert!(parse(&["disconnect"]).can_run_alongside_client());
    assert!(!parse(&["connect", "vpn.example.com"]).can_run_alongside_client());
  }
}
