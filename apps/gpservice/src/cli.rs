use std::io::Write;
use std::sync::Arc;
#[cfg(windows)]
use std::{env, path::PathBuf};

use clap::Parser;
#[cfg(windows)]
use gp_protocol::PROTOCOL_MIN;
#[cfg(unix)]
use gp_protocol::v5::PROTOCOL_MIN;
use gpapi::clap::InfoLevelVerbosity;
use gpapi::logger;
use gpapi::utils::redact::Redaction;
use gpapi::utils::shutdown_signal;
use log::{info, warn};
#[cfg(unix)]
use tokio::sync::mpsc;
use tunnel_types::settings_file::Anchor;

use crate::attempt::Machine;
use crate::auth_flow::GatewayAuth;
use crate::vpn_task::VpnTunnel;
#[cfg(windows)]
use crate::{
  network::TunnelNetwork,
  pipe::{ConsoleName, Server},
};

/// `<package version> (<short commit>)`, which `--version` and the
/// `Version` property report.
pub(crate) const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("GPSERVICE_COMMIT"), ")");

#[derive(Parser)]
#[command(version = VERSION)]
struct Cli {
  /// Accepted for the D-Bus system-service activation file. gpservice is now
  /// D-Bus-only, so this flag is implied.
  #[cfg(unix)]
  #[clap(long)]
  dbus: bool,
  /// Print the wire-protocol range this build speaks ("<min> <max>") and exit.
  /// Lets a GUI detect a backend too new for it (GPC-42) without activating the
  /// service; older backends lack the flag, which the GUI reads as "compatible".
  #[clap(long)]
  protocol: bool,
  /// Stop a running gpservice that has no VPN connection up, so the next call
  /// starts the installed version, and exit: 0 when none is left running, 3
  /// when the running one is in use and left alone, 1 on another error.
  /// Package upgrades run this.
  #[cfg(unix)]
  #[clap(long)]
  stop_idle: bool,
  /// Run in this console, and not as a service, until Ctrl+C. Needs --pipe.
  #[cfg(windows)]
  #[clap(long, requires = "pipe")]
  console: bool,
  /// The name of the named pipe that a client finds the service in the console
  /// by. It may not be the one of the installed service.
  #[cfg(windows)]
  #[clap(long, value_name = "NAME", requires = "console")]
  pipe: Option<String>,
  /// Give the tunnels of this console the whole network of the computer, as the
  /// installed service does: its default route, its routes and its DNS settings.
  /// Without this a tunnel only gets an adapter for tests, with addresses and
  /// routes in 198.18.0.0/15, and a gateway that asks for more is refused.
  #[cfg(windows)]
  #[clap(long, requires = "console")]
  real_network: bool,
  /// The folder for what a tunnel without --real-network keeps on the disk. By
  /// default it is one for this pipe in the folder for temporary files.
  #[cfg(windows)]
  #[clap(long, value_name = "FOLDER", requires = "console", conflicts_with = "real_network")]
  state: Option<PathBuf>,
  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

impl Cli {
  async fn run(&mut self) -> anyhow::Result<u8> {
    if self.protocol {
      println!("{} {}", PROTOCOL_MIN, gp_protocol::PROTOCOL_MAX);
      return Ok(0);
    }
    #[cfg(unix)]
    if self.stop_idle {
      return Ok(crate::upgrade::stop_idle().await);
    }
    self.init_logger();
    info!("gpservice started: {}", VERSION);
    self.serve().await?;
    info!("gpservice stopped");
    Ok(0)
  }

  #[cfg(windows)]
  async fn serve(&self) -> anyhow::Result<()> {
    let (true, Some(name)) = (self.console, &self.pipe) else {
      anyhow::bail!(
        "gpservice is a service, which Windows starts. To run it in this console: gpservice --console --pipe NAME"
      );
    };
    let pipe = ConsoleName::new(name)?;
    let network = if self.real_network {
      warn!("The tunnels of this console change the whole network of this computer");
      TunnelNetwork::of_this_computer()?
    } else {
      let folder = self.state.clone();
      let folder = folder.unwrap_or_else(|| env::temp_dir().join(format!("gpservice-{name}")));
      info!("The tunnels are for tests: they get nothing outside 198.18.0.0/15");
      TunnelNetwork::for_tests(&folder)?
    };
    let auth = GatewayAuth {
      settings: Anchor::system(),
    };
    let machine = Machine::new(auth, VpnTunnel::new(network));
    Server::in_console(pipe, machine)?.run(shutdown_signal()).await;
    Ok(())
  }

  #[cfg(unix)]
  async fn serve(&self) -> anyhow::Result<()> {
    if !self.dbus {
      info!("gpservice runs as a D-Bus system service only; the --dbus flag is implied");
    }
    // Read once, at startup: the connect path later setenv()s GP_DNS_DOMAINS on
    // the connection thread, and glibc getenv is not safe against a concurrent
    // setenv that grows the environment.
    let session = std::env::var_os("GP_DBUS_SESSION").is_some();

    let tunnel = VpnTunnel::new();
    let resumer = tunnel.resumer();
    let auth = GatewayAuth {
      settings: Anchor::system(),
    };
    let machine = Machine::new(auth, tunnel);
    // Resume-from-sleep watcher on logind, which only the system bus has.
    if !session {
      tokio::spawn(crate::sleep_monitor::run(resumer));
    }

    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(4);
    let dbus_machine = machine.clone();
    let dbus_handle = tokio::spawn(async move {
      if let Err(err) = crate::dbus::run(dbus_machine, session, shutdown_tx.clone()).await {
        warn!("D-Bus service error: {err:#}");
      }
      let _ = shutdown_tx.send(()).await;
    });

    tokio::select! {
      _ = shutdown_signal() => info!("Shutdown signal received"),
      _ = shutdown_rx.recv() => info!("D-Bus service stopped"),
    }

    machine.shutdown().await;
    dbus_handle.abort();
    Ok(())
  }

  fn init_logger(&self) -> Arc<Redaction> {
    let redaction = Arc::new(Redaction::new());
    let redaction_clone = Arc::clone(&redaction);

    let inner_logger = env_logger::builder()
      // Set the log level to the Trace level, the logs will be filtered
      .filter_level(log::LevelFilter::Trace)
      // zbus logs the D-Bus handshake + every method dispatch at INFO, which
      // floods the service journal; cap it at Warn regardless of verbosity.
      .filter_module("zbus", log::LevelFilter::Warn)
      .format(move |buf, record| {
        let timestamp = buf.timestamp();
        writeln!(
          buf,
          "[{} {:<5} {}] {}",
          timestamp,
          record.level(),
          record.module_path().unwrap_or_default(),
          redaction_clone.redact_str(&record.args().to_string())
        )
      })
      .build();

    let level = self.verbose.log_level_filter().to_level().unwrap_or(log::Level::Info);

    logger::init_with_logger(level, inner_logger);

    redaction
  }
}

pub async fn run() -> u8 {
  let mut cli = Cli::parse();
  cli.run().await.unwrap_or_else(|err| {
    log::error!("gpservice error: {err}");
    1
  })
}

#[cfg(all(test, windows))]
mod tests {
  use super::*;

  /// It only reads the options: with the real network the program itself would
  /// change this machine.
  #[test]
  fn only_an_option_of_its_own_gives_a_console_the_real_network() {
    let read = |args: &str| Cli::try_parse_from(format!("gpservice {args}").split_whitespace());
    let console = "--console --pipe test";
    for (args, real) in [
      (console.to_string(), false),
      (format!("{console} --state folder"), false),
      (format!("{console} --real-network"), true),
    ] {
      assert_eq!(read(&args).unwrap().real_network, real, "{args}");
    }
    for args in [
      "--real-network".to_string(),
      "--state folder".to_string(),
      format!("{console} --real-network --state folder"),
      format!("{console} --real"),
    ] {
      assert!(read(&args).is_err(), "{args}");
    }
  }
}
