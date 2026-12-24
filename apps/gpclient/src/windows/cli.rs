//! The command line on Windows. The app and the service connect there, so it
//! has the HIP report alone.

use clap::{Parser, Subcommand};
use gpapi::{clap::InfoLevelVerbosity, logger};

use crate::hip::{HipHandler, HipOptions};

const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", compile_time::date_str!(), ")");

#[derive(Subcommand)]
enum CliCommand {
  #[command(about = "Generate HIP report")]
  Hip(HipOptions),
}

#[derive(Parser)]
#[command(version = VERSION, author, about = "The command line of the GlobalProtect VPN client.")]
struct Cli {
  #[command(subcommand)]
  command: CliCommand,

  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

pub(crate) async fn run() {
  let cli = Cli::parse();
  logger::redacting_builder()
    .filter_level(cli.verbose.log_level_filter())
    .init();
  let result = match cli.command {
    CliCommand::Hip(options) => HipHandler::new(&options).handle(),
  };
  if let Err(err) = result {
    eprintln!("\nError: {err:?}");
    std::process::exit(1);
  }
}
