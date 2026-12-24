//! The HIP report on Windows, which describes the machine as it is.

use clap::Args;
use gpapi::utils::host_utils;

/// The options of `gpclient hip`. None is needed: the report says all of the
/// machine without them.
#[derive(Args)]
pub(crate) struct HipOptions {
  #[command(flatten)]
  report: hip_report::HipArgs,

  #[arg(
    long,
    help = "Look for missing updates first, which starts the Windows Update service and can take minutes"
  )]
  updates: bool,
}

pub(crate) struct HipHandler {
  options: HipOptions,
}

impl HipHandler {
  pub(crate) fn new(options: HipOptions) -> Self {
    Self { options }
  }

  /// Prints the report. It is about a person's machine, so no log has it.
  pub(crate) fn handle(self) -> anyhow::Result<()> {
    let HipOptions { mut report, updates } = self.options;
    if updates {
      hip_report::search_updates()?;
    }
    // Each sign-in on this machine sends this one.
    report.host_id.get_or_insert_with(|| host_utils::derive_uuid(&[]));
    println!("{}", hip_report::report(&report)?);
    Ok(())
  }
}
