//! The HIP report on Windows, which describes the machine as it is.

use clap::Args;

/// The options of `gpclient hip`. None is needed to see what a gateway gets.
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

pub(crate) struct HipHandler<'a> {
  options: &'a HipOptions,
}

impl<'a> HipHandler<'a> {
  pub(crate) fn new(options: &'a HipOptions) -> Self {
    Self { options }
  }

  /// Prints the report. It is about a person's machine, so no log has it.
  pub(crate) fn handle(&self) -> anyhow::Result<()> {
    if self.options.updates {
      hip_report::search_updates()?;
    }
    println!("{}", hip_report::report(&self.options.report)?);
    Ok(())
  }
}
