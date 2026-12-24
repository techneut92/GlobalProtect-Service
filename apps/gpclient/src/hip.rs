use hip_report::HipArgs;
use log::debug;

pub(crate) struct HipHandler<'a> {
  args: &'a HipArgs,
}

impl<'a> HipHandler<'a> {
  pub(crate) fn new(args: &'a HipArgs) -> Self {
    Self { args }
  }

  pub(crate) async fn handle(&self) -> anyhow::Result<()> {
    let report = hip_report::report(self.args).await?;

    debug!("Generated HIP report:\n{}", report);
    println!("{}", report);

    Ok(())
  }
}
