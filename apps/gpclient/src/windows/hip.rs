//! The HIP report on Windows. The one for another system is made up there, so
//! `hip-report` has none.

use anyhow::bail;

pub(crate) struct HipHandler;

impl HipHandler {
  pub(crate) fn handle(&self) -> anyhow::Result<()> {
    bail!("This version has no HIP report for Windows")
  }
}
