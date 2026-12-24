//! The HIP report on Windows. That of `../hip.rs` is made up for Windows, so it
//! is no part of a build for it.

use anyhow::bail;

pub(crate) struct HipHandler;

impl HipHandler {
  pub(crate) fn handle(&self) -> anyhow::Result<()> {
    bail!("This version has no HIP report for Windows")
  }
}
