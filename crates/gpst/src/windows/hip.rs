//! The HIP report on Windows, which this version cannot write yet.

use std::path::Path;

use gpst_core::{Bytes, core::HipError};
use tokio::sync::oneshot;

use crate::spec::SpecError;

#[derive(Debug, Clone)]
pub struct Wrapper {
  /// For the log, where Linux names the group.
  pub gid: u32,
}

impl Wrapper {
  pub fn new(_program: &Path, _uid: u32) -> Result<Wrapper, SpecError> {
    Ok(Wrapper { gid: 0 })
  }

  pub async fn run(
    &self,
    _args: &[String],
    _app_version: &str,
    _limit: usize,
    _stop: oneshot::Receiver<()>,
  ) -> Option<Result<Bytes, HipError>> {
    Some(Err(HipError::NotStarted(
      "this version has no report for Windows".to_owned(),
    )))
  }
}

/// `path` as text for a log line.
pub fn shown(path: &Path) -> String {
  path.display().to_string()
}
