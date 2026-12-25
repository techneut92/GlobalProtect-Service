//! Which build a run is of.

use std::{
  path::{Path, PathBuf},
  process::Command,
};

/// The repository's commit, with `-dirty` for changes on top of it.
pub fn build_id() -> String {
  let output = Command::new("git")
    .arg("-C")
    .arg(root())
    .args(["describe", "--always", "--abbrev=12", "--dirty"])
    .output()
    .ok()
    .filter(|output| output.status.success());
  let tree = output.and_then(|output| String::from_utf8(output.stdout).ok());
  format!("tree {}", tree.as_deref().map_or("unknown", str::trim))
}

/// The repository's root.
pub fn root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
