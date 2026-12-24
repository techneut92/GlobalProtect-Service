//! What a reference run or a vector was recorded with.

use std::{
  ffi::{CStr, c_char},
  fs,
  path::{Path, PathBuf},
  process::Command,
};

unsafe extern "C" {
  fn gnutls_check_version(required: *const c_char) -> *const c_char;
}

/// What the recordings and the capture write. A change there leaves the tree
/// they were recorded from as it was, so recording one row after another
/// keeps the same build id.
const OUTPUTS: [&str; 8] = [
  "crates/tunnel-compare/reference",
  "crates/gpst-core/tests/vectors/esp",
  "crates/gpst-core/tests/vectors/frames.txt",
  "crates/gpst-core/tests/vectors/requests",
  "crates/gpst-core/tests/vectors/env",
  "crates/gpst-core/tests/vectors/nlb",
  "crates/gpst-core/tests/vectors/mtu.txt",
  "crates/gpst-core/tests/vectors/routes.txt",
];

/// The repository's commit, with `-dirty` for changes on top of it but in
/// the recorded output, [`openconnect_id`], and the GnuTLS it runs on.
pub fn build_id() -> String {
  let root = root();
  let mut tree = git(&root, &["describe", "--always", "--abbrev=12"]);
  if changed(&root) {
    tree.push_str("-dirty");
  }
  format!("tree {tree}, {}, GnuTLS {}", openconnect_id(), gnutls_version())
}

/// The openconnect of this tree: the submodule's commit and a digest of the
/// patches the build applies to it.
pub fn openconnect_id() -> String {
  format!("openconnect {}", engine_id())
}

fn engine_id() -> String {
  let deps = root().join("crates/openconnect/deps");
  let commit = git(&deps.join("openconnect"), &["rev-parse", "--short=12", "HEAD"]);
  let patches = patch_digest(&deps.join("patches"));
  format!("{commit} with patches {patches:016x}")
}

/// The first lines of a recording that outlives openconnect in this
/// repository. They call it the reference engine.
pub fn reference_header(what: &str) -> String {
  format!(
    "# {what}\n# The reference engine is the one that 1.8.0 had beside the native engine. Recorded before 1.9.0, with \
     test keys only.\n# build: reference engine {}, GnuTLS {}\n",
    engine_id(),
    gnutls_version()
  )
}

/// Whether the build id in `recording`, a reference run or a vector, names the
/// openconnect of this tree. Without git only the patches are compared.
pub fn is_from_this_openconnect(recording: &str) -> bool {
  let current = engine_id();
  let current = current.strip_prefix("unknown ").unwrap_or(&current);
  recording
    .lines()
    .any(|line| line.starts_with("# build: ") && line.contains(current))
}

/// The repository's root.
pub fn root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Whether a tracked file but the recorded output differs from the commit.
fn changed(root: &Path) -> bool {
  let excluded = OUTPUTS.map(|path| format!(":(exclude){path}"));
  let same = Command::new("git")
    .arg("-C")
    .arg(root)
    .args(["diff", "--quiet", "HEAD", "--", "."])
    .args(&excluded)
    .status()
    .is_ok_and(|status| status.success());
  !same
}

fn git(dir: &Path, args: &[&str]) -> String {
  Command::new("git")
    .arg("-C")
    .arg(dir)
    .args(args)
    .output()
    .ok()
    .filter(|output| output.status.success())
    .and_then(|output| String::from_utf8(output.stdout).ok())
    .map(|text| text.trim().to_owned())
    .unwrap_or_else(|| "unknown".to_owned())
}

/// FNV-1a over the names and contents of the patches, in the order the
/// build applies them.
fn patch_digest(dir: &Path) -> u64 {
  let mut patches: Vec<PathBuf> = fs::read_dir(dir)
    .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
    .unwrap_or_default();
  patches.retain(|path| path.extension().is_some_and(|extension| extension == "patch"));
  patches.sort();
  fnv1a(patches.iter().flat_map(|patch| {
    let name = patch.file_name().map(|name| name.as_encoded_bytes().to_vec());
    let contents = fs::read(patch).unwrap_or_default();
    name.into_iter().flatten().chain(contents)
  }))
}

/// The 64-bit FNV-1a hash of `bytes`.
fn fnv1a(bytes: impl IntoIterator<Item = u8>) -> u64 {
  bytes.into_iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
    (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
  })
}

fn gnutls_version() -> String {
  // SAFETY: with NULL, GnuTLS returns its static version string.
  let version = unsafe { gnutls_check_version(std::ptr::null()) };
  if version.is_null() {
    return "unknown".to_owned();
  }
  // SAFETY: a NUL-terminated static string.
  unsafe { CStr::from_ptr(version) }.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_recorded_output_is_where_the_recordings_write_it() {
    for path in OUTPUTS {
      assert!(root().join(path).exists(), "{path}");
    }
  }
}
