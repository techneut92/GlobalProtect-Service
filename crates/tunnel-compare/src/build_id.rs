//! What a baseline or a vector was recorded with.

use std::{
  ffi::{CStr, c_char},
  fs,
  path::{Path, PathBuf},
  process::Command,
};

unsafe extern "C" {
  fn gnutls_check_version(required: *const c_char) -> *const c_char;
}

/// The repository's commit, with `-dirty` for changes on top of it, the
/// openconnect submodule's commit, a digest of the patches the build applies
/// to it, and the GnuTLS it runs on.
pub fn build_id() -> String {
  let root = root();
  let tree = git(&root, &["describe", "--always", "--dirty", "--abbrev=12"]);
  let openconnect = git(
    &root.join("crates/openconnect/deps/openconnect"),
    &["rev-parse", "--short=12", "HEAD"],
  );
  let patches = patch_digest(&root.join("crates/openconnect/deps/patches"));
  format!(
    "tree {tree}, openconnect {openconnect} with patches {patches:016x}, GnuTLS {}",
    gnutls_version()
  )
}

/// The repository's root.
pub fn root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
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
  let mut hash = 0xcbf2_9ce4_8422_2325_u64;
  for patch in patches {
    let name = patch.file_name().map(|name| name.as_encoded_bytes().to_vec());
    for byte in name.into_iter().flatten().chain(fs::read(&patch).unwrap_or_default()) {
      hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
  }
  hash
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
