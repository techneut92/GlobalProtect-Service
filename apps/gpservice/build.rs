//! Embeds the short commit of the build in `VERSION` (design 4.1): `git
//! rev-parse` of this checkout, else the `GPSERVICE_GIT_COMMIT` variable that
//! tarball builds set, else `unknown`. For Windows it also tells the linker which
//! DLLs the program may load.

use std::path::Path;
use std::process::Command;

/// What the program takes from Windows, for [`load_only_dlls_of_windows`]. A new name
/// in its import table belongs here too.
const LATE: [&str; 16] = [
  "advapi32",
  "bcrypt",
  "bcryptprimitives",
  "cfgmgr32",
  "combase",
  "crypt32",
  "dnsapi",
  "iphlpapi",
  "ncrypt",
  "ole32",
  "oleaut32",
  "propsys",
  "secur32",
  "shell32",
  "user32",
  "ws2_32",
];

fn main() {
  println!("cargo:rerun-if-env-changed=GPSERVICE_GIT_COMMIT");
  let commit = git_commit()
    .or_else(|| {
      std::env::var("GPSERVICE_GIT_COMMIT")
        .ok()
        .map(|commit| commit.trim().to_string())
        .filter(|commit| !commit.is_empty())
    })
    .unwrap_or_else(|| "unknown".to_string());
  println!("cargo:rustc-env=GPSERVICE_COMMIT={commit}");
  if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
    load_only_dlls_of_windows();
  }
}

/// `gpservice update` runs as an administrator from a folder where each program of
/// the user can put a DLL, and Windows looks there before in its own folder.
fn load_only_dlls_of_windows() {
  // LOAD_LIBRARY_SEARCH_SYSTEM32, for the DLLs in the import table.
  println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
  // It does not hold for what such a DLL needs itself: advapi32.dll takes
  // cryptbase.dll along. So all that can wait are loaded at their first use, and by
  // then `main` has said where Windows looks. The import table keeps kernel32.dll,
  // ntdll.dll and the names that Windows itself gives a meaning, `api-ms-win-*`.
  for dll in LATE {
    println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}.dll");
  }
  println!("cargo:rustc-link-arg-bins=delayimp.lib");
  // A file `.manifest` or `.local` beside a program without a manifest comes before
  // any search.
  println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
}

fn git(args: &[&str]) -> Option<String> {
  let output = Command::new("git").args(args).output().ok()?;
  let text = String::from_utf8(output.stdout).ok()?.trim().to_string();
  (output.status.success() && !text.is_empty()).then_some(text)
}

fn git_commit() -> Option<String> {
  let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
  let workspace = Path::new(&manifest).parent()?.parent()?.canonicalize().ok()?;
  let toplevel = Path::new(&git(&["-C", &manifest, "rev-parse", "--show-toplevel"])?)
    .canonicalize()
    .ok()?;
  if toplevel != workspace {
    return None;
  }
  for path in ["HEAD", "packed-refs"] {
    if let Some(file) = git(&["-C", &manifest, "rev-parse", "--git-path", path]) {
      println!("cargo:rerun-if-changed={}", Path::new(&manifest).join(file).display());
    }
  }
  if let Some(reference) = git(&["-C", &manifest, "symbolic-ref", "-q", "HEAD"])
    && let Some(file) = git(&["-C", &manifest, "rev-parse", "--git-path", &reference])
  {
    println!("cargo:rerun-if-changed={}", Path::new(&manifest).join(file).display());
  }
  let commit = git(&["-C", &manifest, "rev-parse", "--short=9", "HEAD"])?;
  commit.chars().all(|c| c.is_ascii_hexdigit()).then_some(commit)
}
