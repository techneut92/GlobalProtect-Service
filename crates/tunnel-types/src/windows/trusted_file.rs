//! Windows has no settings file for the machine: what the user chose in the app
//! comes with each request. So the files of `/etc/gpservice` are never there,
//! and a file that somebody names is refused, as nothing here can tell who may
//! have changed it.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Where the files would be. Nothing reads it.
#[derive(Debug, Clone)]
pub struct Anchor {
  pub root: PathBuf,
  pub owner: u32,
}

impl Anchor {
  pub fn system() -> Anchor {
    Anchor {
      root: PathBuf::new(),
      owner: 0,
    }
  }
}

/// What others may do with a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
  ReadableByAll,
  OwnerOnly,
}

/// None: the file is not there.
pub(crate) fn in_directory(
  _anchor: &Anchor,
  _name: &str,
  _access: Access,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
  Ok(None)
}

pub(crate) fn named(_path: &Path, _caller: u32) -> Result<Zeroizing<Vec<u8>>, String> {
  Err("a file with a login is not supported on Windows".to_owned())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn no_file_is_there_and_a_named_one_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let below = directory.path().join("etc").join("gpservice");
    std::fs::create_dir_all(&below).unwrap();
    let path = below.join("tunnel.conf");
    std::fs::write(&path, "native = off\n").unwrap();
    let anchor = Anchor {
      root: directory.path().to_path_buf(),
      owner: 0,
    };
    for anchor in [&anchor, &Anchor::system()] {
      assert_eq!(in_directory(anchor, "tunnel.conf", Access::ReadableByAll), Ok(None));
      assert_eq!(in_directory(anchor, "proxy-credentials", Access::OwnerOnly), Ok(None));
    }
    assert!(named(&path, 0).is_err());
  }
}
