//! Reads a file only when nobody but its owner can have changed it (design
//! §4.5, §7.6).

use std::{
  ffi::CString,
  fs::{self, File, Metadata},
  io::{self, ErrorKind, Read},
  os::{
    fd::{AsRawFd, FromRawFd, RawFd},
    unix::{ffi::OsStrExt, fs::MetadataExt},
  },
  path::{Path, PathBuf},
};

use zeroize::Zeroizing;

const DIRECTORIES: [&str; 2] = ["etc", "gpservice"];
const MAX_LEN: u64 = 4096;

/// Where the path of the files in `/etc/gpservice` starts and who must own
/// them: `/` and root, or a temporary tree in a test.
#[derive(Debug, Clone)]
pub struct Anchor {
  pub root: PathBuf,
  pub owner: u32,
}

impl Anchor {
  pub fn system() -> Anchor {
    Anchor {
      root: PathBuf::from("/"),
      owner: 0,
    }
  }
}

/// What group and others may do with a file. Never write to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
  ReadableByAll,
  /// For a file with a secret in it.
  OwnerOnly,
}

/// The contents of `name` in `/etc/gpservice`; None when it is not there.
/// Every directory on the way is trusted before the next step is taken from it.
pub(crate) fn in_directory(anchor: &Anchor, name: &str, access: Access) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
  match open(anchor, name)? {
    Some(file) => contents(&file, &[anchor.owner], access, || ()).map(Some),
    None => Ok(None),
  }
}

/// The contents of the file at `path`, which somebody named, so that its
/// directories are theirs to choose. Root or `caller` must own it, and nobody
/// else may read it.
pub(crate) fn named(path: &Path, caller: u32) -> Result<Zeroizing<Vec<u8>>, String> {
  let file = open_at(libc::AT_FDCWD, path, libc::O_NONBLOCK, Path::new("it"))?.ok_or("it does not exist")?;
  contents(&file, &[0, caller], Access::OwnerOnly, || ())
}

fn open(anchor: &Anchor, name: &str) -> Result<Option<File>, String> {
  let absent = |err: &io::Error| matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory);
  let mut path = anchor.root.clone();
  path.extend(DIRECTORIES);
  if fs::symlink_metadata(path.join(name)).is_err_and(|err| absent(&err)) {
    return Ok(None);
  }
  let mut shown = PathBuf::from("/");
  let mut directory = match File::open(&anchor.root) {
    Ok(root) => root,
    Err(err) => return Err(format!("cannot open {}: {err}", shown.display())),
  };
  let owner = [anchor.owner];
  let trusted_directory = |directory: &File, shown: &Path| {
    trusted(&metadata(directory)?, &owner, Access::ReadableByAll).map_err(|why| format!("{} {why}", shown.display()))
  };
  trusted_directory(&directory, &shown)?;
  for name in DIRECTORIES {
    shown.push(name);
    let Some(next) = open_at(directory.as_raw_fd(), Path::new(name), libc::O_DIRECTORY, &shown)? else {
      return Ok(None);
    };
    trusted_directory(&next, &shown)?;
    directory = next;
  }
  // O_NONBLOCK: a FIFO would wait for its other end.
  open_at(
    directory.as_raw_fd(),
    Path::new(name),
    libc::O_NONBLOCK,
    Path::new("it"),
  )
}

/// None when `path` is not there. `directory` is where a relative one starts.
fn open_at(directory: RawFd, path: &Path, flags: libc::c_int, shown: &Path) -> Result<Option<File>, String> {
  let shown = shown.display();
  let flags = flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY;
  let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "its path has a NUL character in it")?;
  // SAFETY: the path lives through the call, and so does the directory, whose
  // owner is a caller of this function.
  let fd = unsafe { libc::openat(directory, path.as_ptr(), flags) };
  if fd >= 0 {
    // SAFETY: openat just returned this descriptor, and nothing else has it.
    return Ok(Some(unsafe { File::from_raw_fd(fd) }));
  }
  let err = io::Error::last_os_error();
  match err.raw_os_error() {
    Some(libc::ENOENT) => Ok(None),
    Some(libc::ELOOP) => Err(format!("{shown} is a symbolic link")),
    // What O_DIRECTORY makes of a symbolic link as well.
    Some(libc::ENOTDIR) if flags & libc::O_DIRECTORY != 0 => Err(format!("{shown} is not a directory of its own")),
    _ => Err(format!("cannot open {shown}: {err}")),
  }
}

fn metadata(file: &File) -> Result<Metadata, String> {
  file.metadata().map_err(|err| format!("cannot look at it: {err}"))
}

fn trusted(meta: &Metadata, owners: &[u32], access: Access) -> Result<(), &'static str> {
  if !owners.contains(&meta.uid()) {
    return Err(match owners {
      [_] => "is not owned by root",
      _ => "is owned by neither you nor root",
    });
  }
  if meta.mode() & 0o022 != 0 {
    return Err("is writable by group or others");
  }
  if access == Access::OwnerOnly && meta.mode() & 0o077 != 0 {
    return Err("is open to group or others, which mode 600 changes");
  }
  Ok(())
}

/// The bytes of a file that is regular, trusted, at most [`MAX_LEN`] long and
/// stays as it is until they are read. `meanwhile` runs before the read, for a
/// test.
pub(crate) fn contents(
  file: &File,
  owners: &[u32],
  access: Access,
  meanwhile: impl FnOnce(),
) -> Result<Zeroizing<Vec<u8>>, String> {
  let before = metadata(file)?;
  if !before.is_file() {
    return Err("it is not a regular file".to_string());
  }
  trusted(&before, owners, access).map_err(|why| format!("it {why}"))?;
  if before.len() > MAX_LEN {
    return Err(format!("it is larger than {MAX_LEN} bytes"));
  }
  meanwhile();
  // Room for all of it from the start: one that grows leaves copies behind.
  let mut text = Zeroizing::new(Vec::with_capacity(MAX_LEN as usize + 1));
  file
    .take(MAX_LEN + 1)
    .read_to_end(&mut text)
    .map_err(|err| format!("cannot read it: {err}"))?;
  let after = metadata(file)?;
  let state = |meta: &Metadata| {
    (
      (meta.len(), meta.uid(), meta.mode()),
      (meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec()),
    )
  };
  if state(&before) != state(&after) || text.len() as u64 != before.len() {
    return Err("it changed while it was read".to_string());
  }
  Ok(text)
}

/// A pipe that only its owner can use, and that nobody has open.
#[cfg(test)]
pub(crate) fn make_pipe(path: &Path) {
  let path = CString::new(path.as_os_str().as_bytes()).unwrap();
  // SAFETY: the path lives through the call.
  assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}
