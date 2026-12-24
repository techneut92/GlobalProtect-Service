//! The log of the installed service, which has no error stream: a file in a
//! folder that only administrators can open, with a few older ones beside it.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

/// The most bytes of one file, unless a single line has more.
const LIMIT: u64 = 4 * 1024 * 1024;
/// The files that are kept, the one that is written among them.
const FILES: u32 = 5;

pub(crate) struct LogFile {
  folder: PathBuf,
  file: File,
  size: u64,
  limit: u64,
}

impl LogFile {
  /// Goes on in the file that an earlier service wrote.
  pub(crate) fn open(folder: &Path) -> io::Result<Self> {
    Self::with(folder, LIMIT)
  }

  fn with(folder: &Path, limit: u64) -> io::Result<Self> {
    let file = append(&path(folder, 0))?;
    Ok(Self {
      size: file.metadata()?.len(),
      folder: folder.to_owned(),
      file,
      limit,
    })
  }

  /// Each file takes the place of the one before it, and the oldest goes.
  fn next(&self) -> io::Result<File> {
    for number in (1..FILES).rev() {
      match fs::rename(path(&self.folder, number - 1), path(&self.folder, number)) {
        Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
        _ => {}
      }
    }
    append(&path(&self.folder, 0))
  }
}

fn path(folder: &Path, number: u32) -> PathBuf {
  match number {
    0 => folder.join("gpservice.log"),
    _ => folder.join(format!("gpservice.{number}.log")),
  }
}

fn append(path: &Path) -> io::Result<File> {
  OpenOptions::new().append(true).create(true).open(path)
}

/// Gets a whole line at a time from env_logger. Nothing waits in memory, since a
/// release build ends at once at a panic.
impl Write for LogFile {
  fn write(&mut self, line: &[u8]) -> io::Result<usize> {
    if self.size > 0 && self.size + line.len() as u64 > self.limit {
      // An administrator's program can hold a file so that it keeps its name. Then
      // this one goes on, and the next try is a whole file later.
      self.size = 0;
      if let Ok(next) = self.next() {
        self.file = next;
      }
    }
    self.file.write_all(line)?;
    self.size += line.len() as u64;
    Ok(line.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use std::os::windows::fs::OpenOptionsExt;

  use super::*;

  fn files(folder: &Path) -> Vec<String> {
    let read = |number| fs::read_to_string(path(folder, number));
    (0..FILES + 1).filter_map(|number| read(number).ok()).collect()
  }

  #[test]
  fn a_full_file_makes_place_for_the_next_and_the_oldest_goes() {
    let folder = tempfile::tempdir().unwrap();
    let mut log = LogFile::with(folder.path(), 10).unwrap();
    for line in ["one\n", "two\n", "three\n", "a line that is longer\n", "4\n", "5\n"] {
      log.write_all(line.as_bytes()).unwrap();
    }
    assert_eq!(
      files(folder.path()),
      ["4\n5\n", "a line that is longer\n", "three\n", "one\ntwo\n"]
    );
    for _ in 0..100 {
      log.write_all(b"ten bytes\n").unwrap();
    }
    assert_eq!(files(folder.path()), vec!["ten bytes\n"; FILES as usize]);
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), FILES as usize);
  }

  #[test]
  fn the_next_service_goes_on_in_the_same_file() {
    let folder = tempfile::tempdir().unwrap();
    for line in ["first\n", "second\n"] {
      LogFile::with(folder.path(), 12)
        .unwrap()
        .write_all(line.as_bytes())
        .unwrap();
    }
    assert_eq!(files(folder.path()), ["second\n", "first\n"]);
  }

  #[test]
  fn a_file_that_another_program_holds_costs_no_line() {
    let folder = tempfile::tempdir().unwrap();
    let mut log = LogFile::with(folder.path(), 4).unwrap();
    log.write_all(b"one\n").unwrap();
    log.write_all(b"two\n").unwrap();
    // It lets others read and write, and not rename.
    let held = OpenOptions::new()
      .read(true)
      .share_mode(3)
      .open(path(folder.path(), 0))
      .unwrap();
    log.write_all(b"3\n").unwrap();
    assert_eq!(files(folder.path()), ["two\n3\n", "one\n"]);
    drop(held);
    log.write_all(b"four\n").unwrap();
    assert_eq!(files(folder.path()), ["four\n", "two\n3\n", "one\n"]);
  }
}
