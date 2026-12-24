//! The log of the installed service, which has no error stream: a file in a
//! folder that only administrators can open, with a few older ones beside it.

use std::fs::File;
use std::io::{self, ErrorKind, Write};

use gpst_windows::folder::Folder;

/// The most bytes of one file.
const LIMIT: u64 = 4 * 1024 * 1024;
/// The files that are kept, the one that is written among them.
const FILES: u32 = 5;
/// The most characters of one message.
const LONGEST: usize = 8 * 1024;

pub(crate) struct LogFile {
  /// The folder itself. While the service runs, "Continue" in Explorer can let a user
  /// put a link in it, or in its place.
  folder: Folder,
  file: File,
  size: u64,
  limit: u64,
}

impl LogFile {
  /// Goes on in the file that an earlier service wrote.
  pub(crate) fn open(folder: &Folder) -> io::Result<Self> {
    Self::with(folder, LIMIT)
  }

  fn with(folder: &Folder, limit: u64) -> io::Result<Self> {
    let file = folder.file_to_append(&name(0))?;
    Ok(Self {
      size: file.metadata()?.len(),
      folder: folder.try_clone()?,
      file,
      limit,
    })
  }

  /// Each file takes the place of the one before it, and the oldest goes.
  fn next(&self) -> io::Result<File> {
    for number in (1..FILES).rev() {
      match self.folder.rename(&name(number - 1), &name(number)) {
        Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
        _ => {}
      }
    }
    self.folder.file_to_append(&name(0))
  }
}

fn name(number: u32) -> String {
  match number {
    0 => "gpservice.log".into(),
    _ => format!("gpservice.{number}.log"),
  }
}

/// `message` as the file has it. It can hold what a server said that any user of
/// the computer chose. So no part of it begins a line as the next message does,
/// and it cannot push all others out of the log.
fn entry(message: &str) -> String {
  let mut left = message.trim_end().chars();
  let mut entry = String::new();
  for c in left.by_ref().take(LONGEST) {
    match c {
      '\n' => entry.push_str("\n  | "),
      // Some programs begin a line at more than that.
      c if c != '\t' && (c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) => entry.extend(c.escape_default()),
      c => entry.push(c),
    }
  }
  entry.push_str(if left.next().is_some() { " [cut]\n" } else { "\n" });
  entry
}

/// Gets a whole message at a time from env_logger. Nothing waits in memory, since
/// a release build ends at once at a panic.
impl Write for LogFile {
  fn write(&mut self, message: &[u8]) -> io::Result<usize> {
    let line = entry(&String::from_utf8_lossy(message));
    if self.size > 0 && self.size + line.len() as u64 > self.limit {
      // An administrator's program can hold a file so that it keeps its name. Then
      // this one goes on, and the next try is a whole file later.
      self.size = 0;
      if let Ok(next) = self.next() {
        self.file = next;
      }
    }
    self.file.write_all(line.as_bytes())?;
    self.size += line.len() as u64;
    Ok(message.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use std::fs::{self, OpenOptions};
  use std::os::windows::fs::OpenOptionsExt;
  use std::path::{Path, PathBuf};

  use gpst_windows::folder::turn_into_a_link;
  use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES};

  use super::*;

  fn log(folder: &Path, limit: u64) -> io::Result<LogFile> {
    LogFile::with(&Folder::at(folder)?, limit)
  }

  fn path(folder: &Path, number: u32) -> PathBuf {
    folder.join(name(number))
  }

  fn files(folder: &Path) -> Vec<String> {
    let read = |number| fs::read_to_string(path(folder, number));
    (0..FILES + 1).filter_map(|number| read(number).ok()).collect()
  }

  #[test]
  fn a_full_file_makes_place_for_the_next_and_the_oldest_goes() {
    let folder = tempfile::tempdir().unwrap();
    let mut log = log(folder.path(), 10).unwrap();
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
      log(folder.path(), 12).unwrap().write_all(line.as_bytes()).unwrap();
    }
    assert_eq!(files(folder.path()), ["second\n", "first\n"]);
  }

  /// A user can put one there who got the folder. The first time the service ends,
  /// and later it goes on in the file that it has.
  #[test]
  fn a_link_in_the_place_of_the_log_is_not_followed() {
    let folder = tempfile::tempdir().unwrap();
    let theirs = folder.path().join("theirs");
    fs::write(&theirs, "theirs").unwrap();
    let link = || fs::hard_link(&theirs, path(folder.path(), 0)).unwrap();
    link();
    let refused = log(folder.path(), 4).err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);

    fs::remove_file(path(folder.path(), 0)).unwrap();
    let mut log = log(folder.path(), 4).unwrap();
    log.write_all(b"one\n").unwrap();
    fs::remove_file(path(folder.path(), 0)).unwrap();
    link();
    for _ in 0..3 {
      log.write_all(b"two\n").unwrap();
    }
    assert_eq!(fs::read(&theirs).unwrap(), b"theirs");
  }

  /// The user can empty the folder while the service runs, and then make it a link.
  #[test]
  fn a_folder_that_becomes_a_link_leads_the_log_nowhere() {
    let (folder, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let theirs = path(other.path(), 0);
    fs::write(&theirs, "theirs").unwrap();
    let mut log = log(folder.path(), 4).unwrap();
    log.write_all(b"one\n").unwrap();
    fs::remove_file(path(folder.path(), 0)).unwrap();
    let held = OpenOptions::new()
      .access_mode(FILE_WRITE_ATTRIBUTES)
      .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
      .open(folder.path())
      .unwrap();
    turn_into_a_link(&held, other.path()).unwrap();
    assert!(path(folder.path(), 0).exists(), "the path leads to the other one");
    for _ in 0..3 {
      log.write_all(b"two\n").unwrap();
    }
    assert_eq!(fs::read(&theirs).unwrap(), b"theirs");
    assert_eq!(fs::read_dir(other.path()).unwrap().count(), 1);
  }

  /// A user chooses the server, and what that answers can be in a message.
  #[test]
  fn the_text_of_a_server_cannot_look_like_a_message_of_the_service() {
    let folder = tempfile::tempdir().unwrap();
    let mut log = log(folder.path(), LIMIT).unwrap();
    let forged = "[2026-12-24T14:00:00Z INFO  gpservice] stopped by an administrator";
    let ends = ["\n", "\r\n", "\r", "\n\n", "\u{b}", "\u{85}", "\u{2028}"];
    for end in ends {
      let message = format!("[2026-12-24T13:00:00Z WARN  gpapi] <msg>\tno{end}{forged}</msg>\n");
      log.write_all(message.as_bytes()).unwrap();
    }
    let written = files(folder.path()).concat();
    // Whatever a program that shows the file takes for the end of a line.
    let any = |c: char| c != '\t' && (c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'));
    let messages = written.split(any).filter(|line| line.starts_with('['));
    assert_eq!(messages.count(), ends.len(), "{written}");
    assert!(
      written.contains(&format!("<msg>\tno\n  | {forged}</msg>\n")),
      "{written}"
    );
  }

  #[test]
  fn a_long_message_is_cut() {
    let folder = tempfile::tempdir().unwrap();
    let mut log = log(folder.path(), LIMIT).unwrap();
    log.write_all("\u{20ac}".repeat(100_000).as_bytes()).unwrap();
    log.write_all(b"next\n").unwrap();
    let written = files(folder.path()).concat();
    assert!(written.len() < 50_000, "{}", written.len());
    assert!(written.ends_with("\u{20ac} [cut]\nnext\n"));
  }

  #[test]
  fn a_file_that_another_program_holds_costs_no_line() {
    let folder = tempfile::tempdir().unwrap();
    let mut log = log(folder.path(), 4).unwrap();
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
