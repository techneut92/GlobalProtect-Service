//! What we changed that stays when the process dies: a file that names each
//! route before it is made, and says that there are DNS settings of ours.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{
  collections::BTreeSet,
  fmt::Write as _,
  fs::{File, TryLockError},
  io::{self, Read as _, Seek as _, SeekFrom, Write as _},
};

use ipnet::IpNet;
use log::warn;

use crate::{folder::Folder, route::Route};

const NAME: &str = "routes.journal";
/// Where a journal goes that cannot be read, for somebody to look at.
const UNREADABLE: &str = "routes.unreadable";
/// The first line, with the version of the ones below it. Raise the number when a
/// line comes to mean something else, and go on reading the older ones: a process
/// that dies during an update leaves one. Another kind of line needs no other
/// number, as a version that does not know it lays the file aside.
const HEADER: &str = "gpst-windows routes 1\n";
/// In the place of a route: the DNS settings.
const DNS: &str = "dns";

/// Each line behind the first adds a route or the DNS settings (`+`), or takes
/// one out (`-`).
pub struct Journal {
  /// Locked, so that no other process undoes what this one still uses.
  file: File,
  /// Where the next line goes. What is behind it was never finished.
  end: u64,
  left: Left,
}

/// What all lines together say.
#[derive(Debug, Default, PartialEq, Eq)]
struct Left {
  routes: BTreeSet<Route>,
  dns: bool,
}

impl Journal {
  /// Opens the journal in `folder`. One that another version wrote, or that is
  /// damaged, is laid aside: to guess at it could take away a route that is not
  /// ours. The DNS settings count as there then, as it costs nothing to take back
  /// what is gone already.
  pub fn open(folder: &Folder) -> io::Result<Journal> {
    let mut file = folder.file(NAME)?;
    file.try_lock().map_err(|error| match error {
      TryLockError::WouldBlock => io::Error::new(io::ErrorKind::ResourceBusy, "another process uses the journal"),
      TryLockError::Error(error) => error,
    })?;
    let mut text = Vec::new();
    file.read_to_end(&mut text)?;
    let mut journal = Journal {
      file,
      end: 0,
      left: Left::default(),
    };
    // A line without its end was being written when the process died, so what it
    // names was not done yet.
    let whole = text.iter().rposition(|byte| *byte == b'\n');
    let whole = whole.and_then(|at| text.get(..=at)).unwrap_or_default();
    if let Some(left) = read(whole) {
      journal.end = u64::try_from(whole.len()).map_err(io::Error::other)?;
      journal.left = left;
    } else {
      let aside = folder.path().join(UNREADABLE);
      let copy = folder.file(UNREADABLE).and_then(|mut copy| {
        copy.set_len(0)?;
        copy.write_all(&text)
      });
      // The copy is only for somebody who looks for the cause.
      let kept = match copy {
        Ok(()) => format!("It is now {}", aside.display()),
        Err(error) => format!("It is lost, as {} cannot be written: {error}", aside.display()),
      };
      journal.clear()?;
      journal.set_dns(true)?;
      warn!(
        target: "gpst",
        "The journal of routes cannot be read, so routes of an earlier run can still be there. {kept}"
      );
    }
    Ok(journal)
  }

  pub fn routes(&self) -> &BTreeSet<Route> {
    &self.left.routes
  }

  /// Whether DNS settings of ours can be there, or the DNS client of Windows may
  /// not know yet that they are gone.
  pub fn dns(&self) -> bool {
    self.left.dns
  }

  /// Says so before the first change of them (true), or once all of it is taken
  /// back. An error is as with the routes.
  pub fn set_dns(&mut self, dns: bool) -> io::Result<()> {
    if dns == self.left.dns {
      return Ok(());
    }
    if dns {
      self.append(&format!("+ {DNS}\n"))?;
      self.left.dns = true;
      return Ok(());
    }
    self.left.dns = false;
    self.take_out(&format!("- {DNS}\n"))
  }

  /// Adds `routes`, and returns once they are on the disk. Gives those that
  /// were not in it.
  pub fn add(&mut self, routes: &BTreeSet<Route>) -> io::Result<BTreeSet<Route>> {
    let new: BTreeSet<Route> = routes.difference(&self.left.routes).copied().collect();
    self.append(&lines('+', &new))?;
    self.left.routes.extend(&new);
    Ok(new)
  }

  /// Takes `routes` out. After an error this process has forgotten them, and
  /// the next one looks for them once more.
  pub fn remove(&mut self, routes: &BTreeSet<Route>) -> io::Result<()> {
    if routes.is_empty() {
      return Ok(());
    }
    self.left.routes.retain(|route| !routes.contains(route));
    self.take_out(&lines('-', routes))
  }

  /// Writes `lines`, unless nothing is left after them: then the file is empty
  /// again.
  fn take_out(&mut self, lines: &str) -> io::Result<()> {
    if self.left == Left::default() {
      return self.clear();
    }
    self.append(lines)
  }

  fn append(&mut self, lines: &str) -> io::Result<()> {
    if lines.is_empty() {
      return Ok(());
    }
    let header = if self.end == 0 { HEADER } else { "" };
    self.file.set_len(self.end)?;
    self.file.seek(SeekFrom::Start(self.end))?;
    self.file.write_all(format!("{header}{lines}").as_bytes())?;
    self.file.sync_data()?;
    self.end = self.file.stream_position()?;
    Ok(())
  }

  fn clear(&mut self) -> io::Result<()> {
    self.end = 0;
    self.file.set_len(0)?;
    self.file.sync_data()
  }
}

fn lines(sign: char, routes: &BTreeSet<Route>) -> String {
  let mut text = String::new();
  for Route { to, via, interface } in routes {
    let _ = writeln!(text, "{sign} {to} {via} {interface}");
  }
  text
}

/// What is left after all lines, or None when a line is not ours.
fn read(text: &[u8]) -> Option<Left> {
  let mut left = Left::default();
  if text.is_empty() {
    return Some(left);
  }
  let lines = std::str::from_utf8(text).ok()?.strip_prefix(HEADER)?;
  for line in lines.lines() {
    if let Some((sign @ ("+" | "-"), DNS)) = line.split_once(' ') {
      left.dns = sign == "+";
      continue;
    }
    let mut parts = line.split(' ');
    let sign = parts.next()?;
    let route = Route {
      to: parts.next()?.parse().ok()?,
      via: parts.next()?.parse().ok()?,
      interface: parts.next()?.parse().ok()?,
    };
    let fits = |to: IpNet| to.trunc() == to && to.addr().is_ipv4() == route.via.is_ipv4();
    if parts.next().is_some() || !fits(route.to) {
      return None;
    }
    match sign {
      "+" => left.routes.insert(route),
      "-" => left.routes.remove(&route),
      _ => return None,
    };
  }
  Some(left)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
  use std::fs;

  use tempfile::TempDir;

  use super::*;

  fn routes(texts: &[&str]) -> BTreeSet<Route> {
    let route = |text: &&str| {
      let mut parts = text.split(' ');
      Route {
        to: parts.next().unwrap().parse().unwrap(),
        via: parts.next().unwrap().parse().unwrap(),
        interface: parts.next().unwrap().parse().unwrap(),
      }
    };
    texts.iter().map(route).collect()
  }

  const GATEWAY: &str = "192.0.2.10/32 10.1.0.1 1689399632855040";
  const GATEWAY_V6: &str = "2001:db8::10/128 fe80::1 1689399632855040";
  const EXCLUDED: &str = "10.20.5.0/24 0.0.0.0 7";

  fn text(folder: &TempDir) -> String {
    fs::read_to_string(folder.path().join(NAME)).unwrap()
  }

  fn opened(folder: &TempDir) -> Journal {
    Journal::open(&Folder::at(folder.path()).unwrap()).unwrap()
  }

  /// What the next process finds when this one wrote `text`.
  fn found(text: &[u8]) -> (BTreeSet<Route>, bool) {
    let folder = TempDir::new().unwrap();
    fs::write(folder.path().join(NAME), text).unwrap();
    let journal = opened(&folder);
    (journal.routes().clone(), folder.path().join(UNREADABLE).exists())
  }

  #[test]
  fn the_next_process_finds_what_is_left() {
    let folder = TempDir::new().unwrap();
    let mut journal = opened(&folder);
    assert!(journal.routes().is_empty());
    let all = routes(&[GATEWAY, GATEWAY_V6, EXCLUDED]);
    assert_eq!(journal.add(&all).unwrap(), all);
    assert_eq!(journal.add(&routes(&[GATEWAY])).unwrap(), routes(&[]), "it is there");
    drop(journal);

    let mut journal = opened(&folder);
    assert_eq!(*journal.routes(), all);
    journal.remove(&routes(&[GATEWAY_V6])).unwrap();
    drop(journal);

    let mut journal = opened(&folder);
    assert_eq!(*journal.routes(), routes(&[GATEWAY, EXCLUDED]));
    journal.remove(&routes(&[GATEWAY, EXCLUDED])).unwrap();
    drop(journal);
    assert_eq!(text(&folder), "", "it does not grow for ever");

    let mut journal = opened(&folder);
    assert!(journal.routes().is_empty());
    journal.add(&routes(&[EXCLUDED])).unwrap();
    drop(journal);
    assert_eq!(text(&folder), format!("{HEADER}+ {EXCLUDED}\n"));
  }

  #[test]
  fn the_next_process_finds_that_there_are_dns_settings() {
    let folder = TempDir::new().unwrap();
    let mut journal = opened(&folder);
    assert!(!journal.dns());
    journal.set_dns(false).unwrap();
    journal.set_dns(true).unwrap();
    journal.set_dns(true).unwrap();
    drop(journal);
    assert_eq!(text(&folder), format!("{HEADER}+ dns\n"));

    // Beside a route, whichever goes first.
    let mut journal = opened(&folder);
    assert!(journal.dns() && journal.routes().is_empty());
    journal.add(&routes(&[EXCLUDED])).unwrap();
    journal.remove(&routes(&[EXCLUDED])).unwrap();
    drop(journal);
    let mut journal = opened(&folder);
    assert!(journal.dns() && journal.routes().is_empty());
    journal.add(&routes(&[GATEWAY])).unwrap();
    journal.set_dns(false).unwrap();
    drop(journal);
    let mut journal = opened(&folder);
    assert!(!journal.dns());
    assert_eq!(*journal.routes(), routes(&[GATEWAY]));
    journal.set_dns(true).unwrap();
    journal.remove(&routes(&[GATEWAY])).unwrap();
    journal.set_dns(false).unwrap();
    drop(journal);
    assert_eq!(text(&folder), "", "it does not grow for ever");
  }

  #[test]
  fn a_line_that_was_not_finished_counts_for_nothing() {
    let whole = format!("{HEADER}+ {EXCLUDED}\n+ {GATEWAY}\n- {EXCLUDED}\n");
    let after = |lines: usize| match lines {
      0 | 1 => routes(&[]),
      2 => routes(&[EXCLUDED]),
      3 => routes(&[EXCLUDED, GATEWAY]),
      _ => routes(&[GATEWAY]),
    };
    for length in 0..=whole.len() {
      let written = &whole[..length];
      let lines = written.matches('\n').count();
      assert_eq!(found(written.as_bytes()), (after(lines), false), "{written:?}");
    }
    // Such as a machine leaves that lost its power.
    let zeros = [whole.as_bytes(), &[0; 100]].concat();
    assert_eq!(found(&zeros), (after(4), false));
  }

  #[test]
  fn a_line_goes_behind_the_last_whole_one() {
    let folder = TempDir::new().unwrap();
    fs::write(
      folder.path().join(NAME),
      format!("{HEADER}+ {EXCLUDED}\n+ 192.0.2.10/32 10.1.0.1 16893996328550400000"),
    )
    .unwrap();
    opened(&folder).add(&routes(&[GATEWAY])).unwrap();
    assert_eq!(text(&folder), format!("{HEADER}+ {EXCLUDED}\n+ {GATEWAY}\n"));
  }

  #[test]
  fn what_cannot_be_read_is_laid_aside_and_not_guessed_at() {
    for damaged in [
      format!("gpst-windows routes 2\n+ {GATEWAY}\n"),
      format!("+ {GATEWAY}\n"),
      format!("{HEADER}+ {GATEWAY}\nx {EXCLUDED}\n"),
      format!("{HEADER}+ {GATEWAY}\nx dns\n"),
      format!("{HEADER}+ {GATEWAY}\n+ dns 1\n"),
      format!("{HEADER}+ {GATEWAY} 5\n"),
      format!("{HEADER}+ {GATEWAY}\n\n"),
      format!("{HEADER}+ 10.20.5.0 0.0.0.0 7\n"),
      format!("{HEADER}+ 10.20.5.1/24 0.0.0.0 7\n"),
      format!("{HEADER}+ 10.20.5.0/33 0.0.0.0 7\n"),
      format!("{HEADER}+ 10.20.5.0/24 fe80::1 7\n"),
      format!("{HEADER}+ 10.20.5.0/24 0.0.0.0 -7\n"),
      format!("{HEADER}+ {GATEWAY}\u{e9}\n"),
      format!("{HEADER}\0\0\0\0\n+ {GATEWAY}\n"),
    ] {
      let folder = TempDir::new().unwrap();
      fs::write(folder.path().join(NAME), &damaged).unwrap();
      let journal = opened(&folder);
      assert_eq!(*journal.routes(), routes(&[]), "{damaged:?}");
      assert!(journal.dns(), "nobody knows what the DNS client was told");
      let aside = fs::read_to_string(folder.path().join(UNREADABLE)).unwrap();
      assert_eq!(aside, damaged);
      drop(journal);
      let mut journal = opened(&folder);
      assert!(journal.dns(), "also when that failed");
      journal.set_dns(false).unwrap();
      journal.add(&routes(&[EXCLUDED])).unwrap();
      drop(journal);
      assert_eq!(text(&folder), format!("{HEADER}+ {EXCLUDED}\n"), "it works again");
    }
    assert_eq!(found(b"\xff\xfe\n"), (routes(&[]), true));
  }

  #[test]
  fn two_processes_never_share_it() {
    let folder = TempDir::new().unwrap();
    let journal = opened(&folder);
    let error = Journal::open(&Folder::at(folder.path()).unwrap()).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
    drop(journal);
    opened(&folder);
  }

  /// A program that could change the folder once can still do this.
  #[cfg(windows)]
  #[test]
  fn a_folder_that_becomes_a_link_leads_the_journal_nowhere() {
    use std::os::windows::fs::OpenOptionsExt as _;

    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES};

    use crate::folder::turn_into_a_link;

    let (folder, other) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    // One that cannot be read, so that it would be laid aside.
    let theirs = other.path().join(NAME);
    fs::write(&theirs, "theirs\n").unwrap();
    let held = File::options()
      .access_mode(FILE_WRITE_ATTRIBUTES)
      .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
      .open(folder.path())
      .unwrap();
    let own = Folder::at(folder.path()).unwrap();
    turn_into_a_link(&held, other.path()).unwrap();
    assert!(folder.path().join(NAME).exists(), "the path leads to the other one");
    let journal = Journal::open(&own);
    if let Ok(mut journal) = journal {
      journal.add(&routes(&[GATEWAY])).unwrap();
    }
    assert_eq!(fs::read(&theirs).unwrap(), b"theirs\n");
    assert_eq!(fs::read_dir(other.path()).unwrap().count(), 1);
  }

  #[cfg(windows)]
  #[test]
  fn a_link_in_the_place_of_the_journal_or_its_copy_is_not_written() {
    let (folder, other) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let theirs = other.path().join("theirs");
    fs::write(&theirs, "theirs\n").unwrap();
    let place = |name: &str| folder.path().join(name);
    fs::hard_link(&theirs, place(UNREADABLE)).unwrap();
    fs::write(place(NAME), "damaged\n").unwrap();
    assert!(opened(&folder).dns(), "without a copy it works too");
    fs::remove_file(place(NAME)).unwrap();
    fs::hard_link(&theirs, place(NAME)).unwrap();
    let refused = Journal::open(&Folder::at(folder.path()).unwrap()).err().unwrap();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(fs::read(&theirs).unwrap(), b"theirs\n");
  }
}
