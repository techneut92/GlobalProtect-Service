//! The routes that we made and that stay when the process dies: a file that
//! names each of them before it is made.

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
  fs::{self, File, TryLockError},
  io::{self, Read as _, Seek as _, SeekFrom, Write as _},
  path::Path,
};

use ipnet::IpNet;
use log::warn;

use crate::route::Route;

const NAME: &str = "routes.journal";
/// Where a journal goes that cannot be read, for somebody to look at.
const UNREADABLE: &str = "routes.unreadable";
/// The first line, with the version of the ones below it. Raise the number with
/// each change of them, and go on reading the older ones: a process that dies
/// during an update leaves one.
const HEADER: &str = "gpst-windows routes 1\n";

/// Each line behind the first adds a route (`+`) or takes one out (`-`).
pub struct Journal {
  /// Locked, so that no other process undoes what this one still uses.
  file: File,
  /// Where the next line goes. What is behind it was never finished.
  end: u64,
  routes: BTreeSet<Route>,
}

impl Journal {
  /// Opens the journal in `folder`. One that another version wrote, or that is
  /// damaged, is laid aside: to guess at it could take away a route that is not
  /// ours.
  pub fn open(folder: &Path) -> io::Result<Journal> {
    let mut file = File::options()
      .read(true)
      .write(true)
      .create(true)
      .truncate(false)
      .open(folder.join(NAME))?;
    file.try_lock().map_err(|error| match error {
      TryLockError::WouldBlock => io::Error::new(io::ErrorKind::ResourceBusy, "another process uses the journal"),
      TryLockError::Error(error) => error,
    })?;
    let mut text = Vec::new();
    file.read_to_end(&mut text)?;
    let mut journal = Journal {
      file,
      end: 0,
      routes: BTreeSet::new(),
    };
    // A line without its end was being written when the process died, so what it
    // names was not done yet.
    let whole = text.iter().rposition(|byte| *byte == b'\n');
    let whole = whole.and_then(|at| text.get(..=at)).unwrap_or_default();
    if let Some(routes) = read(whole) {
      journal.end = u64::try_from(whole.len()).map_err(io::Error::other)?;
      journal.routes = routes;
    } else {
      let aside = folder.join(UNREADABLE);
      fs::write(&aside, &text)?;
      journal.clear()?;
      warn!(
        target: "gpst",
        "The journal of routes cannot be read, so routes of an earlier run can still be there. It is now {}",
        aside.display()
      );
    }
    Ok(journal)
  }

  pub fn routes(&self) -> &BTreeSet<Route> {
    &self.routes
  }

  /// Adds `routes`, and returns once they are on the disk. Gives those that
  /// were not in it.
  pub fn add(&mut self, routes: &BTreeSet<Route>) -> io::Result<BTreeSet<Route>> {
    let new: BTreeSet<Route> = routes.difference(&self.routes).copied().collect();
    self.append('+', &new)?;
    self.routes.extend(&new);
    Ok(new)
  }

  /// Takes `routes` out. After an error this process has forgotten them, and
  /// the next one looks for them once more.
  pub fn remove(&mut self, routes: &BTreeSet<Route>) -> io::Result<()> {
    if routes.is_empty() {
      return Ok(());
    }
    self.routes.retain(|route| !routes.contains(route));
    if self.routes.is_empty() {
      return self.clear();
    }
    self.append('-', routes)
  }

  fn append(&mut self, sign: char, routes: &BTreeSet<Route>) -> io::Result<()> {
    if routes.is_empty() {
      return Ok(());
    }
    let mut text = String::new();
    if self.end == 0 {
      text.push_str(HEADER);
    }
    for Route { to, via, interface } in routes {
      let _ = writeln!(text, "{sign} {to} {via} {interface}");
    }
    self.file.set_len(self.end)?;
    self.file.seek(SeekFrom::Start(self.end))?;
    self.file.write_all(text.as_bytes())?;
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

/// The routes that are left after all lines, or None when a line is not ours.
fn read(text: &[u8]) -> Option<BTreeSet<Route>> {
  let mut routes = BTreeSet::new();
  if text.is_empty() {
    return Some(routes);
  }
  let lines = std::str::from_utf8(text).ok()?.strip_prefix(HEADER)?;
  for line in lines.lines() {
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
      "+" => routes.insert(route),
      "-" => routes.remove(&route),
      _ => return None,
    };
  }
  Some(routes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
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
    Journal::open(folder.path()).unwrap()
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
      let mut journal = opened(&folder);
      assert_eq!(*journal.routes(), routes(&[]), "{damaged:?}");
      let aside = fs::read_to_string(folder.path().join(UNREADABLE)).unwrap();
      assert_eq!(aside, damaged);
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
    let error = Journal::open(folder.path()).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
    drop(journal);
    opened(&folder);
    let missing = Journal::open(&folder.path().join("missing")).err().unwrap();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
  }
}
