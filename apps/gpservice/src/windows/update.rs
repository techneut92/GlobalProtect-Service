//! The steps of `gpservice update`, which puts this program in the place of that of
//! the installed service. They build on every system, so that their tests run on
//! each: what they ask of Windows is a [`Host`].
//!
//! All that needs room on the disk comes before the service stops. After that one
//! file takes the place of another in one step, there and back, so there is a whole
//! program of the service at each moment, also when the power goes.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use log::{error, warn};

/// How long another program, such as a virus scanner, may have a file.
const HELD: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(100);
/// `ERROR_SHARING_VIOLATION` of Windows, for which the standard library has no name.
const SHARING_VIOLATION: i32 = 32;

/// The service that is updated.
pub(crate) trait Host {
  /// Stops it and waits until its process is gone.
  fn stop(&self) -> anyhow::Result<()>;
  /// Lets the program that is in its place now make the service its own and start it.
  fn install(&self) -> anyhow::Result<()>;
  fn runs(&self) -> bool;
}

/// How an update ends, with the exit code that GP Client reads. A wrong option is 2.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum End {
  /// The new service runs.
  Updated = 0,
  /// The service that was there runs again, or was never touched.
  AsBefore = 1,
  /// No service runs now.
  NoService = 3,
}

/// Puts what `new` reads in the place of `program`. When the service does not run
/// with that, the program that was there goes back.
pub(crate) fn update(host: &impl Host, new: &mut impl Read, program: &Path) -> End {
  let [next, last] = copies(program);
  let ready = copy(new, &next).and_then(|()| copy(&mut File::open(program)?, &last));
  if let Err(err) = ready {
    tidy(program);
    error!("The service is not updated: a copy of its program cannot be made: {err}");
    return End::AsBefore;
  }
  if let Err(err) = replace(host, &next, program) {
    error!("The service is not updated: {err}");
  } else if let Err(err) = host.install() {
    error!("The new service does not run, so the last one goes back: {err}");
    if let Err(err) = replace(host, &last, program) {
      // The new program stays in its place, and the last one beside it.
      return end(host, Err(err.into()), End::Updated);
    }
  } else {
    return End::Updated;
  }
  let end = end(host, host.install(), End::AsBefore);
  tidy(program);
  end
}

/// The end after `installed`, with what it is when the service runs. It can run also
/// when that is an error.
pub(crate) fn end(host: &impl Host, installed: anyhow::Result<()>, running: End) -> End {
  if let Err(err) = installed {
    error!("{err}");
  }
  if host.runs() { running } else { End::NoService }
}

/// Removes what an update had beside `program`, which stays there when the power went.
pub(crate) fn tidy(program: &Path) {
  for copy in copies(program) {
    match patiently(|| fs::remove_file(&copy)) {
      Err(err) if err.kind() != ErrorKind::NotFound => {
        warn!("{} stays until the next update: {err}", copy.display());
      }
      _ => {}
    }
  }
  // An update that runs has it.
  let _ = fs::remove_file(lock(program));
}

/// The file that an update has open, so that there is one at a time.
pub(crate) fn lock(program: &Path) -> PathBuf {
  program.with_added_extension("lock")
}

/// The new program on its way to its place, and the last one until the new one runs.
fn copies(program: &Path) -> [PathBuf; 2] {
  ["new", "old"].map(|name| program.with_added_extension(name))
}

/// A copy that is whole on the disk when this returns.
fn copy(from: &mut impl Read, to: &Path) -> io::Result<()> {
  let mut file = File::create(to)?;
  io::copy(from, &mut file)?;
  file.sync_all()
}

/// Puts `copy` in the place of `program` in one step. A service that ended with an
/// error is started again by Windows, so each try stops it first.
fn replace(host: &impl Host, copy: &Path, program: &Path) -> io::Result<()> {
  let replaced = patiently(|| {
    host.stop().map_err(io::Error::other)?;
    fs::rename(copy, program)
  });
  replaced.map_err(|err| io::Error::new(err.kind(), format!("{} is not replaced: {err}", program.display())))
}

/// Does `act` again while another program has the file, for a while.
pub(crate) fn patiently<T>(mut act: impl FnMut() -> io::Result<T>) -> io::Result<T> {
  let limit = Instant::now() + HELD;
  loop {
    match act() {
      Err(err) if is_held(&err) && Instant::now() < limit => thread::sleep(POLL),
      done => return done,
    }
  }
}

/// Windows denies access to a program that runs, too.
fn is_held(err: &io::Error) -> bool {
  err.kind() == ErrorKind::PermissionDenied || err.raw_os_error() == Some(SHARING_VIOLATION)
}

#[cfg(test)]
mod tests {
  use std::cell::{Cell, RefCell};

  use anyhow::ensure;
  use tempfile::{TempDir, tempdir};

  use super::*;

  const NEW: &str = "the new program";
  const OLD: &str = "the old program";

  /// A service whose program is a text.
  struct Fake {
    folder: TempDir,
    /// The programs that run as a service.
    good: &'static [&'static str],
    /// Another one runs all the same, once `install` has given it up.
    late: bool,
    /// The order to stop, counted from 1, that the service does not follow.
    stays: Option<usize>,
    /// Another program has that of the service from the first order to stop until
    /// this one.
    held_until: Option<usize>,
    held: Cell<Option<Held>>,
    runs: Cell<bool>,
    asked: RefCell<Vec<String>>,
  }

  impl Fake {
    fn new(good: &'static [&'static str]) -> Self {
      let fake = Self {
        folder: tempdir().unwrap(),
        good,
        late: false,
        stays: None,
        held_until: None,
        held: Cell::default(),
        runs: Cell::new(true),
        asked: RefCell::default(),
      };
      fs::write(fake.program(), OLD).unwrap();
      fake
    }

    fn program(&self) -> PathBuf {
      self.folder.path().join("gpservice.exe")
    }

    fn update(&self) -> End {
      update(self, &mut NEW.as_bytes(), &self.program())
    }

    /// The service was asked for this, and has `program` when that is over, with
    /// nothing beside it.
    fn assert(&self, asked: &[&str], program: &str) {
      assert_eq!(self.asked.take(), asked);
      assert_eq!(fs::read_to_string(self.program()).unwrap(), program);
      assert_eq!(self.files(), ["gpservice.exe"]);
    }

    fn files(&self) -> Vec<String> {
      let names = fs::read_dir(self.folder.path()).unwrap();
      let mut names: Vec<_> = names
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
      names.sort();
      names
    }
  }

  impl Host for Fake {
    fn stop(&self) -> anyhow::Result<()> {
      self.asked.borrow_mut().push("stop".into());
      let stops = self.asked.borrow().iter().filter(|asked| *asked == "stop").count();
      if stops == 1 {
        let read = |path| fs::read_to_string(path).unwrap();
        assert_eq!(copies(&self.program()).map(read), [NEW, &read(self.program())]);
        self.held.set(self.held_until.map(|_| Held::new(&self.program())));
      }
      if self.held_until == Some(stops) {
        self.held.take();
      }
      ensure!(self.stays != Some(stops), "the service does not stop");
      self.runs.set(false);
      Ok(())
    }

    fn install(&self) -> anyhow::Result<()> {
      let program = fs::read_to_string(self.program()).unwrap();
      self.asked.borrow_mut().push(format!("install {program}"));
      let good = self.good.contains(&&*program);
      self.runs.set(good || self.late);
      ensure!(good, "the service is installed and does not run");
      // As `gpservice install` does.
      tidy(&self.program());
      Ok(())
    }

    fn runs(&self) -> bool {
      self.runs.get()
    }
  }

  /// Nobody can put another file in the place of a program until this is dropped.
  #[cfg(windows)]
  struct Held {
    _open: File,
  }

  #[cfg(windows)]
  impl Held {
    fn new(program: &Path) -> Self {
      use std::os::windows::fs::OpenOptionsExt;
      let open = File::options().read(true).share_mode(0).open(program);
      Self { _open: open.unwrap() }
    }
  }

  #[cfg(unix)]
  struct Held {
    folder: PathBuf,
  }

  #[cfg(unix)]
  impl Held {
    fn new(program: &Path) -> Self {
      let held = Self {
        folder: program.parent().unwrap().into(),
      };
      held.set_mode(0o555);
      held
    }

    fn set_mode(&self, mode: u32) {
      use std::os::unix::fs::PermissionsExt;
      fs::set_permissions(&self.folder, fs::Permissions::from_mode(mode)).unwrap();
    }
  }

  #[cfg(unix)]
  impl Drop for Held {
    fn drop(&mut self) {
      self.set_mode(0o755);
    }
  }

  #[test]
  fn the_new_program_takes_the_place_of_the_last_one() {
    let fake = Fake::new(&[NEW, OLD]);
    assert_eq!(fake.update(), End::Updated);
    fake.assert(&["stop", "install the new program"], NEW);
    // The same version again.
    assert_eq!(fake.update(), End::Updated);
    fake.assert(&["stop", "install the new program"], NEW);
  }

  #[test]
  fn a_new_service_that_does_not_run_makes_place_for_the_last_one() {
    for (good, late, expected) in [
      (&[OLD][..], false, End::AsBefore),
      (&[OLD], true, End::AsBefore),
      (&[], false, End::NoService),
    ] {
      let mut fake = Fake::new(good);
      fake.late = late;
      assert_eq!(fake.update(), expected);
      let asked = ["stop", "install the new program", "stop", "install the old program"];
      fake.assert(&asked, OLD);
    }
  }

  #[test]
  fn without_room_for_the_copies_the_service_is_not_touched() {
    struct Full;
    impl Read for Full {
      fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::StorageFull.into())
      }
    }
    let fake = Fake::new(&[NEW, OLD]);
    let mut half = NEW.as_bytes().chain(Full);
    assert_eq!(update(&fake, &mut half, &fake.program()), End::AsBefore);
    fake.assert(&[], OLD);

    // Nor when there is nothing to go back to.
    fs::remove_file(fake.program()).unwrap();
    assert_eq!(fake.update(), End::AsBefore);
    assert_eq!((fake.asked.take(), fake.files()), (Vec::new(), Vec::new()));
  }

  #[test]
  fn a_service_that_does_not_stop_keeps_its_program() {
    let mut fake = Fake::new(&[NEW, OLD]);
    fake.stays = Some(1);
    assert_eq!(fake.update(), End::AsBefore);
    fake.assert(&["stop", "install the old program"], OLD);
  }

  /// The last program stays beside it, for whoever has to repair this.
  #[test]
  fn without_a_way_back_the_end_is_what_the_new_service_does() {
    for (late, expected) in [(false, End::NoService), (true, End::Updated)] {
      let mut fake = Fake::new(&[OLD]);
      fake.late = late;
      fake.stays = Some(2);
      assert_eq!(fake.update(), expected);
      assert_eq!(fs::read_to_string(fake.program()).unwrap(), NEW);
      assert_eq!(fake.files(), ["gpservice.exe", "gpservice.exe.old"]);
    }
  }

  /// A virus scanner has the program, or Windows started it again after a crash.
  #[test]
  fn a_program_that_is_held_for_a_moment_is_tried_again_and_stopped_each_time() {
    let mut fake = Fake::new(&[NEW, OLD]);
    fake.held_until = Some(3);
    assert_eq!(fake.update(), End::Updated);
    fake.assert(&["stop", "stop", "stop", "install the new program"], NEW);
  }

  /// What the power can leave, from the first copy to the last step.
  #[test]
  fn the_next_update_or_install_repairs_what_was_cut_off() {
    for (program, next, last) in [
      (OLD, Some("the n"), None),
      (OLD, Some(NEW), Some("the o")),
      (OLD, Some(NEW), Some(OLD)),
      (NEW, None, Some(OLD)),
    ] {
      for update in [true, false] {
        let fake = Fake::new(&[NEW, OLD]);
        fs::write(fake.program(), program).unwrap();
        for (copy, text) in copies(&fake.program()).iter().zip([next, last]) {
          if let Some(text) = text {
            fs::write(copy, text).unwrap();
          }
        }
        fs::write(lock(&fake.program()), "").unwrap();
        if update {
          assert_eq!(fake.update(), End::Updated);
          fake.assert(&["stop", "install the new program"], NEW);
        } else {
          fake.install().unwrap();
          fake.assert(&[&format!("install {program}")], program);
        }
      }
    }
  }

  #[test]
  fn gp_client_reads_the_exit_codes() {
    assert_eq!(
      [End::Updated, End::AsBefore, End::NoService].map(|end| end as u8),
      [0, 1, 3]
    );
  }

  /// Windows starts the old service again while it is replaced.
  #[cfg(windows)]
  #[test]
  fn a_program_that_runs_is_replaced_once_it_has_ended() {
    use std::process::{Child, Command, Stdio};

    struct Again {
      program: PathBuf,
      child: RefCell<Child>,
      stops: Cell<u32>,
    }
    impl Host for Again {
      fn stop(&self) -> anyhow::Result<()> {
        self.stops.set(self.stops.get() + 1);
        if self.stops.get() > 1 {
          self.child.borrow_mut().kill()?;
          self.child.borrow_mut().wait()?;
        }
        Ok(())
      }

      fn install(&self) -> anyhow::Result<()> {
        assert_eq!(fs::read_to_string(&self.program)?, NEW);
        Ok(())
      }

      fn runs(&self) -> bool {
        true
      }
    }

    let folder = tempdir().unwrap();
    let program = folder.path().join("gpservice.exe");
    fs::copy(r"C:\Windows\System32\cmd.exe", &program).unwrap();
    // It waits for what is typed.
    let child = Command::new(&program)
      .args(["/D", "/Q"])
      .stdin(Stdio::piped())
      .stdout(Stdio::null())
      .spawn()
      .unwrap();
    let again = Again {
      program: program.clone(),
      child: RefCell::new(child),
      stops: Cell::new(0),
    };
    let ended = update(&again, &mut NEW.as_bytes(), &program);
    let _ = again.child.borrow_mut().kill();
    again.child.borrow_mut().wait().unwrap();
    assert_eq!(ended, End::Updated);
  }
}
