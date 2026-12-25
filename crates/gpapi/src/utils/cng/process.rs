//! This program once more, as a process that has nothing of this one but the ends
//! of two pipes.

#[cfg(unix)]
use std::{env, process, sync::Mutex};
use std::{
  io::{self, PipeReader, PipeWriter},
  sync::Arc,
  thread,
  time::{Duration, Instant},
};

use log::warn;

#[cfg(windows)]
mod windows;

#[cfg(windows)]
use windows::Running;

/// How long a process gets to let go of the card once nobody needs it any more.
const ENDS: Duration = Duration::from_secs(5);

/// The two ends of the pipes that this process keeps, and what is at the others.
pub(super) struct Started {
  pub(super) to: PipeWriter,
  pub(super) from: PipeReader,
  /// None when a thread of a test plays it.
  pub(super) process: Option<Process>,
}

impl Started {
  /// Starts this program with `word` as its only argument. The word has no space
  /// and no quote in it.
  pub(super) fn this_program(word: &str) -> io::Result<Self> {
    let (input, to) = io::pipe()?;
    let (from, output) = io::pipe()?;
    let process = Some(Process(Arc::new(Running::start(word, input, output)?)));
    Ok(Self { to, from, process })
  }
}

/// It ends by itself when the other end of its input is closed.
pub(super) struct Process(Arc<Running>);

impl Process {
  /// At once. Nothing waits for it.
  pub(super) fn kill(&self) {
    self.0.kill();
  }
}

impl Drop for Process {
  /// The driver of a card can hang, so the process does not get for ever. Another
  /// thread sees to that, as this one can be one of the runtime.
  fn drop(&mut self) {
    let running = Arc::clone(&self.0);
    let end = move || {
      if !running.ends_by(Instant::now() + ENDS) {
        warn!("The process for the smart card does not end by itself");
        running.kill();
        running.ends_by(Instant::now() + ENDS);
      }
    };
    if thread::Builder::new().name("smart-card-end".into()).spawn(end).is_err() {
      self.0.kill();
    }
  }
}

/// Only for tests: no other system has the calls of Windows.
#[cfg(unix)]
struct Running(Mutex<process::Child>);

#[cfg(unix)]
impl Running {
  fn start(word: &str, input: PipeReader, output: PipeWriter) -> io::Result<Self> {
    let mut command = process::Command::new(env::current_exe()?);
    let child = command.arg(word).stdin(input).stdout(output).spawn()?;
    Ok(Self(Mutex::new(child)))
  }

  fn child(&self) -> std::sync::MutexGuard<'_, process::Child> {
    self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
  }

  fn ends_by(&self, end: Instant) -> bool {
    loop {
      if !matches!(self.child().try_wait(), Ok(None)) {
        return true;
      }
      if Instant::now() >= end {
        return false;
      }
      thread::sleep(Duration::from_millis(10));
    }
  }

  fn kill(&self) {
    let _ = self.child().kill();
  }
}
