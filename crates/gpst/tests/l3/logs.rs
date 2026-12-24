//! The log lines of each attempt, by the name of the thread it runs on.

use std::{
  collections::HashMap,
  sync::{Mutex, MutexGuard, PoisonError},
};

use log::{Level, LevelFilter, Log, Metadata, Record};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
  pub level: Level,
  pub target: String,
  pub text: String,
}

struct Capture;

static LINES: Mutex<Option<HashMap<String, Vec<Line>>>> = Mutex::new(None);

fn lines() -> MutexGuard<'static, Option<HashMap<String, Vec<Line>>>> {
  LINES.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Log for Capture {
  fn enabled(&self, _: &Metadata<'_>) -> bool {
    true
  }

  fn log(&self, record: &Record<'_>) {
    let thread = std::thread::current();
    let name = thread.name().unwrap_or_default();
    // The threads for blocking work are named after the attempt's.
    let name = name.strip_suffix("-blocking").unwrap_or(name);
    if let Some(lines) = lines().as_mut().and_then(|all| all.get_mut(name)) {
      lines.push(Line {
        level: record.level(),
        target: record.target().to_owned(),
        text: record.args().to_string(),
      });
    }
  }

  fn flush(&self) {}
}

/// Keeps the lines of the thread `name` from now on.
pub fn keep(name: &str) {
  static CAPTURE: Capture = Capture;
  if log::set_logger(&CAPTURE).is_ok() {
    log::set_max_level(LevelFilter::Trace);
  }
  lines().get_or_insert_default().insert(name.to_owned(), Vec::new());
}

/// The lines so far.
pub fn of(name: &str) -> Vec<Line> {
  let all = lines();
  all.as_ref().and_then(|all| all.get(name)).cloned().unwrap_or_default()
}

/// Takes the lines, and keeps no more of them.
pub fn take(name: &str) -> Vec<Line> {
  lines().as_mut().and_then(|all| all.remove(name)).unwrap_or_default()
}
