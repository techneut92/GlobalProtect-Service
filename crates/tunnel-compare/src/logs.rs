//! The log lines of the clients' attempts, kept per thread for the reports.

use std::{
  sync::Mutex,
  time::{Duration, Instant},
};

use log::{Level, LevelFilter, Log, Metadata, Record};

/// The prefix of the names of the threads whose lines are kept.
pub const THREAD_PREFIX: &str = "tunnel-compare ";

#[derive(Debug, Clone)]
pub struct Line {
  pub at: Instant,
  pub level: Level,
  pub text: String,
}

impl Line {
  /// The line with its time since `start`.
  pub fn since(&self, start: Instant) -> String {
    let at = self.at.saturating_duration_since(start);
    format!("{:9.3} {:5} {}", secs(at), self.level, self.text)
  }
}

fn secs(duration: Duration) -> f64 {
  duration.as_secs_f64()
}

static LINES: Mutex<Vec<(String, Line)>> = Mutex::new(Vec::new());

struct Capture;

impl Log for Capture {
  fn enabled(&self, metadata: &Metadata<'_>) -> bool {
    metadata.level() <= Level::Debug
  }

  fn log(&self, record: &Record<'_>) {
    let thread = std::thread::current();
    let Some(name) = thread.name().filter(|name| name.starts_with(THREAD_PREFIX)) else {
      return;
    };
    if !self.enabled(record.metadata()) {
      return;
    }
    let line = Line {
      at: Instant::now(),
      level: record.level(),
      text: record.args().to_string(),
    };
    LINES
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .push((name.to_owned(), line));
  }

  fn flush(&self) {}
}

/// Keeps the lines of the threads named with [`THREAD_PREFIX`], up to debug.
pub fn install() {
  static CAPTURE: Capture = Capture;
  if log::set_logger(&CAPTURE).is_ok() {
    log::set_max_level(LevelFilter::Debug);
  }
}

/// Takes the lines the thread `name` logged so far.
pub fn take(name: &str) -> Vec<Line> {
  let mut lines = LINES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
  let (taken, kept) = std::mem::take(&mut *lines)
    .into_iter()
    .partition(|(thread, _)| thread == name);
  *lines = kept;
  taken.into_iter().map(|(_, line)| line).collect()
}
