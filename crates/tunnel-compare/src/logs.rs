//! The log lines of the client's attempts, kept per attempt for the reports.
//!
//! The names of an attempt's threads begin with one word of its own: the engine
//! names its blocking threads after the attempt's.

use std::{
  sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
  },
  thread,
  time::{Duration, Instant},
};

use log::{Level, LevelFilter, Log, Metadata, Record};

/// The start of an attempt's word.
const PREFIX: &str = "compare-";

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

/// A name for the thread of an attempt, which no other attempt has.
pub fn thread_name(attempt: &str) -> String {
  static NUMBER: AtomicU64 = AtomicU64::new(0);
  let number = NUMBER.fetch_add(1, Ordering::Relaxed);
  format!("{PREFIX}{number} {attempt}")
}

/// The attempt's word in the name of one of its threads.
fn attempt_of(thread: &str) -> Option<&str> {
  let word = thread.split_whitespace().next()?;
  word.starts_with(PREFIX).then_some(word)
}

fn current_attempt() -> Option<String> {
  attempt_of(thread::current().name()?).map(str::to_owned)
}

struct Capture;

impl Log for Capture {
  fn enabled(&self, _: &Metadata<'_>) -> bool {
    true
  }

  fn log(&self, record: &Record<'_>) {
    let Some(attempt) = current_attempt() else {
      return;
    };
    let line = Line {
      at: Instant::now(),
      level: record.level(),
      text: record.args().to_string(),
    };
    LINES
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .push((attempt, line));
  }

  fn flush(&self) {}
}

/// Keeps the lines of the threads of attempts, at every level.
pub fn install() {
  static CAPTURE: Capture = Capture;
  if log::set_logger(&CAPTURE).is_ok() {
    log::set_max_level(LevelFilter::Trace);
  }
}

/// Takes the lines logged so far by the attempt with the thread `name`.
pub fn take(name: &str) -> Vec<Line> {
  let attempt = attempt_of(name).unwrap_or(name);
  let mut lines = LINES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
  let (taken, kept) = std::mem::take(&mut *lines)
    .into_iter()
    .partition(|(of, _)| of == attempt);
  *lines = kept;
  taken.into_iter().map(|(_, line)| line).collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn an_attempt_has_the_lines_of_every_thread_it_starts() {
    install();
    let names = [thread_name("one 7"), thread_name("one 7")];
    let attempts = names.clone().map(|name| {
      let log = move || {
        let blocking = format!("{}-blocking", thread::current().name().unwrap());
        log::info!("the attempt's own");
        thread::Builder::new()
          .name(blocking)
          .spawn(|| log::info!("blocking work"))
          .unwrap()
          .join()
          .unwrap();
      };
      thread::Builder::new().name(name).spawn(log).unwrap()
    });
    for attempt in attempts {
      attempt.join().unwrap();
    }
    log::info!("another thread's");
    thread::spawn(|| log::info!("another thread's")).join().unwrap();
    for name in &names {
      let lines: Vec<_> = take(name).into_iter().map(|line| line.text).collect();
      assert_eq!(lines, ["the attempt's own", "blocking work"]);
    }
  }
}
