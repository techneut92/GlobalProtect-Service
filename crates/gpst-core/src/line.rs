//! Log lines, which the core hands to the driver instead of logging them.

/// openconnect's four levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
  Error,
  Info,
  Debug,
  Trace,
}

/// One log line. An error line with `cause` may become the attempt's last
/// error line; one without it is a warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
  pub level: Level,
  pub text: String,
  pub cause: bool,
}

impl Line {
  /// An error, as openconnect logs one through `vpn_progress`.
  pub fn error(text: impl Into<String>) -> Line {
    Line::new(Level::Error, text, true)
  }

  /// An error-level line that never becomes the last error line.
  pub fn warning(text: impl Into<String>) -> Line {
    Line::new(Level::Error, text, false)
  }

  pub fn info(text: impl Into<String>) -> Line {
    Line::new(Level::Info, text, false)
  }

  pub fn debug(text: impl Into<String>) -> Line {
    Line::new(Level::Debug, text, false)
  }

  pub fn trace(text: impl Into<String>) -> Line {
    Line::new(Level::Trace, text, false)
  }

  fn new(level: Level, text: impl Into<String>, cause: bool) -> Line {
    Line {
      level,
      text: text.into(),
      cause,
    }
  }
}
