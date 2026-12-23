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
///
/// The text often holds a text of the gateway, which must neither start a
/// line of its own nor hide one. So a control character in it becomes a
/// space, here and nowhere else.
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

  /// What an end for something the engine does not serve tells the user
  /// (design §4.7).
  pub fn cannot_serve(reason: &str) -> Line {
    Line::error(format!(
      "The native tunnel engine cannot serve this gateway: {reason}. To connect, choose the openconnect engine \
       (engine = openconnect in /etc/gpservice/tunnel.conf)"
    ))
  }

  /// Why a pause ended the first setup (design §6.3): without it the user
  /// would read whatever error came before.
  pub fn paused_first() -> Line {
    Line::error("The tunnel was paused before it was up")
  }

  fn new(level: Level, text: impl Into<String>, cause: bool) -> Line {
    let mut text = text.into();
    if text.contains(ends_or_hides) {
      text = text.replace(ends_or_hides, " ");
    }
    Line { level, text, cause }
  }
}

/// Whether `c` can end a line or, on a terminal, hide one: any control
/// character but a tab, and Unicode's line and paragraph separators.
fn ends_or_hides(c: char) -> bool {
  c != '\t' && (c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

#[cfg(test)]
mod tests {
  use super::*;

  const KINDS: [fn(String) -> Line; 5] = [Line::error, Line::warning, Line::info, Line::debug, Line::trace];

  #[test]
  fn a_text_cannot_start_a_line_of_its_own() {
    for kind in KINDS {
      let forged = "denied\r\n[INFO gpst] Logout successful.\nx".to_owned();
      assert_eq!(kind(forged).text, "denied  [INFO gpst] Logout successful. x");
    }
    let controls = ('\0'..=' ').chain('\u{7f}'..='\u{a0}').chain('\u{2027}'..='\u{202a}');
    for control in controls {
      let kept = matches!(control, '\t' | ' ' | '\u{a0}' | '\u{2027}' | '\u{202a}');
      let shown = if kept { control } else { ' ' };
      assert_eq!(
        Line::error(format!("a{control}b")).text,
        format!("a{shown}b"),
        "{control:?}"
      );
    }
  }

  #[test]
  fn any_other_text_is_kept() {
    for text in [
      "",
      "ESP tunnel connected; exiting HTTPS mainloop.",
      "a\tb",
      "Zugriff verweigert: \u{fc}\u{1f600}",
    ] {
      for kind in KINDS {
        assert_eq!(kind(text.to_owned()).text, text);
      }
    }
  }
}
