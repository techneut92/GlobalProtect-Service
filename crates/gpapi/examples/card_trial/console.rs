//! Questions to the user of the console, each with a limit in time.

use std::{
  io::{self, Write},
  time::{Duration, Instant},
};

use secrecy::zeroize::{Zeroize, Zeroizing};
use windows_sys::Win32::{
  Foundation::{HANDLE, WAIT_OBJECT_0},
  System::{
    Console::{
      FlushConsoleInputBuffer, GetConsoleMode, GetStdHandle, INPUT_RECORD, KEY_EVENT, ReadConsoleInputW,
      STD_INPUT_HANDLE,
    },
    Threading::WaitForSingleObject,
  },
};

/// Longer than any answer. The text never moves, so no copy of it stays.
const LONGEST: usize = 64;

/// The text the user types after `question`, up to Enter, or nothing after
/// `limit`. The keys are read one by one: Windows shows none of them and keeps
/// none in its history. `shown` shows them, for what is no secret.
pub fn ask(question: &str, shown: bool, limit: Duration) -> io::Result<Option<Zeroizing<String>>> {
  let end = Instant::now() + limit;
  let input = console()?;
  print!("{question}");
  io::stdout().flush()?;
  let mut text = Zeroizing::new(String::with_capacity(4 * LONGEST));
  loop {
    let Some(key) = next_key(input, end)? else {
      println!();
      return Ok(None);
    };
    match key {
      '\r' | '\n' => {
        println!();
        return Ok(Some(text));
      }
      '\u{8}' => {
        if text.pop().is_some() && shown {
          print!("\u{8} \u{8}");
        }
      }
      // The program ends, and with it what it made.
      '\u{3}' | '\u{1b}' => {
        println!();
        return Ok(None);
      }
      key if !key.is_control() && text.chars().count() < LONGEST => {
        text.push(key);
        if shown {
          print!("{key}");
        }
      }
      _ => {}
    }
    io::stdout().flush()?;
  }
}

/// The input of a console, without the keys from before the question.
#[expect(unsafe_code, reason = "calls the console")]
fn console() -> io::Result<HANDLE> {
  let mut mode = 0;
  // SAFETY: the handle belongs to the process, and is used while it runs.
  unsafe {
    let input = GetStdHandle(STD_INPUT_HANDLE);
    if GetConsoleMode(input, &raw mut mode) == 0 {
      return Err(io::Error::other(
        "the PIN is only read from the keys of a console window",
      ));
    }
    FlushConsoleInputBuffer(input);
    Ok(input)
  }
}

#[expect(unsafe_code, reason = "calls the console")]
fn next_key(input: HANDLE, end: Instant) -> io::Result<Option<char>> {
  loop {
    let left = end.saturating_duration_since(Instant::now()).as_millis() as u32;
    let mut record = INPUT_RECORD::default();
    let mut count = 0;
    // SAFETY: an open console, and room for one record, which is wiped as it has
    // a key in it. The member is the one that the kind names.
    let key = unsafe {
      if left == 0 || WaitForSingleObject(input, left) != WAIT_OBJECT_0 {
        return Ok(None);
      }
      if ReadConsoleInputW(input, &raw mut record, 1, &raw mut count) == 0 {
        return Err(io::Error::last_os_error());
      }
      let event = record.Event.KeyEvent;
      let down = u32::from(record.EventType) == KEY_EVENT && event.bKeyDown != 0;
      let key = down.then_some(event.uChar.UnicodeChar);
      record.Event.KeyEvent.uChar.UnicodeChar.zeroize();
      key
    };
    if let Some(key) = key
      .and_then(|key| char::from_u32(key.into()))
      .filter(|key| *key != '\0')
    {
      return Ok(Some(key));
    }
  }
}
