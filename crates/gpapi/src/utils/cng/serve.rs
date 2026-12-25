//! The process for the calls to one card. Windows keeps the PIN of a card for a
//! process, so this one lives no longer than the connection that has the PIN.

#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(windows)]
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::{
  collections::HashMap,
  fs::File,
  io::{self, ErrorKind, Read, Write},
};

use super::{
  Call, Calls, Code,
  wire::{self, Question},
};

/// Makes the calls that the service asks for on the standard input of this process
/// and answers on its standard output, until the input ends. `card` gives the key
/// with that container and certificate. Without the right first message it is an
/// error. All calls are made on this thread: drivers keep things for each.
pub fn serve<C: Calls>(card: impl FnOnce(&str, &[u8]) -> Option<C>) -> io::Result<()> {
  // Not through the buffer of the standard library, where the PIN would stay.
  #[cfg(windows)]
  let own: [io::Result<OwnedHandle>; 2] = [
    io::stdin().as_handle().try_clone_to_owned(),
    io::stdout().as_handle().try_clone_to_owned(),
  ];
  #[cfg(unix)]
  let own: [io::Result<OwnedFd>; 2] = [
    io::stdin().as_fd().try_clone_to_owned(),
    io::stdout().as_fd().try_clone_to_owned(),
  ];
  let [from, to] = own.map(|end| end.map(File::from));
  serve_over(from?, to?, card)
}

pub(super) fn serve_over<C: Calls>(
  mut from: impl Read,
  mut to: impl Write,
  card: impl FnOnce(&str, &[u8]) -> Option<C>,
) -> io::Result<()> {
  let wrong = || io::Error::new(ErrorKind::InvalidData, "this is not what the service says");
  let first = wire::read(&mut from)?.ok_or_else(wrong)?;
  let Some((_, Question::Card { container, leaf })) = Question::read(&first) else {
    return Err(wrong());
  };
  let calls = card(container, leaf).ok_or_else(wrong)?;
  let mut keys = HashMap::new();
  while let Some(message) = wire::read(&mut from)? {
    let (number, question) = Question::read(&message).ok_or_else(wrong)?;
    let open = |key| keys.get(key).ok_or(Code::INVALID_HANDLE);
    let result = match question {
      Question::Card { .. } => return Err(wrong()),
      Question::Open => calls.open().map(|key| {
        let cache = wire::cache(calls.pin_cache(&key));
        keys.insert(number, key);
        cache.to_vec()
      }),
      Question::GivePin { key, pin } => open(&key)
        .and_then(|key| calls.give_pin(key, pin))
        .map(|()| Vec::new())
        .map_err(|code| Call::GivePin.failed(code)),
      Question::Sign { key, scheme, digest } => open(&key)
        .and_then(|key| calls.sign(key, scheme, digest))
        .map_err(|code| Call::Sign.failed(code)),
      Question::Close { key } => {
        keys.remove(&key);
        continue;
      }
    };
    // The PIN goes before anybody can wait for the next message.
    drop(message);
    let result = result.as_deref().map_err(|failure| *failure);
    to.write_all(&wire::answer(number, result).ok_or_else(wrong)?)?;
  }
  Ok(())
}
