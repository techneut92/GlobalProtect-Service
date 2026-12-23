//! Reads from a socket with a read timeout.

#[cfg(windows)]
use std::net::UdpSocket;
use std::{
  io::{self, Read as _},
  net::TcpStream,
};

/// What `stream` has, or the end of its time.
pub(crate) fn read(mut stream: &TcpStream, buffer: &mut [u8]) -> io::Result<usize> {
  #[cfg(windows)]
  stream.peek(&mut [0])?;
  stream.read(buffer)
}

/// Waits for a datagram, or for the end of the time of `socket`.
///
/// Windows cancels a read whose time is over, and what comes at that very moment
/// is lost with it. Nothing is lost with a look, so here and in [`read`] one goes
/// first, and the read has something to take.
#[cfg(windows)]
pub(crate) fn wait_for_datagram(socket: &UdpSocket) -> io::Result<()> {
  /// The datagram is longer than the one byte.
  const WSAEMSGSIZE: i32 = 10040;
  match socket.peek_from(&mut [0]) {
    Err(error) if error.raw_os_error() != Some(WSAEMSGSIZE) => Err(error),
    _ => Ok(()),
  }
}
