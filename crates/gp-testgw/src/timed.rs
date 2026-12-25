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
/// first, and the read has something to take. That can be an error too, such as
/// the news that nobody has the port of an answer: a look leaves it on the
/// socket, and only a read takes it off.
#[cfg(windows)]
pub(crate) fn wait_for_datagram(socket: &UdpSocket) -> io::Result<()> {
  match socket.peek_from(&mut [0]) {
    Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(error),
    _ => Ok(()),
  }
}

#[cfg(all(test, windows))]
mod tests {
  use std::{net::Ipv4Addr, time::Duration};

  use super::*;

  fn socket() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
  }

  #[test]
  fn a_port_that_nobody_has_does_not_hide_the_next_datagram() {
    let (ours, other) = (socket(), socket());
    ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let nobody = socket().local_addr().unwrap();
    for _ in 0..3 {
      ours.send_to(b"x", nobody).unwrap();
    }
    other.send_to(b"after", ours.local_addr().unwrap()).unwrap();
    let mut buffer = [0; 8];
    // As the threads of the gateway do, but not for ever.
    let read = (0..10).find_map(|_| {
      wait_for_datagram(&ours).ok()?;
      ours.recv(&mut buffer).ok()
    });
    assert_eq!(read, Some(5), "the datagram was not read");
  }

  #[test]
  fn the_end_of_the_time_is_told() {
    let ours = socket();
    ours.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
    assert_eq!(wait_for_datagram(&ours).unwrap_err().kind(), io::ErrorKind::TimedOut);
    // One that is longer than the look.
    ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    socket().send_to(b"long", ours.local_addr().unwrap()).unwrap();
    wait_for_datagram(&ours).unwrap();
  }
}
