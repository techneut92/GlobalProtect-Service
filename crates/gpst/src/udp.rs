//! The UDP socket of ESP (design §5.2).

use std::{
  future::pending,
  io::{self, Read as _},
  net::{IpAddr, SocketAddr},
  time::Duration,
};

use gpst_core::{Packet, UdpGen, esp::mtu::receive_mtu};
use log::debug;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::{io::Interest, net::UdpSocket};

/// The send buffer holds this many packets of the MTU.
const SEND_BUFFER_PACKETS: usize = 32;
/// The kernel tells no one when it has buffers again.
const NO_BUFFERS_WAIT: Duration = Duration::from_millis(2);

#[cfg(unix)]
const NO_BUFFERS: i32 = libc::ENOBUFS;
/// `libc` has another number for Windows, which no socket gives.
#[cfg(windows)]
const NO_BUFFERS: i32 = windows_sys::Win32::Networking::WinSock::WSAENOBUFS;

/// With the errors, since an ICMP message alone makes a socket no more
/// readable than before.
pub const READABLE: Interest = Interest::READABLE.add(Interest::ERROR);

pub struct Udp {
  pub id: UdpGen,
  socket: UdpSocket,
  buffer: Vec<u8>,
  held: Option<Held>,
}

/// The one datagram the socket has no room for now. It counts as sent, since
/// it leaves as soon as there is.
struct Held {
  datagram: Packet,
  no_buffers: bool,
}

impl Udp {
  pub fn open(id: UdpGen, local: Option<IpAddr>, remote: SocketAddr, send_buffer: usize) -> io::Result<Udp> {
    let socket = Socket::new(Domain::for_address(remote), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_send_buffer_size(send_buffer)?;
    if let Some(local) = local
      && let Err(error) = socket.bind(&SocketAddr::new(local, 0).into())
    {
      debug!(target: "gpst", "Cannot send UDP from {local}, the HTTPS connection's address: {error}");
    }
    #[cfg(windows)]
    {
      if let Err(error) = crate::winsock::never_fragment(&socket, remote.is_ipv6()) {
        debug!(target: "gpst", "ESP can leave in fragments: {error}");
      }
      if let Err(error) = crate::winsock::ignore_time_exceeded(&socket) {
        debug!(target: "gpst", "A datagram lost on the way can show as an error: {error}");
      }
    }
    socket.set_nonblocking(true)?;
    socket.connect(&remote.into())?;
    let mtu = i32::try_from(send_buffer / SEND_BUFFER_PACKETS).unwrap_or(i32::MAX);
    Ok(Udp {
      id,
      socket: UdpSocket::from_std(socket.into())?,
      // Room for more than the MTU: a gateway may send more, and a datagram
      // cut short looks forged.
      buffer: vec![0; Packet::HEADROOM + receive_mtu(mtu) + Packet::TAILROOM],
      held: None,
    })
  }

  /// Sends `datagram`, or holds it until there is room.
  pub fn send(&mut self, datagram: Packet) -> io::Result<()> {
    if self.held.is_some() {
      return Err(io::ErrorKind::WouldBlock.into());
    }
    // Asked of the kernel: tokio refuses until it has polled the socket once.
    match self.give(datagram.data()) {
      Ok(_) => Ok(()),
      Err(error) => match waits(&error) {
        Some(no_buffers) => {
          // Lets `room` wait for the next time there is some.
          let _ = self.socket.try_io(Interest::WRITABLE, nothing_yet);
          self.held = Some(Held { datagram, no_buffers });
          Ok(())
        }
        None => Err(error),
      },
    }
  }

  #[cfg(not(windows))]
  fn give(&self, datagram: &[u8]) -> io::Result<usize> {
    SockRef::from(&self.socket).send(datagram)
  }

  /// Once the path is found to be smaller than the datagrams of the tunnel,
  /// they leave in fragments: else none of the large ones would leave again,
  /// while the small ones keep ESP alive.
  #[cfg(windows)]
  fn give(&self, datagram: &[u8]) -> io::Result<usize> {
    use crate::winsock;

    let socket = SockRef::from(&self.socket);
    match socket.send(datagram) {
      Err(error) if winsock::too_long(&error) => {
        winsock::fragment(&*socket, self.socket.local_addr()?.is_ipv6())?;
        debug!(target: "gpst", "ESP leaves in fragments from now on: the path is smaller than {} bytes", datagram.len());
        socket.send(datagram)
      }
      sent => sent,
    }
  }

  pub fn holds(&self) -> bool {
    self.held.is_some()
  }

  /// Tries the held datagram again.
  pub fn flush(&mut self) {
    if let Some(held) = self.held.take()
      && let Err(error) = self.send(held.datagram)
    {
      debug!(target: "gpst", "A datagram that waited for room did not leave: {error}");
    }
  }

  /// Waits until [`flush`](Self::flush) is worth a try.
  pub async fn room(&self) {
    match &self.held {
      None => pending().await,
      Some(held) if held.no_buffers => tokio::time::sleep(NO_BUFFERS_WAIT).await,
      // An error shows at the next send.
      Some(_) => drop(self.socket.writable().await),
    }
  }

  pub async fn readable(&self) {
    drop(self.socket.ready(READABLE).await);
  }

  /// The next datagram, or None when no more is here.
  pub fn receive(&mut self) -> Option<io::Result<Packet>> {
    match (&*SockRef::from(&self.socket)).read(&mut self.buffer) {
      Ok(len) => Some(Ok(Packet::new(&self.buffer[..len]))),
      Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
        // Lets `readable` wait for what comes next.
        for interest in [Interest::READABLE, Interest::ERROR] {
          let _ = self.socket.try_io(interest, nothing_yet);
        }
        None
      }
      #[cfg(windows)]
      Err(error) if crate::winsock::cut_short(&error) => Some(Ok(Packet::new(&self.buffer))),
      #[cfg(windows)]
      Err(error) if crate::winsock::time_exceeded(&error) => self.receive(),
      Err(error) => Some(Err(error)),
    }
  }
}

/// Tells tokio that a socket is not ready.
pub fn nothing_yet() -> io::Result<()> {
  Err(io::ErrorKind::WouldBlock.into())
}

/// Whether a send that failed with `error` can work later, and then whether
/// the kernel had no buffers.
pub fn waits(error: &io::Error) -> Option<bool> {
  if error.raw_os_error() == Some(NO_BUFFERS) {
    Some(true)
  } else {
    (error.kind() == io::ErrorKind::WouldBlock).then_some(false)
  }
}

#[cfg(test)]
mod tests {
  use std::net::{Ipv4Addr, UdpSocket as StdUdp};

  use super::*;

  fn gateway() -> StdUdp {
    let gateway = StdUdp::bind("127.0.0.1:0").unwrap();
    gateway.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    gateway
  }

  fn block_on(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.unwrap().block_on(test);
  }

  #[test]
  fn an_address_that_is_not_here_leaves_the_socket_unbound() {
    block_on(async {
      let gateway = gateway();
      let remote = gateway.local_addr().unwrap();
      let elsewhere = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
      let mut udp = Udp::open(UdpGen(1), elsewhere, remote, 48_000).unwrap();
      udp.send(Packet::new(b"probe")).unwrap();
      let mut buffer = [0; 16];
      let (len, from) = gateway.recv_from(&mut buffer).unwrap();
      assert_eq!((&buffer[..len], from.ip()), (&b"probe"[..], remote.ip()));
    });
  }

  #[test]
  fn it_is_bound_to_the_address_of_the_connection() {
    block_on(async {
      let gateway = gateway();
      let local = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
      let mut udp = Udp::open(UdpGen(1), Some(local), gateway.local_addr().unwrap(), 48_000).unwrap();
      // The first datagrams leave before anything else runs.
      for probe in [b"1", b"2", b"3"] {
        udp.send(Packet::new(probe)).unwrap();
        assert!(!udp.holds());
      }
      let mut buffer = [0; 16];
      for _ in 0..3 {
        assert_eq!(gateway.recv_from(&mut buffer).unwrap().1.ip(), local);
      }
    });
  }

  #[test]
  fn an_unreachable_port_shows_without_another_send() {
    block_on(async {
      let remote = gateway().local_addr().unwrap();
      let mut udp = Udp::open(UdpGen(1), None, remote, 48_000).unwrap();
      udp.send(Packet::new(b"nobody")).unwrap();
      let error = loop {
        udp.readable().await;
        if let Some(received) = udp.receive() {
          break received.unwrap_err();
        }
      };
      let kind = if cfg!(windows) {
        io::ErrorKind::ConnectionReset
      } else {
        io::ErrorKind::ConnectionRefused
      };
      assert_eq!(error.kind(), kind);
    });
  }

  #[test]
  fn the_buffer_takes_more_than_the_mtu() {
    block_on(async {
      let remote = "127.0.0.1:9".parse().unwrap();
      // The core counts the send buffer with a limit.
      for (mtu, len) in [
        (1400, 2153),
        (1792, 2153),
        (1793, 2154),
        (9000, 9361),
        (65_280, 65_640),
        (i32::MAX as usize / 32, 65_640),
      ] {
        let udp = Udp::open(UdpGen(1), None, remote, mtu * 32).unwrap();
        assert_eq!(udp.buffer.len(), len, "{mtu}");
      }
    });
  }

  /// Loopback has no path to outgrow, so the limit of UDP itself stands for it:
  /// the system refuses both with the same error.
  #[cfg(windows)]
  #[test]
  fn a_datagram_that_is_too_long_lets_the_next_ones_leave_in_fragments() {
    block_on(async {
      let gateway = gateway();
      let mut udp = Udp::open(UdpGen(1), None, gateway.local_addr().unwrap(), 48_000).unwrap();
      let whole = |udp: &Udp| crate::winsock::leaves_whole(&udp.socket, false);
      assert_eq!(whole(&udp), Some(true));
      let refused = udp.send(Packet::new(&[0; 65_508])).unwrap_err();
      assert!(crate::winsock::too_long(&refused), "{refused:?}");
      assert_eq!(whole(&udp), Some(false));
      udp.send(Packet::new(&[1; 1400])).unwrap();
      assert_eq!(gateway.recv(&mut [0; 2000]).unwrap(), 1400);
    });
  }
  #[test]
  fn a_datagram_without_room_waits_and_a_second_one_does_not() {
    block_on(async {
      let gateway = gateway();
      let mut udp = Udp::open(UdpGen(1), None, gateway.local_addr().unwrap(), 48_000).unwrap();
      udp.held = Some(Held {
        datagram: Packet::new(b"first"),
        no_buffers: true,
      });
      let refused = udp.send(Packet::new(b"second")).unwrap_err();
      assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
      udp.room().await;
      udp.flush();
      assert!(!udp.holds());
      let mut buffer = [0; 16];
      let len = gateway.recv(&mut buffer).unwrap();
      assert_eq!(&buffer[..len], b"first");
    });
  }

  #[test]
  fn only_a_lack_of_room_is_worth_waiting() {
    #[cfg(unix)]
    use libc::{EAGAIN, ECONNREFUSED, EMSGSIZE};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
      WSAECONNRESET as ECONNREFUSED, WSAEMSGSIZE as EMSGSIZE, WSAEWOULDBLOCK as EAGAIN,
    };

    let errno = io::Error::from_raw_os_error;
    assert_eq!(waits(&errno(NO_BUFFERS)), Some(true));
    assert_eq!(waits(&errno(EAGAIN)), Some(false));
    assert_eq!(waits(&errno(ECONNREFUSED)), None);
    assert_eq!(waits(&errno(EMSGSIZE)), None);
  }
}
