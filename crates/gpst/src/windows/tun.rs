//! The tun device on Windows. So far there is only what stands for it in a
//! test: one end of a pair of UDP sockets on loopback.

use std::{
  collections::VecDeque,
  future::pending,
  io::{self, Read as _},
  net::UdpSocket as StdUdp,
  os::windows::io::OwnedSocket,
  time::Duration,
};

use gpst_core::{Packet, esp::mtu::PACKET_MAX};
use log::warn;
use socket2::SockRef;
use tokio::{io::Interest, net::UdpSocket};

use crate::{
  udp::{READABLE, nothing_yet, waits},
  winsock::cut_short,
};

/// How many packets wait for a device that takes none.
const QUEUE: usize = 32;
/// See the one of `udp`.
const NO_BUFFERS_WAIT: Duration = Duration::from_millis(2);
/// What is read before the MTU is known.
const MTU_UNKNOWN: usize = 1500;

pub struct Tun {
  socket: UdpSocket,
  pub name: String,
  buffer: Vec<u8>,
  /// What the device had no room for.
  queue: VecDeque<Packet>,
  no_buffers: bool,
  /// The last write failed, and its line is logged.
  failing: bool,
}

impl Tun {
  pub fn device(_interface: Option<&str>) -> io::Result<Tun> {
    Err(io::Error::new(
      io::ErrorKind::Unsupported,
      "This version has no tunnel device for Windows",
    ))
  }

  /// One end of a pair, with the name the scripts get for it.
  pub fn socket(socket: OwnedSocket, name: &str) -> io::Result<Tun> {
    let socket = StdUdp::from(socket);
    socket.set_nonblocking(true)?;
    Ok(Tun {
      socket: UdpSocket::from_std(socket)?,
      name: name.to_owned(),
      buffer: vec![0; MTU_UNKNOWN],
      queue: VecDeque::new(),
      no_buffers: false,
      failing: false,
    })
  }

  /// The most bytes of a packet that is read. The gateway names the MTU, so
  /// it alone does not size the buffer.
  pub fn set_mtu(&mut self, mtu: usize) {
    self.buffer.resize(mtu.clamp(1, PACKET_MAX), 0);
  }

  pub async fn readable(&self) {
    drop(self.socket.ready(READABLE).await);
  }

  /// The next packet, or None when no more is here. An error means that the
  /// device is gone.
  pub fn read(&mut self) -> io::Result<Option<Packet>> {
    let read = (&*SockRef::from(&self.socket)).read(&mut self.buffer);
    match read {
      Ok(len) => Ok(Some(Packet::new(&self.buffer[..len]))),
      Err(error) if cut_short(&error) => Ok(Some(Packet::new(&self.buffer))),
      Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
        // Lets `readable` wait for what comes next.
        for interest in [Interest::READABLE, Interest::ERROR] {
          let _ = self.socket.try_io(interest, nothing_yet);
        }
        Ok(None)
      }
      Err(error) => Err(error),
    }
  }

  /// Writes `packet`, or keeps it until there is room, as long as the queue
  /// has any. An error means that the device is gone.
  pub fn write(&mut self, packet: Packet) -> io::Result<()> {
    if !self.queue.is_empty() {
      if self.queue.len() < QUEUE {
        self.queue.push_back(packet);
      }
      return Ok(());
    }
    if !self.put(&packet)? {
      self.queue.push_back(packet);
    }
    Ok(())
  }

  /// Waits until [`flush`](Self::flush) is worth a try.
  pub async fn room(&self) {
    if self.queue.is_empty() {
      pending().await
    } else if self.no_buffers {
      tokio::time::sleep(NO_BUFFERS_WAIT).await;
    } else {
      drop(self.socket.writable().await);
    }
  }

  pub fn flush(&mut self) -> io::Result<()> {
    while let Some(packet) = self.queue.pop_front() {
      if !self.put(&packet)? {
        self.queue.push_front(packet);
        break;
      }
    }
    Ok(())
  }

  /// Whether `packet` needs no further try: the device took it, or never
  /// will.
  fn put(&mut self, packet: &Packet) -> io::Result<bool> {
    // Asked of the system, see `Udp::send`.
    let Err(error) = SockRef::from(&self.socket).send(packet.data()) else {
      self.failing = false;
      return Ok(true);
    };
    if let Some(no_buffers) = waits(&error) {
      self.no_buffers = no_buffers;
      let _ = self.socket.try_io(Interest::WRITABLE, nothing_yet);
      return Ok(false);
    }
    // Nobody has the other end.
    if error.kind() == io::ErrorKind::ConnectionReset {
      return Err(error);
    }
    if !std::mem::replace(&mut self.failing, true) {
      warn!(target: "gpst", "The tun device refuses packets: {error}");
    }
    Ok(true)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn block_on(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.unwrap().block_on(async {
      let limited = tokio::time::timeout(Duration::from_secs(20), test).await;
      limited.expect("it hangs");
    });
  }

  fn pair() -> (Tun, StdUdp) {
    let (ours, theirs) = gp_testgw::device::pair().unwrap();
    (Tun::socket(ours.into(), "tun-test").unwrap(), theirs)
  }

  #[test]
  fn there_is_no_device_yet() {
    let error = Tun::device(None).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
  }

  #[test]
  fn a_packet_is_read_up_to_the_mtu() {
    block_on(async {
      let (mut tun, device) = pair();
      assert!(tun.read().unwrap().is_none());
      tun.set_mtu(4);
      device.send(b"packet").unwrap();
      tun.readable().await;
      assert_eq!(tun.read().unwrap().unwrap().data(), b"pack");
      assert!(tun.read().unwrap().is_none());
    });
  }

  #[test]
  fn it_waits_again_after_the_last_packet_and_an_empty_one_hides_none() {
    block_on(async {
      let (mut tun, device) = pair();
      for packet in [&b""[..], b"first", b"", b"second"] {
        device.send(packet).unwrap();
      }
      let mut seen = Vec::new();
      while seen.len() < 4 {
        tun.readable().await;
        while let Some(packet) = tun.read().unwrap() {
          seen.push(packet.to_vec());
        }
      }
      assert_eq!(seen, [&b""[..], b"first", b"", b"second"]);
      let wait = tokio::time::timeout(Duration::from_millis(50), tun.readable());
      assert!(wait.await.is_err());
      device.send(b"third").unwrap();
      tun.readable().await;
      assert_eq!(tun.read().unwrap().unwrap().data(), b"third");
    });
  }

  #[test]
  fn an_end_that_nobody_holds_is_gone() {
    block_on(async {
      let (mut tun, device) = pair();
      drop(device);
      tun.write(Packet::new(b"x")).unwrap();
      let error = loop {
        tun.readable().await;
        if let Err(error) = tun.read() {
          break error;
        }
      };
      assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    });
  }

  #[test]
  fn a_packet_the_device_refuses_is_dropped() {
    block_on(async {
      let (mut tun, device) = pair();
      // Longer than any datagram.
      tun.write(Packet::new(&vec![0; 1 << 20])).unwrap();
      assert!(tun.queue.is_empty() && tun.failing);
      tun.write(Packet::new(b"after")).unwrap();
      let mut buffer = [0; 8];
      assert_eq!(device.recv(&mut buffer).unwrap(), 5);
      assert!(!tun.failing);
    });
  }
}
