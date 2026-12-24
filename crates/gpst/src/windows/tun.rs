//! The tun device on Windows: an adapter of Wintun, or what stands for it in a
//! test, one end of a pair of UDP sockets on loopback.

use std::{
  collections::VecDeque,
  future::pending,
  io::{self, Read as _},
  net::UdpSocket as StdUdp,
  os::windows::io::OwnedSocket,
  time::Duration,
};

use gpst_core::{Packet, esp::mtu::PACKET_MAX};
use gpst_windows::wintun;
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
  device: Device,
  pub name: String,
  /// What the device had no room for.
  queue: VecDeque<Packet>,
  no_buffers: bool,
  /// The last write failed, and its line is logged.
  failing: bool,
}

enum Device {
  Adapter { adapter: wintun::Device, mtu: usize },
  Socket { socket: UdpSocket, buffer: Vec<u8> },
}

impl Tun {
  /// The adapter named `interface`. Windows gives it no name of its own, and
  /// its GUID follows from the name.
  ///
  /// It blocks the thread of the tunnel, for 1 to 3 s as measured, and nothing is
  /// lost by that. The transport is up, what the gateway sends waits in the
  /// sockets, and the first timer is that of dead peer detection: it asks after
  /// 10 s and gives up after 20, and then the tunnel comes up over HTTPS or on a
  /// new connection. Only a cancel waits, as it does for a run of the setup.
  /// Another thread would not change that: nothing stops the creation, and an
  /// attempt that ended before it would leave an adapter in the way of the next.
  pub fn device(interface: Option<&str>) -> io::Result<Tun> {
    let Some(name) = interface else {
      let unnamed = "An adapter needs a name on Windows";
      return Err(io::Error::new(io::ErrorKind::InvalidInput, unnamed));
    };
    let adapter = wintun::Device::create(name)?;
    Ok(Tun::new(
      Device::Adapter {
        adapter,
        mtu: MTU_UNKNOWN,
      },
      name,
    ))
  }

  /// One end of a pair, with the name the scripts get for it.
  pub fn socket(socket: OwnedSocket, name: &str) -> io::Result<Tun> {
    let socket = StdUdp::from(socket);
    socket.set_nonblocking(true)?;
    let device = Device::Socket {
      socket: UdpSocket::from_std(socket)?,
      buffer: vec![0; MTU_UNKNOWN],
    };
    Ok(Tun::new(device, name))
  }

  fn new(device: Device, name: &str) -> Tun {
    Tun {
      device,
      name: name.to_owned(),
      queue: VecDeque::new(),
      no_buffers: false,
      failing: false,
    }
  }

  /// The most bytes of a packet that is read. The gateway names the MTU, so
  /// it alone does not size the buffer.
  pub fn set_mtu(&mut self, new: usize) {
    let new = new.clamp(1, PACKET_MAX);
    match &mut self.device {
      Device::Adapter { mtu, .. } => *mtu = new,
      Device::Socket { buffer, .. } => buffer.resize(new, 0),
    }
  }

  pub async fn readable(&self) {
    match &self.device {
      Device::Adapter { adapter, .. } => adapter.readable().await,
      Device::Socket { socket, .. } => drop(socket.ready(READABLE).await),
    }
  }

  /// The next packet, or None when no more is here. An error means that the
  /// device is gone.
  pub fn read(&mut self) -> io::Result<Option<Packet>> {
    let (socket, buffer) = match &mut self.device {
      Device::Adapter { adapter, mtu } => return adapter.read(*mtu, Packet::new),
      Device::Socket { socket, buffer } => (socket, buffer),
    };
    let read = (&*SockRef::from(&*socket)).read(buffer);
    match read {
      Ok(len) => Ok(Some(Packet::new(&buffer[..len]))),
      Err(error) if cut_short(&error) => Ok(Some(Packet::new(buffer))),
      Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
        // Lets `readable` wait for what comes next.
        for interest in [Interest::READABLE, Interest::ERROR] {
          let _ = socket.try_io(interest, nothing_yet);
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

  /// Waits until [`flush`](Self::flush) is worth a call.
  pub async fn room(&self) {
    match &self.device {
      // Its driver can have missed the last packet.
      Device::Adapter { adapter, .. } if self.queue.is_empty() => adapter.unwoken().await,
      _ if self.queue.is_empty() => pending().await,
      Device::Socket { socket, .. } if !self.no_buffers => drop(socket.writable().await),
      // Nothing tells that there is room again.
      _ => tokio::time::sleep(NO_BUFFERS_WAIT).await,
    }
  }

  pub fn flush(&mut self) -> io::Result<()> {
    if let Device::Adapter { adapter, .. } = &mut self.device
      && self.queue.is_empty()
    {
      return adapter.wake();
    }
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
    let socket = match &mut self.device {
      Device::Adapter { adapter, .. } => return adapter.write(packet.data()),
      Device::Socket { socket, .. } => socket,
    };
    // Asked of the system, see `Udp::send`.
    let Err(error) = SockRef::from(&*socket).send(packet.data()) else {
      self.failing = false;
      return Ok(true);
    };
    if let Some(no_buffers) = waits(&error) {
      self.no_buffers = no_buffers;
      let _ = socket.try_io(Interest::WRITABLE, nothing_yet);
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
  use gpst_windows::wintun::fake::Fake;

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
  fn an_adapter_has_to_have_a_name() {
    let error = Tun::device(None).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
  }

  /// A tun on an adapter without a driver.
  fn adapter() -> (Tun, Fake) {
    let (adapter, driver) = Fake::device();
    let mtu = MTU_UNKNOWN;
    (Tun::new(Device::Adapter { adapter, mtu }, "tun-test"), driver)
  }

  #[test]
  fn an_adapter_gives_packets_up_to_the_mtu_and_drops_longer_ones() {
    block_on(async {
      let (mut tun, driver) = adapter();
      driver.arrives(&[1; MTU_UNKNOWN + 1]);
      driver.arrives(&[2; MTU_UNKNOWN]);
      tun.readable().await;
      assert_eq!(tun.read().unwrap().unwrap().data(), [2; MTU_UNKNOWN]);
      tun.set_mtu(4);
      driver.arrives(b"packet");
      driver.arrives(b"pack");
      tun.readable().await;
      assert_eq!(tun.read().unwrap().unwrap().data(), b"pack");
      assert!(tun.read().unwrap().is_none());
    });
  }

  #[test]
  fn an_adapter_that_is_full_keeps_32_packets_and_no_more() {
    block_on(async {
      let (mut tun, driver) = adapter();
      driver.has_room(2);
      for number in 0..100u8 {
        tun.write(Packet::new(&[number])).unwrap();
      }
      assert_eq!(tun.queue.len(), QUEUE);
      let mut seen = driver.takes();
      while !tun.queue.is_empty() {
        tun.room().await;
        tun.flush().unwrap();
        seen.extend(driver.takes());
      }
      let seen: Vec<_> = seen.concat();
      assert_eq!(seen, (0..2 + QUEUE as u8).collect::<Vec<_>>());
    });
  }

  #[test]
  fn a_packet_that_the_driver_of_an_adapter_misses_comes_soon_and_then_nothing_is_left_to_do() {
    block_on(async {
      let (mut tun, driver) = adapter();
      driver.misses_the_next();
      tun.write(Packet::new(b"packet")).unwrap();
      assert!(driver.takes().is_empty());
      tun.room().await;
      tun.flush().unwrap();
      let seen = driver.takes();
      assert_eq!((seen.len(), seen[0].as_slice()), (2, &b"packet"[..]));
      let room = tokio::time::timeout(Duration::from_millis(50), tun.room());
      assert!(room.await.is_err());
    });
  }

  #[test]
  fn an_adapter_that_is_gone_is_an_error() {
    block_on(async {
      let (mut tun, driver) = adapter();
      assert!(tun.read().unwrap().is_none());
      driver.fails(38);
      tun.readable().await;
      assert!(tun.read().is_err());
      assert!(tun.write(Packet::new(b"x")).is_err());
    });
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
