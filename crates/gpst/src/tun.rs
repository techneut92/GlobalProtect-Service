//! The tun device, or what stands for it: a socketpair of a test, or one to a
//! program (design §5.1).

use std::{
  collections::VecDeque,
  fs::OpenOptions,
  future::pending,
  io,
  os::{
    fd::{AsRawFd as _, OwnedFd},
    unix::{fs::OpenOptionsExt as _, net::UnixDatagram},
  },
  time::Duration,
};

use gpst_core::{Packet, esp::mtu::PACKET_MAX};
use log::{debug, warn};
use tokio::io::{Interest, unix::AsyncFd};

use crate::udp::{READABLE, nothing_yet, waits};

/// How many packets wait for a device that takes none.
const QUEUE: usize = 32;
/// See the one of `udp`.
const NO_BUFFERS_WAIT: Duration = Duration::from_millis(2);
/// What is read before the MTU is known.
const MTU_UNKNOWN: usize = 1500;

pub struct Tun {
  fd: AsyncFd<OwnedFd>,
  pub name: String,
  buffer: Vec<u8>,
  /// What the device had no room for.
  queue: VecDeque<Packet>,
  no_buffers: bool,
  /// The last write failed, and its line is logged.
  failing: bool,
}

impl Tun {
  /// A device named `interface`, or as the kernel names it.
  pub fn device(interface: Option<&str>) -> io::Result<Tun> {
    let device = OpenOptions::new()
      .read(true)
      .write(true)
      .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
      .open("/dev/net/tun")
      .map_err(|error| told("Cannot open /dev/net/tun", &error))?;
    let fd = OwnedFd::from(device);
    let name = name_device(&fd, interface).map_err(|error| told("TUNSETIFF failed", &error))?;
    Tun::new(fd, name)
  }

  /// One end of a socketpair, with the name the scripts get for it.
  pub fn socket(fd: OwnedFd, name: &str) -> io::Result<Tun> {
    let socket = UnixDatagram::from(fd);
    socket.set_nonblocking(true)?;
    Tun::new(socket.into(), name.to_owned())
  }

  fn new(fd: OwnedFd, name: String) -> io::Result<Tun> {
    // SAFETY: an `OwnedFd` gives the same open descriptor until it is dropped.
    let fd = unsafe { AsyncFd::register(fd) }?;
    Ok(Tun {
      fd,
      name,
      buffer: vec![0; MTU_UNKNOWN],
      queue: VecDeque::new(),
      no_buffers: false,
      failing: false,
    })
  }

  /// The most bytes of a packet that is read. The gateway names the MTU, so
  /// it alone does not size the buffer. A read of 0 bytes would never block.
  pub fn set_mtu(&mut self, mtu: usize) {
    self.buffer.resize(mtu.clamp(1, PACKET_MAX), 0);
  }

  pub async fn readable(&self) {
    drop(self.fd.ready(READABLE).await);
  }

  /// The next packet, or None when no more is here. A program can send an
  /// empty one, with others behind it. An error means that the device is
  /// gone.
  pub fn read(&mut self) -> io::Result<Option<Packet>> {
    // Twice, since an error that is told once has packets behind it as well.
    for _ in 0..2 {
      // SAFETY: the buffer has room for `len` bytes.
      let read = unsafe { libc::read(self.fd.as_raw_fd(), self.buffer.as_mut_ptr().cast(), self.buffer.len()) };
      if let Ok(read) = usize::try_from(read) {
        return Ok(Some(Packet::new(&self.buffer[..read])));
      }
      let error = io::Error::last_os_error();
      if gone(&error) {
        return Err(error);
      }
      if error.kind() == io::ErrorKind::WouldBlock {
        break;
      }
      debug!(target: "gpst", "Reading the tun device failed: {error}");
    }
    // Lets `readable` wait for what comes next.
    for interest in [Interest::READABLE, Interest::ERROR] {
      let _ = self.fd.try_io(interest, |_| nothing_yet());
    }
    Ok(None)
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
      drop(self.fd.ready(Interest::WRITABLE).await);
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
    let data = packet.data();
    // Asked of the kernel, see `Udp::send`.
    // SAFETY: `data` holds `len` bytes.
    let written = unsafe { libc::write(self.fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
    if written >= 0 {
      self.failing = false;
      return Ok(true);
    }
    let error = io::Error::last_os_error();
    if let Some(no_buffers) = waits(&error) {
      self.no_buffers = no_buffers;
      let _ = self.fd.try_io(Interest::WRITABLE, |_| nothing_yet());
      return Ok(false);
    }
    if gone(&error) {
      return Err(error);
    }
    if !std::mem::replace(&mut self.failing, true) {
      warn!(target: "gpst", "The tun device refuses packets: {error}");
    }
    Ok(true)
  }
}

/// Whether nobody is at the other end of a socketpair, or the device was
/// deleted.
fn gone(error: &io::Error) -> bool {
  matches!(
    error.raw_os_error(),
    Some(libc::ENOTCONN | libc::ECONNREFUSED | libc::EPIPE | libc::EBADFD)
  )
}

fn told(what: &str, error: &io::Error) -> io::Error {
  io::Error::new(error.kind(), format!("{what}: {error}"))
}

/// Makes `fd` a tun device without a packet header, and gives its name.
fn name_device(fd: &OwnedFd, interface: Option<&str>) -> io::Result<String> {
  // SAFETY: an ifreq of zeros is valid.
  let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
  request.ifr_ifru.ifru_flags = libc::c_short::try_from(libc::IFF_TUN | libc::IFF_NO_PI).unwrap_or_default();
  // The last byte stays the terminating zero.
  let room = request.ifr_name.len() - 1;
  let name = interface.unwrap_or_default().bytes().take(room);
  for (to, from) in request.ifr_name.iter_mut().zip(name) {
    *to = libc::c_char::from_ne_bytes([from]);
  }
  // SAFETY: TUNSETIFF reads and writes one ifreq. The number's type differs
  // between C libraries.
  if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF as _, &raw mut request) } < 0 {
    return Err(io::Error::last_os_error());
  }
  let name = request
    .ifr_name
    .iter()
    .map(|byte| u8::from_ne_bytes(byte.to_ne_bytes()));
  let name: Vec<u8> = name.take_while(|byte| *byte != 0).collect();
  Ok(String::from_utf8_lossy(&name).into_owned())
}

#[cfg(test)]
mod tests {
  use std::time::{Duration, Instant};

  use super::*;

  fn block_on(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.unwrap().block_on(test);
  }

  fn pair() -> (Tun, UnixDatagram) {
    let (ours, theirs) = UnixDatagram::pair().unwrap();
    theirs.set_nonblocking(true).unwrap();
    (Tun::socket(ours.into(), "tun-test").unwrap(), theirs)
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
  fn an_mtu_beyond_any_packet_takes_no_more_memory() {
    block_on(async {
      let (mut tun, device) = pair();
      for (mtu, len) in [
        (0, 1),
        (9000, 9000),
        (65_535, 65_535),
        (65_536, 65_535),
        (i32::MAX as usize, 65_535),
        (usize::MAX, 65_535),
      ] {
        tun.set_mtu(mtu);
        assert_eq!(tun.buffer.len(), len);
      }
      assert!(tun.buffer.capacity() < 2 * PACKET_MAX);
      device.send(&[7; 60_000]).unwrap();
      tun.readable().await;
      assert_eq!(tun.read().unwrap().unwrap().data(), [7; 60_000]);
    });
  }

  /// Reads until nothing more is here, as the driver does.
  fn read_all(tun: &mut Tun) -> Vec<Vec<u8>> {
    let packets = std::iter::from_fn(|| tun.read().unwrap());
    packets.map(|packet| packet.to_vec()).collect()
  }

  #[test]
  fn an_empty_packet_hides_none_behind_it() {
    block_on(async {
      let (mut tun, device) = pair();
      for packet in [&b""[..], b"", b"first", b"", b"second"] {
        device.send(packet).unwrap();
      }
      tun.readable().await;
      let seen = read_all(&mut tun);
      assert_eq!(seen, [&b""[..], b"", b"first", b"", b"second"]);
      // And it waits for the next one again.
      let wait = tokio::time::timeout(Duration::from_millis(1), tun.readable());
      assert!(wait.await.is_err());
      device.send(b"third").unwrap();
      tun.readable().await;
      assert_eq!(read_all(&mut tun), [b"third"]);
    });
  }

  #[test]
  fn an_error_that_is_told_once_hides_no_packet() {
    block_on(async {
      let (mut tun, device) = pair();
      let elsewhere = tempfile::tempdir().unwrap();
      let elsewhere = elsewhere.path().join("socket");
      let _other = UnixDatagram::bind(&elsewhere).unwrap();
      device.send(b"packet").unwrap();
      // For the tun its peer has reset the connection.
      device.connect(&elsewhere).unwrap();
      tun.readable().await;
      assert_eq!(read_all(&mut tun), [b"packet"]);
    });
  }

  #[test]
  fn a_device_that_takes_nothing_keeps_32_packets_and_no_more() {
    block_on(async {
      let (mut tun, device) = pair();
      let mut taken = 0u32;
      while tun.queue.is_empty() {
        tun.write(Packet::new(&taken.to_be_bytes())).unwrap();
        taken += 1;
      }
      for number in taken..taken + 100 {
        tun.write(Packet::new(&number.to_be_bytes())).unwrap();
      }
      assert_eq!(tun.queue.len(), QUEUE);

      let mut buffer = [0; 4];
      let mut seen = Vec::new();
      while !tun.queue.is_empty() || seen.len() < usize::try_from(taken).unwrap() + QUEUE - 1 {
        while device.recv(&mut buffer).is_ok() {
          seen.push(u32::from_be_bytes(buffer));
        }
        if !tun.queue.is_empty() {
          tun.room().await;
          tun.flush().unwrap();
        }
      }
      // In order, and none twice.
      let all: Vec<u32> = (0..taken - 1 + u32::try_from(QUEUE).unwrap()).collect();
      assert_eq!(seen, all);
    });
  }

  #[test]
  fn an_end_that_nobody_holds_is_gone() {
    block_on(async {
      let (mut tun, device) = pair();
      drop(device);
      // A program that another test starts at this moment can hold it until its
      // exec. What is written meanwhile can go to the queue, and only a flush asks
      // the kernel again then.
      let limit = Instant::now() + Duration::from_secs(20);
      while tun.write(Packet::new(b"x")).and_then(|()| tun.flush()).is_ok() {
        assert!(Instant::now() < limit, "somebody holds it");
      }
      let (mut tun, device) = pair();
      tun.write(Packet::new(b"x")).unwrap();
      drop(device);
      assert!(tun.read().unwrap().is_none(), "no packet is no error");
    });
  }

  #[test]
  fn a_packet_the_device_refuses_is_dropped() {
    block_on(async {
      let (mut tun, device) = pair();
      // Longer than any datagram of a socketpair.
      tun.write(Packet::new(&vec![0; 1 << 20])).unwrap();
      assert!(tun.queue.is_empty() && tun.failing);
      tun.write(Packet::new(b"after")).unwrap();
      let mut buffer = [0; 8];
      assert_eq!(device.recv(&mut buffer).unwrap(), 5);
      assert!(!tun.failing);
    });
  }
}
