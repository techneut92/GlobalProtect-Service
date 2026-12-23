//! The device behind the tunnel: it pings a host behind the gateway through
//! the client's tun, here one end of [`pair`], and logs every answer.

use std::{
  io,
  net::{IpAddr, Ipv4Addr},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  thread::{self, JoinHandle},
  time::{Duration, Instant},
};

use crate::{icmp::Echo, scenario::DeviceKnobs};

/// An end of the pair of sockets that stands in for a tun.
#[cfg(unix)]
pub type TunSocket = std::os::unix::net::UnixDatagram;
/// Windows has no datagrams on Unix sockets, so there it is UDP on loopback.
#[cfg(windows)]
pub type TunSocket = std::net::UdpSocket;

/// Two sockets, each with what the other sends.
#[cfg(unix)]
pub fn pair() -> io::Result<(TunSocket, TunSocket)> {
  TunSocket::pair()
}

#[cfg(windows)]
pub fn pair() -> io::Result<(TunSocket, TunSocket)> {
  let one = TunSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
  let other = TunSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
  one.connect(other.local_addr()?)?;
  other.connect(one.local_addr()?)?;
  for end in [&one, &other] {
    // A sender does not wait for room there: what does not fit is lost.
    socket2::SockRef::from(end).set_recv_buffer_size(1024 * 1024)?;
  }
  Ok((one, other))
}

/// The device's address in the tunnel, as the default configuration gives
/// it.
pub const DEVICE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
/// The host it pings, behind the gateway.
pub const HOST: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 9);
/// The ICMP id of its pings.
pub const ECHO_ID: u16 = 0x4750;
const PAYLOAD: usize = 56;
/// What [`DeviceKnobs::growth`] adds to it stays below this.
const GROWTH: usize = 1100;
const POLL: Duration = Duration::from_millis(5);

/// A ping that came back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
  /// The ping's number, counted from 0.
  pub ping: u64,
  pub sent: Duration,
  pub received: Duration,
}

impl Answer {
  pub fn rtt(&self) -> Duration {
    self.received.saturating_sub(self.sent)
  }
}

/// What the device sent and got, in the gateway's time when it was started
/// with the gateway's start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceLog {
  /// When each ping went into the tun, by its number.
  pub sent: Vec<Duration>,
  pub answers: Vec<Answer>,
  /// Packets from the tun that were no answer to a ping of the device.
  pub other: usize,
  /// When the log ends: when the device was stopped, or when the log of a
  /// running device was taken.
  pub until: Duration,
}

struct Shared {
  log: Mutex<DeviceLog>,
  stop: AtomicBool,
  start: Instant,
}

pub struct Device {
  shared: Arc<Shared>,
  threads: Vec<JoinHandle<()>>,
}

/// The ping with number `ping`: an echo request from [`DEVICE`] to
/// [`HOST`], with the number in its payload.
pub fn ping(ping: u64) -> Echo {
  let mut payload = vec![0; PAYLOAD];
  payload[..8].copy_from_slice(&ping.to_be_bytes());
  Echo {
    source: IpAddr::V4(DEVICE),
    destination: IpAddr::V4(HOST),
    request: true,
    id: ECHO_ID,
    seq: ping as u16,
    payload,
  }
}

/// [`ping`], `growth` bytes longer than the one before.
fn grown_ping(number: u64, growth: usize) -> Echo {
  let mut echo = ping(number);
  let more = (number as usize).wrapping_mul(growth) % GROWTH;
  echo.payload.resize(PAYLOAD + more, 0xa5);
  echo
}

impl Device {
  /// Pings through `tun` every `knobs.interval`, but in its quiet times,
  /// counting time from `start`.
  pub fn start(tun: TunSocket, start: Instant, knobs: &DeviceKnobs) -> io::Result<Device> {
    tun.set_read_timeout(Some(POLL))?;
    tun.set_write_timeout(Some(POLL))?;
    let receiver = tun.try_clone()?;
    let shared = Arc::new(Shared {
      log: Mutex::new(DeviceLog::default()),
      stop: AtomicBool::new(false),
      start,
    });
    let send = {
      let shared = Arc::clone(&shared);
      let knobs = knobs.clone();
      thread::Builder::new()
        .name("gp-testgw device send".into())
        .spawn(move || send_pings(&shared, &tun, &knobs))?
    };
    let receive = {
      let shared = Arc::clone(&shared);
      thread::Builder::new()
        .name("gp-testgw device receive".into())
        .spawn(move || receive_answers(&shared, &receiver))?
    };
    Ok(Device {
      shared,
      threads: vec![send, receive],
    })
  }

  pub fn log(&self) -> DeviceLog {
    let mut log = self.shared.log.lock().unwrap().clone();
    if !self.shared.stop.load(Ordering::Relaxed) {
      log.until = self.shared.start.elapsed();
    }
    log
  }

  /// Stops pinging and returns the log.
  pub fn stop(mut self) -> DeviceLog {
    self.shut_down();
    self.log()
  }

  fn shut_down(&mut self) {
    if self.shared.stop.load(Ordering::Relaxed) {
      return;
    }
    self.shared.log.lock().unwrap().until = self.shared.start.elapsed();
    self.shared.stop.store(true, Ordering::Relaxed);
    for thread in self.threads.drain(..) {
      let _ = thread.join();
    }
  }
}

impl Drop for Device {
  fn drop(&mut self) {
    self.shut_down();
  }
}

fn send_pings(shared: &Shared, tun: &TunSocket, knobs: &DeviceKnobs) {
  let mut next = Instant::now();
  let mut number = 0;
  while !shared.stop.load(Ordering::Relaxed) {
    let now = Instant::now();
    if now < next {
      thread::sleep((next - now).min(POLL));
      continue;
    }
    next = (next + knobs.interval).max(now);
    let at = shared.start.elapsed();
    if knobs.quiet.iter().any(|(from, until)| (*from..*until).contains(&at)) {
      continue;
    }
    // Logged before it leaves, so that its answer finds it.
    shared.log.lock().unwrap().sent.push(at);
    if tun.send(&grown_ping(number, knobs.growth).packet()).is_ok() {
      number += 1;
    } else {
      shared.log.lock().unwrap().sent.pop();
    }
  }
}

fn receive_answers(shared: &Shared, tun: &TunSocket) {
  let mut buffer = vec![0; 65536];
  while !shared.stop.load(Ordering::Relaxed) {
    #[cfg(windows)]
    if crate::timed::wait_for_datagram(tun).is_err() {
      continue;
    }
    let Ok(len) = tun.recv(&mut buffer) else {
      continue;
    };
    let received = shared.start.elapsed();
    let answer = Echo::parse(&buffer[..len])
      .filter(|echo| !echo.request && echo.id == ECHO_ID && echo.source == IpAddr::V4(HOST) && echo.payload.len() >= 8);
    let mut log = shared.log.lock().unwrap();
    let Some(answer) = answer else {
      log.other += 1;
      continue;
    };
    let ping = u64::from_be_bytes(answer.payload[..8].try_into().unwrap());
    match log.sent.get(ping as usize) {
      Some(sent) => {
        let sent = *sent;
        log.answers.push(Answer { ping, sent, received });
      }
      None => log.other += 1,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The far end of the tun answers every ping, and drops one in three.
  #[test]
  fn the_device_logs_each_answer_with_its_round_trip() {
    let (tun, device) = pair().unwrap();
    let knobs = DeviceKnobs {
      interval: Duration::from_millis(5),
      ..DeviceKnobs::default()
    };
    let start = Instant::now();
    let device = Device::start(device, start, &knobs).unwrap();
    tun.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buffer = [0; 2048];
    for n in 0..30u16 {
      let len = tun.recv(&mut buffer).unwrap();
      let echo = Echo::parse(&buffer[..len]).unwrap();
      assert_eq!(echo.seq, n);
      if n % 3 != 2 {
        tun.send(&echo.reply().packet()).unwrap();
      }
    }
    tun.send(b"\x45 not a ping").unwrap();
    thread::sleep(Duration::from_millis(50));
    let stopping = start.elapsed();
    let log = device.stop();
    assert!(log.sent.len() >= 30);
    assert!(log.until >= stopping && log.until <= start.elapsed());
    assert_eq!(log.answers.len(), 20);
    assert_eq!(log.other, 1);
    assert!(log.answers.iter().all(|answer| answer.received >= answer.sent));
    assert_eq!(log.answers[2].ping, 3);
  }

  #[test]
  fn growing_pings_have_every_length_up_to_a_block_and_keep_their_number() {
    let lengths: std::collections::BTreeSet<usize> = (0..16).map(|n| grown_ping(n, 23).packet().len() % 16).collect();
    assert_eq!(lengths.len(), 16);
    for number in 0..200 {
      let echo = Echo::parse(&grown_ping(number, 23).packet()).unwrap();
      assert_eq!(echo.payload[..8], number.to_be_bytes());
      assert!(echo.payload.len() < PAYLOAD + GROWTH);
    }
    assert_eq!(grown_ping(9, 0), ping(9));
  }
}
