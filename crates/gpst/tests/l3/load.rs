//! A gateway that sends more than the client takes, and what the driver
//! carries.

#[cfg(unix)]
use std::fs;
use std::{
  io::Read as _,
  net::SocketAddr,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  thread,
  time::{Duration, Instant},
};

use gp_testgw::{
  Suite,
  device::{TunSocket, pair},
};
use gpst::{Network, Spec, TestHooks, Transport, Tunnel};
#[cfg(windows)]
use gpst::{ScriptReason, ScriptStatus};

use crate::{
  mini::{Esp, Mini, burst, flood, number_of, numbered},
  signer::Token,
  support::{COOKIE, LONG, Run, Script, wait},
};

/// A client of `gateway`, and its device.
pub fn client(gateway: &Mini) -> (Spec, TestHooks, TunSocket) {
  let (ours, theirs) = pair().unwrap();
  let network = Network::Injected {
    fd: ours.into(),
    script: None,
  };
  let spec = Spec::new(format!("{}:{}", gp_testgw::certs::HOST, gateway.port), COOKIE, network);
  let hooks = TestHooks {
    roots: Some(vec![gateway.ca.cert.to_der().unwrap().into()]),
    resolve: Some(Arc::new(|_, port| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]))),
    ..TestHooks::default()
  };
  (spec, hooks, theirs)
}

/// An attempt whose device is not up until its script finds `go`, and the
/// script.
fn held_back(gateway: &Mini) -> (Run, Script) {
  #[cfg(unix)]
  let script =
    Script::new("[ $reason != connect ] || while [ -d \"$DIR\" ] && [ ! -e \"$DIR/go\" ]; do sleep 0.01; done");
  #[cfg(windows)]
  let script = Script::new(|script, reason, _| {
    if reason == ScriptReason::Connect {
      script.wait_for("go");
    }
    ScriptStatus::Exited(0)
  });
  let (mut spec, hooks, device) = client(gateway);
  script.beside(&mut spec.network);
  let run = Run::of(Tunnel::with_test_hooks(spec, hooks).unwrap(), device);
  run.device.set_read_timeout(Some(LONG)).unwrap();
  (run, script)
}

/// Waits until `sent` stands still while the client leaves data of `gateway`
/// unread, and gives it. Without such data it is the gateway that is slow.
/// Nothing has reached the device by then.
fn stands_still(run: &Run, gateway: &Mini, sent: &AtomicU64) -> u64 {
  let (mut last, mut since) = (0, Instant::now());
  run.wait("the client stops reading", || {
    let now = sent.load(Ordering::SeqCst);
    if now != last || unread(gateway.port) == Some(0) {
      (last, since) = (now, Instant::now());
    }
    (last > 0 && since.elapsed() > Duration::from_millis(200)).then_some(())
  });
  assert_eq!(run.tunnel.statistics().unwrap().rx_packets, 0);
  last
}

/// Windows tells the bytes that wait in a socket to an administrator only.
#[cfg(windows)]
fn unread(_: u16) -> Option<usize> {
  None
}

/// The bytes that wait in the client's socket to `port` of this machine. Only
/// an open connection counts: one of an earlier test, on the same port by
/// chance, is in this list for a minute after its end.
#[cfg(unix)]
fn unread(port: u16) -> Option<usize> {
  const ESTABLISHED: &str = "01";
  let table = fs::read_to_string("/proc/self/net/tcp").unwrap();
  let to = format!("0100007F:{port:04X}");
  let sockets = table.lines().map(|line| line.split_whitespace().collect::<Vec<_>>());
  let mut sockets = sockets.filter(|fields| fields.get(2..4) == Some(&[to.as_str(), ESTABLISHED]));
  Some(sockets.next().map_or(0, |socket| {
    let (_, unread) = socket[4].split_once(':').unwrap();
    usize::from_str_radix(unread, 16).unwrap()
  }))
}

/// What comes before the device is up waits in the socket, but for 64 KiB.
#[test]
fn a_flood_waits_in_the_socket_until_the_device_is_up() {
  const SIZE: usize = 1000;
  let sent = Arc::new(AtomicU64::new(0));
  let gateway = Mini::start(None, flood(SIZE, Arc::clone(&sent)));
  let (run, script) = held_back(&gateway);
  // The gateway can send no more: the client has stopped reading.
  let last = stands_still(&run, &gateway, &sent);
  script.touch("go");
  // It goes on, for as long as the device takes it. The device is slower,
  // so packets are lost, but none comes twice or before its turn.
  let mut packet = [0; 2 * SIZE];
  let mut next = 0;
  wait("the flood goes on", || {
    let len = run.device.recv(&mut packet).unwrap();
    let number = number_of(&packet[..len]);
    assert!(len == SIZE && number >= next, "{number} after {next}");
    next = number + 1;
    (next > last + 1000).then_some(())
  });
  assert_eq!(run.tunnel.transport(), Some(Transport::Tls));
  run.disconnect();
  gateway.stop();
}

/// A slow device queues 32 packets, so none of these has to be lost,
/// however few the socketpair takes.
#[test]
fn nothing_that_came_before_the_device_was_up_is_lost() {
  const SIZE: usize = 15_900;
  const PACKETS: u64 = 32;
  let sent = Arc::new(AtomicU64::new(0));
  let gateway = Mini::start(None, burst(PACKETS, SIZE, Arc::clone(&sent)));
  let (run, script) = held_back(&gateway);
  stands_still(&run, &gateway, &sent);
  script.touch("go");
  let mut packet = vec![0; 2 * SIZE];
  for expected in 0..PACKETS {
    let len = run.device.recv(&mut packet).unwrap();
    assert_eq!((len, number_of(&packet[..len])), (SIZE, expected));
  }
  let statistics = run.wait("the count of all", || {
    let statistics = run.tunnel.statistics().unwrap();
    (statistics.rx_packets >= PACKETS).then_some(statistics)
  });
  let counted = (statistics.rx_packets, statistics.rx_bytes);
  assert_eq!(counted, (PACKETS, PACKETS * SIZE as u64));
  run.disconnect();
  gateway.stop();
}

const FULL: usize = 1400;
const MEASURED: Duration = Duration::from_secs(3);

/// How much `count` grows, by the clock and by the driver's processor time.
fn measured(what: &str, run: &Run, count: impl Fn() -> u64) {
  thread::sleep(Duration::from_millis(500));
  let (start, bytes, busy) = (Instant::now(), count(), run.processor_time());
  thread::sleep(MEASURED);
  let bits = (count() - bytes) as f64 * 8.0 / 1e9;
  let (elapsed, busy) = (start.elapsed(), run.processor_time() - busy);
  println!(
    "{what}: {:.2} Gbit/s, the driver's thread busy for {:.0}%: {:.2} Gbit/s per core",
    bits / elapsed.as_secs_f64(),
    100.0 * busy.as_secs_f64() / elapsed.as_secs_f64(),
    bits / busy.as_secs_f64()
  );
}

fn received(run: &Run) -> u64 {
  run.tunnel.statistics().unwrap().rx_bytes
}

/// Runs `job` on threads of their own while `measure` runs.
fn beside(jobs: [&(dyn Fn() + Sync); 2], done: &AtomicBool, measure: impl FnOnce()) {
  thread::scope(|scope| {
    for job in jobs {
      scope.spawn(|| {
        while !done.load(Ordering::Relaxed) {
          job();
        }
      });
    }
    measure();
    done.store(true, Ordering::Relaxed);
  });
}

fn device_reads(run: &Run) {
  let mut packet = [0; 2 * FULL];
  let _ = run.device.recv(&mut packet);
}

/// `cargo test --release -p gpst --test l3 throughput -- --ignored
/// --nocapture`
#[test]
#[ignore = "a measurement, for a release build"]
fn throughput() {
  for on_a_token in [false, true] {
    let library = if on_a_token { "rustls" } else { "OpenSSL" };
    let start = |gateway: &Mini| {
      let (spec, mut hooks, device) = client(gateway);
      hooks.client_cert = on_a_token.then(Token::working);
      device.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
      device.set_write_timeout(Some(Duration::from_millis(100))).unwrap();
      let run = Run::of(Tunnel::with_test_hooks(spec, hooks).unwrap(), device);
      run.carries(Transport::Tls);
      run
    };
    let gateway = Mini::start(None, flood(FULL, Arc::default()));
    let run = start(&gateway);
    beside(
      [&|| device_reads(&run), &thread::yield_now],
      &AtomicBool::new(false),
      || {
        measured(&format!("TLS with {library}, down"), &run, || received(&run));
      },
    );
    run.disconnect();
    gateway.stop();

    let count = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&count);
    let gateway = Mini::start(None, move |tls| {
      let mut buffer = vec![0; 1 << 14];
      while let Ok(len @ 1..) = tls.read(&mut buffer) {
        counted.fetch_add(len as u64, Ordering::Relaxed);
      }
    });
    let run = start(&gateway);
    let packet = numbered(0, FULL);
    let send = || drop(run.device.send(&packet));
    beside([&send, &thread::yield_now], &AtomicBool::new(false), || {
      measured(&format!("TLS with {library}, up"), &run, || {
        count.load(Ordering::Relaxed)
      });
    });
    run.disconnect();
    gateway.stop();
  }

  for suite in [
    Suite::Aes128CbcSha1,
    Suite::Aes256CbcSha256,
    Suite::Aes128Gcm16,
    Suite::Aes256Gcm16,
  ] {
    let esp = Esp::new(suite);
    let gateway = Mini::start(Some(&esp), |tls| while let Ok(1..) = tls.read(&mut [0; 4096]) {});
    let (spec, hooks, device) = client(&gateway);
    device.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    device.set_write_timeout(Some(Duration::from_millis(100))).unwrap();
    let run = Run::of(Tunnel::with_test_hooks(spec, hooks).unwrap(), device);
    let client = esp.answer_probe();
    run.carries(Transport::Esp);
    // Sealed before, since the gateway is slower than the client.
    let sealed = (2..400_000).map(|seq| esp.seal(seq, &numbered(0, FULL)));
    let sealed = sealed.collect::<Vec<_>>();
    let next = AtomicU64::new(0);
    let send = || {
      let datagram = sealed.get(next.fetch_add(1, Ordering::Relaxed) as usize);
      match datagram {
        Some(datagram) => drop(esp.socket.send_to(datagram, client)),
        None => thread::sleep(Duration::from_millis(1)),
      }
    };
    let start = Instant::now();
    beside([&send, &|| device_reads(&run)], &AtomicBool::new(false), || {
      let (bytes, busy) = (received(&run), run.processor_time());
      while next.load(Ordering::Relaxed) < sealed.len() as u64 {
        thread::sleep(Duration::from_millis(1));
      }
      let (elapsed, bits) = (start.elapsed(), (received(&run) - bytes) as f64 * 8.0 / 1e9);
      let busy = run.processor_time() - busy;
      println!(
        "ESP with {suite:?}, down: {:.2} Gbit/s, the driver's thread busy for {:.0}%: {:.2} Gbit/s per core",
        bits / elapsed.as_secs_f64(),
        100.0 * busy.as_secs_f64() / elapsed.as_secs_f64(),
        bits / busy.as_secs_f64()
      );
    });

    let count = AtomicU64::new(0);
    esp.socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let take = || {
      let mut datagram = [0; 2 * FULL];
      if let Ok(len) = esp.socket.recv(&mut datagram) {
        count.fetch_add(len as u64, Ordering::Relaxed);
      }
    };
    let packet = numbered(0, FULL);
    let send = || drop(run.device.send(&packet));
    beside([&send, &take], &AtomicBool::new(false), || {
      measured(&format!("ESP with {suite:?}, up"), &run, || {
        run.tunnel.statistics().unwrap().tx_bytes
      });
    });
    run.disconnect();
    gateway.stop();
  }
}
