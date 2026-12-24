//! What each client carries over TLS and over ESP, on one harness: the gateway
//! of gpst's own measurement (design §8.10), a socketpair in the place of the
//! tun, and the bytes counted at the device and at the gateway.
//!
//! `cargo test --release -p tunnel-compare --test throughput -- --ignored
//! --nocapture`

use std::{
  fs,
  io::Read as _,
  os::{fd::AsFd as _, unix::net::UnixDatagram},
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  thread::{self, JoinHandle},
  time::{Duration, Instant},
};

use gp_testgw::Suite;
use gpst::{Network, Spec, TestHooks, Tunnel};
use mini::{Esp, Mini, flood, numbered};
use openconnect::Vpn;
use tunnel_compare::run::COOKIE;
use tunnel_types::ConnectEnd;

#[allow(dead_code, reason = "gpst's other tests use the rest")]
#[path = "../../gpst/tests/l3/mini.rs"]
mod mini;

/// What `mini` takes from gpst's tests.
mod signer {
  use gpapi::testing::Issued;
  use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod};

  pub fn acceptor(issued: &Issued) -> SslAcceptorBuilder {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_private_key(&issued.key).unwrap();
    acceptor.set_certificate(&issued.cert).unwrap();
    acceptor
  }
}

const FULL: usize = 1400;
const MEASURED: Duration = Duration::from_secs(2);
const THREAD: &str = "carrier";

#[derive(Debug, Clone, Copy)]
enum Client {
  Openconnect,
  Engine,
}

/// A client whose attempt runs on the thread [`THREAD`].
struct Running {
  device: UnixDatagram,
  disconnect: Box<dyn Fn() + Sync>,
  thread: JoinHandle<ConnectEnd>,
}

fn start(client: Client, gateway: &Mini) -> Running {
  let (tun, device) = UnixDatagram::pair().unwrap();
  device.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
  device.set_write_timeout(Some(Duration::from_millis(100))).unwrap();
  let url = format!("https://127.0.0.1:{}/", gateway.port);
  let named = thread::Builder::new().name(THREAD.to_owned());
  let (disconnect, thread): (Box<dyn Fn() + Sync>, _) = match client {
    Client::Openconnect => {
      let vpn = Vpn::builder(&url, COOKIE)
        .user_agent("PAN GlobalProtect".to_owned())
        .ignore_tls_errors(true)
        .script("true".to_owned())
        .build()
        .unwrap();
      let vpn = Arc::new(vpn);
      let runner = Arc::clone(&vpn);
      let thread = named.spawn(move || openconnect::testing::run_mainloop(&runner, tun.as_fd()));
      (Box::new(move || vpn.disconnect()), thread)
    }
    Client::Engine => {
      let network = Network::Injected {
        fd: tun.into(),
        script: None,
      };
      let spec = Spec {
        ignore_tls_errors: true,
        ..Spec::new(url, COOKIE, network)
      };
      let tunnel = Arc::new(Tunnel::with_test_hooks(spec, TestHooks::default()).unwrap());
      let runner = Arc::clone(&tunnel);
      let thread = named.spawn(move || runner.connect(|_| ()));
      (Box::new(move || tunnel.disconnect()), thread)
    }
  };
  Running {
    device,
    disconnect,
    thread: thread.unwrap(),
  }
}

impl Running {
  /// How long the attempt's thread has run on a processor.
  fn processor_time(&self) -> Duration {
    for task in fs::read_dir("/proc/self/task").unwrap() {
      let task = task.unwrap().path();
      let name = fs::read_to_string(task.join("comm")).unwrap_or_default();
      if name.trim() == THREAD {
        let times = fs::read_to_string(task.join("schedstat")).unwrap();
        return Duration::from_nanos(times.split(' ').next().unwrap().parse().unwrap());
      }
    }
    panic!("the attempt ended");
  }

  /// One packet at the device, if one comes, counted in `bytes`.
  fn read(&self, bytes: &AtomicU64) {
    let mut packet = [0; 2 * FULL];
    if let Ok(len) = self.device.recv(&mut packet) {
      bytes.fetch_add(len as u64, Ordering::Relaxed);
    }
  }

  fn stop(self) {
    (self.disconnect)();
    assert_eq!(self.thread.join().unwrap(), ConnectEnd::Cancelled);
  }

  /// How much `bytes` grows while `jobs` run, after half a second of them.
  fn measure(&self, what: &str, bytes: &AtomicU64, jobs: [&(dyn Fn() + Sync); 2]) {
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
      for job in jobs {
        let done = &done;
        scope.spawn(move || {
          while !done.load(Ordering::Relaxed) {
            job();
          }
        });
      }
      let begun = Instant::now();
      while bytes.load(Ordering::Relaxed) == 0 && begun.elapsed() < Duration::from_secs(20) {
        thread::sleep(Duration::from_millis(1));
      }
      thread::sleep(Duration::from_millis(500));
      let (start, first, busy) = (Instant::now(), bytes.load(Ordering::Relaxed), self.processor_time());
      thread::sleep(MEASURED);
      let bits = (bytes.load(Ordering::Relaxed) - first) as f64 * 8.0 / 1e9;
      let (elapsed, busy) = (start.elapsed(), self.processor_time() - busy);
      done.store(true, Ordering::Relaxed);
      println!(
        "{what}: {:.2} Gbit/s, the thread busy for {:.0}%: {:.2} Gbit/s per core",
        bits / elapsed.as_secs_f64(),
        100.0 * busy.as_secs_f64() / elapsed.as_secs_f64(),
        bits / busy.as_secs_f64()
      );
      assert!(bits > 0.0, "{what}");
    });
  }
}

#[test]
#[ignore = "a measurement, for a release build"]
fn throughput() {
  for client in [Client::Openconnect, Client::Engine] {
    let gateway = Mini::start(None, flood(FULL, Arc::default()));
    let running = start(client, &gateway);
    let bytes = AtomicU64::new(0);
    running.measure(
      &format!("{client:?}, TLS, down"),
      &bytes,
      [&|| running.read(&bytes), &thread::yield_now],
    );
    running.stop();
    gateway.stop();

    let bytes = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&bytes);
    let gateway = Mini::start(None, move |tls| {
      let mut buffer = vec![0; 1 << 14];
      while let Ok(len @ 1..) = tls.read(&mut buffer) {
        counted.fetch_add(len as u64, Ordering::Relaxed);
      }
    });
    let running = start(client, &gateway);
    let packet = numbered(0, FULL);
    let send = || drop(running.device.send(&packet));
    running.measure(&format!("{client:?}, TLS, up"), &bytes, [&send, &thread::yield_now]);
    running.stop();
    gateway.stop();

    for suite in [
      Suite::Aes128CbcSha1,
      Suite::Aes256CbcSha256,
      Suite::Aes128Gcm16,
      Suite::Aes256Gcm16,
    ] {
      over_esp(client, suite);
    }
  }
}

fn over_esp(client: Client, suite: Suite) {
  let esp = Esp::new(suite);
  let gateway = Mini::start(Some(&esp), |tls| while let Ok(1..) = tls.read(&mut [0; 4096]) {});
  let running = start(client, &gateway);
  let address = esp.answer_probe();
  // Sealed before, since the gateway is slower than a client.
  let sealed: Vec<_> = (2..1_500_000).map(|seq| esp.seal(seq, &numbered(0, FULL))).collect();
  let next = AtomicU64::new(0);
  let send = || match sealed.get(next.fetch_add(1, Ordering::Relaxed) as usize) {
    Some(datagram) => drop(esp.socket.send_to(datagram, address)),
    None => thread::sleep(Duration::from_millis(1)),
  };
  let bytes = AtomicU64::new(0);
  running.measure(
    &format!("{client:?}, ESP {suite:?}, down"),
    &bytes,
    [&send, &|| running.read(&bytes)],
  );

  let bytes = AtomicU64::new(0);
  esp.socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
  let take = || {
    let mut datagram = [0; 2 * FULL];
    if esp.socket.recv(&mut datagram).is_ok() {
      bytes.fetch_add(FULL as u64, Ordering::Relaxed);
    }
  };
  let packet = numbered(0, FULL);
  let send = || drop(running.device.send(&packet));
  running.measure(&format!("{client:?}, ESP {suite:?}, up"), &bytes, [&send, &take]);
  running.stop();
  gateway.stop();
}
