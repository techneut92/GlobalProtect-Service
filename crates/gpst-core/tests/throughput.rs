//! ESP throughput (design §8.10): seals and opens 100 MiB per suite and
//! prints the rate. Ignored by default; run it in release:
//! `cargo test -p gpst-core --release --test throughput -- --ignored --nocapture`.

use std::time::{Duration, Instant};

use gpst_core::{
  Packet, Rng, RngError,
  esp::{Inbound, Outbound, Suite, keys::DirectionKeys},
};

const TOTAL: usize = 100 << 20;
const PACKET: usize = 1400;

struct Counter(u64);

impl Rng for Counter {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    for byte in out {
      self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
      *byte = (self.0 >> 56) as u8;
    }
    Ok(())
  }
}

fn gbits(bytes: usize, time: Duration) -> f64 {
  bytes as f64 * 8.0 / time.as_secs_f64() / 1e9
}

#[test]
#[ignore = "a measurement; run in release"]
fn esp_throughput() {
  let inner: Vec<u8> = (0..PACKET).map(|at| if at == 0 { 0x45 } else { at as u8 }).collect();
  let count = TOTAL / PACKET;
  for suite in Suite::ALL {
    let keys = DirectionKeys {
      enc: vec![0x42; suite.key_len()],
      salt: [1, 2, 3, 4],
      mac: vec![0x24; suite.mac_key_len()],
    };
    let mut rng = Counter(1);
    let mut outbound = Outbound::new(suite, 1, &keys, &mut rng).unwrap();
    let mut inbound = Inbound::new(suite, 1, &keys).unwrap();
    let packets: Vec<Packet> = (0..count).map(|_| Packet::new(&inner)).collect();
    let mut lines = Vec::new();

    let start = Instant::now();
    let sealed: Vec<Packet> = packets
      .into_iter()
      .map(|packet| outbound.seal(packet, None, &mut rng, &mut lines).unwrap())
      .collect();
    let seal = start.elapsed();

    let start = Instant::now();
    for datagram in sealed {
      inbound.open(datagram).unwrap();
    }
    let open = start.elapsed();

    println!(
      "{:<20} seal {:>6.2} Gbit/s, open {:>6.2} Gbit/s ({count} packets of {PACKET} bytes)",
      suite.name(),
      gbits(count * PACKET, seal),
      gbits(count * PACKET, open)
    );
  }
}
