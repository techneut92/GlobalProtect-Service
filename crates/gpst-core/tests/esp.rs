//! The ESP that openconnect sent, captured in `tests/vectors/esp/` (design
//! §8.7): every packet opens to its inner packet and seals back to the same
//! bytes, and the probes among them are the engine's own.

#[allow(dead_code)]
mod common;

use std::{
  collections::VecDeque,
  net::{IpAddr, Ipv4Addr},
};

use gpst_core::{
  Packet, Rng, RngError,
  esp::{Inbound, Outbound, Probe, Suite, keys::DirectionKeys},
};

fn hex(text: &str) -> Vec<u8> {
  (0..text.len())
    .step_by(2)
    .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
    .collect()
}

/// Gives the bytes it holds, then fails.
struct Queue(VecDeque<u8>);

impl Rng for Queue {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    if self.0.len() < out.len() {
      return Err(RngError);
    }
    out.iter_mut().for_each(|byte| *byte = self.0.pop_front().unwrap());
    Ok(())
  }
}

struct EspPacket {
  seq: u32,
  next_header: u8,
  inner: Vec<u8>,
  wire: Vec<u8>,
}

struct Vectors {
  suite: Suite,
  spi: u32,
  keys: DirectionKeys,
  packets: Vec<EspPacket>,
}

fn field<'a>(block: &[&'a str], name: &str) -> &'a str {
  block
    .iter()
    .find_map(|line| line.strip_prefix(name).and_then(|rest| rest.strip_prefix(' ')))
    .unwrap_or_else(|| panic!("no {name} in {block:?}"))
}

fn vectors(text: &str) -> Vectors {
  let blocks = common::blocks(text);
  let (head, packets) = blocks.split_first().unwrap();
  let name = field(head, "suite");
  let suite = Suite::ALL.into_iter().find(|suite| suite.name() == name).unwrap();
  let spi = u32::from_str_radix(field(head, "spi").trim_start_matches("0x"), 16).unwrap();
  let enc = hex(field(head, "enc-key"));
  let (enc, salt) = enc.split_at(suite.key_len());
  let mut keys = DirectionKeys {
    enc: enc.to_vec(),
    salt: [0; 4],
    mac: Vec::new(),
  };
  if suite.is_gcm() {
    keys.salt = salt.try_into().unwrap();
  } else {
    assert!(salt.is_empty());
    keys.mac = hex(field(head, "mac-key"));
  }
  let packets = packets
    .iter()
    .map(|block| EspPacket {
      seq: field(block, "seq").parse().unwrap(),
      next_header: field(block, "next-header").parse().unwrap(),
      inner: hex(field(block, "inner")),
      wire: hex(field(block, "wire")),
    })
    .collect();
  Vectors {
    suite,
    spi,
    keys,
    packets,
  }
}

fn all() -> Vec<Vectors> {
  let all: Vec<Vectors> = common::files("esp", "txt")
    .iter()
    .map(|file| vectors(&common::read(file)))
    .collect();
  for suite in Suite::ALL {
    assert!(
      all.iter().any(|vectors| vectors.suite == suite),
      "no vectors for {suite:?}"
    );
  }
  all
}

#[test]
fn every_vector_opens_to_its_inner_packet() {
  for vectors in all() {
    let suite = vectors.suite;
    let mut inbound = Inbound::new(suite, vectors.spi, &vectors.keys).unwrap();
    for packet in &vectors.packets {
      let opened = inbound.open(Packet::new(&packet.wire)).unwrap();
      assert_eq!(opened.seq, packet.seq, "{suite:?}");
      assert_eq!(opened.next_header, packet.next_header, "{suite:?}");
      assert_eq!(opened.packet.data(), packet.inner, "{suite:?}, packet {}", packet.seq);
    }
    assert_eq!(inbound.counts().packets, vectors.packets.len() as u64);
  }
}

#[test]
fn every_vector_seals_to_the_same_bytes_with_its_iv() {
  for vectors in all() {
    let suite = vectors.suite;
    let outbound = Outbound::new(suite, vectors.spi, &vectors.keys, &mut Queue(VecDeque::from([0; 16]))).unwrap();
    for packet in &vectors.packets {
      let iv = &packet.wire[8..8 + suite.iv_len()];
      let wire = outbound
        .seal_with_iv(Packet::new(&packet.inner), packet.next_header, packet.seq, iv)
        .unwrap();
      assert_eq!(wire.data(), packet.wire, "{suite:?}, packet {}", packet.seq);
    }
  }
}

/// CBC: only the first IV comes from the generator, and the chain gives
/// the rest as openconnect's GnuTLS build does. GCM: every IV comes from it.
#[test]
fn the_vectors_seal_in_sequence_as_openconnect_sent_them() {
  for vectors in all() {
    let suite = vectors.suite;
    let ivs: Vec<u8> = if suite.is_gcm() {
      vectors
        .packets
        .iter()
        .flat_map(|packet| packet.wire[8..16].to_vec())
        .collect()
    } else {
      vectors.packets[0].wire[8..24].to_vec()
    };
    let mut rng = Queue(ivs.into_iter().collect());
    let mut outbound = Outbound::new(suite, vectors.spi, &vectors.keys, &mut rng).unwrap();
    for packet in &vectors.packets {
      assert_eq!(outbound.next_seq(), u64::from(packet.seq));
      let wire = outbound
        .seal(
          Packet::new(&packet.inner),
          Some(packet.next_header),
          &mut rng,
          &mut Vec::new(),
        )
        .unwrap();
      assert_eq!(wire.data(), packet.wire, "{suite:?}, packet {}", packet.seq);
    }
    assert!(rng.0.is_empty());
  }
}

/// The first three packets are the bring-up probes, counter 0 to 2.
#[test]
fn the_captured_probes_are_the_engines() {
  for vectors in all() {
    let probe = Probe::new(
      vectors.suite,
      IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
      IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
    )
    .unwrap();
    for (counter, packet) in vectors.packets.iter().take(3).enumerate() {
      let built = probe.packet(counter as u32, &mut Queue(VecDeque::new()));
      assert_eq!(built.data(), packet.inner, "{:?}, probe {counter}", vectors.suite);
      assert_eq!(packet.next_header, probe.next_header());
    }
  }
}
