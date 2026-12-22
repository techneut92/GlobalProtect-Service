//! The GPST frames that openconnect sent, captured in
//! `tests/vectors/frames.txt` (design §8.7): the engine's encoder gives the
//! same bytes, and its decoder reads them back.

mod common;

use std::path::Path;

use common::{field, hex};
use gpst_core::{
  Packet,
  codec::gpst::{self, Frame, FrameDecoder, HEADER_LEN, KEEPALIVE},
};

/// Each frame's header and packet, in the order sent.
fn frames() -> Vec<(Vec<u8>, Vec<u8>)> {
  let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/frames.txt");
  common::blocks(&common::read(&path))
    .iter()
    .map(|block| (hex(field(block, "header")), hex(field(block, "packet"))))
    .collect()
}

#[test]
fn frames_equal_openconnects_byte_for_byte() {
  let frames = frames();
  let ((keepalive, nothing), packets) = frames.split_last().unwrap();
  assert_eq!(keepalive[..], KEEPALIVE);
  assert!(nothing.is_empty());
  assert!(packets.iter().any(|(_, packet)| packet[0] >> 4 == 4));
  assert!(packets.iter().any(|(_, packet)| packet[0] >> 4 == 6));
  for (header, packet) in packets {
    assert_eq!(gpst::header(packet)[..], header[..]);
    let frame = gpst::encode(Packet::new(packet));
    assert_eq!(frame.data(), [&header[..], packet].concat());
  }
}

#[test]
fn openconnects_frames_decode_over_any_split() {
  let frames = frames();
  let stream: Vec<u8> = frames
    .iter()
    .flat_map(|(header, packet)| [&header[..], packet].concat())
    .collect();
  for size in [1, HEADER_LEN, 1000, stream.len()] {
    let mut decoder = FrameDecoder::new();
    let mut lines = Vec::new();
    let mut decoded = Vec::new();
    for part in stream.chunks(size) {
      decoder.feed(part);
      while let Some(frame) = decoder.next_frame(&mut lines).unwrap() {
        decoded.push(match frame {
          Frame::Data(packet) => packet.data().to_vec(),
          Frame::Keepalive => Vec::new(),
        });
      }
    }
    assert!(
      decoded.iter().eq(frames.iter().map(|(_, packet)| packet)),
      "reads of {size}"
    );
    assert_eq!(decoder.pending(), 0, "reads of {size}");
    let lines: Vec<&str> = lines.iter().map(|line| line.text.as_str()).collect();
    assert_eq!(lines, ["Got GPST DPD/keepalive response"], "reads of {size}");
  }
}
