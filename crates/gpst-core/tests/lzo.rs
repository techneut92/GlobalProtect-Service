//! LZO streams and what openconnect's decoder makes of them, captured in
//! `tests/vectors/lzo.txt` (design §8.7): the engine's gives the same.

mod common;

use std::path::Path;

use common::{field, hex};
use gpst_core::esp::lzo;

fn fnv1a(bytes: &[u8]) -> u64 {
  bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
    (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
  })
}

#[test]
fn every_vector_decodes_as_openconnect_decoded_it() {
  let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/lzo.txt");
  let text = common::read(&path);
  let mut seen = Vec::new();
  for block in common::blocks(&text) {
    let name = field(&block, "case");
    let number = |name| field(&block, name).parse::<usize>().unwrap();
    let decoded = lzo::decode(
      &hex(field(&block, "stream")),
      &hex(field(&block, "after")),
      number("limit"),
    );
    assert_eq!(usize::from(decoded.errors), number("errors"), "{name}");
    assert_eq!(decoded.unread, number("unread"), "{name}");
    if block.iter().any(|line| line.starts_with("output-length ")) {
      assert_eq!(decoded.output.len(), number("output-length"), "{name}");
      let hash = format!("{:016x}", fnv1a(&decoded.output));
      assert_eq!(hash, field(&block, "output-fnv1a"), "{name}");
    } else {
      assert_eq!(decoded.output, hex(field(&block, "output")), "{name}");
    }
    seen.push(decoded.errors);
  }
  for errors in [
    0,
    lzo::INPUT_DEPLETED,
    lzo::OUTPUT_FULL,
    lzo::INVALID_BACKPTR,
    lzo::ERROR,
  ] {
    assert!(seen.contains(&errors), "no vector with errors {errors}");
  }
}
