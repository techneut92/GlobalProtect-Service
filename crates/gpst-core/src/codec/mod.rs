//! Encoders and decoders of what crosses the TLS connection. Each decoder is
//! a pure function of the bytes the gateway sent, or an incremental one fed
//! with them.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

pub mod gpst;
pub mod http;
pub mod tunnel_get;
pub mod xml;
