//! openconnect and the Rust engine against gp-testgw in the scenarios of
//! design §8.5, and the rules that compare them; what openconnect did there,
//! recorded; the golden vectors captured from it; and its own C for the replay
//! window, the MTU and NLB, as oracles.

pub mod build_id;
pub mod compare;
pub mod logs;
pub mod observed;
pub mod oracle;
pub mod reference;
pub mod rules;
pub mod run;
pub mod tun;
pub mod vectors;
pub mod watch;

pub use gp_testgw::matrix;
