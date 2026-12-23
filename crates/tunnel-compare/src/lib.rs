//! openconnect and the Rust engine against gp-testgw in the scenarios of
//! design §8.5, and the rules that compare them; the golden vectors captured
//! from openconnect; and openconnect's own C for the replay window, the MTU,
//! LZO and NLB, as oracles.

pub mod build_id;
pub mod compare;
pub mod logs;
pub mod oracle;
pub mod rules;
pub mod run;
pub mod tun;
pub mod vectors;
pub mod watch;

pub use gp_testgw::matrix;
