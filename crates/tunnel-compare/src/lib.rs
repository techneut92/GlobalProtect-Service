//! openconnect against gp-testgw in the scenarios of design §8.5, for the
//! baseline the Rust engine is compared with; the golden vectors captured
//! from openconnect; and openconnect's own C for the replay window, the MTU,
//! LZO and NLB, as oracles.

pub mod build_id;
pub mod logs;
pub mod oracle;
pub mod run;
pub mod tun;
pub mod vectors;

pub use gp_testgw::matrix;
