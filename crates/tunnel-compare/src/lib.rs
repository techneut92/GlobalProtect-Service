//! The engine against gp-testgw in the scenarios of design §8.5, and the rules
//! that compare it with what the reference engine did there, recorded in
//! `reference/`; and the format of those files and of the golden vectors.

pub mod build_id;
pub mod compare;
pub mod logs;
pub mod observed;
pub mod reference;
pub mod rules;
pub mod run;
pub mod tun;
pub mod vectors;
pub mod watch;

pub use gp_testgw::matrix;
