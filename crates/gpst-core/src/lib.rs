//! The GlobalProtect tunnel as a sans-IO state machine: no sockets, no clock
//! and no random source of its own. This part holds its codecs and the pure
//! functions the machine is built from.

#![forbid(unsafe_code)]

pub mod codec;
pub mod config;
pub mod cookie;
pub mod esp;
pub mod failure;
pub mod form;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
pub mod ids;
pub mod line;
pub mod packet;
pub mod rng;
pub mod script_env;
pub mod settings;
pub mod time;
pub mod timers;
pub mod verify;

pub use config::{ClientOs, CoreConfig, HipConfig, IpFamily, Limits, VerifyPolicy};
pub use cookie::Cookie;
pub use failure::Failure;
pub use ids::{ConnId, TaskId, UdpGen};
pub use line::{Level, Line};
pub use packet::{Bytes, Packet};
pub use rng::{Rng, RngError};
pub use time::Time;
