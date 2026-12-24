//! The network of Windows for a tunnel of `gpst`. What to set is worked out by
//! pure functions, which build on every system so that their tests run on each.

pub mod dns;
pub mod plan;
pub mod route;
#[cfg(windows)]
pub mod wintun;
