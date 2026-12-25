//! The network of Windows for a tunnel of `gpst`. What to set is worked out by
//! pure functions, which build on every system so that their tests run on each.

pub mod dns;
#[cfg(any(windows, test))]
pub mod folder;
#[cfg(any(windows, test))]
mod journal;
#[cfg(any(windows, test))]
pub mod machine;
#[cfg(windows)]
mod net;
pub mod plan;
pub mod route;
#[cfg(windows)]
pub mod wintun;
