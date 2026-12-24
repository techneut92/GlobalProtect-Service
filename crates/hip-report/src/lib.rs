//! The HIP report: what a gateway can ask about the protection of this machine.

// What it makes for Windows is made up, so a build for Windows does not have it.
#[cfg(unix)]
mod report;

#[cfg(unix)]
pub use report::{HipArgs, report};
