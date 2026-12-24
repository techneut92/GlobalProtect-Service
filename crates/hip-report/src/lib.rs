//! The HIP report: what a gateway can ask about the protection of this machine.

// Nothing reads a Windows machine yet.
#[cfg(test)]
mod document;
// What it makes for Windows is made up, so a build for Windows does not have it.
#[cfg(unix)]
mod report;

#[cfg(unix)]
pub use report::{HipArgs, report};
