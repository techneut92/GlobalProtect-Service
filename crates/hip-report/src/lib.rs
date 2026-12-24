//! The HIP report: what a gateway can ask about the protection of this machine.

#[cfg(any(windows, test))]
mod document;
// What it makes for Windows is made up, so a build for Windows does not have it.
#[cfg(unix)]
mod report;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use report::{HipArgs, report};
#[cfg(windows)]
pub use windows::{HipArgs, report, report_for, search_updates};
