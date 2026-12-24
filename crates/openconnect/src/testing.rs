//! Hooks for the tests of this crate and of others, behind the `testing`
//! feature, which no normal build has.

use std::{
  ffi::CString,
  os::fd::{AsRawFd, BorrowedFd},
};

use crate::{ConnectEnd, Vpn, ffi};

/// Runs an attempt of `vpn` whose tunnel is up on `tun`, but whose connection
/// to the gateway is gone, as after a network loss: openconnect's main loop
/// starts with a reconnect. The caller keeps `tun` open.
pub fn run_mainloop(vpn: &Vpn, tun: BorrowedFd<'_>) -> ConnectEnd {
  vpn.attempt(|options| ffi::run_mainloop(options, tun.as_raw_fd()))
}

/// The split route as openconnect hands it to the vpnc-script; `None` for a
/// route openconnect discards, or one with a NUL.
pub fn split_route(route: &str) -> Option<String> {
  ffi::split_route(&CString::new(route).ok()?)
}

#[cfg(test)]
mod tests {
  #[test]
  fn split_route_is_the_c_normalisation() {
    assert_eq!(super::split_route("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
    assert_eq!(super::split_route("10.1\0.2.3/8"), None);
  }
}
