//! The driver against gp-testgw on loopback (design §8.4).

mod certs;
// On Windows code writes the report, and most of these tests are about processes.
#[cfg_attr(windows, path = "windows/hip.rs")]
mod hip;
mod link;
mod load;
mod logging;
mod logs;
mod mini;
mod nlb;
mod proxy;
mod script;
mod signer;
mod support;
mod udp;
