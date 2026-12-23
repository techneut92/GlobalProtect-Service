//! The driver against gp-testgw on loopback (design §8.4).

mod certs;
// The report of Windows comes later, and is no program that a test can replace.
#[cfg(unix)]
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
