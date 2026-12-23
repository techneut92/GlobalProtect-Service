//! The driver against gp-testgw on loopback (design §8.4).
// They use processes and sockets of Unix. Windows gets its own part of them.
#![cfg(unix)]

mod certs;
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
