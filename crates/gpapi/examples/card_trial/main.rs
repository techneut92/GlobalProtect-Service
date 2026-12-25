//! A trial for the owner of a smart card on Windows, once and by hand: can a
//! service sign with the card of the user, or does a program of the user have to
//! do it? In a PowerShell 7 window as administrator:
//!
//! - `card_trial list` shows the certificates of the user whose key is on a smart
//!   card and that can sign in, with a number. It opens no key.
//! - `card_trial try <number> --out <file>` asks for the PIN once and signs, as
//!   the user and then as a service under LocalSystem that it makes and removes.
//!   In between another process of the user signs without the PIN. That shows whether
//!   Windows keeps a PIN for one process, on which the process of the service for the
//!   calls to a card counts. It should fail, and costs no try of the PIN.
//! - `card_trial try --dry --out <file>` does the same without a card and without
//!   a service: a key in software that is not stored, and two more processes.
//!   `--fault <refuse|hang>-<user|service>` lets one of the two fail.
//! - `card_trial undo` removes the service, if anything left it.
//!
//! A card locks after a few wrong PINs. So the PIN goes to it no more often than
//! the program says before it asks for it, and at the first refusal everything
//! ends. What is signed is made here, and is of no use to anybody. The file has
//! no PIN, no name out of a certificate and no name of a key in it.
//!
//! It is never part of a package.

#[cfg(windows)]
mod console;
#[cfg(windows)]
mod memory;
#[cfg(windows)]
mod part;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod report;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod trial;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
  trial::main()
}

#[cfg(not(windows))]
fn main() {
  eprintln!("This trial is for Windows");
}
