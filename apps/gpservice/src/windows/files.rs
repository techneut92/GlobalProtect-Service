//! What a request names of Windows: no program, as the service runs none that a
//! caller chooses, and no file, as a certificate and its key come as bytes.

use std::io;

use gp_protocol::SecretBytes;

use super::Rejection;
use crate::caller::Caller;

/// A copy of a client certificate or key in memory, wiped when it is dropped.
pub type Sealed = SecretBytes;

pub(crate) fn sealed(bytes: &[u8]) -> io::Result<Sealed> {
  SecretBytes::new(bytes.to_vec()).map_err(io::Error::other)
}

pub(crate) fn contents(copy: &Sealed) -> io::Result<Vec<u8>> {
  Ok(copy.expose().to_vec())
}

/// Refused: there is no directory whose programs a request may name.
pub(super) fn trusted_script(script: &str, _caller: Caller) -> Result<String, Rejection> {
  Err(Rejection::Program {
    what: "vpnc-script",
    path: script.to_string(),
  })
}

/// None: a request may name no script.
pub(crate) fn vpnc_scripts() -> Vec<String> {
  Vec::new()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_copy_holds_the_same_bytes_and_shows_none() {
    let copy = sealed(b"KEY").unwrap();
    assert_eq!(contents(&copy).unwrap(), b"KEY");
    assert!(!format!("{copy:?}").contains("KEY"), "{copy:?}");
    assert!(sealed(&vec![0; SecretBytes::MAX_LEN + 1]).is_err());
  }

  #[test]
  fn no_script_is_offered_or_taken() {
    assert_eq!(vpnc_scripts(), [""; 0]);
    let refused = trusted_script(r"C:\Windows\System32\cmd.exe", Caller::fake(4242)).unwrap_err();
    assert!(refused.to_string().contains("cmd.exe is not allowed"), "{refused}");
  }
}
