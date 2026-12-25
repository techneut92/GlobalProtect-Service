//! Who calls the service. The front of the service asks the system for it, and
//! never the message.

use std::fmt;

/// The user behind a call. Callers with the same `uid` are the same user,
/// whatever rights each has, so a caller is not compared as a whole.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Caller {
  /// On Windows, the number this process gave the user's SID, never 0.
  pub uid: u32,
  #[cfg(windows)]
  sid: &'static str,
  #[cfg(windows)]
  admin: bool,
}

impl Caller {
  /// The user of `sid`, in its text form. `admin`: the Administrators group is
  /// enabled in the token of the caller, as it is for SYSTEM.
  #[cfg(windows)]
  pub(crate) fn new(sid: &str, admin: bool) -> Self {
    use std::sync::{Mutex, PoisonError};

    // What the engine and the token logins are given is a number, and two
    // users may never share one. A SID is kept once, for the life of the process.
    static SIDS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let mut sids = SIDS.lock().unwrap_or_else(PoisonError::into_inner);
    let at = sids.iter().position(|known| *known == sid).unwrap_or_else(|| {
      sids.push(String::leak(sid.to_owned()));
      sids.len() - 1
    });
    Self {
      uid: at as u32 + 1,
      sid: sids[at],
      admin,
    }
  }

  /// A user of the tests, of which 0 is privileged on every system.
  #[cfg(test)]
  pub(crate) fn fake(uid: u32) -> Self {
    Self {
      uid,
      #[cfg(windows)]
      sid: String::leak(format!("S-1-5-21-1-2-3-{uid}")),
      #[cfg(windows)]
      admin: uid == 0,
    }
  }

  /// The SID of the user, in its text form. It names a person, so it goes into
  /// no log.
  #[cfg(windows)]
  pub(crate) fn sid(self) -> &'static str {
    self.sid
  }

  /// Whether the caller may see and end the attempt of any user: root, or on
  /// Windows an elevated administrator.
  pub(crate) fn privileged(self) -> bool {
    #[cfg(unix)]
    return self.uid == 0;
    #[cfg(windows)]
    self.admin
  }
}

/// For the log. On Windows the number tells users apart, and only until the
/// service starts again.
impl fmt::Display for Caller {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    #[cfg(unix)]
    return write!(f, "uid {}", self.uid);
    #[cfg(windows)]
    {
      let rights = if self.admin { " (administrator)" } else { "" };
      write!(f, "user {}{rights}", self.uid)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_log_has_a_number_for_the_user() {
    let expected = if cfg!(unix) { "uid 4242" } else { "user 4242" };
    assert_eq!(Caller::fake(4242).to_string(), expected);
    assert!(!Caller::fake(4242).privileged());
    assert!(Caller::fake(0).privileged());
  }

  #[cfg(windows)]
  #[test]
  fn a_user_is_the_same_one_elevated_or_not_and_nobody_else() {
    let (alice, bob) = ("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002");
    let normal = Caller::new(alice, false);
    let other = Caller::new(bob, false);
    let elevated = Caller::new(&String::from(alice), true);
    assert_eq!(normal.uid, elevated.uid);
    assert_ne!(normal.uid, other.uid);
    assert!(normal.uid != 0 && other.uid != 0);
    assert_eq!((normal.privileged(), elevated.privileged()), (false, true));
    assert_eq!((elevated.sid(), other.sid()), (alice, bob));
    assert_eq!(elevated.to_string(), format!("{normal} (administrator)"));
    assert!(!elevated.to_string().contains("S-1"), "{elevated}");
  }
}
