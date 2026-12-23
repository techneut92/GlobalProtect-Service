//! The file with the user name and the password of a proxy (design §3.19,
//! §7.6), which no command line and no environment carries:
//!
//! ```text
//! # The sign-in to the proxy.
//! username = alice
//! password = correct horse = battery # staple
//! ```
//!
//! A value is all that follows the first `=`, as UTF-8, without the spaces and
//! tabs around it: a `#`, a `=`, a quote and a space in it are its own, and a
//! password that starts or ends with a space cannot be given. Only a whole line
//! can be a comment. Control characters are refused, and so is a file without
//! one of the two, with one of them twice, or with anything else.

use std::path::Path;

use crate::{
  InvalidProxy, Proxy, ProxyLogin,
  trusted_file::{self, Access, Anchor},
};

pub const PATH: &str = "/etc/gpservice/proxy-credentials";
const NAME: &str = "proxy-credentials";
const BLANK: [char; 2] = [' ', '\t'];

/// `proxy` with the login in [`PATH`], or without one when the file is not
/// there.
pub(crate) fn sign_in(proxy: Proxy, anchor: &Anchor) -> Result<Proxy, String> {
  match trusted_file::in_directory(anchor, NAME, Access::OwnerOnly) {
    Ok(None) => Ok(proxy),
    Ok(Some(text)) => with(proxy, &text),
    Err(why) => Err(why),
  }
  .map_err(|why| format!("Cannot use {PATH}: {why}"))
}

/// The proxy of the options `--proxy` and `--proxy-credentials` of a program
/// that `caller` runs. The text of an `Err` says which of them is wrong.
pub fn from_options(url: &str, credentials: Option<&Path>, caller: u32) -> Result<Proxy, String> {
  let proxy = Proxy::parse(url).map_err(|why| match why {
    InvalidProxy::LoginInUrl => format!("Cannot use --proxy: {why} but into a file for --proxy-credentials"),
    why => format!("Cannot use --proxy: {why}"),
  })?;
  let Some(path) = credentials else {
    return Ok(proxy);
  };
  trusted_file::named(path, caller)
    .and_then(|text| with(proxy, &text))
    .map_err(|why| format!("Cannot use {}: {why}", path.display()))
}

fn with(proxy: Proxy, text: &[u8]) -> Result<Proxy, String> {
  proxy.with_login(parse(text)?).map_err(|why| why.to_string())
}

fn parse(text: &[u8]) -> Result<ProxyLogin, String> {
  let text = std::str::from_utf8(text).map_err(|_| "it is not UTF-8")?;
  let (mut username, mut password) = (None, None);
  for (number, line) in (1..).zip(text.lines()) {
    let line = line.trim_matches(BLANK);
    if line.is_empty() || line.starts_with('#') {
      continue;
    }
    let bad = |why: &str| format!("line {number} {why}");
    let (key, value) = line
      .split_once('=')
      .ok_or_else(|| bad("is not \"username = ...\" or \"password = ...\""))?;
    let (key, value) = (key.trim_end_matches(BLANK), value.trim_start_matches(BLANK));
    let setting = match key.to_ascii_lowercase().as_str() {
      "username" => &mut username,
      "password" => &mut password,
      _ => return Err(bad("is not \"username = ...\" or \"password = ...\"")),
    };
    if value.contains(char::is_control) {
      return Err(bad("has a control character in it"));
    }
    if setting.replace(value).is_some() {
      return Err(bad("gives a setting for the second time"));
    }
  }
  let username = username.ok_or("it has no username")?;
  let password = password.ok_or("it has no password")?;
  Ok(ProxyLogin::new(username, password.to_owned()))
}

// These tests make files with the modes and owners of Unix.
#[cfg(all(test, unix))]
mod tests {
  use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
    sync::mpsc,
    thread,
    time::Duration,
  };

  use tempfile::TempDir;

  use super::*;

  const URL: &str = "http://proxy.example.com:3128";

  /// A directory of the user of the test, with a file of these contents that
  /// only the user can read.
  fn file(text: impl AsRef<[u8]>) -> (TempDir, PathBuf, u32) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("proxy-credentials");
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let owner = fs::metadata(&path).unwrap().uid();
    (directory, path, owner)
  }

  fn read(url: &str, text: impl AsRef<[u8]>) -> Result<Proxy, String> {
    let (_directory, path, owner) = file(text);
    from_options(url, Some(&path), owner).map_err(|why| {
      let why = why.strip_prefix(&format!("Cannot use {}: ", path.display()));
      why.expect("the file is named").to_owned()
    })
  }

  #[test]
  fn a_value_is_all_that_follows_the_first_equals_sign() {
    for (text, username, password) in [
      ("username = alice\npassword = hunter2\n", "alice", "hunter2"),
      ("password=hunter2\r\nUserName=alice", "alice", "hunter2"),
      (
        "# The proxy.\n\n \t# password = other\n \tusername\t=\talice \t\n\t\npassword = hunter2\t ",
        "alice",
        "hunter2",
      ),
      (
        "username = corp\\alice@example.com\npassword = a = b # c  d",
        "corp\\alice@example.com",
        "a = b # c  d",
      ),
      ("username = a\npassword = #1", "a", "#1"),
      ("username = a\npassword = =", "a", "="),
      ("username = \"a\"\npassword = 'b c'", "\"a\"", "'b c'"),
      ("username = Zoë\npassword = pä%41ss 密码 🔑", "Zoë", "pä%41ss 密码 🔑"),
      // Not a space or a tab, so it belongs to the password.
      ("username = a\npassword = b\u{a0}", "a", "b\u{a0}"),
      ("username = a\npassword =", "a", ""),
    ] {
      let proxy = read(URL, text).unwrap_or_else(|why| panic!("{text:?}: {why}"));
      let login = proxy.login().unwrap();
      assert_eq!((login.username(), login.password()), (username, password), "{text:?}");
    }
  }

  #[test]
  fn a_file_that_does_not_give_both_is_refused_without_repeating_it() {
    const NEITHER: &str = "is not \"username = ...\" or \"password = ...\"";
    let line = |number, why: &str| format!("line {number} {why}");
    for (text, why) in [
      (&b""[..], "it has no username".to_owned()),
      (b"username = alice", "it has no password".to_owned()),
      (b"password = hunter2", "it has no username".to_owned()),
      (
        b"username = alice\n#password = hunter2",
        "it has no password".to_owned(),
      ),
      (b"username = alice\nhunter2", line(2, NEITHER)),
      (b"username = alice\n\npasswort = hunter2", line(3, NEITHER)),
      (b"username = alice\npassword: hunter2", line(2, NEITHER)),
      (b"= hunter2", line(1, NEITHER)),
      (b"\xef\xbb\xbfusername = alice\npassword = hunter2", line(1, NEITHER)),
      (
        b"username = alice\npassword = hunter2\npassword = hunter2",
        line(3, "gives a setting for the second time"),
      ),
      (
        b"username = alice\npassword = hun\0ter2",
        line(2, "has a control character in it"),
      ),
      (
        b"username = alice\npassword = hun\tter2",
        line(2, "has a control character in it"),
      ),
      (
        b"username = alice\rpassword = hunter2",
        line(1, "has a control character in it"),
      ),
      (
        b"username = alice\npassword = hunter2\r\r\n",
        line(2, "has a control character in it"),
      ),
      (
        b"username = alice\npassword = hunter2\xe9",
        "it is not UTF-8".to_owned(),
      ),
      (b"username =\npassword = hunter2", "the user name is empty".to_owned()),
      (
        b"username = ali:ce\npassword = hunter2",
        "an HTTP proxy cannot get a user name with a colon in it".to_owned(),
      ),
    ] {
      assert_eq!(read(URL, text), Err(why), "{}", String::from_utf8_lossy(text));
    }
  }

  #[test]
  fn the_kind_of_the_proxy_decides_what_a_login_can_be() {
    let socks5 = "socks5://proxy.example.com:1080";
    for (password, refused) in [
      ("", Some("a SOCKS5 proxy takes no user name without a password")),
      (&"x".repeat(255), None),
      (
        &"x".repeat(256),
        Some("a SOCKS5 proxy takes a user name and a password of 1 to 255 bytes each"),
      ),
    ] {
      let proxy = read(socks5, format!("username = ali:ce\npassword = {password}"));
      assert_eq!(proxy.as_ref().err().map(String::as_str), refused, "{}", password.len());
      if let Ok(proxy) = proxy {
        assert_eq!(proxy.login().unwrap().password(), password);
      }
    }
  }

  #[test]
  fn a_named_file_is_of_its_caller_or_root_and_closed_to_the_rest() {
    let (directory, path, owner) = file("username = alice\npassword = hunter2");
    let read = |caller| from_options(URL, Some(&path), caller).map(|proxy| proxy.login().is_some());
    let refused = |why: &str| Err(format!("Cannot use {}: it {why}", path.display()));
    assert_eq!(read(owner), Ok(true));
    for mode in [0o400, 0o700] {
      fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
      assert_eq!(read(owner), Ok(true), "{mode:o}");
    }
    for (mode, why) in [
      (0o640, "is open to group or others, which mode 600 changes"),
      (0o604, "is open to group or others, which mode 600 changes"),
      (0o610, "is open to group or others, which mode 600 changes"),
      (0o620, "is writable by group or others"),
      (0o602, "is writable by group or others"),
    ] {
      fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
      assert_eq!(read(owner), refused(why), "{mode:o}");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    // To root it is still somebody else's, unless the test runs as root.
    if owner != 0 {
      assert_eq!(read(owner + 1), refused("is owned by neither you nor root"));
      assert_eq!(read(0), refused("is owned by neither you nor root"));
    }

    let link = directory.path().join("link");
    symlink(&path, &link).unwrap();
    for (path, why) in [
      (link, "it is a symbolic link"),
      (directory.path().to_owned(), "it is not a regular file"),
      (directory.path().join("none"), "it does not exist"),
      (path.join("none"), "cannot open it: Not a directory (os error 20)"),
      (PathBuf::from("a\0b"), "its path has a NUL character in it"),
    ] {
      let refused = from_options(URL, Some(&path), owner).unwrap_err();
      assert_eq!(refused, format!("Cannot use {}: {why}", path.display()));
    }
  }

  #[test]
  fn a_named_pipe_is_refused_without_a_wait_for_its_other_end() {
    let (directory, _, owner) = file("");
    let pipe = directory.path().join("pipe");
    trusted_file::make_pipe(&pipe);
    let why = format!("Cannot use {}: it is not a regular file", pipe.display());
    let (sender, answer) = mpsc::channel();
    // In a thread, so that an open that waits fails the test and does not hang it.
    thread::spawn(move || sender.send(from_options(URL, Some(&pipe), owner)));
    let answer = answer.recv_timeout(Duration::from_secs(10));
    assert_eq!(answer.expect("it waits for the other end"), Err(why));
  }

  #[test]
  fn an_option_that_is_wrong_is_named_and_not_repeated() {
    let (_directory, path, owner) = file("username = alice\npassword = hunter2");
    assert_eq!(from_options(URL, None, owner), Ok(Proxy::parse(URL).unwrap()));
    for (url, why) in [
      (
        "http://alice:hunter2@proxy.example.com:3128",
        "Cannot use --proxy: a user name and password do not go into the URL but into a file for --proxy-credentials",
      ),
      (
        "proxy.example.com:3128",
        "Cannot use --proxy: it does not start with http:// or socks5://",
      ),
    ] {
      for credentials in [None, Some(path.as_path())] {
        assert_eq!(from_options(url, credentials, owner).unwrap_err(), why);
      }
    }
  }
}
