//! The reader of `/etc/gpservice/tunnel.conf` and the choice an attempt gets
//! from it (design §4.5, §4.6). It logs nothing: the caller gets the warnings,
//! which name a line and what it may hold, never what it holds.

use std::fmt;

pub use crate::trusted_file::Anchor;
use crate::{
  Engine, InvalidProxy, Proxy, RekeyPolicy, proxy_credentials,
  trusted_file::{self, Access},
};

pub const PATH: &str = "/etc/gpservice/tunnel.conf";
const NAME: &str = "tunnel.conf";

/// What a user can do about a gateway that the native engine cannot serve.
/// The app's choice goes before the file's `engine`, so it comes first here.
/// A `gateways` line can keep the file's `engine` from this gateway.
pub const TO_USE_OPENCONNECT: &str = "To connect, choose the openconnect engine in the app. If the app makes no \
                                      choice, set engine = openconnect in /etc/gpservice/tunnel.conf, with this \
                                      gateway in its gateways line if there is one";

/// The same for an attempt with a proxy, which openconnect would refuse.
pub const TO_USE_OPENCONNECT_WITHOUT_PROXY: &str = "To connect, take the proxy out and change to the openconnect \
                                                    engine, which cannot use one";

/// What the file says; the default is what a machine without one has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineSettings {
  pub rekey: Option<RekeyPolicy>,
  /// `engine = openconnect` is in the file, which does nothing any more.
  pub openconnect: bool,
  /// `native = off` is, which does nothing either.
  pub native_off: bool,
}

/// What the request of an attempt asks for; None leaves it to the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requested {
  pub engine: Option<Engine>,
  pub rekey: Option<RekeyPolicy>,
}

/// What decided the rekey policy or the proxy of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
  Default,
  File,
  Request,
  CommandLine,
}

impl fmt::Display for Source {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Source::Default => "the default",
      Source::File => "tunnel.conf",
      Source::Request => "the request",
      Source::CommandLine => "the command line",
    })
  }
}

/// The proxy of one attempt, for its sign-in and its tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenProxy {
  pub proxy: Proxy,
  pub from: Source,
}

/// The engine and the rekey policy of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
  pub engine: Engine,
  pub rekey: RekeyPolicy,
  pub rekey_from: Source,
  /// The request or the file asks for openconnect, which no attempt gets.
  pub asked_openconnect: bool,
}

impl fmt::Display for Choice {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let Choice {
      engine,
      rekey,
      rekey_from,
      asked_openconnect: _,
    } = self;
    write!(f, "{engine}, rekey {rekey} (from {rekey_from})")
  }
}

impl EngineSettings {
  /// The choice for an attempt whose request asked for `requested`: the native
  /// engine, whatever the request and the file say.
  pub fn choose(&self, requested: Requested) -> Choice {
    let (rekey, rekey_from) = match (requested.rekey, self.rekey) {
      (Some(rekey), _) => (rekey, Source::Request),
      (None, Some(rekey)) => (rekey, Source::File),
      (None, None) => (RekeyPolicy::default(), Source::Default),
    };
    // The request went before `engine` in the file, and `native = off` before
    // both.
    let asked_openconnect = match requested.engine {
      Some(engine) => engine == Engine::Openconnect,
      None => self.openconnect,
    };
    Choice {
      engine: Engine::Native,
      rekey,
      rekey_from,
      asked_openconnect: asked_openconnect || self.native_off,
    }
  }
}

/// The settings of the engines in the file and what to warn about. A file that
/// is not trusted gives no setting at all; one that is not there gives no
/// warning.
pub fn read(anchor: &Anchor) -> (EngineSettings, Vec<String>) {
  match contents(anchor) {
    Ok(text) => parse(&text),
    Err(warning) => (EngineSettings::default(), vec![warning]),
  }
}

/// The text of the file, empty when it is not there. `Err` is the warning
/// about one that is not trusted.
fn contents(anchor: &Anchor) -> Result<String, String> {
  match trusted_file::in_directory(anchor, NAME, Access::ReadableByAll) {
    // Some editors start a file with a byte order mark, which would hide a
    // proxy on the first line.
    Ok(text) => Ok(text.map_or_else(String::new, |text| {
      let text = String::from_utf8_lossy(&text);
      text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned()
    })),
    Err(why) => Err(format!(
      "Ignoring {PATH}: {why}. None of its settings count, a proxy included"
    )),
  }
}

impl ChosenProxy {
  /// The proxy that the request or the command line gives, or else that of the
  /// file, and what to warn about. An attempt asks for it before its sign-in,
  /// which goes through the proxy as well, and fails with the text of an `Err`:
  /// without the proxy its traffic would go where nobody wanted it.
  pub fn choose(
    anchor: &Anchor,
    given: Option<Proxy>,
    command_line: bool,
  ) -> Result<(Option<ChosenProxy>, Vec<String>), String> {
    let in_file = read_proxy(anchor);
    let Some(proxy) = given else {
      let (proxy, warnings) = in_file?;
      let from = Source::File;
      return Ok((proxy.map(|proxy| ChosenProxy { proxy, from }), warnings));
    };
    let from = if command_line {
      Source::CommandLine
    } else {
      Source::Request
    };
    let (in_file, mut warnings) = match in_file {
      Ok((proxy, warnings)) => (proxy.is_some(), warnings),
      Err(why) => (true, vec![why]),
    };
    if in_file {
      warnings.push(format!("The proxy in {PATH} does not count, as {from} names one"));
    }
    Ok((Some(ChosenProxy { proxy, from }), warnings))
  }
}

/// The proxy of the file, with the login in [`proxy_credentials::PATH`], and
/// what to warn about. A file that is not trusted names no proxy, as it gives
/// no other setting.
fn read_proxy(anchor: &Anchor) -> Result<(Option<Proxy>, Vec<String>), String> {
  let text = match contents(anchor) {
    Ok(text) => text,
    Err(warning) => return Ok((None, vec![warning])),
  };
  let proxy = proxy(&text).map_err(|why| format!("Cannot use the proxy in {PATH}: {why}"))?;
  let proxy = proxy
    .map(|proxy| proxy_credentials::sign_in(proxy, anchor))
    .transpose()?;
  Ok((proxy, Vec::new()))
}

/// A carriage return of its own ends a line too. Otherwise it would hide what
/// follows it in a comment, a proxy included.
fn lines(text: &str) -> impl Iterator<Item = &str> {
  text.lines().flat_map(|line| line.split('\r'))
}

/// The proxy in `text`: of its last `proxy` line, as with every setting. One
/// bad line spoils it, and so does one that may be meant for a proxy and cannot
/// be read as one.
fn proxy(text: &str) -> Result<Option<Proxy>, String> {
  const NAME: &str = "proxy";
  let mut proxy = None;
  for (number, line) in (1..).zip(lines(text)) {
    if !may_name_a_proxy(line) {
      continue;
    }
    let value = line
      .split_once('=')
      .filter(|(key, _)| key.trim().eq_ignore_ascii_case(NAME) && !has_a_break(line))
      .map(|(_, value)| value)
      .ok_or_else(|| {
        format!("line {number} is not \"{NAME} = http://host:port\" or \"{NAME} = socks5://host:port\"")
      })?;
    // In a URL a # is a mistake to name, not the start of a comment.
    let comment = value
      .match_indices('#')
      .map(|(at, _)| at)
      .find(|&at| value[..at].ends_with(char::is_whitespace));
    let url = value[..comment.unwrap_or(value.len())].trim();
    proxy = Some(Proxy::parse(url).map_err(|why| match why {
      InvalidProxy::LoginInUrl => format!("{why} but into {}", proxy_credentials::PATH),
      why => why.to_string(),
    })?);
  }
  Ok(proxy)
}

/// Whether `line` has the word proxy where a setting has its name, whatever is
/// around or between its letters, or a name with a character that belongs in
/// none: a damaged file, or one in UTF-16, must not lose its proxy unseen. What
/// some programs show as a new line can also hide one in a comment or behind
/// another setting.
fn may_name_a_proxy(line: &str) -> bool {
  let has_the_word = |text: &str| {
    let letters: String = text.chars().filter(char::is_ascii_alphabetic).collect();
    letters.to_ascii_lowercase().contains("proxy")
  };
  let name = line.split(['=', '#']).next().unwrap_or_default().trim();
  let readable = name.chars().all(|c| c == '\t' || (' '..='~').contains(&c));
  has_the_word(name) || !readable || (has_a_break(line) && has_the_word(line))
}

/// Whether `line`, one of [`lines`], has a character in it that ends a line for
/// some programs, or that no text has.
fn has_a_break(line: &str) -> bool {
  line.contains(|c: char| c != '\t' && c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// The settings in `text` and a warning for each line that does not count.
fn parse(text: &str) -> (EngineSettings, Vec<String>) {
  let mut settings = EngineSettings::default();
  let mut warnings = Vec::new();
  let mut seen: Vec<String> = Vec::new();
  for (number, line) in (1..).zip(lines(text)) {
    let line = line.split('#').next().unwrap_or_default().trim().to_lowercase();
    if line.is_empty() {
      continue;
    }
    let mut warn = |what: &str| warnings.push(format!("{PATH}, line {number}: {what}"));
    let Some((key, value)) = line.split_once('=') else {
      warn("ignored, as it is not \"key = value\"");
      continue;
    };
    let (key, value) = (key.trim(), value.trim());
    let taken = match key {
      // Up to 1.8 they could choose openconnect.
      "engine" | "gateways" | "native" => {
        match key {
          "engine" => settings.openconnect = value == "openconnect",
          "native" => settings.native_off = value == "off",
          _ => {}
        }
        warn(&format!(
          "{key} does nothing any more, as every tunnel runs on the native engine; remove the line"
        ));
        continue;
      }
      "rekey" => rekey(value).map(|rekey| settings.rekey = Some(rekey)),
      // For `ChosenProxy`.
      "proxy" => Ok(()),
      _ => Err("the settings are rekey and proxy"),
    };
    match taken {
      Ok(()) if seen.iter().any(|earlier| earlier == key) => warn("this setting was there before; this one counts"),
      Ok(()) => seen.push(key.to_string()),
      Err(expected) => warn(&format!("ignored; {expected}")),
    }
  }
  (settings, warnings)
}

fn rekey(value: &str) -> Result<RekeyPolicy, &'static str> {
  let named = [
    RekeyPolicy::OnLoss,
    RekeyPolicy::Gateway,
    RekeyPolicy::Lifetime,
    RekeyPolicy::Off,
  ]
  .into_iter()
  .find(|policy| policy.to_string() == value);
  named
    .or_else(|| RekeyPolicy::every(value.parse().ok()?))
    .ok_or("rekey is on-loss, gateway, lifetime, off or a number of seconds from 60 to 86400")
}

#[cfg(test)]
mod tests {
  use std::{
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::Duration,
  };

  use tempfile::TempDir;

  use super::*;
  use crate::{ProxyKind, ProxyLogin};

  fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
  }

  /// A tree that stands in for `/`, owned by the user of the test.
  struct Tree {
    root: TempDir,
    anchor: Anchor,
  }

  impl Tree {
    fn new() -> Tree {
      let root = tempfile::tempdir().unwrap();
      let anchor = Anchor {
        root: root.path().to_path_buf(),
        owner: fs::metadata(root.path()).unwrap().uid(),
      };
      let tree = Tree { root, anchor };
      fs::create_dir_all(tree.path("etc/gpservice")).unwrap();
      for directory in ["", "etc", "etc/gpservice"] {
        chmod(&tree.path(directory), 0o755);
      }
      tree
    }

    fn with(text: impl AsRef<[u8]>) -> Tree {
      let tree = Tree::new();
      fs::write(tree.file(), text).unwrap();
      chmod(&tree.file(), 0o644);
      tree
    }

    fn path(&self, relative: &str) -> PathBuf {
      self.root.path().join(relative)
    }

    fn file(&self) -> PathBuf {
      self.path("etc/gpservice/tunnel.conf")
    }

    /// The reason of a file that gives nothing.
    fn refused(&self) -> String {
      let (settings, warnings) = read(&self.anchor);
      assert_eq!(settings, EngineSettings::default());
      let [warning] = &warnings[..] else {
        panic!("{warnings:?}");
      };
      let why = warning.strip_prefix("Ignoring /etc/gpservice/tunnel.conf: ").unwrap();
      let (why, rest) = why.split_once(". ").unwrap();
      assert_eq!(rest, "None of its settings count, a proxy included");
      why.to_string()
    }
  }

  const PROXY: &str = "proxy = http://proxy.example.com:3128";

  impl Tree {
    fn credentials(&self) -> PathBuf {
      self.path("etc/gpservice/proxy-credentials")
    }

    /// The same machine with a login for its proxy.
    fn signed_in(self) -> Tree {
      fs::write(self.credentials(), "username = alice\npassword = hunter2\n").unwrap();
      chmod(&self.credentials(), 0o600);
      self
    }
  }

  /// The settings in `text`, which gives no warning.
  fn settings(text: &str) -> EngineSettings {
    let (settings, warnings) = read(&Tree::with(text).anchor);
    assert_eq!(warnings, [""; 0], "{text}");
    settings
  }

  /// What a file with `rekey = off` alone says.
  fn rekey_off() -> EngineSettings {
    EngineSettings {
      rekey: Some(RekeyPolicy::Off),
      ..EngineSettings::default()
    }
  }

  #[test]
  fn every_setting_is_read() {
    let text = "# When to fetch new keys.\r\n\n\t ReKey=  OFF # for now\r\nproxy = http://proxy.example.com:3128";
    assert_eq!(settings(text), rekey_off());
    assert_eq!(settings("REKEY = Off"), rekey_off());
    let seconds = |seconds| RekeyPolicy::Interval(Duration::from_secs(seconds));
    for (value, policy) in [
      ("on-loss", RekeyPolicy::OnLoss),
      ("gateway", RekeyPolicy::Gateway),
      ("lifetime", RekeyPolicy::Lifetime),
      ("off", RekeyPolicy::Off),
      ("60", seconds(60)),
      ("86400", seconds(86_400)),
    ] {
      assert_eq!(settings(&format!("rekey = {value}")).rekey, Some(policy), "{value}");
    }
  }

  #[test]
  fn a_carriage_return_of_its_own_ends_a_line() {
    assert_eq!(settings("# the old one\rrekey = off\r"), rekey_off());
    let (settings, warnings) = read(&Tree::with("# old\rmotor = 1\r\nrekey = soon\rrekey = off").anchor);
    assert_eq!(settings, rekey_off());
    let [motor, rekey] = &warnings[..] else {
      panic!("{warnings:?}");
    };
    assert!(
      motor.ends_with(", line 2: ignored; the settings are rekey and proxy"),
      "{motor}"
    );
    assert!(rekey.contains(", line 3: ignored; rekey is"), "{rekey}");
  }

  #[test]
  fn a_missing_or_empty_file_gives_the_defaults_without_a_warning() {
    let quiet = (EngineSettings::default(), Vec::new());
    let tree = Tree::new();
    assert_eq!(read(&tree.anchor), quiet);
    // Nothing is wrong with a machine without the file, whatever its directory.
    chmod(&tree.path("etc/gpservice"), 0o775);
    assert_eq!(read(&tree.anchor), quiet);
    chmod(&tree.path("etc/gpservice"), 0o755);
    fs::remove_dir(tree.path("etc/gpservice")).unwrap();
    assert_eq!(read(&tree.anchor), quiet);
    assert_eq!(read(&Tree::with("").anchor), quiet);
    assert_eq!(read(&Tree::with("# rekey = off\n").anchor), quiet);
  }

  #[test]
  fn a_bad_line_is_ignored_with_a_warning_that_does_not_repeat_it() {
    for bad in [
      "rekey = hunter2",
      "rekey =",
      "rekey = \"off\"",
      "rekey = off gateway",
      "rekey: off",
      "motor = hunter2",
      "hunter2",
      "= hunter2",
      "rekey = 59",
      "rekey = 86401",
      "rekey = -60",
      "rekey = 18446744073709551616",
      "rekey = soon\u{1b}[31m",
      "rekey = openconnect",
      "rekey\0= off",
    ] {
      let (settings, warnings) = read(&Tree::with(format!("\n{bad}\nrekey = off\n")).anchor);
      assert_eq!(settings, rekey_off(), "{bad:?}");
      let [warning] = &warnings[..] else {
        panic!("{bad:?}: {warnings:?}");
      };
      assert!(
        warning.starts_with("/etc/gpservice/tunnel.conf, line 2: ignored"),
        "{warning}"
      );
      assert!(
        !warning.contains("hunter2") && !warning.contains(char::is_control),
        "{warning:?}"
      );
    }
    // A byte that is not UTF-8 spoils its own line only.
    let (settings, warnings) = read(&Tree::with(b"# caf\xe9\nrekey = \xe9\nrekey = off\n").anchor);
    assert_eq!(settings, rekey_off());
    assert_eq!(warnings.len(), 1);
  }

  #[test]
  fn an_old_choice_of_an_engine_does_nothing_but_warn_with_its_line() {
    for (line, key, asks) in [
      ("engine = openconnect", "engine", true),
      ("\tENGINE = OpenConnect # for now", "engine", true),
      ("engine = native", "engine", false),
      ("engine = hunter2", "engine", false),
      ("gateways = vpn1.example.com", "gateways", false),
      ("gateways =", "gateways", false),
      ("native = off", "native", true),
      ("native = allowed", "native", false),
    ] {
      let (settings, warnings) = read(&Tree::with(format!("# the office\n{line}\nrekey = off\n")).anchor);
      assert_eq!(settings.rekey, Some(RekeyPolicy::Off), "{line}");
      let warning = format!(
        "/etc/gpservice/tunnel.conf, line 2: {key} does nothing any more, as every tunnel runs on the native engine; \
         remove the line"
      );
      assert_eq!(warnings, [warning], "{line}");
      let choice = settings.choose(Requested::default());
      assert_eq!(
        (choice.engine, choice.asked_openconnect),
        (Engine::Native, asks),
        "{line}"
      );
    }
    let (_, warnings) = read(&Tree::with("engine = openconnect\ngateways = vpn1.example.com\nnative = off\n").anchor);
    assert_eq!(warnings.len(), 3, "one for each line: {warnings:?}");
  }

  #[test]
  fn the_proxy_line_is_read_as_a_url() {
    let machine = |text: &str| read_proxy(&Tree::with(text).anchor);
    let none = Ok((None, Vec::new()));
    assert_eq!(read_proxy(&Tree::new().anchor), none);
    for text in [
      "",
      "engine = native",
      "#proxy = http://p:1",
      "  # proxy = x",
      "http = proxy",
    ] {
      assert_eq!(machine(text), none, "{text}");
    }
    for (text, url) in [
      (PROXY, "http://proxy.example.com:3128"),
      (
        "engine = native\r\n\t Proxy=socks5://[2001:db8::7]:1080\t# the office\r\nrekey = off",
        "socks5://[2001:db8::7]:1080",
      ),
      (
        "PROXY = http://Proxy.example.com:3128 #",
        "http://Proxy.example.com:3128",
      ),
      ("\u{feff}proxy = http://p:1\nengine = native", "http://p:1"),
      // A carriage return of its own ends a line too.
      ("# a\rproxy = http://p:1", "http://p:1"),
      ("engine = native\rproxy = http://p:1", "http://p:1"),
      ("proxy = http://p:1\rengine = native\r", "http://p:1"),
      ("proxy = http://p:1\r\r\nengine = native", "http://p:1"),
      // As with every setting, the last line counts.
      ("proxy = http://a:1\nproxy = socks5://b:2", "socks5://b:2"),
    ] {
      let (proxy, warnings) = machine(text).unwrap();
      let proxy = proxy.unwrap_or_else(|| panic!("{text}"));
      assert_eq!((proxy.to_string().as_str(), proxy.login()), (url, None), "{text}");
      assert_eq!(warnings, [""; 0]);
      let (settings, warnings) = read(&Tree::with(text).anchor);
      assert_eq!(settings.rekey.is_some(), text.contains("rekey"));
      let expected = text.matches("\nproxy").count() + text.matches("engine").count();
      assert_eq!(warnings.len(), expected, "{warnings:?}");
    }
    let socks5 = Tree::with("proxy = socks5://p:1").signed_in();
    let (proxy, _) = read_proxy(&socks5.anchor).unwrap();
    assert_eq!(proxy.unwrap().kind(), ProxyKind::Socks5);
  }

  /// Unlike every other setting: without it the traffic would go past the
  /// proxy.
  #[test]
  fn a_bad_proxy_line_is_an_error_that_does_not_repeat_it() {
    const SCHEME: &str = "it does not start with http:// or socks5://";
    const PORT: &str = "its host has to be followed by a port from 1 to 65535 and nothing else";
    const HOST: &str = "its host is not a name, an IPv4 address or an IPv6 address in brackets";
    const LOGIN: &str = "a user name and password do not go into the URL but into /etc/gpservice/proxy-credentials";
    for (bad, why) in [
      ("proxy = http://alice:hunter2@proxy.example.com:3128", LOGIN),
      ("proxy = http://alice:hunter2#1@proxy.example.com:3128", LOGIN),
      ("proxy = http://alice:3128#hunter2", PORT),
      ("proxy =", SCHEME),
      ("proxy = # http://proxy.example.com:3128", SCHEME),
      ("proxy = off", SCHEME),
      ("proxy = proxy.example.com:3128", SCHEME),
      ("proxy = HTTP://proxy.example.com:3128", SCHEME),
      ("proxy = https://proxy.example.com:3128", SCHEME),
      ("proxy = \"http://proxy.example.com:3128\"", SCHEME),
      ("proxy = = http://proxy.example.com:3128", SCHEME),
      ("proxy = http://proxy.example.com", PORT),
      ("proxy = http://proxy.example.com:3128/", PORT),
      ("proxy = http://a:1 http://b:1", PORT),
      ("proxy = http://a b:1", HOST),
    ] {
      let why = format!("Cannot use the proxy in /etc/gpservice/tunnel.conf: {why}");
      // Neither a good line nor a login that is there makes up for it.
      for text in [
        bad.to_owned(),
        format!("# the office\r{bad}"),
        format!("{bad}\n{PROXY}"),
        format!("{PROXY}\n{bad}\nengine = native"),
      ] {
        for tree in [Tree::with(&text), Tree::with(&text).signed_in()] {
          assert_eq!(read_proxy(&tree.anchor), Err(why.clone()), "{text:?}");
        }
      }
      assert!(!why.contains("hunter2") && !why.contains("example.com"), "{why}");
    }
    let spoiled = Tree::with(b"proxy = http://caf\xe9:3128");
    assert!(read_proxy(&spoiled.anchor).unwrap_err().ends_with(HOST));
  }

  fn utf_16(text: &str, unit: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.encode_utf16().flat_map(unit).collect()
  }

  /// Whoever wrote it wants a proxy, and the traffic would go past it.
  #[test]
  fn a_line_that_may_name_a_proxy_and_cannot_be_read_is_an_error() {
    let refused = |text: &[u8]| read_proxy(&Tree::with(text).anchor).unwrap_err();
    for bad in [
      "proxy http://p:1",
      "proxy: http://p:1",
      "proxy",
      "proxy-url = http://p:1",
      "proxy#= http://p:1",
      "proxy\0= http://p:1",
      "\0proxy = http://p:1",
      "\0\0\0proxy = http://p:1",
      "p\0r\0o\0x\0y\0 = http://p:1",
      "\u{1b}[0mproxy = http://p:1",
      "\u{200b}proxy = http://p:1",
      "\u{feff}proxy = http://p:1",
      "pro\u{ad}xy = http://p:1",
      "pr\u{43e}xy = http://p:1",
      "pro\0y = http://p:1",
      "\"proxy\" = http://p:1",
      "export proxy = http://p:1",
      "https_proxy = http://p:1",
      "HTTP proxy = http://p:1",
      // What an editor shows as two lines.
      "# old\u{2028}proxy = http://p:1",
      "# old\u{85}proxy = http://p:1",
      "engine = native\u{b}proxy = http://p:1",
      "engine = native\0proxy = http://p:1",
      "proxy = http://p:1\0proxy = http://q:1",
      "proxy = http://p\0:1",
      "engine = native # old\u{c}proxy = http://p:1",
      // Text that is lost.
      "\0\0\0\0",
    ] {
      let text = format!("engine = native\n{bad}\n{PROXY}\n");
      assert_eq!(
        refused(text.as_bytes()),
        "Cannot use the proxy in /etc/gpservice/tunnel.conf: line 2 is not \"proxy = http://host:port\" or \"proxy = \
         socks5://host:port\"",
        "{bad:?}"
      );
    }
    for text in [
      &b"\xffproxy = http://p:1"[..],
      b"pro\xffy = http://p:1",
      &utf_16("proxy = http://p:1\n", u16::to_le_bytes),
      &utf_16("proxy = http://p:1\n", u16::to_be_bytes),
      &utf_16("\u{feff}# the office\r\nproxy = http://p:1\r\n", u16::to_le_bytes),
      &utf_16("\u{feff}engine = native\n", u16::to_be_bytes),
    ] {
      assert!(refused(text).contains(" is not \"proxy = "), "{text:?}");
    }
  }

  #[test]
  fn a_line_that_only_speaks_of_a_proxy_is_none() {
    for text in [
      "# proxy = http://p:1",
      "#proxy",
      "\t# the proxy of the office: proxy = http://p:1",
      "engine = native # not through the proxy",
      "engine = proxy",
      "gateways = proxy.example.com",
      "http = proxy",
      "engine = native\u{a0}",
      "\u{a0}engine = native",
      "# caf\u{e9}: no proxy",
      "engine = native # b\u{fc}ro, proxy",
      "motor = native",
      "rekey = \0",
      "rekey = soon\u{1b}[31m",
      "# old\u{2028}engine = native",
    ] {
      assert_eq!(read_proxy(&Tree::with(text).anchor), Ok((None, vec![])), "{text:?}");
    }
    let latin_1 = Tree::with(b"# caf\xe9 proxy\nengine = native\n");
    assert_eq!(read_proxy(&latin_1.anchor), Ok((None, vec![])));
  }

  #[test]
  fn the_login_of_the_proxy_comes_from_a_file_that_only_root_can_read() {
    let tree = Tree::with(PROXY).signed_in();
    let login = |tree: &Tree| {
      let (proxy, warnings) = read_proxy(&tree.anchor)?;
      assert_eq!(warnings, [""; 0]);
      let login = proxy.unwrap().login().cloned();
      Ok::<_, String>(login.map(|login| (login.username().to_owned(), login.password().to_owned())))
    };
    let alice = Ok(Some(("alice".to_owned(), "hunter2".to_owned())));
    assert_eq!(login(&tree), alice);

    let refused = |tree: &Tree, why: &str| {
      let error = format!("Cannot use /etc/gpservice/proxy-credentials: {why}");
      assert_eq!(login(tree), Err(error));
    };
    // The mode that tunnel.conf itself may have.
    for mode in [0o644, 0o640, 0o604] {
      chmod(&tree.credentials(), mode);
      refused(&tree, "it is open to group or others, which mode 600 changes");
    }
    chmod(&tree.credentials(), 0o620);
    refused(&tree, "it is writable by group or others");
    chmod(&tree.credentials(), 0o600);
    assert_eq!(login(&tree), alice);

    fs::write(tree.credentials(), "username = alice\nhunter2\n").unwrap();
    refused(&tree, "line 2 is not \"username = ...\" or \"password = ...\"");
    let filled = |len: usize| {
      let text = "\nusername = alice\npassword = hunter2\n";
      fs::write(tree.credentials(), "#".repeat(len - text.len()) + text).unwrap();
    };
    filled(4096);
    assert_eq!(login(&tree), alice);
    filled(4097);
    refused(&tree, "it is larger than 4096 bytes");
    fs::rename(tree.credentials(), tree.path("elsewhere")).unwrap();
    symlink(tree.path("elsewhere"), tree.credentials()).unwrap();
    refused(&tree, "it is a symbolic link");
    fs::remove_file(tree.credentials()).unwrap();
    assert_eq!(login(&tree), Ok(None), "a proxy that asks for no login");

    // Without a proxy nobody looks at the login.
    let tree = Tree::with("engine = native").signed_in();
    chmod(&tree.credentials(), 0o666);
    assert_eq!(read_proxy(&tree.anchor), Ok((None, Vec::new())));
  }

  /// Not in every case what an administrator wants, but what §4.5 decides: the
  /// file could be anybody's.
  #[test]
  fn a_file_that_is_not_trusted_names_no_proxy() {
    let tree = Tree::with(PROXY).signed_in();
    assert!(read_proxy(&tree.anchor).unwrap().0.is_some(), "the same file, trusted");
    chmod(&tree.file(), 0o664);
    let warning = "Ignoring /etc/gpservice/tunnel.conf: it is writable by group or others. None of its settings \
                   count, a proxy included";
    assert_eq!(read_proxy(&tree.anchor), Ok((None, vec![warning.to_owned()])));
  }

  /// A proxy with its login.
  fn given() -> Proxy {
    let proxy = Proxy::parse("socks5://other.example.com:1080").unwrap();
    proxy
      .with_login(ProxyLogin::new("bob", "swordfish".to_owned()))
      .unwrap()
  }

  #[test]
  fn the_proxy_of_the_request_goes_before_that_of_the_file_with_a_word_about_it() {
    const REQUEST: &str = "The proxy in /etc/gpservice/tunnel.conf does not count, as the request names one";
    const OPTION: &str = "The proxy in /etc/gpservice/tunnel.conf does not count, as the command line names one";
    let of_the_file = Proxy::parse("http://proxy.example.com:3128").unwrap();
    for command_line in [false, true] {
      let (from, unused) = match command_line {
        false => (Source::Request, REQUEST),
        true => (Source::CommandLine, OPTION),
      };
      let choose = |tree: &Tree, given| ChosenProxy::choose(&tree.anchor, given, command_line).unwrap();
      for (tree, warnings) in [
        (Tree::new(), vec![]),
        (Tree::with("engine = native"), vec![]),
        (Tree::with(PROXY).signed_in(), vec![unused]),
        (
          Tree::with("proxy = off"),
          vec![
            "Cannot use the proxy in /etc/gpservice/tunnel.conf: it does not start with http:// or socks5://",
            unused,
          ],
        ),
      ] {
        let (chosen, warned) = choose(&tree, Some(given()));
        let chosen = chosen.unwrap();
        assert_eq!((chosen.proxy, chosen.from), (given(), from));
        assert_eq!(warned, warnings);
        assert!(!warned.concat().contains("example.com"), "{warned:?}");
      }

      let (chosen, warned) = choose(&Tree::with(PROXY), None);
      let chosen = chosen.unwrap();
      assert_eq!((chosen.proxy, chosen.from), (of_the_file.clone(), Source::File));
      assert_eq!(warned, [""; 0]);
      assert_eq!(choose(&Tree::with("engine = native"), None), (None, Vec::new()));
      let spoiled = Tree::with("proxy = off");
      assert!(ChosenProxy::choose(&spoiled.anchor, None, command_line).is_err());
    }
    // One that is not trusted has no proxy to go past.
    let tree = Tree::with(PROXY);
    chmod(&tree.file(), 0o666);
    let (chosen, warned) = ChosenProxy::choose(&tree.anchor, Some(given()), false).unwrap();
    assert_eq!(chosen.unwrap().proxy, given());
    assert!(warned.len() == 1 && warned[0].starts_with("Ignoring"), "{warned:?}");
  }

  #[test]
  fn the_last_good_line_of_a_repeated_setting_counts() {
    let (settings, warnings) = read(&Tree::with("rekey = gateway\n\nrekey = off\n").anchor);
    assert_eq!(settings, rekey_off());
    assert_eq!(
      warnings,
      ["/etc/gpservice/tunnel.conf, line 3: this setting was there before; this one counts"]
    );
    let (settings, warnings) = read(&Tree::with("rekey = off\nrekey = maybe").anchor);
    assert_eq!(settings, rekey_off(), "a bad line undoes nothing");
    assert_eq!(warnings.len(), 1);
  }

  #[test]
  fn a_file_that_is_not_trusted_gives_no_setting() {
    let text = "rekey = off\n";
    let tree = Tree::with(text);
    assert_eq!(read(&tree.anchor).0, rekey_off(), "the same file, trusted");

    for mode in [0o664, 0o646, 0o666] {
      chmod(&tree.file(), mode);
      assert_eq!(tree.refused(), "it is writable by group or others", "{mode:o}");
    }
    chmod(&tree.file(), 0o644);
    for (directory, shown) in [("etc/gpservice", "/etc/gpservice"), ("etc", "/etc"), ("", "/")] {
      chmod(&tree.path(directory), 0o775);
      assert_eq!(tree.refused(), format!("{shown} is writable by group or others"));
      chmod(&tree.path(directory), 0o755);
    }
    let mut other = Tree::with(text);
    other.anchor.owner += 1;
    assert_eq!(other.refused(), "/ is not owned by root");
    let file = File::open(tree.file()).unwrap();
    assert_eq!(
      trusted_file::contents(&file, &[tree.anchor.owner + 1], Access::ReadableByAll, || ()).unwrap_err(),
      "it is not owned by root"
    );
  }

  #[test]
  fn a_link_a_pipe_or_a_directory_is_not_the_file() {
    let tree = Tree::with("engine = native");
    fs::rename(tree.file(), tree.path("elsewhere")).unwrap();
    symlink(tree.path("elsewhere"), tree.file()).unwrap();
    assert_eq!(tree.refused(), "it is a symbolic link");
    fs::remove_file(tree.file()).unwrap();

    trusted_file::make_pipe(&tree.file());
    assert_eq!(tree.refused(), "it is not a regular file");
    fs::remove_file(tree.file()).unwrap();

    fs::create_dir(tree.file()).unwrap();
    chmod(&tree.file(), 0o755);
    assert_eq!(tree.refused(), "it is not a regular file");

    let tree = Tree::with("engine = native");
    fs::rename(tree.path("etc/gpservice"), tree.path("etc/elsewhere")).unwrap();
    symlink(tree.path("etc/elsewhere"), tree.path("etc/gpservice")).unwrap();
    assert_eq!(tree.refused(), "/etc/gpservice is not a directory of its own");
  }

  #[test]
  fn a_file_is_at_most_4_kib() {
    let filled = |len: usize| {
      let setting = "\nrekey = off\n";
      "#".repeat(len - setting.len()) + setting
    };
    assert_eq!(settings(&filled(4096)), rekey_off());
    assert_eq!(Tree::with(filled(4097)).refused(), "it is larger than 4096 bytes");
  }

  #[test]
  fn a_file_that_changes_while_it_is_read_is_not_used() {
    let text = "engine = native\n";
    let changed = |change: &dyn Fn(&Path)| {
      let read = [Access::ReadableByAll, Access::OwnerOnly].map(|access| {
        let tree = Tree::with(text);
        chmod(&tree.file(), 0o600);
        let file = File::open(tree.file()).unwrap();
        trusted_file::contents(&file, &[tree.anchor.owner], access, || change(&tree.file())).map(|text| text.to_vec())
      });
      assert_eq!(read[0], read[1]);
      read[0].clone()
    };
    assert_eq!(changed(&|_| ()).unwrap(), text.as_bytes());
    let append = |path: &Path, more: &str| {
      use std::io::Write;
      let mut file = File::options().append(true).open(path).unwrap();
      file.write_all(more.as_bytes()).unwrap();
    };
    let why = Err("it changed while it was read".to_string());
    assert_eq!(changed(&|path| append(path, "rekey = off\n")), why);
    assert_eq!(
      changed(&|path| append(path, &"#".repeat(1 << 20))),
      why,
      "read to the bound"
    );
    assert_eq!(changed(&|path| fs::write(path, "").unwrap()), why);
    assert_eq!(changed(&|path| chmod(path, 0o666)), why);
  }

  #[test]
  fn the_rekey_policy_of_the_request_goes_before_the_file_and_the_default() {
    let (lifetime, off) = (RekeyPolicy::Lifetime, RekeyPolicy::Off);
    for (file, asked, rekey, from) in [
      (None, None, RekeyPolicy::OnLoss, Source::Default),
      (Some(lifetime), None, lifetime, Source::File),
      (None, Some(off), off, Source::Request),
      (Some(lifetime), Some(off), off, Source::Request),
      (
        Some(lifetime),
        Some(RekeyPolicy::Gateway),
        RekeyPolicy::Gateway,
        Source::Request,
      ),
    ] {
      // The engine that the request asks for says nothing about the policy.
      for engine in [None, Some(Engine::Openconnect), Some(Engine::Native)] {
        let settings = EngineSettings {
          rekey: file,
          ..EngineSettings::default()
        };
        let choice = settings.choose(Requested { engine, rekey: asked });
        assert_eq!(
          (choice.rekey, choice.rekey_from),
          (rekey, from),
          "{file:?} {asked:?} {engine:?}"
        );
      }
    }
  }

  #[test]
  fn a_choice_reads_as_the_log_shows_it() {
    let lifetime = settings("rekey = lifetime");
    let nothing = EngineSettings::default();
    for (settings, rekey, text) in [
      (&nothing, None, "native, rekey on-loss (from the default)"),
      (&lifetime, None, "native, rekey lifetime (from tunnel.conf)"),
      (
        &lifetime,
        RekeyPolicy::every(3600),
        "native, rekey 3600 (from the request)",
      ),
    ] {
      for engine in [None, Some(Engine::Openconnect), Some(Engine::Native)] {
        let choice = settings.choose(Requested { engine, rekey });
        assert_eq!(choice.to_string(), text, "{engine:?}");
      }
    }
  }

  /// Whoever ran on openconnect is told that it is gone, and nobody else.
  #[test]
  fn an_attempt_that_asks_for_openconnect_is_known_as_one_and_gets_the_native_engine() {
    let (native, openconnect) = (Some(Engine::Native), Some(Engine::Openconnect));
    for (text, engine, asks) in [
      ("", None, false),
      ("", native, false),
      ("", openconnect, true),
      ("engine = native", None, false),
      ("engine = native", openconnect, true),
      ("engine = openconnect", None, true),
      ("engine = openconnect", native, false),
      ("engine = openconnect", openconnect, true),
      ("native = off", None, true),
      ("native = off", native, true),
      ("native = off", openconnect, true),
    ] {
      let (settings, _) = read(&Tree::with(text).anchor);
      let choice = settings.choose(Requested { engine, rekey: None });
      assert_eq!(
        (choice.engine, choice.asked_openconnect),
        (Engine::Native, asks),
        "{text:?} {engine:?}"
      );
    }
  }

  #[test]
  fn the_system_file_belongs_to_root() {
    let system = Anchor::system();
    assert_eq!(
      (system.root.join("etc/gpservice/tunnel.conf"), system.owner),
      (PathBuf::from(PATH), 0)
    );
  }
}
