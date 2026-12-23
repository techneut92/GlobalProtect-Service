//! The reader of `/etc/gpservice/tunnel.conf` and the choice an attempt gets
//! from it (design §4.5, §4.6). It logs nothing: the caller gets the warnings,
//! which name a line and what it may hold, never what it holds.

use std::{fmt, net::IpAddr};

pub use crate::trusted_file::Anchor;
use crate::{
  Engine, InvalidProxy, Proxy, RekeyPolicy, host_port, proxy_credentials,
  trusted_file::{self, Access},
};

pub const PATH: &str = "/etc/gpservice/tunnel.conf";
const NAME: &str = "tunnel.conf";

/// What a user can do about a gateway that the native engine cannot serve.
/// The app's choice goes before the file's `engine`, so it comes first here.
pub const TO_USE_OPENCONNECT: &str = "To connect, choose the openconnect engine in the app, or set engine = \
                                      openconnect in /etc/gpservice/tunnel.conf if the app makes no choice";

/// What the file says; the default is what a machine without one has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineSettings {
  pub engine: Option<Engine>,
  /// The hosts that `engine` applies to; None for every gateway.
  pub gateways: Option<Vec<String>>,
  pub rekey: Option<RekeyPolicy>,
  /// `native = off`.
  pub native_off: bool,
}

/// What the request of an attempt asks for; None leaves it to the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requested {
  pub engine: Option<Engine>,
  pub rekey: Option<RekeyPolicy>,
}

/// What decided a part of a [`Choice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
  Default,
  /// The file has an engine, for other gateways than this one.
  NotListed,
  File,
  NativeOff,
  Request,
  /// The request, in the words of a program that takes it as arguments.
  CommandLine,
}

impl fmt::Display for Source {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Source::Default => "the default",
      Source::NotListed => "the default, as tunnel.conf does not list this gateway",
      Source::File => "tunnel.conf",
      Source::NativeOff => "native = off in tunnel.conf",
      Source::Request => "the request",
      Source::CommandLine => "the command line",
    })
  }
}

/// The engine and the rekey policy of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
  pub engine: Engine,
  pub engine_from: Source,
  pub rekey: RekeyPolicy,
  pub rekey_from: Source,
}

impl fmt::Display for Choice {
  /// The rekey policy only where it applies: openconnect has its own.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{} (from {})", self.engine, self.engine_from)?;
    match self.engine {
      Engine::Native => write!(f, ", rekey {} (from {})", self.rekey, self.rekey_from),
      Engine::Openconnect => Ok(()),
    }
  }
}

impl EngineSettings {
  /// The choice for an attempt on `server`, an address as `host_port` reads
  /// it, whose request asked for `requested`.
  pub fn choose(&self, server: &str, requested: Requested) -> Choice {
    let listed = || {
      let host = host(server);
      self.gateways.as_ref().is_none_or(|gateways| gateways.contains(&host))
    };
    let (engine, engine_from) = match (self.native_off, requested.engine, self.engine) {
      (true, ..) => (Engine::Openconnect, Source::NativeOff),
      (false, Some(engine), _) => (engine, Source::Request),
      (false, None, Some(engine)) if listed() => (engine, Source::File),
      (false, None, Some(_)) => (Engine::default(), Source::NotListed),
      (false, None, None) => (Engine::default(), Source::Default),
    };
    let (rekey, rekey_from) = match (requested.rekey, self.rekey) {
      (Some(rekey), _) => (rekey, Source::Request),
      (None, Some(rekey)) => (rekey, Source::File),
      (None, None) => (RekeyPolicy::default(), Source::Default),
    };
    Choice {
      engine,
      engine_from,
      rekey,
      rekey_from,
    }
  }
}

/// The host of an address in one spelling.
fn host(server: &str) -> String {
  let (host, _) = host_port(server);
  let host = host.trim_end_matches('.').to_lowercase();
  match host.parse::<IpAddr>() {
    Ok(address) => address.to_string(),
    Err(_) => host,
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
      "Ignoring {PATH}: {why}. None of its settings count, native = off included"
    )),
  }
}

/// The proxy of the file, with the login in [`proxy_credentials::PATH`], and
/// what to warn about. An attempt reads it before its sign-in, which goes
/// through the proxy as well, and fails with the text of an `Err`: without the
/// proxy its traffic would go where the administrator did not want it. A file
/// that is not trusted names no proxy, as it gives no other setting.
pub fn read_proxy(anchor: &Anchor) -> Result<(Option<Proxy>, Vec<String>), String> {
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

/// Fails while the file names a proxy, for a program that cannot use it yet.
/// `Ok` holds what to warn about.
pub fn refuse_proxy(anchor: &Anchor) -> Result<Vec<String>, String> {
  match read_proxy(anchor)? {
    (Some(_), _) => Err(format!(
      "Cannot use the proxy in {PATH}: this version cannot connect through one yet"
    )),
    (None, warnings) => Ok(warnings),
  }
}

/// A carriage return of its own ends a line too. Otherwise it would hide what
/// follows it in a comment, a proxy or `native = off` included.
fn lines(text: &str) -> impl Iterator<Item = &str> {
  text.lines().flat_map(|line| line.split('\r'))
}

/// The proxy in `text`: of its last `proxy` line, as with every setting. One
/// bad line spoils it, and so does one that starts like the setting and is not
/// it.
fn proxy(text: &str) -> Result<Option<Proxy>, String> {
  const NAME: &str = "proxy";
  let mut proxy = None;
  for line in lines(text).map(str::trim_start) {
    if !line
      .get(..NAME.len())
      .is_some_and(|start| start.eq_ignore_ascii_case(NAME))
    {
      continue;
    }
    let value = line
      .split_once('=')
      .filter(|(key, _)| key.trim_end().len() == NAME.len())
      .map(|(_, value)| value)
      .ok_or("the line is not \"proxy = http://host:port\" or \"proxy = socks5://host:port\"")?;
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
      "engine" => engine(value).map(|engine| settings.engine = Some(engine)),
      "gateways" => {
        let (hosts, all) = gateways(value);
        if !all {
          warn("not every entry is a host name or an address; the others count (separate them with spaces)");
        }
        if hosts.is_empty() {
          warn("names no gateway, so the engine setting applies to none");
        }
        settings.gateways = Some(hosts);
        Ok(())
      }
      "rekey" => rekey(value).map(|rekey| settings.rekey = Some(rekey)),
      "native" => native_off(value).map(|off| settings.native_off = off),
      // For `read_proxy`.
      "proxy" => Ok(()),
      _ => Err("the settings are engine, gateways, rekey, proxy and native"),
    };
    match taken {
      Ok(()) if seen.iter().any(|earlier| earlier == key) => warn("this setting was there before; this one counts"),
      Ok(()) => seen.push(key.to_string()),
      Err(expected) => warn(&format!("ignored; {expected}")),
    }
  }
  (settings, warnings)
}

fn engine(value: &str) -> Result<Engine, &'static str> {
  [Engine::Openconnect, Engine::Native]
    .into_iter()
    .find(|engine| engine.to_string() == value)
    .ok_or("engine is openconnect or native")
}

/// The hosts in `value`, and whether every entry was one.
fn gateways(value: &str) -> (Vec<String>, bool) {
  let is_host = |host: &str| !host.is_empty() && host.chars().all(|c| c.is_alphanumeric() || "-._:%".contains(c));
  let entries = value.split_whitespace().map(host);
  let (hosts, others): (Vec<_>, Vec<_>) = entries.partition(|host| is_host(host));
  (hosts, others.is_empty())
}

fn rekey(value: &str) -> Result<RekeyPolicy, &'static str> {
  let named = [RekeyPolicy::Openconnect, RekeyPolicy::Lifetime, RekeyPolicy::Off]
    .into_iter()
    .find(|policy| policy.to_string() == value);
  named
    .or_else(|| RekeyPolicy::every(value.parse().ok()?))
    .ok_or("rekey is openconnect, lifetime, off or a number of seconds from 60 to 86400")
}

fn native_off(value: &str) -> Result<bool, &'static str> {
  match value {
    "off" => Ok(true),
    "allowed" => Ok(false),
    _ => Err("native is allowed or off"),
  }
}

#[cfg(test)]
mod tests {
  use std::{
    ffi::CString,
    fs::{self, File},
    os::unix::{
      ffi::OsStrExt,
      fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    time::Duration,
  };

  use tempfile::TempDir;

  use super::*;
  use crate::ProxyKind;

  const GATEWAY: &str = "https://VPN1.example.com:4443/ssl-vpn";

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
      assert_eq!(rest, "None of its settings count, native = off included");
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

  fn native() -> EngineSettings {
    EngineSettings {
      engine: Some(Engine::Native),
      ..EngineSettings::default()
    }
  }

  fn requested(engine: Option<Engine>, rekey: Option<RekeyPolicy>) -> Requested {
    Requested { engine, rekey }
  }

  #[test]
  fn the_advice_names_the_file_and_a_line_it_takes() {
    let line = "engine = openconnect";
    for named in [PATH, line] {
      assert!(TO_USE_OPENCONNECT.contains(named), "{TO_USE_OPENCONNECT}");
    }
    let choice = |requested| settings(line).choose(GATEWAY, requested).engine;
    assert_eq!(choice(Requested::default()), Engine::Openconnect);
    // Why the app comes first in it.
    assert_eq!(choice(requested(Some(Engine::Native), None)), Engine::Native);
  }

  #[test]
  fn every_setting_is_read() {
    let text = "# Tunnel engine: openconnect (default) or native.\r\n\
      engine = native\n\n\
      \t Gateways=  vpn1.example.com   https://VPN2.example.com:8443/ [2001:db8:0::1]:443 vpn3.example.com. # two\n\
      rekey = 7200\nnative = allowed";
    assert_eq!(
      settings(text),
      EngineSettings {
        engine: Some(Engine::Native),
        gateways: Some(
          [
            "vpn1.example.com",
            "vpn2.example.com",
            "2001:db8::1",
            "vpn3.example.com"
          ]
          .map(String::from)
          .to_vec()
        ),
        rekey: Some(RekeyPolicy::Interval(Duration::from_secs(7200))),
        native_off: false,
      }
    );
    assert_eq!(settings("ENGINE = Native"), native());
    assert_eq!(settings("engine = openconnect").engine, Some(Engine::Openconnect));
    assert!(settings("native = OFF # for now").native_off);
    let seconds = |seconds| RekeyPolicy::Interval(Duration::from_secs(seconds));
    for (value, policy) in [
      ("openconnect", RekeyPolicy::Openconnect),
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
    let off = settings("# the kill switch\rnative = off\r");
    assert!(off.native_off);
    let (settings, warnings) = read(&Tree::with("# old\rengine = native\r\nrekey = soon\rnative = off").anchor);
    assert_eq!((settings.engine, settings.native_off), (Some(Engine::Native), true));
    let [warning] = &warnings[..] else {
      panic!("{warnings:?}");
    };
    assert!(warning.contains(", line 3: ignored; rekey is"), "{warning}");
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
    assert_eq!(read(&Tree::with("# engine = native\n").anchor), quiet);
  }

  #[test]
  fn a_bad_line_is_ignored_with_a_warning_that_does_not_repeat_it() {
    for bad in [
      "engine = hunter2",
      "engine =",
      "engine = \"native\"",
      "engine = native openconnect",
      "engine: native",
      "hunter2",
      "= hunter2",
      "rekey = 59",
      "rekey = 86401",
      "rekey = -60",
      "rekey = 18446744073709551616",
      "rekey = soon\u{1b}[31m",
      "native = no",
      "native\0= off",
    ] {
      let (settings, warnings) = read(&Tree::with(format!("\n{bad}\nengine = native\n")).anchor);
      assert_eq!(settings, native(), "{bad:?}");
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
    let (settings, warnings) = read(&Tree::with(b"# caf\xe9\nrekey = \xe9\nnative = off\n").anchor);
    assert!(settings.native_off && settings.rekey.is_none());
    assert_eq!(warnings.len(), 1);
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
      assert_eq!(settings.engine.is_some(), text.contains("engine"));
      assert_eq!(warnings.len(), text.matches("\nproxy").count(), "{warnings:?}");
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
    const LINE: &str = "the line is not \"proxy = http://host:port\" or \"proxy = socks5://host:port\"";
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
      ("proxy = http://proxy.example.com\0:3128", HOST),
      ("proxy http://proxy.example.com:3128", LINE),
      ("proxy: http://proxy.example.com:3128", LINE),
      ("proxy", LINE),
      ("proxy\0= http://proxy.example.com:3128", LINE),
      ("proxy-url = http://proxy.example.com:3128", LINE),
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

    for text in ["username = alice\nhunter2\n".to_owned(), "#".repeat(4097)] {
      fs::write(tree.credentials(), &text).unwrap();
      let why = login(&tree).unwrap_err();
      assert!(
        why.starts_with("Cannot use /etc/gpservice/proxy-credentials: "),
        "{why}"
      );
      assert!(!why.contains("hunter2"), "{why}");
    }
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
                   count, native = off included";
    assert_eq!(read_proxy(&tree.anchor), Ok((None, vec![warning.to_owned()])));
  }

  #[test]
  fn a_program_without_proxies_refuses_a_machine_with_one() {
    let refused = |text: &str| refuse_proxy(&Tree::with(text).anchor).unwrap_err();
    assert_eq!(
      refused(PROXY),
      "Cannot use the proxy in /etc/gpservice/tunnel.conf: this version cannot connect through one yet"
    );
    assert!(refused("proxy = off").contains("it does not start with"));
    assert_eq!(refuse_proxy(&Tree::new().anchor), Ok(Vec::new()));
    assert_eq!(refuse_proxy(&Tree::with("engine = native").anchor), Ok(Vec::new()));
    let tree = Tree::with(PROXY);
    chmod(&tree.file(), 0o666);
    assert_eq!(refuse_proxy(&tree.anchor).unwrap().len(), 1);
  }

  #[test]
  fn a_list_of_gateways_keeps_what_it_can_read_and_never_means_all() {
    for (list, hosts, warnings) in [
      ("vpn1.example.com, vpn2.example.com", &["vpn2.example.com"][..], 1),
      ("vpn1.example.com,vpn2.example.com", &[], 2),
      ("*", &[], 2),
      ("", &[], 1),
    ] {
      let (settings, warned) = read(&Tree::with(format!("engine = native\ngateways = {list}")).anchor);
      assert_eq!(settings.gateways.as_deref().unwrap(), hosts, "{list}");
      assert_eq!(warned.len(), warnings, "{warned:?}");
      let choice = settings.choose("vpn1.example.com", Requested::default());
      assert_eq!(
        (choice.engine, choice.engine_from),
        (Engine::Openconnect, Source::NotListed)
      );
    }
  }

  #[test]
  fn the_last_good_line_of_a_repeated_setting_counts() {
    let (settings, warnings) = read(&Tree::with("native = allowed\nengine = native\nnative = off\n").anchor);
    assert!(settings.native_off);
    assert_eq!(
      warnings,
      ["/etc/gpservice/tunnel.conf, line 3: this setting was there before; this one counts"]
    );
    let (settings, warnings) = read(&Tree::with("native = off\nnative = maybe").anchor);
    assert!(settings.native_off, "a bad line undoes nothing");
    assert_eq!(warnings.len(), 1);
  }

  #[test]
  fn a_file_that_is_not_trusted_gives_no_setting() {
    let text = "engine = native\nnative = off\n";
    let tree = Tree::with(text);
    assert!(read(&tree.anchor).0.native_off, "the same file, trusted");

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

    let path = CString::new(tree.file().as_os_str().as_bytes()).unwrap();
    // SAFETY: the path lives through the call.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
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
      let setting = "\nengine = native\n";
      "#".repeat(len - setting.len()) + setting
    };
    assert_eq!(settings(&filled(4096)), native());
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
    assert_eq!(changed(&|path| append(path, "native = off\n")), why);
    assert_eq!(
      changed(&|path| append(path, &"#".repeat(1 << 20))),
      why,
      "read to the bound"
    );
    assert_eq!(changed(&|path| fs::write(path, "").unwrap()), why);
    assert_eq!(changed(&|path| chmod(path, 0o666)), why);
  }

  #[test]
  fn the_kill_switch_goes_before_a_request_the_file_and_the_default() {
    let listed = |hosts: &[&str]| EngineSettings {
      gateways: Some(hosts.iter().map(|host| host.to_string()).collect()),
      ..native()
    };
    let off = |settings| EngineSettings {
      native_off: true,
      ..settings
    };
    let nothing = EngineSettings::default;
    let (openconnect, native_engine) = (Engine::Openconnect, Engine::Native);
    for (settings, asked, engine, from) in [
      (nothing(), None, Engine::default(), Source::Default),
      (nothing(), Some(native_engine), native_engine, Source::Request),
      (native(), None, native_engine, Source::File),
      (native(), Some(openconnect), openconnect, Source::Request),
      (listed(&["vpn1.example.com"]), None, native_engine, Source::File),
      (
        listed(&["vpn2.example.com"]),
        None,
        Engine::default(),
        Source::NotListed,
      ),
      (
        listed(&["vpn2.example.com"]),
        Some(native_engine),
        native_engine,
        Source::Request,
      ),
      (off(nothing()), None, openconnect, Source::NativeOff),
      (off(native()), None, openconnect, Source::NativeOff),
      (off(nothing()), Some(native_engine), openconnect, Source::NativeOff),
      (off(native()), Some(native_engine), openconnect, Source::NativeOff),
      (off(nothing()), Some(openconnect), openconnect, Source::NativeOff),
    ] {
      let choice = settings.choose(GATEWAY, requested(asked, None));
      assert_eq!(
        (choice.engine, choice.engine_from),
        (engine, from),
        "{settings:?} {asked:?}"
      );
      assert_eq!(
        (choice.rekey, choice.rekey_from),
        (RekeyPolicy::Openconnect, Source::Default)
      );
    }
  }

  #[test]
  fn the_rekey_policy_of_the_request_goes_before_the_file_and_the_default() {
    let (lifetime, off) = (RekeyPolicy::Lifetime, RekeyPolicy::Off);
    for (file, asked, rekey, from) in [
      (None, None, RekeyPolicy::Openconnect, Source::Default),
      (Some(lifetime), None, lifetime, Source::File),
      (None, Some(off), off, Source::Request),
      (Some(lifetime), Some(off), off, Source::Request),
      (
        Some(lifetime),
        Some(RekeyPolicy::Openconnect),
        RekeyPolicy::Openconnect,
        Source::Request,
      ),
    ] {
      // The engine and its list of gateways say nothing about the policy.
      for engine in [None, Some(Engine::Openconnect), Some(Engine::Native)] {
        let settings = EngineSettings {
          gateways: Some(vec!["vpn2.example.com".to_string()]),
          rekey: file,
          ..native()
        };
        let choice = settings.choose(GATEWAY, requested(engine, asked));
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
    let rekey = EngineSettings {
      rekey: Some(RekeyPolicy::Lifetime),
      ..native()
    };
    let off = EngineSettings {
      native_off: true,
      ..native()
    };
    let nothing = EngineSettings::default();
    let asked = Some(Engine::Native);
    for (settings, requested, text) in [
      (
        &rekey,
        requested(None, None),
        "native (from tunnel.conf), rekey lifetime (from tunnel.conf)",
      ),
      (
        &native(),
        requested(None, None),
        "native (from tunnel.conf), rekey openconnect (from the default)",
      ),
      (&nothing, requested(None, None), "openconnect (from the default)"),
      (
        &rekey,
        requested(asked, None),
        "native (from the request), rekey lifetime (from tunnel.conf)",
      ),
      (
        &nothing,
        requested(asked, RekeyPolicy::every(3600)),
        "native (from the request), rekey 3600 (from the request)",
      ),
      (
        &off,
        requested(asked, Some(RekeyPolicy::Off)),
        "openconnect (from native = off in tunnel.conf)",
      ),
    ] {
      assert_eq!(settings.choose(GATEWAY, requested).to_string(), text);
    }
    let mut choice = nothing.choose(GATEWAY, requested(asked, None));
    choice.engine_from = Source::CommandLine;
    assert_eq!(
      choice.to_string(),
      "native (from the command line), rekey openconnect (from the default)"
    );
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
