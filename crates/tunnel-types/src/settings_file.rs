//! The reader of `/etc/gpservice/tunnel.conf` and the choice an attempt gets
//! from it (design §4.5, §4.6). It logs nothing: the caller gets the warnings,
//! which name a line and what it may hold, never what it holds.

use std::{fmt, net::IpAddr};

pub use crate::trusted_file::Anchor;
use crate::{
  Engine, ISSUES, InvalidProxy, Proxy, RekeyPolicy, host_port, proxy_credentials,
  trusted_file::{self, Access},
};

pub const PATH: &str = "/etc/gpservice/tunnel.conf";
const NAME: &str = "tunnel.conf";

/// What a user can do about a gateway that the native engine cannot serve.
/// The app's choice goes before the file's `engine`, so it comes first here.
/// A `gateways` line can keep the file's `engine` from this gateway.
#[cfg(not(windows))]
pub const TO_USE_OPENCONNECT: &str = "To connect, choose the openconnect engine in the app. If the app makes no \
                                      choice, set engine = openconnect in /etc/gpservice/tunnel.conf, with this \
                                      gateway in its gateways line if there is one";
/// Windows has the native engine only, so there is nothing to change to.
#[cfg(windows)]
pub const TO_USE_OPENCONNECT: &str = "On Windows there is no other engine. Report the gateway at \
                                      https://github.com/techneut92/GlobalProtect-Service/issues";

/// The same for an attempt with a proxy, which openconnect would refuse.
#[cfg(not(windows))]
pub const TO_USE_OPENCONNECT_WITHOUT_PROXY: &str = "To connect, take the proxy out and change to the openconnect \
                                                    engine, which cannot use one";
#[cfg(windows)]
pub const TO_USE_OPENCONNECT_WITHOUT_PROXY: &str = TO_USE_OPENCONNECT;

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
  /// It came as arguments of a program, and not from the app.
  pub command_line: bool,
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

/// The proxy of one attempt, for its sign-in and its tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenProxy {
  pub proxy: Proxy,
  pub from: Source,
  /// The file names one, also when something else goes before it.
  in_file: bool,
}

impl ChosenProxy {
  /// What has to go before an attempt has no proxy any more.
  fn way_out(&self) -> String {
    let given = match self.from {
      Source::File => None,
      Source::CommandLine => Some("leave out --proxy".to_owned()),
      _ => Some("take it out in the app".to_owned()),
    };
    let line = self.in_file.then(|| format!("remove the proxy line from {PATH}"));
    Vec::from_iter(given.into_iter().chain(line)).join(" and ")
  }
}

/// The engine and the rekey policy of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
  pub engine: Engine,
  pub engine_from: Source,
  pub rekey: RekeyPolicy,
  pub rekey_from: Source,
  requested: Requested,
  /// The file gives this gateway openconnect, also when something else decided.
  file_has_openconnect: bool,
}

/// What keeps an attempt on openconnect. All of it has to go before the next
/// one gets the native engine. Its `Display` is the line for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advice {
  /// The choice in the app.
  app: bool,
  /// `--engine openconnect`.
  option: bool,
  /// `native = off`, which goes before everything a user can choose.
  native_off: bool,
  /// `engine = openconnect` in the file, unless a choice in the app goes
  /// before it.
  engine_line: bool,
}

impl Advice {
  /// The engine to advise to a client: none when its user cannot get it.
  pub fn engine(self) -> Option<Engine> {
    (!self.native_off).then_some(Engine::Native)
  }
}

impl Advice {
  /// What gives the native engine, all of it.
  fn steps(self) -> String {
    let lines = match (self.native_off, self.engine_line) {
      (true, true) => Some("native = off and engine = openconnect"),
      (true, false) => Some("native = off"),
      (false, true) => Some("engine = openconnect"),
      (false, false) => None,
    };
    let steps = [
      self.app.then(|| "choose it in the app".to_owned()),
      self.option.then(|| "leave out --engine openconnect".to_owned()),
      lines.map(|lines| format!("remove {lines} from {PATH}")),
    ];
    Vec::from_iter(steps.into_iter().flatten()).join(" and ")
  }
}

impl fmt::Display for Advice {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "openconnect will be removed soon as a tunnel engine. To change to the native engine, {}. If the native engine \
       does not work, report it at {ISSUES}",
      self.steps()
    )
  }
}

impl Choice {
  /// The advice for an attempt with this choice, the same for every program.
  /// None on the native engine, and on a system that has only openconnect.
  pub fn advice(&self) -> Option<Advice> {
    if self.engine == Engine::Native || Engine::default() == Engine::Openconnect {
      return None;
    }
    let Requested {
      engine: asked,
      rekey: _,
      command_line,
    } = self.requested;
    let asked_openconnect = asked == Some(Engine::Openconnect);
    let option = asked_openconnect && command_line;
    Some(Advice {
      app: asked_openconnect && !command_line,
      option,
      native_off: self.engine_from == Source::NativeOff,
      engine_line: self.file_has_openconnect && (option || asked.is_none()),
    })
  }

  /// Why an attempt with this choice cannot use `proxy` and what to change,
  /// the same for every program. None on the native engine: no other connects
  /// through a proxy, and none connects past one (design §3.19).
  pub fn refusal(&self, proxy: &ChosenProxy) -> Option<String> {
    if self.engine == Engine::Native {
      return None;
    }
    let native = match self.advice() {
      Some(advice) => {
        let whose = if advice.native_off {
          ", which is up to the administrator"
        } else {
          ""
        };
        format!(
          "and this connection would use openconnect. To change to the native engine, {}{whose}",
          advice.steps()
        )
      }
      None => "which this system does not have".to_owned(),
    };
    Some(format!(
      "A proxy needs the native tunnel engine, {native}. To connect without a proxy, {}",
      proxy.way_out()
    ))
  }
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
    let host = host(server);
    let listed = self.gateways.as_ref().is_none_or(|gateways| gateways.contains(&host));
    self.choose_if(listed, requested)
  }

  /// The choice before the gateway is known, or None when it depends on the
  /// gateway.
  fn choose_for_any(&self, requested: Requested) -> Option<Choice> {
    let listed = self.choose_if(true, requested);
    let same = self.gateways.is_none() || self.choose_if(false, requested).engine == listed.engine;
    same.then_some(listed)
  }

  /// The choice for a gateway that the file's `engine` is meant for, or not.
  fn choose_if(&self, listed: bool, requested: Requested) -> Choice {
    let from_request = if requested.command_line {
      Source::CommandLine
    } else {
      Source::Request
    };
    let (engine, engine_from) = match (self.native_off, requested.engine, self.engine) {
      (true, ..) => (Engine::Openconnect, Source::NativeOff),
      (false, Some(engine), _) => (engine, from_request),
      (false, None, Some(engine)) if listed => (engine, Source::File),
      (false, None, Some(_)) => (Engine::default(), Source::NotListed),
      (false, None, None) => (Engine::default(), Source::Default),
    };
    let (rekey, rekey_from) = match (requested.rekey, self.rekey) {
      (Some(rekey), _) => (rekey, from_request),
      (None, Some(rekey)) => (rekey, Source::File),
      (None, None) => (RekeyPolicy::default(), Source::Default),
    };
    Choice {
      engine,
      engine_from,
      rekey,
      rekey_from,
      requested,
      file_has_openconnect: listed && self.engine == Some(Engine::Openconnect),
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

/// The proxy of an attempt, with what decides whether the engine of a gateway
/// can use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptProxy {
  pub chosen: ChosenProxy,
  settings: EngineSettings,
  requested: Requested,
}

impl AttemptProxy {
  /// The proxy that the request or the command line gives, or else that of the
  /// file, and what to warn about. An attempt asks for it before its sign-in,
  /// which goes through the proxy as well, and fails with the text of an `Err`:
  /// without the proxy its traffic would go where nobody wanted it.
  /// `requested` is what the same request says about the engine.
  pub fn choose(
    anchor: &Anchor,
    given: Option<Proxy>,
    requested: Requested,
  ) -> Result<(Option<AttemptProxy>, Vec<String>), String> {
    let (chosen, warnings) = choose_proxy(anchor, given, requested.command_line)?;
    let proxy = chosen.map(|chosen| AttemptProxy {
      chosen,
      // The attempt reads it again for the engine, with what to warn about.
      settings: read(anchor).0,
      requested,
    });
    Ok((proxy, warnings))
  }

  /// The line that refuses the attempt when the engine for `gateway` cannot
  /// use the proxy, or without a gateway, when none of them can. To ask for
  /// before the first request that would go through the proxy for nothing.
  pub fn refusal(&self, gateway: Option<&str>) -> Option<String> {
    let choice = match gateway {
      Some(gateway) => self.settings.choose(gateway, self.requested),
      None => self.settings.choose_for_any(self.requested)?,
    };
    choice.refusal(&self.chosen)
  }
}

fn choose_proxy(
  anchor: &Anchor,
  given: Option<Proxy>,
  command_line: bool,
) -> Result<(Option<ChosenProxy>, Vec<String>), String> {
  let in_file = read_proxy(anchor);
  let Some(proxy) = given else {
    let (proxy, warnings) = in_file?;
    let proxy = proxy.map(|proxy| ChosenProxy {
      proxy,
      from: Source::File,
      in_file: true,
    });
    return Ok((proxy, warnings));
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
  Ok((Some(ChosenProxy { proxy, from, in_file }), warnings))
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
/// follows it in a comment, a proxy or `native = off` included.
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
      // For `AttemptProxy`.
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

fn native_off(value: &str) -> Result<bool, &'static str> {
  match value {
    "off" => Ok(true),
    "allowed" => Ok(false),
    _ => Err("native is allowed or off"),
  }
}

#[cfg(all(test, windows))]
mod windows_tests {
  use super::*;

  #[test]
  fn an_attempt_gets_the_native_engine_and_no_advice_for_another() {
    let (settings, warnings) = read(&Anchor::system());
    assert_eq!((&settings, warnings), (&EngineSettings::default(), Vec::new()));
    let choice = settings.choose("vpn.example.com", Requested::default());
    assert_eq!((choice.engine, choice.advice()), (Engine::Native, None));
    for text in [TO_USE_OPENCONNECT, TO_USE_OPENCONNECT_WITHOUT_PROXY] {
      assert!(!text.contains("openconnect") && !text.contains("/etc/"), "{text}");
      assert!(text.ends_with(ISSUES), "{text}");
    }
  }
}

// The file is read on Unix only, and these tests make one with its modes and
// links.
#[cfg(all(test, unix))]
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
    Requested {
      engine,
      rekey,
      command_line: false,
    }
  }

  #[test]
  fn the_advice_names_the_file_and_a_line_it_takes() {
    let line = "engine = openconnect";
    for named in [PATH, line, "gateways"] {
      assert!(TO_USE_OPENCONNECT.contains(named), "{TO_USE_OPENCONNECT}");
    }
    let choice = |requested| settings(line).choose(GATEWAY, requested).engine;
    assert_eq!(choice(Requested::default()), Engine::Openconnect);
    // Why the app comes first in it.
    assert_eq!(choice(requested(Some(Engine::Native), None)), Engine::Native);
  }

  /// The gateway is on the native engine because the file says so, says
  /// nothing, or speaks of other gateways only.
  #[cfg(target_os = "linux")]
  #[test]
  fn who_follows_the_advice_to_connect_gets_openconnect() {
    for engine in ["", "engine = native\n", "engine = openconnect\n"] {
      for (gateways, with_this_one, listed) in [
        ("", "", true),
        ("gateways = vpn1.example.com\n", "gateways = vpn1.example.com\n", true),
        (
          "gateways = vpn2.example.com\n",
          "gateways = vpn2.example.com vpn1.example.com\n",
          false,
        ),
        ("gateways =\n", "gateways = vpn1.example.com\n", false),
      ] {
        let on = |engine: &str, gateways: &str| chosen(Some(&format!("{engine}{gateways}")), None, false).engine;
        let set = "engine = openconnect\n";
        if on(engine, gateways) == Engine::Openconnect {
          assert_eq!((engine, listed), (set, true), "{gateways}");
          continue;
        }
        let shown = format!("{engine}{gateways}");
        assert_eq!(on(set, with_this_one), Engine::Openconnect, "{shown}");
        // With such a line the engine alone does nothing.
        assert_eq!(on(set, gateways) == Engine::Openconnect, listed, "{shown}");
      }
    }
  }

  #[test]
  fn every_setting_is_read() {
    let text = "# Tunnel engine: native (default) or openconnect.\r\n\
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
      "rekey = openconnect",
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
                   count, native = off included";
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
      let choose = |tree: &Tree, given| choose_proxy(&tree.anchor, given, command_line).unwrap();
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
      assert!(choose_proxy(&spoiled.anchor, None, command_line).is_err());
    }
    // One that is not trusted has no proxy to go past.
    let tree = Tree::with(PROXY);
    chmod(&tree.file(), 0o666);
    let (chosen, warned) = choose_proxy(&tree.anchor, Some(given()), false).unwrap();
    assert_eq!(chosen.unwrap().proxy, given());
    assert!(warned.len() == 1 && warned[0].starts_with("Ignoring"), "{warned:?}");
  }

  #[test]
  fn a_list_of_gateways_keeps_what_it_can_read_and_never_means_all() {
    for (list, hosts, warnings) in [
      ("vpn1.example.com, vpn2.example.com", &["vpn2.example.com"][..], 1),
      ("vpn1.example.com,vpn2.example.com", &[], 2),
      ("*", &[], 2),
      ("", &[], 1),
    ] {
      let (settings, warned) = read(&Tree::with(format!("engine = openconnect\ngateways = {list}")).anchor);
      assert_eq!(settings.gateways.as_deref().unwrap(), hosts, "{list}");
      assert_eq!(warned.len(), warnings, "{warned:?}");
      let choice = settings.choose("vpn1.example.com", Requested::default());
      assert_eq!(
        (choice.engine, choice.engine_from),
        (Engine::default(), Source::NotListed)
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
    let (openconnect, native_engine) = (Engine::Openconnect, Engine::Native);
    let file = |engine| EngineSettings {
      engine: Some(engine),
      ..EngineSettings::default()
    };
    let listed = |engine, host: &str| EngineSettings {
      gateways: Some(vec![host.to_string()]),
      ..file(engine)
    };
    let off = |settings| EngineSettings {
      native_off: true,
      ..settings
    };
    let nothing = EngineSettings::default;
    let (here, elsewhere) = ("vpn1.example.com", "vpn2.example.com");
    for (settings, asked, engine, from) in [
      (nothing(), None, Engine::default(), Source::Default),
      (nothing(), Some(native_engine), native_engine, Source::Request),
      (nothing(), Some(openconnect), openconnect, Source::Request),
      (file(native_engine), None, native_engine, Source::File),
      (file(openconnect), None, openconnect, Source::File),
      (file(native_engine), Some(openconnect), openconnect, Source::Request),
      (file(openconnect), Some(native_engine), native_engine, Source::Request),
      (listed(native_engine, here), None, native_engine, Source::File),
      (listed(openconnect, here), None, openconnect, Source::File),
      (
        listed(native_engine, elsewhere),
        None,
        Engine::default(),
        Source::NotListed,
      ),
      (
        listed(openconnect, elsewhere),
        None,
        Engine::default(),
        Source::NotListed,
      ),
      (
        listed(openconnect, elsewhere),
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
        (RekeyPolicy::OnLoss, Source::Default)
      );
    }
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

  #[cfg(target_os = "linux")]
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
    let (nothing, openconnect) = (EngineSettings::default(), settings("engine = openconnect"));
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
        "native (from tunnel.conf), rekey on-loss (from the default)",
      ),
      (
        &nothing,
        requested(None, None),
        "native (from the default), rekey on-loss (from the default)",
      ),
      (&openconnect, requested(None, None), "openconnect (from tunnel.conf)"),
      (
        &rekey,
        requested(Some(Engine::Openconnect), None),
        "openconnect (from the request)",
      ),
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
    for (rekey, text) in [
      (None, "native (from the command line), rekey on-loss (from the default)"),
      (
        Some(RekeyPolicy::Off),
        "native (from the command line), rekey off (from the command line)",
      ),
    ] {
      let on_command_line = Requested {
        command_line: true,
        ..requested(asked, rekey)
      };
      assert_eq!(nothing.choose(GATEWAY, on_command_line).to_string(), text);
    }
  }

  /// What an attempt gets on a machine with `text` as its file, when the app or
  /// the command line asks for `asked`.
  #[cfg(target_os = "linux")]
  fn chosen(text: Option<&str>, asked: Option<Engine>, command_line: bool) -> Choice {
    let settings = text.map_or_else(EngineSettings::default, |text| read(&Tree::with(text).anchor).0);
    let requested = Requested {
      command_line,
      ..requested(asked, None)
    };
    settings.choose(GATEWAY, requested)
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn every_way_to_openconnect_has_its_advice() {
    for way in crate::testing::ways("vpn1.example.com") {
      for (command_line, warnings) in [(false, &way.in_gpservice), (true, &way.in_gpclient)] {
        let choice = chosen(way.file.as_deref(), way.asked, command_line);
        let shown = format!("{:?} {:?} {choice}", way.file, way.asked);
        assert_eq!(choice.engine, way.engine, "{shown}");
        let advice = choice.advice();
        assert_eq!(
          Vec::from_iter(advice.map(|advice| advice.to_string())),
          *warnings,
          "{shown}"
        );
        assert_eq!(advice.and_then(Advice::engine), way.advised, "{shown}");
      }
    }
  }

  /// The proxy that the app gives, or else the command line.
  #[cfg(target_os = "linux")]
  fn proxy_of(command_line: bool, file: Option<&str>) -> ChosenProxy {
    let tree = Tree::with(file.unwrap_or_default());
    choose_proxy(&tree.anchor, Some(given()), command_line)
      .unwrap()
      .0
      .unwrap()
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn a_proxy_is_refused_on_every_way_to_openconnect_and_on_no_other() {
    for way in crate::testing::ways("vpn1.example.com") {
      for (program, command_line) in [false, true].into_iter().enumerate() {
        let choice = chosen(way.file.as_deref(), way.asked, command_line);
        let refused = choice.refusal(&proxy_of(command_line, None));
        let expected = way.proxy_refused.as_ref().map(|refused| refused[program].clone());
        assert_eq!(refused, expected, "{:?} {:?}", way.file, way.asked);
        assert_eq!(refused.is_some(), choice.engine == Engine::Openconnect);
      }
    }
    let off = chosen(Some("native = off"), None, false);
    let longest = chosen(
      Some("engine = openconnect\nnative = off"),
      Some(Engine::Openconnect),
      true,
    );
    let (of_the_file, _) = choose_proxy(&Tree::with(PROXY).anchor, None, false).unwrap();
    let native = "A proxy needs the native tunnel engine, and this connection would use openconnect. To change to the \
                  native engine, ";
    for (choice, proxy, steps) in [
      (
        off,
        of_the_file.unwrap(),
        "remove native = off from /etc/gpservice/tunnel.conf, which is up to the administrator. To connect without a \
         proxy, remove the proxy line from /etc/gpservice/tunnel.conf",
      ),
      (
        off,
        proxy_of(false, Some(PROXY)),
        "remove native = off from /etc/gpservice/tunnel.conf, which is up to the administrator. To connect without a \
         proxy, take it out in the app and remove the proxy line from /etc/gpservice/tunnel.conf",
      ),
      (
        longest,
        proxy_of(true, Some(PROXY)),
        "leave out --engine openconnect and remove native = off and engine = openconnect from \
         /etc/gpservice/tunnel.conf, which is up to the administrator. To connect without a proxy, leave out --proxy \
         and remove the proxy line from /etc/gpservice/tunnel.conf",
      ),
    ] {
      let refusal = choice.refusal(&proxy).unwrap();
      assert_eq!(refusal, format!("{native}{steps}"));
      assert!(refusal.len() < 512, "the longest detail that a state shows");
    }
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn an_attempt_with_a_proxy_is_refused_as_soon_as_its_engine_is_known() {
    let (here, elsewhere) = (Some("vpn1.example.com"), Some("vpn2.example.com"));
    let listed = "engine = openconnect\ngateways = vpn1.example.com\n";
    let asking = |engine, command_line| Requested {
      command_line,
      ..requested(engine, None)
    };
    for (file, asked, refused) in [
      ("", None, [false; 3]),
      ("engine = openconnect", None, [true; 3]),
      ("engine = openconnect", Some(Engine::Native), [false; 3]),
      ("", Some(Engine::Openconnect), [true; 3]),
      (listed, None, [false, true, false]),
      (listed, Some(Engine::Native), [false; 3]),
      ("native = off", Some(Engine::Native), [true; 3]),
    ] {
      for (given, command_line) in [
        (Some(given()), false),
        (Some(given()), true),
        (None, false),
        (None, true),
      ] {
        let tree = Tree::with(format!("{file}\n{PROXY}\n"));
        let (proxy, _) = AttemptProxy::choose(&tree.anchor, given, asking(asked, command_line)).unwrap();
        let proxy = proxy.unwrap();
        let refusals = [None, here, elsewhere].map(|gateway| proxy.refusal(gateway).is_some());
        assert_eq!(refusals, refused, "{file:?} {asked:?}");
      }
      let tree = Tree::with(file);
      let none = AttemptProxy::choose(&tree.anchor, None, asking(asked, false));
      assert_eq!(none, Ok((None, vec![])), "without a proxy nothing is refused");
    }
    let spoiled = Tree::with("proxy = off");
    assert!(AttemptProxy::choose(&spoiled.anchor, None, Requested::default()).is_err());
  }

  /// Before the gateway is known: all or nothing.
  #[cfg(target_os = "linux")]
  #[test]
  fn the_engine_is_known_before_the_gateway_unless_it_depends_on_it() {
    use Engine::{Native, Openconnect};
    for (file, asked, engine) in [
      ("", None, Some(Native)),
      ("engine = native", None, Some(Native)),
      ("engine = openconnect", None, Some(Openconnect)),
      ("engine = openconnect\ngateways = vpn1.example.com", None, None),
      ("engine = native\ngateways = vpn1.example.com", None, Some(Native)),
      ("gateways = vpn1.example.com", None, Some(Native)),
      (
        "engine = openconnect\ngateways = vpn1.example.com",
        Some(Native),
        Some(Native),
      ),
      (
        "engine = openconnect\ngateways = vpn1.example.com",
        Some(Openconnect),
        Some(Openconnect),
      ),
      (
        "engine = openconnect\ngateways = vpn1.example.com\nnative = off",
        Some(Native),
        Some(Openconnect),
      ),
      ("native = off", None, Some(Openconnect)),
    ] {
      let (settings, _) = read(&Tree::with(file).anchor);
      let early = settings.choose_for_any(requested(asked, None));
      assert_eq!(early.map(|choice| choice.engine), engine, "{file:?} {asked:?}");
      let engines =
        ["vpn1.example.com", "vpn2.example.com"].map(|gateway| settings.choose(gateway, requested(asked, None)).engine);
      match engine {
        Some(engine) => assert_eq!(engines, [engine; 2], "{file:?} {asked:?}"),
        None => assert!(engines.contains(&Openconnect), "{file:?} {asked:?}"),
      }
    }
    // Its refusal names every step that some gateway needs.
    let settings = read(&Tree::with("engine = openconnect\ngateways = vpn1.example.com\nnative = off").anchor).0;
    let early = settings.choose_for_any(Requested::default()).unwrap();
    assert_eq!(early, settings.choose("vpn1.example.com", Requested::default()));
  }

  /// Whatever the file and the request say, whoever does all that the advice
  /// says gets the native engine, and whoever leaves out a part of it does not.
  #[cfg(target_os = "linux")]
  #[test]
  fn who_follows_the_advice_gets_the_native_engine() {
    use std::collections::BTreeSet;

    type Step = (&'static str, fn(&mut String, &mut Option<Engine>));
    const APP: Step = ("choose it in the app", |_, asked| *asked = Some(Engine::Native));
    const OPTION: Step = ("leave out --engine openconnect", |_, asked| *asked = None);
    const OFF: Step = ("native = off", |text, _| *text = without(text, "native = off\n"));
    const LINE: Step = ("engine = openconnect", |text, _| {
      *text = without(text, "engine = openconnect\n");
    });
    fn without(text: &str, line: &str) -> String {
      text.to_lowercase().replace(line, "")
    }

    let mut given = BTreeSet::new();
    for engine in [
      "",
      "engine = openconnect\n",
      "engine = native\n",
      "engine = openconnect\nENGINE = openconnect\n",
    ] {
      for gateways in [
        "",
        "gateways = vpn1.example.com\n",
        "gateways = vpn2.example.com\n",
        "gateways =\n",
      ] {
        for native in [
          "",
          "native = allowed\n",
          "native = off\n",
          "native = off\nNATIVE = off\n",
          "native = allowed\nnative = off\n",
        ] {
          for (asked, command_line) in [None, Some(Engine::Openconnect), Some(Engine::Native)]
            .into_iter()
            .flat_map(|asked| [(asked, false), (asked, true)])
          {
            let text = format!("{engine}{gateways}{native}");
            let choice = chosen(Some(&text), asked, command_line);
            let shown = format!("{text:?} {asked:?} {choice}");
            let Some(advice) = choice.advice() else {
              assert_eq!(choice.engine, Engine::Native, "{shown}");
              continue;
            };
            assert_eq!(choice.engine, Engine::Openconnect, "{shown}");
            let advice = advice.to_string();
            let mut told = vec![APP, OPTION, OFF, LINE];
            told.retain(|(words, _)| advice.contains(words));
            let after = |left_out: Option<&str>| {
              let (mut text, mut asked) = (text.clone(), asked);
              for (words, change) in &told {
                if left_out != Some(words) {
                  change(&mut text, &mut asked);
                }
              }
              chosen(Some(&text), asked, command_line).engine
            };
            assert_eq!(after(None), Engine::Native, "{shown}: {advice}");
            let refusal = choice.refusal(&proxy_of(command_line, None)).unwrap();
            let (native, _) = refusal.split_once(". To connect without a proxy, ").unwrap();
            for (words, _) in [APP, OPTION, OFF, LINE] {
              assert_eq!(native.contains(words), advice.contains(words), "{shown}: {refusal}");
            }
            for (words, _) in &told {
              assert_eq!(after(Some(words)), Engine::Openconnect, "{shown}: {advice}");
            }
            given.insert(Vec::from_iter(told.iter().map(|(words, _)| *words)));
          }
        }
      }
    }
    let every = [
      vec![APP],
      vec![APP, OFF],
      vec![OPTION],
      vec![OPTION, OFF],
      vec![OPTION, LINE],
      vec![OPTION, OFF, LINE],
      vec![OFF],
      vec![OFF, LINE],
      vec![LINE],
    ];
    let every = every.map(|steps| Vec::from_iter(steps.into_iter().map(|(words, _)| words)));
    assert_eq!(given, BTreeSet::from(every));
  }

  /// What the state of a connection says: the choice in the app is enough.
  #[cfg(target_os = "linux")]
  #[test]
  fn a_client_is_advised_only_what_its_choice_changes() {
    for way in crate::testing::ways("vpn1.example.com") {
      let choice = chosen(way.file.as_deref(), way.asked, false);
      let native = chosen(way.file.as_deref(), Some(Engine::Native), false).engine;
      let helps = choice.engine == Engine::Openconnect && native == Engine::Native;
      let advised = choice.advice().and_then(Advice::engine);
      assert_eq!(
        advised,
        helps.then_some(Engine::Native),
        "{:?} {:?}",
        way.file,
        way.asked
      );
    }
  }

  #[cfg(not(target_os = "linux"))]
  #[test]
  fn a_system_that_has_only_openconnect_gets_no_advice() {
    for settings in [
      EngineSettings::default(),
      settings("engine = openconnect"),
      settings("native = off"),
    ] {
      for asked in [None, Some(Engine::Openconnect)] {
        let choice = settings.choose(GATEWAY, requested(asked, None));
        assert_eq!((choice.engine, choice.advice()), (Engine::Openconnect, None));
        let proxy = choose_proxy(&Tree::new().anchor, Some(given()), true)
          .unwrap()
          .0
          .unwrap();
        assert_eq!(
          choice.refusal(&proxy).unwrap(),
          "A proxy needs the native tunnel engine, which this system does not have. To connect without a proxy, leave \
           out --proxy"
        );
      }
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
