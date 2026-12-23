//! The reader of `/etc/gpservice/tunnel.conf` and the choice an attempt gets
//! from it (design §4.5, §4.6). It logs nothing: the caller gets the warnings,
//! which name a line and what it may hold, never what it holds.

use std::{
  ffi::CString,
  fmt,
  fs::{self, File, Metadata},
  io::{self, ErrorKind, Read},
  net::IpAddr,
  os::{
    fd::{AsRawFd, FromRawFd},
    unix::{ffi::OsStrExt, fs::MetadataExt},
  },
  path::{Path, PathBuf},
};

use crate::{Engine, RekeyPolicy, host_port};

pub const PATH: &str = "/etc/gpservice/tunnel.conf";

/// What a user can do about a gateway that the native engine cannot serve.
/// The app's choice goes before the file's `engine`, so it comes first here.
pub const TO_USE_OPENCONNECT: &str = "To connect, choose the openconnect engine in the app, or set engine = \
                                      openconnect in /etc/gpservice/tunnel.conf if the app makes no choice";

const DIRECTORIES: [&str; 2] = ["etc", "gpservice"];
const NAME: &str = "tunnel.conf";
const MAX_LEN: u64 = 4096;

/// Where the path of the file starts and who must own it: `/` and root, or a
/// temporary tree in a test.
#[derive(Debug, Clone)]
pub struct Anchor {
  pub root: PathBuf,
  pub owner: u32,
}

impl Anchor {
  pub fn system() -> Anchor {
    Anchor {
      root: PathBuf::from("/"),
      owner: 0,
    }
  }
}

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

/// The settings in the file and what to warn about. A file that is not
/// trusted gives no setting at all; one that is not there gives no warning.
pub fn read(anchor: &Anchor) -> (EngineSettings, Vec<String>) {
  match contents(anchor) {
    Ok(Some(text)) => parse(&String::from_utf8_lossy(&text)),
    Ok(None) => (EngineSettings::default(), Vec::new()),
    Err(why) => {
      let warning = format!("Ignoring {PATH}: {why}. None of its settings count, native = off included");
      (EngineSettings::default(), vec![warning])
    }
  }
}

fn contents(anchor: &Anchor) -> Result<Option<Vec<u8>>, String> {
  match open(anchor)? {
    Some(file) => trusted_contents(&file, anchor.owner, || ()).map(Some),
    None => Ok(None),
  }
}

/// Opens the file through its directories, each trusted before the next step
/// is taken from it.
fn open(anchor: &Anchor) -> Result<Option<File>, String> {
  let absent = |err: &io::Error| matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory);
  let path = anchor.root.join(PATH.trim_start_matches('/'));
  if fs::symlink_metadata(path).is_err_and(|err| absent(&err)) {
    return Ok(None);
  }
  let mut shown = PathBuf::from("/");
  let mut directory = match File::open(&anchor.root) {
    Ok(root) => root,
    Err(err) => return Err(format!("cannot open {}: {err}", shown.display())),
  };
  trusted(&metadata(&directory)?, anchor.owner).map_err(|why| format!("{} {why}", shown.display()))?;
  for name in DIRECTORIES {
    shown.push(name);
    let Some(next) = open_in(&directory, name, libc::O_DIRECTORY, &shown)? else {
      return Ok(None);
    };
    trusted(&metadata(&next)?, anchor.owner).map_err(|why| format!("{} {why}", shown.display()))?;
    directory = next;
  }
  // O_NONBLOCK: a FIFO would wait for its other end.
  open_in(&directory, NAME, libc::O_NONBLOCK, Path::new("it"))
}

/// None when `name` is not there.
fn open_in(directory: &File, name: &str, flags: libc::c_int, shown: &Path) -> Result<Option<File>, String> {
  let shown = shown.display();
  let flags = flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY;
  let path = CString::new(Path::new(name).as_os_str().as_bytes()).map_err(|err| err.to_string())?;
  // SAFETY: both arguments live through the call.
  let fd = unsafe { libc::openat(directory.as_raw_fd(), path.as_ptr(), flags) };
  if fd >= 0 {
    // SAFETY: openat just returned this descriptor, and nothing else has it.
    return Ok(Some(unsafe { File::from_raw_fd(fd) }));
  }
  let err = io::Error::last_os_error();
  match err.raw_os_error() {
    Some(libc::ENOENT) => Ok(None),
    Some(libc::ELOOP) => Err(format!("{shown} is a symbolic link")),
    // What O_DIRECTORY makes of a symbolic link as well.
    Some(libc::ENOTDIR) => Err(format!("{shown} is not a directory of its own")),
    _ => Err(format!("cannot open {shown}: {err}")),
  }
}

fn metadata(file: &File) -> Result<Metadata, String> {
  file.metadata().map_err(|err| format!("cannot look at it: {err}"))
}

fn trusted(meta: &Metadata, owner: u32) -> Result<(), &'static str> {
  if meta.uid() != owner {
    return Err("is not owned by root");
  }
  if meta.mode() & 0o022 != 0 {
    return Err("is writable by group or others");
  }
  Ok(())
}

/// The bytes of a file that is regular, trusted, at most [`MAX_LEN`] long and
/// stays as it is until they are read. `meanwhile` runs before the read, for a
/// test.
fn trusted_contents(file: &File, owner: u32, meanwhile: impl FnOnce()) -> Result<Vec<u8>, String> {
  let before = metadata(file)?;
  if !before.is_file() {
    return Err("it is not a regular file".to_string());
  }
  trusted(&before, owner).map_err(|why| format!("it {why}"))?;
  if before.len() > MAX_LEN {
    return Err(format!("it is larger than {MAX_LEN} bytes"));
  }
  meanwhile();
  let mut text = Vec::new();
  file
    .take(MAX_LEN + 1)
    .read_to_end(&mut text)
    .map_err(|err| format!("cannot read it: {err}"))?;
  let after = metadata(file)?;
  let state = |meta: &Metadata| {
    (
      (meta.len(), meta.uid(), meta.mode()),
      (meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec()),
    )
  };
  if state(&before) != state(&after) || text.len() as u64 != before.len() {
    return Err("it changed while it was read".to_string());
  }
  Ok(text)
}

/// The settings in `text` and a warning for each line that does not count.
fn parse(text: &str) -> (EngineSettings, Vec<String>) {
  let mut settings = EngineSettings::default();
  let mut warnings = Vec::new();
  let mut seen: Vec<String> = Vec::new();
  for (number, line) in (1..).zip(text.lines()) {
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
      _ => Err("the settings are engine, gateways, rekey and native"),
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
    os::unix::fs::{PermissionsExt, symlink},
    time::Duration,
  };

  use tempfile::TempDir;

  use super::*;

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
      "proxy = http://alice:hunter2@proxy.example.com",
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
      trusted_contents(&file, tree.anchor.owner + 1, || ()).unwrap_err(),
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
  fn a_file_that_changes_while_it_is_read_gives_no_setting() {
    let text = "engine = native\n";
    let changed = |change: &dyn Fn(&Path)| {
      let tree = Tree::with(text);
      let file = File::open(tree.file()).unwrap();
      trusted_contents(&file, tree.anchor.owner, || change(&tree.file()))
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
