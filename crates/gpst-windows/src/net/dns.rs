//! The DNS settings of Windows: those of an adapter, and the rules for names in
//! the registry.

use std::{
  ffi::OsString,
  io,
  os::windows::{ffi::OsStringExt as _, process::CommandExt as _},
  path::PathBuf,
  process::{Child, Command, Stdio},
  ptr,
  thread::sleep,
  time::{Duration, Instant},
};

use windows_registry::{Key, LOCAL_MACHINE};
use windows_sys::{
  Win32::{
    NetworkManagement::{
      IpHelper::{
        ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
        DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST, SetInterfaceDnsSettings,
      },
      Ndis::NET_LUID_LH,
    },
    System::{
      Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_CONTROL_PARAMCHANGE, SERVICE_PAUSE_CONTINUE, SERVICE_STATUS,
      },
      SystemInformation::GetSystemDirectoryW,
      Threading::CREATE_NO_WINDOW,
    },
  },
  core::{GUID, w},
};

use super::{AGAIN, done};
use crate::{
  dns::{RULE_OPTIONS, RULE_VERSION, Rule, rule_keys},
  machine::Others,
};

/// The rules of the machine, of all programs together.
const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// What an organization sets, with a key for its rules. We only read it.
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
const POLICY_RULES: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";

/// How long the cache of names may take to become empty.
const FLUSH: Duration = Duration::from_secs(10);

type Registry<T> = windows_registry::Result<T>;

/// As `std` has it, without what a HRESULT has before the number.
fn read<T>(result: Registry<T>) -> io::Result<T> {
  result.map_err(|error| io::Error::from_raw_os_error(error.code().0 & 0xffff))
}

/// None for what is not there.
fn found<T>(result: Registry<T>) -> io::Result<Option<T>> {
  match read(result) {
    Ok(found) => Ok(Some(found)),
    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(error) => Err(error),
  }
}

/// The path of the rule with this key. A key is deleted with all below it, so it
/// is never one that is not ours.
fn rule_path(key: &str) -> io::Result<String> {
  if !rule_keys().any(|ours| ours == key) {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, "it is not a rule of ours"));
  }
  Ok(format!(r"{RULES}\{key}"))
}

/// Only the policy decides what we set, so the rest is no error.
pub fn others() -> io::Result<Others> {
  let policy = found(LOCAL_MACHINE.open(POLICY_RULES))?.is_some();
  let list = |path| LOCAL_MACHINE.open(path).and_then(|key| key.get_string("SearchList"));
  let search = [POLICY, TCPIP]
    .into_iter()
    .any(|path| list(path).is_ok_and(|list| !list.is_empty()));
  let mut names = Vec::new();
  if let Ok(rules) = LOCAL_MACHINE.open(RULES) {
    let keys = rules.keys().into_iter().flatten();
    for key in keys.filter(|key| !rule_keys().any(|ours| ours.eq_ignore_ascii_case(key))) {
      let of_the_rule = rules.open(&key).and_then(|rule| rule.get_multi_string("Name"));
      names.extend(of_the_rule.unwrap_or_default());
    }
  }
  Ok(Others { policy, search, names })
}

pub fn add_rule(rule: &Rule) -> io::Result<()> {
  let path = rule_path(&rule.key)?;
  // The key above it is for all programs, so it is a normal one.
  read(LOCAL_MACHINE.create(RULES))?;
  // Ours goes with a restart of the machine: maybe nobody is there after it to
  // delete the rule.
  let key = read(LOCAL_MACHINE.options().write().create().volatile().open(&path))?;
  let written = read(write(&key, rule));
  if written.is_err() {
    let _ = delete_rule(&rule.key);
  }
  written
}

/// The names come last. Without them a rule holds for nothing.
fn write(key: &Key, rule: &Rule) -> Registry<()> {
  key.set_u32("Version", RULE_VERSION)?;
  key.set_u32("ConfigOptions", RULE_OPTIONS)?;
  key.set_string("GenericDNSServers", &rule.servers)?;
  let names: Vec<&str> = rule.names.iter().map(String::as_str).collect();
  key.set_multi_string("Name", &names)
}

pub fn delete_rule(key: &str) -> io::Result<bool> {
  let path = rule_path(key)?;
  Ok(found(LOCAL_MACHINE.remove_tree(path))?.is_some())
}

pub fn set_adapter(interface: u64, v6: bool, servers: &str, search: &str) -> io::Result<()> {
  let luid = NET_LUID_LH { Value: interface };
  let mut guid = GUID::default();
  #[expect(unsafe_code, reason = "a call of Windows")]
  // SAFETY: both live through the call.
  done(unsafe { ConvertInterfaceLuidToGuid(&raw const luid, &raw mut guid) })?;
  let family = if v6 { DNS_SETTING_IPV6 } else { 0 };
  let [mut servers, mut search] = [servers, search].map(|text| text.encode_utf16().chain([0]).collect::<Vec<u16>>());
  let settings = DNS_INTERFACE_SETTINGS {
    Version: DNS_INTERFACE_SETTINGS_VERSION1,
    Flags: u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST | family),
    NameServer: servers.as_mut_ptr(),
    SearchList: search.as_mut_ptr(),
    ..Default::default()
  };
  #[expect(unsafe_code, reason = "a call of Windows")]
  // SAFETY: the version is that of the type. Both texts end with a zero, and all of
  // it lives through the call.
  done(unsafe { SetInterfaceDnsSettings(guid, &raw const settings) })
}

/// Both are done, also when the first fails.
pub fn refresh() -> io::Result<()> {
  let told = tell_client();
  let folder = system_folder()?;
  let mut flush = Command::new(folder.join("ipconfig.exe"));
  flush
    .arg("/flushdns")
    .current_dir(folder)
    .creation_flags(CREATE_NO_WINDOW);
  flush.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
  let flushed = flush.spawn().and_then(|child| ends_well(child, FLUSH));
  told.and(flushed)
}

/// Has the DNS client read the rules again. OpenVPN does it so, and Microsoft does
/// not say what makes it read them.
fn tell_client() -> io::Result<()> {
  #[expect(unsafe_code, reason = "calls of Windows")]
  // SAFETY: a null for this machine and its services, a text of Windows itself, and
  // a status that lives through the call. Each handle is closed once.
  unsafe {
    let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
    if manager.is_null() {
      return Err(io::Error::last_os_error());
    }
    let service = OpenServiceW(manager, w!("Dnscache"), SERVICE_PAUSE_CONTINUE);
    let mut status = SERVICE_STATUS::default();
    let told = !service.is_null() && ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &raw mut status) != 0;
    let result = if told { Ok(()) } else { Err(io::Error::last_os_error()) };
    if !service.is_null() {
      CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    result
  }
}

/// Not from the environment, which another program can have set.
fn system_folder() -> io::Result<PathBuf> {
  let mut text = [0; 260];
  #[expect(unsafe_code, reason = "a call of Windows")]
  // SAFETY: it writes no more than the length that it gets.
  let length = unsafe { GetSystemDirectoryW(text.as_mut_ptr(), 260) };
  let text = usize::try_from(length).ok().and_then(|length| text.get(..length));
  let text = text.filter(|text| !text.is_empty());
  Ok(OsString::from_wide(text.ok_or_else(io::Error::last_os_error)?).into())
}

/// Waits for `child`, which is stopped after `limit`.
fn ends_well(mut child: Child, limit: Duration) -> io::Result<()> {
  let started = Instant::now();
  loop {
    match child.try_wait()? {
      Some(status) if status.success() => return Ok(()),
      Some(status) => return Err(io::Error::other(format!("the cache of names stays, {status}"))),
      None if started.elapsed() < limit => sleep(AGAIN),
      None => break,
    }
  }
  child.kill()?;
  child.wait()?;
  Err(io::Error::new(
    io::ErrorKind::TimedOut,
    "the cache of names was not emptied in time",
  ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod owner;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
  use super::*;

  /// It only reads.
  #[test]
  fn the_settings_of_others_can_be_read() {
    let others = others().unwrap();
    let policy = found(LOCAL_MACHINE.open(POLICY_RULES)).unwrap();
    assert_eq!(others.policy, policy.is_some());
    assert!(!others.names.iter().any(String::is_empty));
  }

  #[test]
  fn what_is_not_there_is_no_error() {
    let missing = r"SOFTWARE\no key has this name";
    assert!(found(LOCAL_MACHINE.open(missing)).unwrap().is_none());
    let error = read(LOCAL_MACHINE.open(missing)).unwrap_err();
    assert_eq!((error.kind(), error.raw_os_error()), (io::ErrorKind::NotFound, Some(2)));
  }

  /// The key of a rule goes with all below it, so an empty one would take the
  /// rules of every program along.
  #[test]
  fn only_a_rule_of_ours_has_a_path() {
    for key in ["", r"\", "..", "{00000000-0000-4000-8000-000000000001}"] {
      assert_eq!(rule_path(key).unwrap_err().kind(), io::ErrorKind::InvalidInput);
      assert_eq!(delete_rule(key).unwrap_err().kind(), io::ErrorKind::InvalidInput);
      let rule = Rule {
        key: key.to_owned(),
        names: Vec::new(),
        servers: String::new(),
      };
      assert_eq!(add_rule(&rule).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    for key in rule_keys() {
      assert!(rule_path(&key).unwrap().ends_with(&format!(r"\DnsPolicyConfig\{key}")));
    }
  }

  #[test]
  fn a_program_that_does_not_end_is_stopped() {
    let folder = system_folder().unwrap();
    assert!(folder.join("ipconfig.exe").is_file());
    let run = |program: &str, arguments: &[&str], limit| {
      let mut command = Command::new(folder.join(program));
      command.args(arguments).creation_flags(CREATE_NO_WINDOW);
      command.stdin(Stdio::null()).stdout(Stdio::null());
      ends_well(command.spawn().unwrap(), limit)
    };
    let long = Duration::from_secs(20);
    run("cmd.exe", &["/c", "exit 0"], long).unwrap();
    assert!(
      run("cmd.exe", &["/c", "exit 3"], long)
        .unwrap_err()
        .to_string()
        .contains('3')
    );
    let started = Instant::now();
    let stopped = run("ping.exe", &["-n", "60", "127.0.0.1"], Duration::from_millis(200));
    assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < long);
  }
}
