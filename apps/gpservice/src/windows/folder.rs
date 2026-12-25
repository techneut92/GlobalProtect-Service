//! The folders of the installed service, in `%ProgramData%\GP Client`, or beside
//! that for the service for tests.
//!
//! Every user may make a folder in `%ProgramData%`, so one that is there already
//! can be somebody else's, and that is not used. In its own the service keeps what
//! it has to take back, and its log. When others can change those, it puts its own
//! access list back.
//!
//! A program that opened something there before that can go on with it until the
//! program ends. It can also make a folder a link then, once that is empty. So the
//! service goes by the open [`Folder`] and never by a path, and what it reads there
//! decides nothing by itself: see the routes in [`gpst_windows::machine`].

use std::error::Error;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use gpst_windows::folder::{Folder, kind};
use log::warn;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_EXECUTE, GENERIC_READ, LocalFree};
use windows_sys::Win32::Security::Authorization::{
  ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
  ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
  PSECURITY_DESCRIPTOR, PSID, SetKernelObjectSecurity, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
  FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
  FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::{
  ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY,
  PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0,
};
use windows_sys::Win32::System::Threading::{ProcessRedirectionTrustPolicy, SetProcessMitigationPolicy};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath};
use windows_sys::core::GUID;

/// All of a folder for the system and the administrators, who own it, and nothing
/// for others, also not from the folder above it.
const ACCESS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// The same for a file.
const ACCESS_OF_A_FILE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// What others may still do: to read changes nothing.
const HARMLESS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;
/// To look at something and to change who may use it.
const TAKE: u32 = READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC | WRITE_OWNER;

/// What the service keeps on the disk.
pub(crate) struct Folders {
  /// With what it has to take back.
  pub(crate) state: Folder,
  pub(crate) logs: Folder,
  /// The folder that both are in, when others could change it or something in it.
  restored: Option<PathBuf>,
}

impl Folders {
  /// Once there is a log.
  pub(crate) fn warn(&self) {
    if let Some(folder) = &self.restored {
      warn!(
        "Users could change the folder {} or something in it, and now only administrators can. That comes of \
         \"Continue\" in Explorer: read the log with a program that runs as administrator",
        folder.display()
      );
    }
  }
}

/// The folders in the folder `product` of the service. It makes them when they are
/// not there, and puts its own access list back on them. An error when one is not
/// from the service.
pub(crate) fn of_the_service(product: &str) -> io::Result<Folders> {
  within(&known(&FOLDERID_ProgramData)?, product, |_| ())
}

/// From now on no path leads this process through a link that somebody without the
/// rights of an administrator made. An older Windows does not have that, and then
/// only the open folders keep it from one.
#[expect(unsafe_code, reason = "the standard library has no call for it")]
pub(crate) fn follow_no_links_of_users() {
  let policy = PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY {
    // EnforceRedirectionTrust
    Anonymous: PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0 { Flags: 1 },
  };
  // SAFETY: the policy has the length that it says.
  unsafe {
    SetProcessMitigationPolicy(
      ProcessRedirectionTrustPolicy,
      (&raw const policy).cast(),
      size_of_val(&policy),
    )
  };
}

/// The folder `product` of the service, when something with that name is there.
pub(crate) fn find(product: &str) -> io::Result<Option<PathBuf>> {
  let folder = known(&FOLDERID_ProgramData)?.join(product);
  match folder.symlink_metadata() {
    Ok(_) => Ok(Some(folder)),
    Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
    Err(err) => Err(err),
  }
}

/// Whether the service, or an administrator, made what [`find`] found. A link, a
/// file, or a folder of another user is not from the service. This process has
/// the rights of an administrator.
pub(crate) fn is_ours(folder: &Path) -> io::Result<bool> {
  let found = open(folder, READ_CONTROL | FILE_READ_ATTRIBUTES).and_then(|open| look(&open, Part::Folder));
  match found {
    Ok((_, refusal)) => Ok(matches!(refusal, None | Some(Refusal::OthersChange))),
    // Ours has all rights for the administrators.
    Err(err) if err.kind() == ErrorKind::PermissionDenied => Ok(false),
    Err(err) => Err(err),
  }
}

/// `%ProgramFiles%`, where only administrators can put a program.
pub(crate) fn of_programs() -> io::Result<PathBuf> {
  known(&FOLDERID_ProgramFiles)
}

/// `checked` gets each folder after the look at it and before the one at what is in
/// it.
fn within(root: &Path, product: &str, checked: impl Fn(&Folder)) -> io::Result<Folders> {
  let mut restored = false;
  let mut own = |parent: &Folder, name: &str| {
    let path = parent.path().join(name);
    let folder = make(parent, name).and_then(|()| {
      let open = parent.entry(name.as_ref(), TAKE)?;
      restored |= restore(&open, Part::Folder)?;
      Folder::of(&open, path.clone())
    });
    folder.map_err(|err| named(&format!("the folder {} of the service", path.display()), &err))
  };
  let root = Folder::at(root).map_err(|err| named(&root.display().to_string(), &err))?;
  // The one above first: who can change that can put another one in its place.
  let above = own(&root, product)?;
  let (state, logs) = (own(&above, "state")?, own(&above, "logs")?);
  // Then what is in them. A folder there is not from the service, so it is closed
  // too, and what is in that stays as it is.
  for folder in [&above, &state, &logs] {
    checked(folder);
    let names = folder.names();
    for name in names.map_err(|err| named(&folder.path().display().to_string(), &err))? {
      match folder.entry(&name, TAKE).and_then(|open| restore(&open, Part::Content)) {
        Ok(changed) => restored |= changed,
        // The service that runs has begun another file of its log.
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
          let path = folder.path().join(name);
          return Err(named(&format!("{} in the folder of the service", path.display()), &err));
        }
      }
    }
  }
  Ok(Folders {
    state,
    logs,
    restored: restored.then(|| above.path().into()),
  })
}

fn named(what: &str, err: &io::Error) -> io::Error {
  io::Error::new(err.kind(), format!("{what}: {err}"))
}

/// A folder of Windows itself, whatever the environment says.
#[expect(unsafe_code, reason = "the standard library has no call for it")]
fn known(id: &GUID) -> io::Result<PathBuf> {
  let mut path = null_mut();
  // SAFETY: the call sets the pointer to a text that ends in a zero, or to null,
  // and it is freed once.
  unsafe {
    let result = SHGetKnownFolderPath(id, 0, null_mut(), &raw mut path);
    let found = if result < 0 {
      Err(io::Error::from_raw_os_error(result))
    } else {
      let length = (0..).take_while(|&at| *path.add(at) != 0).count();
      let text = std::slice::from_raw_parts(path, length);
      Ok(std::ffi::OsString::from_wide(text).into())
    };
    CoTaskMemFree(path.cast());
    found
  }
}

/// What Windows allocated for a security descriptor.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
  #[expect(unsafe_code, reason = "the standard library knows no access lists")]
  fn of(access: &str) -> io::Result<Self> {
    let access: Vec<u16> = access.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: the text ends in a zero, and the call sets the pointer.
    let read = unsafe {
      ConvertStringSecurityDescriptorToSecurityDescriptorW(
        access.as_ptr(),
        SDDL_REVISION_1,
        &raw mut descriptor,
        null_mut(),
      )
    };
    if read == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(Self(descriptor))
  }
}

impl Drop for Descriptor {
  #[expect(unsafe_code, reason = "Windows allocated it")]
  fn drop(&mut self) {
    // SAFETY: it is ours, and nothing uses it any more.
    unsafe { LocalFree(self.0) };
  }
}

/// Makes the folder `name` in `parent`, unless there is something with that name.
#[expect(unsafe_code, reason = "a security descriptor is a pointer")]
fn make(parent: &Folder, name: &str) -> io::Result<()> {
  let descriptor = Descriptor::of(ACCESS)?;
  // SAFETY: the descriptor lives through the call.
  unsafe { parent.make(name, descriptor.0) }
}

/// Opens what is at `path` itself, and not what a link there leads to.
fn open(path: &Path, access: u32) -> io::Result<File> {
  OpenOptions::new()
    .access_mode(access)
    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
    .open(path)
}

#[derive(Clone, Copy, PartialEq)]
enum Part {
  /// One of the folders of the service.
  Folder,
  /// Anything in one.
  Content,
}

/// Puts our own access list back on `open` when others can change it, and says
/// whether that was so. With "Continue" in Explorer a user gets all rights on a
/// folder and on all that is in it (article 950934 of Microsoft), and so does each
/// program of that user.
fn restore(open: &File, part: Part) -> io::Result<bool> {
  let (is_folder, refusal) = look(open, part)?;
  let restored = match refusal {
    None => false,
    Some(Refusal::OthersChange) => true,
    // Such as a copy of the log that the user made there.
    Some(Refusal::OtherOwner) if part == Part::Content => true,
    Some(refusal) => return Err(refusal.into()),
  };
  if restored {
    give(open, if is_folder { ACCESS } else { ACCESS_OF_A_FILE })?;
    // Until then somebody could still make it a link or take it over.
    if let (_, Some(refusal)) = look(open, part)? {
      return Err(refusal.into());
    }
  }
  Ok(restored)
}

/// Gives `open` the owner and the access list of `access`.
#[expect(unsafe_code, reason = "the standard library knows no access lists")]
fn give(open: &File, access: &str) -> io::Result<()> {
  let descriptor = Descriptor::of(access)?;
  // Not SetSecurityInfo. That goes on to all that is in a folder, where a link can
  // be to a file of another program.
  // SAFETY: the handle is open, and the descriptor lives through the call.
  let given = unsafe {
    SetKernelObjectSecurity(
      open.as_raw_handle(),
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      descriptor.0,
    )
  };
  if given == 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(())
}

/// Whether `open` is a folder, and why it is not to be used as it is, if so.
fn look(open: &File, part: Part) -> io::Result<(bool, Option<Refusal>)> {
  let kind = kind(open)?;
  let refusal = match part {
    Part::Folder if kind.is_link || !kind.is_folder => Some(Refusal::NoFolder),
    Part::Content if kind.is_link => Some(Refusal::Link),
    _ => who_changes(open)?,
  };
  Ok((kind.is_folder, refusal))
}

/// Why the service does not use a folder, or something in it.
#[derive(Debug, PartialEq)]
enum Refusal {
  NoFolder,
  Link,
  OtherOwner,
  OthersChange,
}

impl fmt::Display for Refusal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let why = match self {
      Self::NoFolder => "it is a link or a file",
      Self::Link => "it is a link",
      Self::OtherOwner => "somebody else owns it",
      Self::OthersChange => "others can change it",
    };
    write!(
      f,
      "{why}, so it is not used. Remove it as an administrator and try it again"
    )
  }
}

impl Error for Refusal {}

impl From<Refusal> for io::Error {
  fn from(refusal: Refusal) -> Self {
    Self::new(ErrorKind::PermissionDenied, refusal)
  }
}

/// Whether others than the system and the administrators can change `open`.
#[expect(unsafe_code, reason = "Windows has no other way to read an access list")]
fn who_changes(open: &File) -> io::Result<Option<Refusal>> {
  let (mut owner, mut list, mut descriptor) = (null_mut(), null_mut::<ACL>(), null_mut());
  // SAFETY: the handle is open, and the call sets the pointers, the first two to
  // parts of the third.
  let read = unsafe {
    GetSecurityInfo(
      open.as_raw_handle(),
      SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      &raw mut owner,
      null_mut(),
      &raw mut list,
      null_mut(),
      &raw mut descriptor,
    )
  };
  if read != ERROR_SUCCESS {
    return Err(io::Error::from_raw_os_error(read.cast_signed()));
  }
  let _descriptor = Descriptor(descriptor);
  // An owner can always change the list.
  if !administers(owner) {
    return Ok(Some(Refusal::OtherOwner));
  }
  // Without a list everybody may do everything.
  if list.is_null() {
    return Ok(Some(Refusal::OthersChange));
  }
  // SAFETY: the list is whole, as Windows gave it, and lives as long as the
  // descriptor. Each entry begins with its type, and one that allows something
  // has the rights and the SID behind that.
  unsafe {
    for at in 0..(*list).AceCount {
      let mut entry = null_mut();
      if GetAce(list, at.into(), &raw mut entry) == 0 {
        return Err(io::Error::last_os_error());
      }
      let harmless = match u32::from((*entry.cast::<ACE_HEADER>()).AceType) {
        ACCESS_DENIED_ACE_TYPE => true,
        // Also when it is only for what is made in it.
        ACCESS_ALLOWED_ACE_TYPE => {
          let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
          (*entry).Mask & !HARMLESS == 0 || administers((&raw mut (*entry).SidStart).cast())
        }
        _ => false,
      };
      if !harmless {
        return Ok(Some(Refusal::OthersChange));
      }
    }
  }
  Ok(None)
}

/// Whether `sid`, which is a valid one, is the system or the administrators.
#[expect(unsafe_code, reason = "asks the system")]
fn administers(sid: PSID) -> bool {
  [WinLocalSystemSid, WinBuiltinAdministratorsSid]
    .iter()
    // SAFETY: the caller has a valid SID.
    .any(|known| unsafe { IsWellKnownSid(sid, *known) } != 0)
}

#[cfg(test)]
mod tests {
  use std::fs;
  use std::io::Write;
  use std::os::windows::io::{FromRawHandle, OwnedHandle};
  use std::process::Command;

  use gpst_windows::folder::turn_into_a_link;
  use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, RevertToSelf, TOKEN_DUPLICATE, TOKEN_QUERY,
  };
  use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
  use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

  use super::*;
  use crate::identity;
  use crate::log_file::LogFile;

  const PRODUCT: &str = "GP Client";
  /// The users of this machine, a group that every machine has.
  const USERS: &str = "*S-1-5-32-545";
  const ADMINISTRATORS: &str = "*S-1-5-32-544";

  /// What a program of Windows says, which has to succeed.
  fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(format!(r"C:\Windows\System32\{program}.exe"))
      .args(args)
      .output()
      .unwrap();
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{args:?}: {said}");
    said
  }

  /// Only an administrator can give a folder to the administrators.
  fn elevated() -> bool {
    let elevated = identity::own().unwrap().privileged();
    if !elevated {
      println!("Not elevated, so this shows only that the service makes no folder then");
    }
    elevated
  }

  fn within(root: &Path, product: &str) -> io::Result<Folders> {
    super::within(root, product, |_| ())
  }

  fn refusal(folder: &Path) -> String {
    let refused = open(folder, TAKE).and_then(|open| restore(&open, Part::Folder));
    let refused = refused.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied, "{refused}");
    refused.to_string()
  }

  fn text(path: &Path) -> &str {
    path.to_str().unwrap()
  }

  /// All rights for a user, as Explorer gives them.
  fn open_up(path: &Path) {
    let all = if path.is_dir() { "(OI)(CI)(F)" } else { "(F)" };
    run("icacls", &[text(path), "/grant", &format!("{USERS}:{all}")]);
  }

  fn give_to(path: &Path, owner: &str) {
    run("icacls", &[text(path), "/setowner", owner]);
  }

  /// Whether only administrators can change what is at `path`.
  fn is_closed(path: &Path) -> bool {
    let open = open(path, READ_CONTROL | FILE_READ_ATTRIBUTES).unwrap();
    look(&open, Part::Content).unwrap().1.is_none()
  }

  #[test]
  fn the_service_makes_its_folders_and_finds_them_again() {
    let root = tempfile::tempdir().unwrap();
    if !elevated() {
      assert!(within(root.path(), PRODUCT).is_err());
      return;
    }
    let folders = within(root.path(), PRODUCT).unwrap();
    assert_eq!(folders.state.path(), root.path().join(r"GP Client\state"));
    assert_eq!(folders.logs.path(), root.path().join(r"GP Client\logs"));
    let file = folders.state.path().join("file");
    fs::write(&file, "kept").unwrap();
    give_to(&file, ADMINISTRATORS);
    let again = within(root.path(), PRODUCT).unwrap();
    assert_eq!(again.state.path(), folders.state.path());
    assert_eq!(fs::read(&file).unwrap(), b"kept");
    assert_eq!((folders.restored, again.restored), (None, None));
  }

  #[test]
  fn what_others_may_change_is_taken_back() {
    if !elevated() {
      return;
    }
    for (what, args, harmless) in [
      ("may write", &["/grant", &format!("{USERS}:(W)")][..], false),
      ("may make folders", &["/grant", &format!("{USERS}:(AD)")], false),
      ("may delete it", &["/grant", &format!("{USERS}:(D)")], false),
      (
        "may change what is made in it",
        &["/grant", &format!("{USERS}:(OI)(IO)(M)")],
        false,
      ),
      (
        "its owner may do all of what is made in it",
        &["/grant", "*S-1-3-0:(OI)(CI)(IO)(F)"],
        false,
      ),
      ("may read", &["/grant", &format!("{USERS}:(OI)(CI)(RX)")], true),
      ("may not write", &["/deny", &format!("{USERS}:(WD)")], true),
    ] {
      for part in ["", "state", "logs"] {
        let root = tempfile::tempdir().unwrap();
        within(root.path(), PRODUCT).unwrap();
        let above = root.path().join(PRODUCT);
        let part = above.join(part);
        run("icacls", &[&[text(&part)], args].concat());
        // It is still that of the service, so `uninstall` does not pass it by.
        assert!(is_ours(&above).unwrap(), "{what}: {part:?}");
        assert_eq!(is_closed(&part), harmless, "{what}: {part:?}");
        let used = within(root.path(), PRODUCT).unwrap();
        assert_eq!(used.restored.is_some(), !harmless, "{what}: {part:?}");
        assert!(is_closed(&part), "{what}: {part:?}");
        assert_eq!(within(root.path(), PRODUCT).unwrap().restored, None, "{what}: {part:?}");
      }
    }
  }

  #[test]
  fn what_explorer_gives_a_user_is_taken_back_from_all_that_is_in_it() {
    if !elevated() {
      return;
    }
    let root = tempfile::tempdir().unwrap();
    drop(within(root.path(), PRODUCT).unwrap());
    let above = root.path().join(PRODUCT);
    let (state, logs) = (above.join("state"), above.join("logs"));
    let (journal, log, copy) = (
      state.join("routes.journal"),
      logs.join("gpservice.log"),
      logs.join("copy"),
    );
    let copied = copy.join("gpservice.log");
    fs::write(&journal, "routes").unwrap();
    fs::write(&log, "lines").unwrap();
    // What the user made there is the user's own.
    fs::create_dir(&copy).unwrap();
    fs::write(&copied, "lines").unwrap();
    for made in [&copy, &copied] {
      give_to(made, USERS);
    }
    let all = [&above, &state, &logs, &journal, &log, &copy];
    for path in all.into_iter().chain([&copied]) {
      open_up(path);
      assert!(!is_closed(path), "{path:?}");
    }
    let used = within(root.path(), PRODUCT).unwrap();
    assert_eq!(used.restored.as_ref(), Some(&above));
    for path in all {
      assert!(is_closed(path), "{path:?}");
    }
    assert!(!is_closed(&copied), "the service has nothing in that folder");
    assert_eq!(fs::read(&journal).unwrap(), b"routes");
    assert_eq!(fs::read(&copied).unwrap(), b"lines");

    // The user closed the folders again, and kept one file.
    open_up(&journal);
    assert!(within(root.path(), PRODUCT).unwrap().restored.is_some());
    assert!(is_closed(&journal));

    // What the folder above it gives does not come in.
    open_up(root.path());
    for path in all {
      assert!(is_closed(path), "{path:?}");
    }
  }

  /// A user can put one there who got the folder. The service would write in what
  /// it leads to.
  #[test]
  fn a_link_in_a_folder_is_refused_and_where_it_leads_stays_as_it_is() {
    if !elevated() {
      return;
    }
    let (root, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let logs = within(root.path(), PRODUCT).unwrap().logs.path().to_owned();
    let theirs = other.path().join("theirs");
    fs::write(&theirs, "").unwrap();
    open_up(&theirs);
    let link = logs.join("gpservice.log");
    for (to, is_folder) in [(theirs.as_path(), false), (other.path(), true)] {
      open_up(&logs);
      if is_folder {
        run("cmd", &["/C", "mklink", "/J", text(&link), text(to)]);
      } else {
        fs::hard_link(to, &link).unwrap();
      }
      let before = run("icacls", &[text(to)]);
      let refused = within(root.path(), PRODUCT).err().unwrap().to_string();
      assert!(
        refused.contains(text(&link)) && refused.contains("it is a link"),
        "{refused}"
      );
      assert_eq!(run("icacls", &[text(to)]), before);
      assert!(is_closed(&logs), "the user can put others there");
      if is_folder {
        fs::remove_dir(&link).unwrap();
      } else {
        fs::remove_file(&link).unwrap();
      }
      within(root.path(), PRODUCT).unwrap();
    }
  }

  /// A program that opened a folder while it could change that has this right until
  /// it ends.
  #[test]
  fn a_folder_that_becomes_a_link_after_the_look_at_it_leads_nowhere() {
    if !elevated() {
      return;
    }
    for name in ["state", "logs"] {
      let (root, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
      drop(within(root.path(), PRODUCT).unwrap());
      let theirs = [other.path().join("gpservice.log"), other.path().join("theirs")];
      for path in &theirs {
        fs::write(path, "theirs").unwrap();
        open_up(path);
        give_to(path, USERS);
      }
      let rights = || theirs.each_ref().map(|path| run("icacls", &[text(path)]));
      let before = rights();
      let folder = root.path().join(PRODUCT).join(name);
      let held = open(&folder, FILE_WRITE_ATTRIBUTES).unwrap();
      let turn = |checked: &Folder| {
        if checked.path() == folder {
          turn_into_a_link(&held, other.path()).unwrap();
        }
      };
      if let Ok(folders) = super::within(root.path(), PRODUCT, turn)
        && let Ok(mut log) = LogFile::open(&folders.logs)
      {
        log.write_all(b"line\n").unwrap();
      }
      assert!(folder.join("theirs").exists(), "the path leads to the other one");
      assert_eq!(rights(), before, "{name}");
      for path in &theirs {
        assert!(!is_closed(path), "{name}: {path:?}");
        assert_eq!(fs::read(path).unwrap(), b"theirs", "{name}");
      }
      assert_eq!(fs::read_dir(other.path()).unwrap().count(), 2, "{name}");
    }
  }

  #[test]
  fn a_folder_that_a_user_made_is_not_used() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join(PRODUCT);
    fs::create_dir(&folder).unwrap();
    if elevated() {
      // An administrator made it.
      give_to(&folder, ADMINISTRATORS);
      assert!(within(root.path(), PRODUCT).unwrap().restored.is_some());
      fs::remove_dir(folder.join("state")).unwrap();
      give_to(&folder, USERS);
    }
    assert!(refusal(&folder).contains("somebody else owns it, so it is not used"));
    assert!(within(root.path(), PRODUCT).is_err());
    assert!(!folder.join("state").exists());
  }

  /// Does `work` as an administrator without the privilege to make backups. Where
  /// that is switched on, as in the jobs of GitHub, Windows opens every folder.
  #[expect(unsafe_code, reason = "the standard library knows no tokens")]
  fn without_privileges(work: impl FnOnce()) {
    let (mut process, mut token) = (null_mut(), null_mut());
    // SAFETY: each call sets the handle that it gets, which has one owner then, and
    // only the token of this thread changes.
    unsafe {
      let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &raw mut process);
      assert_ne!(opened, 0, "{}", io::Error::last_os_error());
      let process = OwnedHandle::from_raw_handle(process);
      let made = CreateRestrictedToken(
        process.as_raw_handle(),
        DISABLE_MAX_PRIVILEGE,
        0,
        null_mut(),
        0,
        null_mut(),
        0,
        null_mut(),
        &raw mut token,
      );
      assert_ne!(made, 0, "{}", io::Error::last_os_error());
      let token = OwnedHandle::from_raw_handle(token);
      let acts = ImpersonateLoggedOnUser(token.as_raw_handle());
      assert_ne!(acts, 0, "{}", io::Error::last_os_error());
      work();
      assert_ne!(RevertToSelf(), 0, "{}", io::Error::last_os_error());
    }
  }

  /// Every user can put one of these there before the first installation, and
  /// that may not keep an administrator from removing the program.
  #[test]
  fn what_another_user_made_is_not_of_the_service() {
    if !elevated() {
      return;
    }
    let root = tempfile::tempdir().unwrap();
    let place = |name: &str| root.path().join(name);
    let (open, closed, file, link) = (place("open"), place("closed"), place("file"), place("link"));
    fs::create_dir(&open).unwrap();
    fs::create_dir(&closed).unwrap();
    fs::write(&file, "").unwrap();
    let (open_path, closed_path) = (open.to_str().unwrap(), closed.to_str().unwrap());
    run("cmd", &["/C", "mklink", "/J", link.to_str().unwrap(), open_path]);
    run("icacls", &[open_path, "/setowner", USERS]);
    // A service of Windows is no part of who runs this, and an owner may always look.
    run("icacls", &[closed_path, "/setowner", "*S-1-5-19"]);
    run("icacls", &[closed_path, "/inheritance:r"]);
    without_privileges(|| {
      let denied = super::open(&closed, TAKE).err().unwrap();
      assert_eq!(denied.raw_os_error(), Some(5), "{denied}");
      assert!(!is_ours(&closed).unwrap());
    });
    for path in [&open, &closed, &file, &link] {
      assert!(!is_ours(path).unwrap(), "{path:?}");
    }
    run("takeown", &["/F", closed_path, "/A"]);
    run("icacls", &[closed_path, "/reset"]);
    fs::remove_dir(&link).unwrap();
    assert!(is_ours(&place("none")).is_err());
  }

  #[test]
  fn a_link_or_a_file_in_its_place_is_not_used() {
    let root = tempfile::tempdir().unwrap();
    let (target, link, file) = (
      root.path().join("target"),
      root.path().join("link"),
      root.path().join("file"),
    );
    fs::create_dir(&target).unwrap();
    fs::write(&file, "").unwrap();
    run(
      "cmd",
      &["/C", "mklink", "/J", link.to_str().unwrap(), target.to_str().unwrap()],
    );
    for path in [&link, &file] {
      assert!(refusal(path).contains("a link or a file"), "{path:?}");
    }
    fs::remove_dir(&link).unwrap();
  }

  #[test]
  fn the_folders_of_all_programs_are_where_windows_says() {
    for (found, name) in [
      (known(&FOLDERID_ProgramData), "ProgramData"),
      (of_programs(), "ProgramFiles"),
    ] {
      let found = found.unwrap();
      assert!(found.is_absolute() && found.is_dir(), "{found:?}");
      assert_eq!(Some(found.into_os_string()), std::env::var_os(name));
    }
    assert_eq!(find("GP Client that is not there").unwrap(), None);
  }
}
