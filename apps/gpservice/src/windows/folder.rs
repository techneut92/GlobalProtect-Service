//! The folders of the installed service, in `%ProgramData%\GP Client`, or beside
//! that for the service for tests.
//!
//! Every user may make a folder in `%ProgramData%`, so one that is there already
//! can be somebody else's. What the service reads in its own decides which routes
//! it deletes, so it uses none that others can change.

use std::error::Error;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_EXECUTE, GENERIC_READ, LocalFree};
use windows_sys::Win32::Security::Authorization::{
  ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
  ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
  PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
  CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
  FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, READ_CONTROL,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath};
use windows_sys::core::GUID;

/// All of it for the system and the administrators, who own it, and nothing for
/// others, also not from the folder above it.
const ACCESS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// What others may do in it. When somebody opens the folder in Explorer and
/// agrees to get access, Windows gives them this much.
const HARMLESS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;

/// The folder `name` in the folder `product` of the service. It makes both when
/// they are not there. An error when others can change one.
pub(crate) fn of_the_service(product: &str, name: &str) -> io::Result<PathBuf> {
  within(&known(&FOLDERID_ProgramData)?, product, name)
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
  let Err(err) = check(folder) else { return Ok(true) };
  match err.downcast() {
    Ok(refusal) => Ok(matches!(refusal, Refusal::OthersChange)),
    // Ours has all rights for the administrators.
    Err(err) if err.kind() == ErrorKind::PermissionDenied => Ok(false),
    Err(err) => Err(err),
  }
}

/// `%ProgramFiles%`, where only administrators can put a program.
pub(crate) fn of_programs() -> io::Result<PathBuf> {
  known(&FOLDERID_ProgramFiles)
}

fn within(root: &Path, product: &str, name: &str) -> io::Result<PathBuf> {
  let mut folder = root.to_path_buf();
  // The one above first: who can change that can put another one in its place.
  for part in [product, name] {
    folder.push(part);
    make(&folder).and_then(|()| check(&folder)).map_err(|err| {
      io::Error::new(
        err.kind(),
        format!("the folder {} of the service: {err}", folder.display()),
      )
    })?;
  }
  Ok(folder)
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

impl Drop for Descriptor {
  #[expect(unsafe_code, reason = "Windows allocated it")]
  fn drop(&mut self) {
    // SAFETY: it is ours, and nothing uses it any more.
    unsafe { LocalFree(self.0) };
  }
}

/// Makes `folder`, unless there is something with that name.
#[expect(unsafe_code, reason = "the standard library makes none with an access list")]
fn make(folder: &Path) -> io::Result<()> {
  let access: Vec<u16> = ACCESS.encode_utf16().chain([0]).collect();
  let path: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
  let mut descriptor = null_mut();
  // SAFETY: both texts end in a zero, the first call sets the pointer, and the
  // descriptor lives through the second one.
  let (made, err) = unsafe {
    let read = ConvertStringSecurityDescriptorToSecurityDescriptorW(
      access.as_ptr(),
      SDDL_REVISION_1,
      &raw mut descriptor,
      null_mut(),
    );
    if read == 0 {
      return Err(io::Error::last_os_error());
    }
    let descriptor = Descriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
      nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
      lpSecurityDescriptor: descriptor.0,
      bInheritHandle: 0,
    };
    let made = CreateDirectoryW(path.as_ptr(), &raw const attributes);
    // Before the descriptor goes, which is another call.
    (made, io::Error::last_os_error())
  };
  if made == 0 && err.kind() != ErrorKind::AlreadyExists {
    return Err(err);
  }
  Ok(())
}

/// Whether only the system and the administrators can change `folder`.
fn check(folder: &Path) -> io::Result<()> {
  // All is asked of one open folder, so nobody puts another one in between.
  let open = OpenOptions::new()
    .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
    .open(folder)?;
  let found = open.metadata()?;
  if !found.is_dir() || found.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
    return Err(Refusal::NoFolder.into());
  }
  only_administrators_change(&open)
}

/// Why the service does not use a folder.
#[derive(Debug)]
enum Refusal {
  NoFolder,
  OtherOwner,
  OthersChange,
}

impl fmt::Display for Refusal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let why = match self {
      Self::NoFolder => "it is a link or a file",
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

#[expect(unsafe_code, reason = "Windows has no other way to read an access list")]
fn only_administrators_change(open: &File) -> io::Result<()> {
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
    return Err(Refusal::OtherOwner.into());
  }
  // Without a list everybody may do everything.
  if list.is_null() {
    return Err(Refusal::OthersChange.into());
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
        return Err(Refusal::OthersChange.into());
      }
    }
  }
  Ok(())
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
  use std::process::Command;

  use super::*;
  use crate::identity;

  const PRODUCT: &str = "GP Client";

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

  fn refusal(folder: &Path) -> String {
    let refused = check(folder).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied, "{refused}");
    refused.to_string()
  }

  #[test]
  fn the_service_makes_its_folders_and_finds_them_again() {
    let root = tempfile::tempdir().unwrap();
    if !elevated() {
      assert!(within(root.path(), PRODUCT, "state").is_err());
      return;
    }
    let folder = within(root.path(), PRODUCT, "state").unwrap();
    assert_eq!(folder, root.path().join(r"GP Client\state"));
    fs::write(folder.join("file"), "kept").unwrap();
    assert_eq!(within(root.path(), PRODUCT, "state").unwrap(), folder);
    assert_eq!(fs::read(folder.join("file")).unwrap(), b"kept");
    // Beside the first one.
    within(root.path(), PRODUCT, "logs").unwrap();
  }

  /// Each change is one that somebody could have made before the service came.
  #[test]
  fn a_folder_that_others_can_change_is_not_used() {
    if !elevated() {
      return;
    }
    const USERS: &str = "*S-1-5-32-545";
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
      let root = tempfile::tempdir().unwrap();
      let folder = within(root.path(), PRODUCT, "state").unwrap();
      for part in [folder.clone(), root.path().join(PRODUCT)] {
        let path = part.to_str().unwrap();
        run("icacls", &[&[path], args].concat());
        let used = within(root.path(), PRODUCT, "state");
        // It is still that of the service, so `uninstall` does not pass it by.
        assert!(is_ours(&root.path().join(PRODUCT)).unwrap(), "{what}: {path}");
        match used {
          Ok(_) => assert!(harmless, "{what}: {path}"),
          Err(err) => {
            assert!(!harmless, "{what}: {path}: {err}");
            let said = err.to_string();
            assert!(said.contains(path) && said.contains("others can change it"), "{said}");
          }
        }
        fs::remove_dir_all(root.path().join(PRODUCT)).unwrap();
        within(root.path(), PRODUCT, "state").unwrap();
      }
    }
  }

  /// It has the access list of the folder above it, as in `%ProgramData%`.
  #[test]
  fn a_folder_that_another_program_made_is_not_used() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join(PRODUCT);
    fs::create_dir(&folder).unwrap();
    assert!(refusal(&folder).contains("so it is not used"));
    assert!(within(root.path(), PRODUCT, "state").is_err());
    assert!(!folder.join("state").exists());
  }

  /// Every user can put one of these there before the first installation, and
  /// that may not keep an administrator from removing the program.
  #[test]
  fn what_another_user_made_is_not_of_the_service() {
    if !elevated() {
      return;
    }
    const USERS: &str = "*S-1-5-32-545";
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
    let denied = check(&closed).unwrap_err();
    assert_eq!(denied.raw_os_error(), Some(5), "{denied}");
    for path in [&open, &closed, &file, &link] {
      assert!(!is_ours(path).unwrap(), "{path:?}");
    }
    run("takeown", &["/F", closed_path, "/A"]);
    run("icacls", &[closed_path, "/reset"]);
    fs::remove_dir(&link).unwrap();
    assert!(is_ours(&place("none")).is_err());
  }

  #[test]
  fn a_folder_of_another_owner_is_not_used() {
    if !elevated() {
      return;
    }
    let root = tempfile::tempdir().unwrap();
    let folder = within(root.path(), PRODUCT, "state").unwrap();
    let path = folder.to_str().unwrap();
    // The users of this machine, a group that every machine has.
    run("icacls", &[path, "/setowner", "*S-1-5-32-545"]);
    assert!(refusal(&folder).contains("somebody else owns it"));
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
