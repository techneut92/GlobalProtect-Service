//! Who is at the other end of a named pipe. Windows tells it by letting this
//! thread act as the client for a moment.

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use log::error;
use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
  CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, IsWellKnownSid, PSID, RevertToSelf,
  SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser, WinAnonymousSid, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};
use windows_sys::core::BOOL;

use crate::caller::Caller;

/// The client of the server end `pipe`, of which a message was read: what the
/// client chose when it opened the pipe can make Windows refuse it before that.
/// An error is a refusal, and never leaves a caller to go on with.
pub(crate) fn of_client(pipe: BorrowedHandle<'_>) -> io::Result<Caller> {
  // SAFETY: the handle is open. One that is no pipe is an error.
  identify(|| checked(unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) }))
}

/// The user that this process runs as.
pub(crate) fn own() -> io::Result<Caller> {
  let mut token: HANDLE = null_mut();
  // SAFETY: the call sets the handle, which is ours to close.
  let token = unsafe {
    checked(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token))?;
    OwnedHandle::from_raw_handle(token)
  };
  // Windows looks for a group only in a token that a thread can act with.
  Ok(Caller::new(&sid_of(&token)?, administrator(null_mut())?))
}

/// The user that `impersonate` makes this thread act as. It is not async:
/// between the two calls the thread has the rights of the caller, and an await
/// would give them to another task.
fn identify(impersonate: impl FnOnce() -> io::Result<()>) -> io::Result<Caller> {
  let token = {
    impersonate()?;
    let _until_here = Impersonating;
    thread_token()?
  };
  caller_of(&token)
}

/// This thread acts as somebody else until it drops.
struct Impersonating;

impl Drop for Impersonating {
  fn drop(&mut self) {
    // SAFETY: only the token of this thread changes.
    if let Err(err) = checked(unsafe { RevertToSelf() }) {
      error!("The service cannot leave the rights of a caller: {err}");
      std::process::abort();
    }
  }
}

/// Windows opens no token of the level anonymous, so a client that hides its
/// user is an error here.
fn thread_token() -> io::Result<OwnedHandle> {
  // The service asks for it with its own rights, not with those of the client.
  const AS_SELF: BOOL = 1;
  let mut token: HANDLE = null_mut();
  // SAFETY: the call sets the handle, which is ours to close.
  unsafe {
    checked(OpenThreadToken(
      GetCurrentThread(),
      TOKEN_QUERY,
      AS_SELF,
      &raw mut token,
    ))?;
    Ok(OwnedHandle::from_raw_handle(token))
  }
}

/// A SID of any length, aligned as Windows wants it.
type Sid = [u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()];

/// What Windows writes for a user: the SID is behind the pointer to it.
#[repr(C)]
#[derive(Default)]
struct User {
  user: TOKEN_USER,
  sid: Sid,
}

fn caller_of(token: &OwnedHandle) -> io::Result<Caller> {
  Ok(Caller::new(&sid_of(token)?, administrator(token.as_raw_handle())?))
}

fn sid_of(token: &OwnedHandle) -> io::Result<String> {
  let mut user = User::default();
  let mut written = 0;
  // SAFETY: the call writes at most the size it is told.
  checked(unsafe {
    GetTokenInformation(
      token.as_raw_handle(),
      TokenUser,
      (&raw mut user).cast(),
      size_of::<User>() as u32,
      &raw mut written,
    )
  })?;
  let sid = user.user.User.Sid;
  // SAFETY: Windows wrote the SID in `user`.
  if unsafe { IsWellKnownSid(sid, WinAnonymousSid) } != 0 {
    return Err(io::Error::new(
      io::ErrorKind::PermissionDenied,
      "the caller does not say who it is",
    ));
  }
  text(sid)
}

/// Whether the group is enabled in the token, or in that of this thread when
/// it is null. The token of an administrator who is not elevated has the group
/// too, but only to be denied by.
fn administrator(token: HANDLE) -> io::Result<bool> {
  let mut group = administrators()?;
  let mut member = 0;
  // SAFETY: the group is a valid SID.
  checked(unsafe { CheckTokenMembership(token, (&raw mut group).cast(), &raw mut member) })?;
  Ok(member != 0)
}

fn administrators() -> io::Result<Sid> {
  let mut group = Sid::default();
  let mut size = size_of::<Sid>() as u32;
  // SAFETY: the call writes at most the size it is told.
  checked(unsafe {
    CreateWellKnownSid(
      WinBuiltinAdministratorsSid,
      null_mut(),
      (&raw mut group).cast(),
      &raw mut size,
    )
  })?;
  Ok(group)
}

fn text(sid: PSID) -> io::Result<String> {
  let mut text = null_mut();
  // SAFETY: the caller has a valid SID. Windows gives a text that ends in a
  // zero, which is ours to free.
  unsafe {
    checked(ConvertSidToStringSidW(sid, &raw mut text))?;
    let length = (0..).take_while(|&at| *text.add(at) != 0).count();
    let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
    LocalFree(text.cast());
    Ok(sid)
  }
}

fn checked(result: BOOL) -> io::Result<()> {
  if result == 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use std::sync::atomic::{AtomicU32, Ordering};

  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
  use windows_sys::Win32::Foundation::{ERROR_CANNOT_IMPERSONATE, ERROR_CANT_OPEN_ANONYMOUS, ERROR_NO_TOKEN};
  use windows_sys::Win32::Security::{
    CreateRestrictedToken, DuplicateTokenEx, ImpersonateAnonymousToken, SID_AND_ATTRIBUTES, SecurityIdentification,
    TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TokenImpersonation,
  };
  use windows_sys::Win32::Storage::FileSystem::{
    SECURITY_ANONYMOUS, SECURITY_CONTEXT_TRACKING, SECURITY_IDENTIFICATION,
  };
  use windows_sys::Win32::System::Threading::SetThreadToken;

  use super::*;

  /// What another program tells of this process.
  fn whoami(what: &str) -> String {
    let whoami = std::process::Command::new(r"C:\Windows\System32\whoami.exe")
      .args([what, "/fo", "csv", "/nh"])
      .output()
      .unwrap();
    String::from_utf8_lossy(&whoami.stdout).into_owned()
  }

  fn own_sid() -> String {
    let line = whoami("/user");
    line.trim().rsplit(',').next().unwrap().trim_matches('"').to_string()
  }

  /// Whether this process is elevated, by its integrity level: high, or that of
  /// the system.
  fn elevated() -> bool {
    let groups = whoami("/groups");
    ["\"S-1-16-12288\"", "\"S-1-16-16384\""]
      .iter()
      .any(|level| groups.contains(level))
  }

  /// The token of this process as one that a thread can act with.
  /// `filtered`: with the administrators only to be denied by, as the desktop
  /// of an administrator has it.
  fn own_token(filtered: bool) -> OwnedHandle {
    let own = |opened: BOOL, token: HANDLE| {
      checked(opened).unwrap();
      // SAFETY: a new handle.
      unsafe { OwnedHandle::from_raw_handle(token) }
    };
    let (mut process, mut token, mut acting) = (null_mut(), null_mut(), null_mut());
    let mut group = administrators().unwrap();
    let denied = SID_AND_ATTRIBUTES {
      Sid: (&raw mut group).cast(),
      Attributes: 0,
    };
    // SAFETY: what each call writes has room, and each handle has one owner.
    unsafe {
      let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &raw mut process);
      let process = own(opened, process);
      let made = CreateRestrictedToken(
        process.as_raw_handle(),
        0,
        filtered.into(),
        &raw const denied,
        0,
        null_mut(),
        0,
        null_mut(),
        &raw mut token,
      );
      let token = own(made, token);
      let made = DuplicateTokenEx(
        token.as_raw_handle(),
        TOKEN_ALL_ACCESS,
        null_mut(),
        SecurityIdentification,
        TokenImpersonation,
        &raw mut acting,
      );
      own(made, acting)
    }
  }

  fn act_with(token: &OwnedHandle) -> io::Result<()> {
    // SAFETY: null is this thread.
    checked(unsafe { SetThreadToken(null_mut(), token.as_raw_handle()) })
  }

  /// The thread acts as nobody else any more.
  fn assert_is_itself() {
    let refused = thread_token().unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(ERROR_NO_TOKEN as i32), "{refused}");
  }

  #[test]
  fn an_administrator_is_privileged_only_when_elevated() {
    let elevated = elevated();
    if !elevated {
      println!("Not elevated, so no administrator is recognised here");
    }
    let token = own_token(false);
    let whole = identify(|| act_with(&token)).unwrap();
    assert_is_itself();
    assert_eq!((whole.to_string(), whole.privileged()), (own_sid(), elevated));

    let filtered = identify(|| act_with(&own_token(true))).unwrap();
    assert_is_itself();
    assert_eq!((filtered.to_string(), filtered.privileged()), (own_sid(), false));
    assert_eq!(filtered.uid, whole.uid, "it is the same user");

    let own = own().unwrap();
    assert_eq!((own.uid, own.privileged()), (whole.uid, elevated));
  }

  #[test]
  fn nobody_is_no_caller() {
    // SAFETY: only the token of this thread changes.
    let refused = identify(|| checked(unsafe { ImpersonateAnonymousToken(GetCurrentThread()) })).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
    assert_is_itself();
  }

  /// The thread is still the service then.
  #[test]
  fn a_client_that_cannot_be_impersonated_is_refused() {
    let not_allowed = || Err(io::Error::from_raw_os_error(ERROR_CANNOT_IMPERSONATE as i32));
    let refused = identify(not_allowed).unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(ERROR_CANNOT_IMPERSONATE as i32));
    assert_is_itself();
  }

  /// A pipe of the test, with a client that opened it with `flags`.
  async fn pipe(flags: Option<u32>) -> (NamedPipeServer, NamedPipeClient) {
    static PIPES: AtomicU32 = AtomicU32::new(0);
    let number = PIPES.fetch_add(1, Ordering::Relaxed);
    let name = format!(r"\\.\pipe\gpservice-test-{}-{number}", std::process::id());
    let server = ServerOptions::new().first_pipe_instance(true).create(&name).unwrap();
    let mut options = ClientOptions::new();
    if let Some(flags) = flags {
      options.security_qos_flags(flags);
    }
    let client = options.open(&name).unwrap();
    server.connect().await.unwrap();
    (server, client)
  }

  fn client_of(server: &NamedPipeServer) -> io::Result<Caller> {
    // SAFETY: the pipe is open for as long as it is borrowed.
    of_client(unsafe { BorrowedHandle::borrow_raw(server.as_raw_handle()) })
  }

  #[tokio::test]
  async fn the_client_of_a_pipe_is_known_after_its_first_message() {
    for flags in [None, Some(SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING)] {
      let (mut server, mut client) = pipe(flags).await;
      client.write_all(b"hello").await.unwrap();
      server.read_exact(&mut [0; 5]).await.unwrap();
      let caller = client_of(&server).unwrap();
      assert_is_itself();
      assert_eq!(caller.to_string(), own_sid());
    }
  }

  #[tokio::test]
  async fn a_client_that_hides_its_user_is_refused() {
    let (mut server, mut client) = pipe(Some(SECURITY_ANONYMOUS)).await;
    client.write_all(b"hello").await.unwrap();
    server.read_exact(&mut [0; 5]).await.unwrap();
    let refused = client_of(&server).unwrap_err();
    assert_eq!(
      refused.raw_os_error(),
      Some(ERROR_CANT_OPEN_ANONYMOUS as i32),
      "{refused}"
    );
    assert_is_itself();
  }
}
