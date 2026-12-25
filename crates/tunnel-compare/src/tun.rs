//! The test's side of the tun recorder, the program that the engine runs in the
//! place of a vpnc-script and a tun device (`src/bin/tun-recorder.rs`): the
//! recorder writes its environment to a file and hands the tunnel's socket over
//! a Unix socket.

use std::{
  ffi::OsString,
  fs, io,
  os::{
    fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    unix::{
      ffi::OsStringExt,
      net::{UnixDatagram, UnixListener, UnixStream},
    },
  },
  path::{Path, PathBuf},
  sync::atomic::{AtomicBool, Ordering},
  time::Duration,
};

pub struct TunRecorder {
  dir: tempfile::TempDir,
  listener: UnixListener,
}

impl TunRecorder {
  pub fn new() -> io::Result<TunRecorder> {
    let dir = tempfile::tempdir()?;
    let listener = UnixListener::bind(dir.path().join("tun.sock"))?;
    listener.set_nonblocking(true)?;
    Ok(TunRecorder { dir, listener })
  }

  /// The command line that the engine runs through `/bin/sh -c`.
  pub fn command(&self, program: &Path) -> String {
    let quoted = |path: &Path| {
      let path = path.to_str().expect("a UTF-8 path");
      assert!(!path.contains('\''), "{path} has a quote");
      format!("'{path}'")
    };
    format!(
      "{} {} {}",
      quoted(program),
      quoted(&self.dir.path().join("tun.sock")),
      quoted(&self.environment_file())
    )
  }

  fn environment_file(&self) -> PathBuf {
    self.dir.path().join("environment")
  }

  /// Waits for the recorder until `stop` is set: the tunnel's socket, and
  /// the connection that keeps the recorder running while it is open.
  pub fn accept(&self, stop: &AtomicBool) -> Option<io::Result<(UnixDatagram, UnixStream)>> {
    while !stop.load(Ordering::Relaxed) {
      match self.listener.accept() {
        Ok((stream, _)) => return Some(receive_tun(stream)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
        Err(error) => return Some(Err(error)),
      }
    }
    None
  }

  /// The recorder's environment, sorted by name.
  pub fn environment(&self) -> io::Result<Vec<(OsString, OsString)>> {
    let entries = fs::read(self.environment_file())?;
    let mut variables: Vec<(OsString, OsString)> = entries
      .split(|byte| *byte == 0)
      .filter(|entry| !entry.is_empty())
      .map(|entry| {
        let split = entry.iter().position(|byte| *byte == b'=').unwrap_or(entry.len());
        let value = entry.get(split + 1..).unwrap_or_default();
        (
          OsString::from_vec(entry[..split].to_vec()),
          OsString::from_vec(value.to_vec()),
        )
      })
      .collect();
    variables.sort();
    Ok(variables)
  }
}

fn receive_tun(stream: UnixStream) -> io::Result<(UnixDatagram, UnixStream)> {
  stream.set_nonblocking(false)?;
  stream.set_read_timeout(Some(Duration::from_secs(5)))?;
  let fd = receive_fd(&stream)?;
  Ok((UnixDatagram::from(fd), stream))
}

/// A descriptor sent with `SCM_RIGHTS` over `stream`.
fn receive_fd(stream: &UnixStream) -> io::Result<OwnedFd> {
  let mut byte = [0u8; 1];
  let mut iov = libc::iovec {
    iov_base: byte.as_mut_ptr().cast(),
    iov_len: byte.len(),
  };
  let mut control = [0u64; 8];
  // SAFETY: a zeroed msghdr is valid; its buffers point to live locals.
  let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
  message.msg_iov = &mut iov;
  message.msg_iovlen = 1;
  message.msg_control = control.as_mut_ptr().cast();
  message.msg_controllen = std::mem::size_of_val(&control);
  // SAFETY: message describes valid buffers for the call.
  let received = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
  if received < 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: the kernel filled the control buffer of message.
  let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
  // SAFETY: header is checked for NULL before it is read.
  if header.is_null() || unsafe { ((*header).cmsg_level, (*header).cmsg_type) } != (libc::SOL_SOCKET, libc::SCM_RIGHTS)
  {
    return Err(io::Error::other("the recorder sent no descriptor"));
  }
  // SAFETY: an SCM_RIGHTS message carries at least one descriptor, which is
  // now this process's.
  unsafe {
    let fd = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<RawFd>());
    Ok(OwnedFd::from_raw_fd(fd))
  }
}
