//! The tun program of openconnect's script-tun mode in tunnel-compare, in
//! place of a vpnc-script: it writes its environment to a file, hands the
//! tunnel's socket (`VPNFD`) to the test over a Unix socket, and waits until
//! the test closes that socket. It never touches the host.
//!
//! Usage: `tun-recorder <socket> <environment file>`.

use std::{
  env, fs,
  io::{self, Read},
  os::{
    fd::{AsRawFd, RawFd},
    unix::{ffi::OsStrExt, net::UnixStream},
  },
  process::ExitCode,
};

fn main() -> ExitCode {
  let mut args = env::args_os().skip(1);
  let (Some(socket), Some(environment)) = (args.next(), args.next()) else {
    eprintln!("usage: tun-recorder <socket> <environment file>");
    return ExitCode::from(2);
  };
  match record(socket.as_ref(), environment.as_ref()) {
    Ok(()) => ExitCode::SUCCESS,
    Err(error) => {
      eprintln!("tun-recorder: {error}");
      ExitCode::FAILURE
    }
  }
}

fn record(socket: &std::path::Path, environment: &std::path::Path) -> io::Result<()> {
  let mut entries = Vec::new();
  for (name, value) in env::vars_os() {
    entries.extend_from_slice(name.as_bytes());
    entries.push(b'=');
    entries.extend_from_slice(value.as_bytes());
    entries.push(0);
  }
  fs::write(environment, entries)?;

  let fd: RawFd = env::var("VPNFD")
    .ok()
    .and_then(|fd| fd.parse().ok())
    .ok_or_else(|| io::Error::other("no VPNFD"))?;
  let mut stream = UnixStream::connect(socket)?;
  send_fd(&stream, fd)?;
  // SAFETY: the descriptor openconnect gave this process, sent on now.
  unsafe { libc::close(fd) };
  let mut rest = Vec::new();
  let _ = stream.read_to_end(&mut rest);
  Ok(())
}

/// Sends `fd` with `SCM_RIGHTS` over `stream`.
fn send_fd(stream: &UnixStream, fd: RawFd) -> io::Result<()> {
  let mut byte = [0u8; 1];
  let mut iov = libc::iovec {
    iov_base: byte.as_mut_ptr().cast(),
    iov_len: byte.len(),
  };
  let mut control = [0u64; 8];
  let fd_len = std::mem::size_of::<RawFd>() as u32;
  // SAFETY: a zeroed msghdr is valid; its buffers point to live locals.
  let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
  message.msg_iov = &mut iov;
  message.msg_iovlen = 1;
  message.msg_control = control.as_mut_ptr().cast();
  // SAFETY: CMSG_SPACE only computes a size.
  message.msg_controllen = unsafe { libc::CMSG_SPACE(fd_len) } as usize;
  // SAFETY: the control buffer holds one header with one descriptor.
  unsafe {
    let header = libc::CMSG_FIRSTHDR(&message);
    (*header).cmsg_level = libc::SOL_SOCKET;
    (*header).cmsg_type = libc::SCM_RIGHTS;
    (*header).cmsg_len = libc::CMSG_LEN(fd_len) as usize;
    std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<RawFd>(), fd);
  }
  // SAFETY: message describes valid buffers for the call.
  let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &message, 0) };
  if sent == 1 {
    Ok(())
  } else {
    Err(io::Error::last_os_error())
  }
}
