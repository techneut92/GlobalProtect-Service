//! What Winsock tells of a path, and what it does otherwise than a Unix socket.

use std::{io, net::SocketAddr, os::windows::io::AsRawSocket, ptr::null_mut};

use gpst_core::esp::PathInfo;
use tokio::net::TcpStream;
use windows_sys::Win32::Networking::WinSock::{
  IP_MTU, IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_PMTUDISC_DONT, IPPROTO_IP, IPPROTO_IPV6, IPV6_MTU, IPV6_MTU_DISCOVER,
  PMTUD_STATE, SIO_TCP_INFO, SIO_UDP_NETRESET, SOCKET, TCP_INFO_v0, WSAEMSGSIZE, WSAENETRESET, WSAIoctl, getsockopt,
  setsockopt,
};

fn socket(of: &impl AsRawSocket) -> SOCKET {
  of.as_raw_socket() as SOCKET
}

/// What the system knows of the path.
pub fn path_info(stream: &TcpStream) -> PathInfo {
  let (level, name) = match stream.peer_addr() {
    Ok(SocketAddr::V6(_)) => (IPPROTO_IPV6, IPV6_MTU),
    _ => (IPPROTO_IP, IP_MTU),
  };
  PathInfo {
    path_mtu: number(socket(stream), level, name),
    mss: tcp_info(stream).map(|info| info.Mss),
  }
}

fn number(socket: SOCKET, level: i32, name: i32) -> Option<u32> {
  let mut value = 0u32;
  let mut len = size_of::<u32>() as i32;
  // SAFETY: the number has room for `len` bytes.
  let result = unsafe { getsockopt(socket, level, name, (&raw mut value).cast(), &raw mut len) };
  (result == 0).then_some(value)
}

fn tcp_info(stream: &TcpStream) -> Option<TCP_INFO_v0> {
  let version = 0u32;
  // SAFETY: plain numbers, for which zeros are valid, and the call writes at
  // most the size it is told.
  unsafe {
    let mut info: TCP_INFO_v0 = std::mem::zeroed();
    let mut written = 0u32;
    let result = WSAIoctl(
      socket(stream),
      SIO_TCP_INFO,
      (&raw const version).cast(),
      size_of::<u32>() as u32,
      (&raw mut info).cast(),
      size_of::<TCP_INFO_v0>() as u32,
      &raw mut written,
      null_mut(),
      None,
    );
    (result == 0).then_some(info)
  }
}

/// Lets each datagram leave whole. One that is larger than the path fails with
/// an error that [`too_long`] knows.
pub fn never_fragment(udp: &impl AsRawSocket, v6: bool) -> io::Result<()> {
  discover(udp, v6, IP_PMTUDISC_DO)
}

/// Lets a datagram that is larger than the path leave in fragments. Linux does
/// so by itself once it knows the path.
pub fn fragment(udp: &impl AsRawSocket, v6: bool) -> io::Result<()> {
  discover(udp, v6, IP_PMTUDISC_DONT)
}

fn discover(udp: &impl AsRawSocket, v6: bool, state: PMTUD_STATE) -> io::Result<()> {
  let state = state as u32;
  let (level, name) = if v6 {
    (IPPROTO_IPV6, IPV6_MTU_DISCOVER)
  } else {
    (IPPROTO_IP, IP_MTU_DISCOVER)
  };
  // SAFETY: a number, with its own size.
  let result = unsafe {
    setsockopt(
      socket(udp),
      level,
      name,
      (&raw const state).cast(),
      size_of::<u32>() as i32,
    )
  };
  if result == 0 {
    Ok(())
  } else {
    Err(io::Error::last_os_error())
  }
}

/// Whether datagrams leave whole or not at all.
#[cfg(test)]
pub fn leaves_whole(udp: &impl AsRawSocket, v6: bool) -> Option<bool> {
  let (level, name) = if v6 {
    (IPPROTO_IPV6, IPV6_MTU_DISCOVER)
  } else {
    (IPPROTO_IP, IP_MTU_DISCOVER)
  };
  number(socket(udp), level, name).map(|state| state == IP_PMTUDISC_DO as u32)
}
/// Keeps the news of a datagram whose time to live ran out on the way from the
/// socket, as Linux does. It says nothing of the gateway.
pub fn ignore_time_exceeded(udp: &impl AsRawSocket) -> io::Result<()> {
  let report = 0u32;
  let mut written = 0u32;
  // SAFETY: the call reads the number and writes how much it returned: nothing.
  let result = unsafe {
    WSAIoctl(
      socket(udp),
      SIO_UDP_NETRESET,
      (&raw const report).cast(),
      size_of::<u32>() as u32,
      null_mut(),
      0,
      &raw mut written,
      null_mut(),
      None,
    )
  };
  if result == 0 {
    Ok(())
  } else {
    Err(io::Error::last_os_error())
  }
}

/// Whether a receive failed only with the news that [`ignore_time_exceeded`]
/// turns off.
pub fn time_exceeded(error: &io::Error) -> bool {
  error.raw_os_error() == Some(WSAENETRESET)
}

/// Whether a send failed since the datagram is larger than the path.
pub fn too_long(error: &io::Error) -> bool {
  error.raw_os_error() == Some(WSAEMSGSIZE)
}

/// Whether a datagram was larger than the buffer, which then has its first
/// part. Linux cuts it without an error.
pub fn cut_short(error: &io::Error) -> bool {
  error.raw_os_error() == Some(WSAEMSGSIZE)
}

#[cfg(test)]
mod tests {
  use std::net::UdpSocket;

  use super::*;

  #[test]
  fn a_connection_tells_its_path() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.unwrap().block_on(async {
      for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let info = path_info(&stream);
        assert!(info.path_mtu.is_some_and(|mtu| mtu >= 1280), "{address}: {info:?}");
        assert!(info.mss.is_some_and(|mss| mss >= 536), "{address}: {info:?}");
      }
    });
  }

  #[test]
  fn the_news_of_a_lost_datagram_can_be_turned_off() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
      ignore_time_exceeded(&UdpSocket::bind(address).unwrap()).unwrap();
    }
    assert!(time_exceeded(&io::Error::from_raw_os_error(WSAENETRESET)));
    assert!(!time_exceeded(&io::Error::from_raw_os_error(WSAEMSGSIZE)));
  }

  #[test]
  fn datagrams_leave_whole_until_told_otherwise() {
    for (address, v6) in [("127.0.0.1:0", false), ("[::1]:0", true)] {
      let udp = UdpSocket::bind(address).unwrap();
      never_fragment(&udp, v6).unwrap();
      assert_eq!(leaves_whole(&udp, v6), Some(true), "{address}");
      fragment(&udp, v6).unwrap();
      assert_eq!(leaves_whole(&udp, v6), Some(false), "{address}");
    }
  }
}
