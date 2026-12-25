//! The way of the PIN to the other process: a pipe that only SYSTEM and
//! administrators can open, with one end for one process that is looked at
//! before it gets anything.

use std::{
  fs::{File, OpenOptions},
  io::{self, Read, Write},
  os::windows::{
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle},
  },
  ptr::null_mut,
};

use secrecy::zeroize::Zeroizing;
use windows_sys::Win32::{
  Foundation::{ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, LocalFree},
  Security::{
    Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
    SECURITY_ATTRIBUTES,
  },
  Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION},
  System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
  },
};

use crate::part::{Part, Work};

/// SYSTEM and administrators, and nobody else.
pub const FOR_THE_SERVICE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
/// A dry run is not that of an administrator: only whoever made the pipe.
pub const FOR_A_DRY_RUN: &str = "D:P(A;;GA;;;OW)";

/// Of what comes over the pipe.
const LONGEST: usize = 64 * 1024;

fn wide(text: &str) -> Vec<u16> {
  text.encode_utf16().chain([0]).collect()
}

/// A name that nobody can have taken before.
pub fn name() -> Result<String, String> {
  let mut random = [0; 16];
  openssl::rand::rand_bytes(&mut random).map_err(|error| error.to_string())?;
  let random: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
  Ok(format!(r"\\.\pipe\GPClientCardTest-{random}"))
}

/// Makes the pipe `name`, for one client that `access` lets in.
#[expect(unsafe_code, reason = "makes a pipe with an access list")]
pub fn listen(name: &str, access: &str) -> io::Result<File> {
  let mut descriptor = null_mut();
  // SAFETY: texts with a zero at their end, and structures that live through
  // the calls. The descriptor is freed once, and the handle has one owner.
  unsafe {
    let access = wide(access);
    let made = ConvertStringSecurityDescriptorToSecurityDescriptorW(
      access.as_ptr(),
      SDDL_REVISION_1,
      &raw mut descriptor,
      null_mut(),
    );
    if made == 0 {
      return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
      nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
      lpSecurityDescriptor: descriptor,
      bInheritHandle: 0,
    };
    let pipe = CreateNamedPipeW(
      wide(name).as_ptr(),
      PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
      1,
      LONGEST as u32,
      LONGEST as u32,
      0,
      &raw const attributes,
    );
    let error = io::Error::last_os_error();
    LocalFree(descriptor);
    if pipe == INVALID_HANDLE_VALUE {
      return Err(error);
    }
    Ok(File::from_raw_handle(pipe))
  }
}

/// Waits for the client, for as long as it takes, and gives its process.
#[expect(unsafe_code, reason = "waits at a pipe")]
pub fn accept(pipe: &File) -> io::Result<u32> {
  let mut process = 0;
  // SAFETY: an open pipe that waits in its calls, and a number to fill.
  unsafe {
    if ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) == 0 {
      let error = io::Error::last_os_error();
      if error.raw_os_error() != Some(ERROR_PIPE_CONNECTED.cast_signed()) {
        return Err(error);
      }
    }
    if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut process) == 0 {
      return Err(io::Error::last_os_error());
    }
  }
  Ok(process)
}

/// The other end. Whoever made the pipe may see who this is, and not act as it.
pub fn open(name: &str) -> io::Result<File> {
  OpenOptions::new()
    .read(true)
    .write(true)
    .security_qos_flags(SECURITY_IDENTIFICATION)
    .open(name)
}

/// What the other process has to do.
pub struct Request {
  pub container: String,
  pub work: Work,
}

/// In one piece, so that no other copy of the PIN is made.
pub fn send_request(mut pipe: &File, request: &Request) -> io::Result<()> {
  let fields = [
    request.container.as_bytes(),
    &request.work.leaf,
    &request.work.most_pins.to_le_bytes(),
    request.work.pin.as_bytes(),
  ];
  let length: usize = fields.iter().map(|field| 4 + field.len()).sum();
  let mut data = Zeroizing::new(Vec::with_capacity(length));
  for field in fields {
    data.extend_from_slice(&(field.len() as u32).to_le_bytes());
    data.extend_from_slice(field);
  }
  pipe.write_all(&data)
}

pub fn read_request(pipe: &File) -> io::Result<Request> {
  let text = |bytes: &[u8]| {
    let text = str::from_utf8(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok::<_, io::Error>(text.to_owned())
  };
  let container = text(&read_field(pipe)?)?;
  let leaf = read_field(pipe)?.to_vec();
  let most_pins = read_field(pipe)?.as_slice().try_into().map(u32::from_le_bytes);
  let pin = Zeroizing::new(text(&read_field(pipe)?)?);
  Ok(Request {
    container,
    work: Work {
      leaf,
      most_pins: most_pins.map_err(|_| io::ErrorKind::InvalidData)?,
      pin,
    },
  })
}

fn read_field(mut pipe: &File) -> io::Result<Zeroizing<Vec<u8>>> {
  let mut length = [0; 4];
  pipe.read_exact(&mut length)?;
  let length = u32::from_le_bytes(length) as usize;
  if length > LONGEST {
    return Err(io::ErrorKind::InvalidData.into());
  }
  let mut field = Zeroizing::new(vec![0; length]);
  pipe.read_exact(&mut field)?;
  Ok(field)
}

pub fn send_answer(mut pipe: &File, part: &Part) -> io::Result<()> {
  let part = serde_json::to_vec(part)?;
  pipe.write_all(&(part.len() as u32).to_le_bytes())?;
  pipe.write_all(&part)
}

pub fn read_answer(pipe: &File) -> io::Result<Part> {
  Ok(serde_json::from_slice(&read_field(pipe)?)?)
}

#[cfg(test)]
mod tests {
  use std::{process, thread};

  use windows_sys::Win32::Security::{
    Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT},
    DACL_SECURITY_INFORMATION,
  };

  use super::*;

  #[test]
  fn a_request_and_its_answer_come_over_the_pipe() {
    let name = name().unwrap();
    let pipe = listen(&name, FOR_A_DRY_RUN).unwrap();
    assert!(listen(&name, FOR_A_DRY_RUN).is_err(), "a second pipe of that name");
    let other = thread::spawn(move || {
      let pipe = open(&name).unwrap();
      let request = read_request(&pipe).unwrap();
      send_answer(&pipe, &Part::failed("of the test")).unwrap();
      request
    });
    assert_eq!(accept(&pipe).unwrap(), process::id());
    let request = Request {
      container: "container".into(),
      work: Work {
        leaf: vec![1, 2, 3],
        most_pins: 2,
        pin: Zeroizing::new("dry-run".into()),
      },
    };
    send_request(&pipe, &request).unwrap();
    let answer = read_answer(&pipe).unwrap();
    assert_eq!(answer.stopped.as_deref(), Some("of the test"));
    let got = other.join().unwrap();
    assert_eq!(
      (got.container.as_str(), got.work.pin.as_str()),
      ("container", "dry-run")
    );
    assert_eq!((got.work.leaf, got.work.most_pins), (vec![1, 2, 3], 2));
  }

  #[test]
  #[expect(unsafe_code, reason = "asks for the access list of a pipe")]
  fn only_system_and_administrators_open_the_pipe_for_the_service() {
    let name = name().unwrap();
    let pipe = listen(&name, FOR_THE_SERVICE).unwrap();
    let (mut descriptor, mut text, mut length) = (null_mut(), null_mut(), 0);
    // SAFETY: an open pipe, and places for the calls to fill. The two that they
    // make are freed once.
    let list = unsafe {
      let handle = pipe.as_raw_handle();
      let (none, kind) = (null_mut(), DACL_SECURITY_INFORMATION);
      let got = GetSecurityInfo(
        handle,
        SE_KERNEL_OBJECT,
        kind,
        none,
        none,
        null_mut(),
        null_mut(),
        &raw mut descriptor,
      );
      assert_eq!(got, 0);
      let made = ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor,
        SDDL_REVISION_1,
        kind,
        &raw mut text,
        &raw mut length,
      );
      assert_ne!(made, 0);
      let list = String::from_utf16_lossy(std::slice::from_raw_parts(text, length as usize));
      LocalFree(text.cast());
      LocalFree(descriptor);
      list
    };
    // FA is all that GA means for a file or a pipe.
    assert_eq!(list.trim_end_matches('\0'), "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
  }

  #[test]
  fn a_field_that_is_too_long_is_refused() {
    let name = name().unwrap();
    let pipe = listen(&name, FOR_A_DRY_RUN).unwrap();
    let other = thread::spawn(move || read_request(&open(&name).unwrap()).err().unwrap().kind());
    accept(&pipe).unwrap();
    (&pipe).write_all(&u32::MAX.to_le_bytes()).unwrap();
    assert_eq!(other.join().unwrap(), io::ErrorKind::InvalidData);
  }
}
