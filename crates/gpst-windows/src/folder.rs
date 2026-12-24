//! A folder by its open handle. What is in it is opened from that handle and not by
//! a path: a program that had a folder open while others could change it can make it
//! a link later, once it is empty. A path would then lead this process, which has
//! all rights, to wherever that program likes.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(all(windows, any(test, feature = "testing")))]
pub use windows::turn_into_a_link;
#[cfg(windows)]
pub use windows::{Kind, kind};

/// An open folder, whatever becomes of its path.
#[derive(Debug)]
pub struct Folder {
  #[cfg(windows)]
  open: File,
  path: PathBuf,
}

impl Folder {
  /// Where it was, for a text.
  pub fn path(&self) -> &Path {
    &self.path
  }
}

/// For the tests of the journal, which run on every system.
#[cfg(not(windows))]
impl Folder {
  pub fn at(path: &Path) -> io::Result<Self> {
    path.read_dir()?;
    Ok(Self { path: path.into() })
  }

  pub fn file(&self, name: &str) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    options.open(self.path.join(name))
  }
}

#[cfg(windows)]
mod windows {
  use std::ffi::{OsStr, OsString};
  use std::mem::offset_of;
  use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
  use std::os::windows::fs::OpenOptionsExt as _;
  use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _};
  use std::ptr::{null, null_mut};
  use std::slice;

  use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
  use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
    FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformationEx, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS, NtCreateFile, NtSetInformationFile,
  };
  use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
  };
  use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
  use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FULL_DIR_INFO, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_DATA,
    FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    SYNCHRONIZE,
  };
  use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

  use super::{File, Folder, Path, PathBuf, io};

  /// To list a folder and to open what is in it.
  const USE: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE;

  /// What an open file or folder is.
  pub struct Kind {
    pub is_folder: bool,
    /// Also a file with another name beside this one, which can be that of another
    /// program.
    pub is_link: bool,
  }

  #[expect(unsafe_code, reason = "the standard library does not count the names of a file")]
  pub fn kind(open: &File) -> io::Result<Kind> {
    let mut found = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open, and the call fills the structure.
    if unsafe { GetFileInformationByHandle(open.as_raw_handle(), &raw mut found) } == 0 {
      return Err(io::Error::last_os_error());
    }
    let is_folder = found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let leads_on = found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    Ok(Kind {
      is_folder,
      is_link: leads_on || !is_folder && found.nNumberOfLinks > 1,
    })
  }

  impl Folder {
    /// The folder that `path` leads to.
    pub fn at(path: &Path) -> io::Result<Self> {
      let mut options = File::options();
      options.access_mode(USE).custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
      Self::of(&options.open(path)?, path.into())
    }

    /// The folder `open` itself, which was at `path`.
    pub fn of(open: &File, path: PathBuf) -> io::Result<Self> {
      let open = open_in(open, OsStr::new(""), USE, FILE_OPEN, FILE_DIRECTORY_FILE, null_mut())?;
      Ok(Self { open, path })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
      let (open, path) = (self.open.try_clone()?, self.path.clone());
      Ok(Self { open, path })
    }

    /// The names of all that is in it.
    #[expect(unsafe_code, reason = "the standard library lists a folder only by a path")]
    pub fn names(&self) -> io::Result<Vec<OsString>> {
      // Of numbers, since an entry begins where one can.
      let mut entries = vec![0u64; 8 * 1024];
      let mut names = Vec::new();
      let mut class = FileFullDirectoryRestartInfo;
      loop {
        let (buffer, length) = (entries.as_mut_ptr().cast(), size_of_val(&entries[..]) as u32);
        // SAFETY: the handle is open, and the buffer has the length that it says.
        if unsafe { GetFileInformationByHandleEx(self.open.as_raw_handle(), class, buffer, length) } == 0 {
          let error = io::Error::last_os_error();
          let is_end = error.raw_os_error() == Some(ERROR_NO_MORE_FILES.cast_signed());
          return if is_end { Ok(names) } else { Err(error) };
        }
        class = FileFullDirectoryInfo;
        let mut at = 0;
        loop {
          // SAFETY: Windows wrote whole entries, each with the way to the next one and
          // the length of the name behind it.
          let (next, name) = unsafe {
            let entry = entries.as_ptr().byte_add(at).cast::<FILE_FULL_DIR_INFO>();
            let name = (&raw const (*entry).FileName).cast();
            let length = (*entry).FileNameLength as usize / size_of::<u16>();
            ((*entry).NextEntryOffset, slice::from_raw_parts(name, length))
          };
          let name = OsString::from_wide(name);
          if name != "." && name != ".." {
            names.push(name);
          }
          if next == 0 {
            break;
          }
          at += next as usize;
        }
      }
    }

    /// Opens what has this `name`, also a link itself.
    pub fn entry(&self, name: &OsStr, access: u32) -> io::Result<File> {
      // With the rights that the service has on what others closed.
      let options = FILE_OPEN_FOR_BACKUP_INTENT;
      open_in(&self.open, name, access, FILE_OPEN, options, null_mut())
    }

    /// The file `name` to read and to write, made when it is not there. An error when
    /// it is a link.
    pub fn file(&self, name: &str) -> io::Result<File> {
      self.file_for(FILE_GENERIC_READ | FILE_GENERIC_WRITE, name)
    }

    /// As [`Self::file`], and each write goes to its end.
    pub fn file_to_append(&self, name: &str) -> io::Result<File> {
      self.file_for(FILE_GENERIC_WRITE & !FILE_WRITE_DATA, name)
    }

    fn file_for(&self, access: u32, name: &str) -> io::Result<File> {
      let (name, options) = (OsStr::new(name), FILE_NON_DIRECTORY_FILE);
      let file = open_in(&self.open, name, access, FILE_OPEN_IF, options, null_mut())?;
      if kind(&file)?.is_link {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "it is a link"));
      }
      Ok(file)
    }

    /// Makes the folder `name`, unless there is something with that name.
    ///
    /// # Safety
    /// `descriptor` is a security descriptor, or null for the usual one.
    #[expect(unsafe_code, reason = "a security descriptor is a pointer")]
    pub unsafe fn make(&self, name: &str, descriptor: PSECURITY_DESCRIPTOR) -> io::Result<()> {
      let (name, access) = (OsStr::new(name), FILE_READ_ATTRIBUTES);
      match open_in(&self.open, name, access, FILE_CREATE, FILE_DIRECTORY_FILE, descriptor) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
      }
    }

    /// Gives the file `from` the name `to`, which another file can have until then.
    #[expect(unsafe_code, reason = "the standard library renames only by a path")]
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
      let file = self.entry(OsStr::new(from), DELETE)?;
      let name: Vec<u16> = to.encode_utf16().collect();
      let length = size_of_val(&name[..]);
      let mut data = vec![0u64; (size_of::<FILE_RENAME_INFORMATION>() + length).div_ceil(size_of::<u64>())];
      let info = data.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
      let mut status = IO_STATUS_BLOCK::default();
      // SAFETY: there is room for the structure with the name behind it. A name without
      // a folder stays in the folder of the file.
      done(unsafe {
        (*info).Anonymous.Flags = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
        (*info).FileNameLength = length as u32;
        let place = info.byte_add(offset_of!(FILE_RENAME_INFORMATION, FileName)).cast();
        name.as_ptr().copy_to_nonoverlapping(place, name.len());
        NtSetInformationFile(
          file.as_raw_handle(),
          &raw mut status,
          info.cast(),
          size_of_val(&data[..]) as u32,
          FileRenameInformationEx,
        )
      })
    }
  }

  /// Opens or makes `name` in `folder`, or opens that itself without a name. It
  /// follows no link. `descriptor` is one, or null.
  #[expect(unsafe_code, reason = "the standard library opens only by a path")]
  fn open_in(
    folder: &File,
    name: &OsStr,
    access: u32,
    how: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    descriptor: PSECURITY_DESCRIPTOR,
  ) -> io::Result<File> {
    let mut name: Vec<u16> = name.encode_wide().collect();
    let length = u16::try_from(size_of_val(&name[..])).map_err(io::Error::other)?;
    let name = UNICODE_STRING {
      Length: length,
      MaximumLength: length,
      Buffer: name.as_mut_ptr(),
    };
    let object = OBJECT_ATTRIBUTES {
      Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
      RootDirectory: folder.as_raw_handle(),
      ObjectName: &raw const name,
      Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
      SecurityDescriptor: descriptor.cast(),
      SecurityQualityOfService: null(),
    };
    let (mut handle, mut status) = (null_mut(), IO_STATUS_BLOCK::default());
    // SAFETY: the folder is open, and all that the call reads lives through it.
    done(unsafe {
      NtCreateFile(
        &raw mut handle,
        access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &raw const object,
        &raw mut status,
        null(),
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        how,
        options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        null(),
        0,
      )
    })?;
    // SAFETY: the call opened it, and nobody else has it.
    Ok(unsafe { File::from_raw_handle(handle) })
  }

  /// Makes the empty folder `open` a link to `target`. That takes the right to change
  /// its attributes, which a handle keeps.
  #[cfg(any(test, feature = "testing"))]
  #[expect(unsafe_code, reason = "the standard library makes no junctions")]
  pub fn turn_into_a_link(open: &File, target: &Path) -> io::Result<()> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;

    let to: Vec<u16> = r"\??\".encode_utf16().chain(target.as_os_str().encode_wide()).collect();
    let length = size_of_val(&to[..]) as u16;
    // REPARSE_DATA_BUFFER: the name of the target and an empty one to show, each
    // with its place and its length, and a zero behind it.
    let names = [0, length, length + 2, 0].into_iter().chain(to).chain([0, 0]);
    let names: Vec<u8> = names.flat_map(u16::to_le_bytes).collect();
    let mut data = IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes().to_vec();
    data.extend((names.len() as u32).to_le_bytes());
    data.extend(names);
    let mut given = 0;
    // SAFETY: the handle is open, and the data has the length that it says.
    let made = unsafe {
      DeviceIoControl(
        open.as_raw_handle(),
        FSCTL_SET_REPARSE_POINT,
        data.as_ptr().cast(),
        data.len() as u32,
        null_mut(),
        0,
        &raw mut given,
        null_mut(),
      )
    };
    if made == 0 {
      Err(io::Error::last_os_error())
    } else {
      Ok(())
    }
  }

  #[expect(unsafe_code, reason = "Windows has the table")]
  fn done(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
      return Ok(());
    }
    // SAFETY: it takes any number.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(code.cast_signed()))
  }
}
