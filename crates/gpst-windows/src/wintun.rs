//! The tun device of Windows: an adapter of Wintun.
//!
//! The DLL lies beside the program as its makers signed it, and is used only
//! through what `wintun.h` declares. Its licence asks for both.
//!
//! In the process of an administrator it also changes what other programs made
//! with Wintun, and nothing of `wintun.h` prevents that:
//! - when it is loaded, it removes each network device below `ROOT\NET` with the
//!   hardware ID `Wintun`. Its first versions made theirs there, and some
//!   programs still do;
//! - before it makes an adapter, when Windows has an older driver of Wintun, it
//!   stops every adapter that uses that and replaces the driver;
//! - after it made or closed an adapter, and before it removes the driver, it
//!   removes every adapter of Wintun that has a problem or is disabled.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{
  cell::Cell,
  ffi::{CStr, OsStr, c_void},
  fs::{File, OpenOptions},
  future::pending,
  io::{self, Read as _},
  mem::transmute_copy,
  os::windows::{ffi::OsStrExt as _, fs::OpenOptionsExt as _, io::AsRawHandle as _},
  path::{Path, PathBuf},
  ptr::null_mut,
  slice,
  sync::{Arc, OnceLock},
  thread,
  time::{Duration, Instant},
};

use log::{Level, info, log, warn};
use sha2::{Digest as _, Sha256};
use tokio::{sync::Notify, time::sleep};
use windows_sys::{
  Win32::{
    Devices::DeviceAndDriverInstallation::{CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CR_NO_SUCH_DEVNODE},
    Foundation::{
      ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, FARPROC, GetLastError, HANDLE,
      HMODULE, INVALID_HANDLE_VALUE, NO_ERROR, WIN32_ERROR,
    },
    NetworkManagement::{
      IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceGuidToLuid},
      Ndis::NET_LUID_LH,
    },
    Storage::FileSystem::{FILE_SHARE_READ, GetFinalPathNameByHandleW, VOLUME_NAME_DOS},
    System::{
      LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
      Threading::{INFINITE, RegisterWaitForSingleObject, UnregisterWaitEx, WT_EXECUTEINWAITTHREAD},
    },
  },
  core::{BOOL, GUID, PCWSTR},
};

use crate::machine::TestNetwork;

#[cfg(feature = "testing")]
#[expect(unsafe_code, reason = "it stands for the functions of a DLL")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::arithmetic_side_effects)]
pub mod fake;

/// The name of the adapter of the product.
pub const PRODUCT: &str = "GP Client";
/// The name of the adapter of a test. With another name it has another GUID.
pub const TEST: &str = TestNetwork::TUNNEL;

/// What Windows describes the adapter as, with "Tunnel" behind it.
const KIND: &str = "GP Client";
const DLL: &str = "wintun.dll";
/// The SHA-256 of `bin/amd64/wintun.dll` in `wintun-0.14.1.zip`.
const SHA256: [u8; 32] = [
  0xe5, 0xda, 0x84, 0x47, 0xdc, 0x2c, 0x32, 0x0e, 0xdc, 0x0f, 0xc5, 0x2f, 0xa0, 0x18, 0x85, 0xc1, 0x03, 0xde, 0x8c,
  0x11, 0x84, 0x81, 0xf6, 0x83, 0x64, 0x3c, 0xac, 0xc3, 0x22, 0x0d, 0xaf, 0xce,
];
/// The bytes of the ring of each direction, a power of two.
const RING: u32 = 0x40_0000;
/// The longest packet that the driver takes. A longer one breaks the ring.
const PACKET_MAX: u32 = 0xffff;
/// A ring that is damaged again so soon will not get better.
const RESTART_PAUSE: Duration = Duration::from_secs(1);
/// How long an adapter is waited for whose process has ended.
const LEAVES: Duration = Duration::from_secs(5);
/// When the driver is woken after the last packet, see [`Device::wake`].
const WAKE_AFTER: Duration = Duration::from_millis(5);
/// The header of an IPv4 packet with a wrong checksum. The system drops it without
/// an answer (RFC 1122, 3.2.1.2).
///
/// One byte would wake the driver too. But for what is no IP packet it takes no
/// other packet until the system gave back all before it, and the system can keep
/// some for long, such as a fragment that waits for the others.
const WAKE: [u8; 20] = [0x45, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// An adapter, or a session on one.
type Handle = *mut c_void;
type Logger = unsafe extern "system" fn(i32, u64, PCWSTR);

/// The functions of the DLL.
struct Wintun {
  create_adapter: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Handle,
  close_adapter: unsafe extern "system" fn(Handle),
  adapter_luid: unsafe extern "system" fn(Handle, *mut NET_LUID_LH),
  start_session: unsafe extern "system" fn(Handle, u32) -> Handle,
  end_session: unsafe extern "system" fn(Handle),
  read_wait_event: unsafe extern "system" fn(Handle) -> HANDLE,
  receive: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8,
  release: unsafe extern "system" fn(Handle, *const u8),
  allocate: unsafe extern "system" fn(Handle, u32) -> *mut u8,
  send: unsafe extern "system" fn(Handle, *const u8),
  delete_driver: unsafe extern "system" fn() -> BOOL,
  set_logger: unsafe extern "system" fn(Option<Logger>),
}

impl Wintun {
  /// The DLL beside the program, which is loaded once and stays.
  fn get() -> io::Result<&'static Wintun> {
    static LOADED: OnceLock<Wintun> = OnceLock::new();
    if let Some(wintun) = LOADED.get() {
      return Ok(wintun);
    }
    let wintun = Wintun::load(&beside_the_program()?)?;
    Ok(LOADED.get_or_init(|| wintun))
  }

  /// Loads the DLL at `path`, which is a whole one, so that nothing is searched
  /// for. See above for what that alone can change.
  #[expect(unsafe_code, reason = "loads a DLL")]
  fn load(path: &Path) -> io::Result<Wintun> {
    let failed = |error| told(&format!("Cannot load {}", path.display()), &error);
    let file = verified(path).map_err(failed)?;
    // A link in `path` can lead to another file by now.
    let place = place(&file).map_err(failed)?;
    let search = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    // SAFETY: a path that ends with a zero, of a file whose code we know.
    let module = unsafe { LoadLibraryExW(place.as_ptr(), null_mut(), search) };
    if module.is_null() {
      return Err(failed(io::Error::last_os_error()));
    }
    // SAFETY: the types are those of `wintun.h`, and the module stays loaded.
    unsafe {
      let wintun = Wintun {
        create_adapter: function(module, c"WintunCreateAdapter")?,
        close_adapter: function(module, c"WintunCloseAdapter")?,
        adapter_luid: function(module, c"WintunGetAdapterLUID")?,
        start_session: function(module, c"WintunStartSession")?,
        end_session: function(module, c"WintunEndSession")?,
        read_wait_event: function(module, c"WintunGetReadWaitEvent")?,
        receive: function(module, c"WintunReceivePacket")?,
        release: function(module, c"WintunReleaseReceivePacket")?,
        allocate: function(module, c"WintunAllocateSendPacket")?,
        send: function(module, c"WintunSendPacket")?,
        delete_driver: function(module, c"WintunDeleteDriver")?,
        set_logger: function(module, c"WintunSetLogger")?,
      };
      (wintun.set_logger)(Some(logged));
      Ok(wintun)
    }
  }
}

fn beside_the_program() -> io::Result<PathBuf> {
  Ok(std::env::current_exe()?.with_file_name(DLL))
}

/// The file at `path`, when it is the DLL that we know. While it is open nobody
/// can change or move it.
fn verified(path: &Path) -> io::Result<File> {
  let mut file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path)?;
  let mut bytes = Vec::new();
  file.read_to_end(&mut bytes)?;
  if <[u8; 32]>::from(Sha256::digest(&bytes)) != SHA256 {
    let other = "it is not the DLL of Wintun 0.14.1 for x64";
    return Err(io::Error::new(io::ErrorKind::InvalidData, other));
  }
  Ok(file)
}

/// Whether the DLL is there, without loading it. A tunnel finds out only when it
/// makes its adapter, after the sign-in.
pub fn check() -> io::Result<()> {
  let path = beside_the_program()?;
  let found = verified(&path).map(drop);
  found.map_err(|error| told(&format!("Cannot load {}", path.display()), &error))
}

/// The path of the open `file` without a link in it. It ends with a zero.
#[expect(unsafe_code, reason = "asks the system")]
fn place(file: &File) -> io::Result<Vec<u16>> {
  // No path of Windows is longer.
  const LONGEST: u32 = 0x8000;
  let mut path = vec![0; LONGEST as usize];
  // SAFETY: an open file, and room for as many characters as it says.
  match unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), path.as_mut_ptr(), LONGEST, VOLUME_NAME_DOS) } {
    0 => Err(io::Error::last_os_error()),
    LONGEST.. => Err(io::ErrorKind::InvalidFilename.into()),
    _ => Ok(path),
  }
}

/// # Safety
/// `F` is the type of the function `name`.
#[expect(unsafe_code, reason = "finds a function of a DLL")]
unsafe fn function<F: Copy>(module: HMODULE, name: &CStr) -> io::Result<F> {
  const { assert!(size_of::<F>() == size_of::<FARPROC>()) };
  // SAFETY: a loaded module, and a name that ends with a zero.
  let found = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
  if found.is_none() {
    return Err(told(&format!("No {name:?} in {DLL}"), &io::Error::last_os_error()));
  }
  // SAFETY: a pointer to a function, as the caller says, that is not null.
  Ok(unsafe { transmute_copy(&found) })
}

/// Why an adapter cannot be made is told here only. It is called on several
/// threads.
#[expect(unsafe_code, reason = "a DLL calls it")]
unsafe extern "system" fn logged(level: i32, _at: u64, text: PCWSTR) {
  // SAFETY: a text that ends with a zero and lives through the call.
  let text = unsafe {
    let len = (0..).take_while(|at| *text.add(*at) != 0).count();
    String::from_utf16_lossy(slice::from_raw_parts(text, len))
  };
  let level = if level == 0 { Level::Info } else { Level::Warn };
  log!(target: "gpst", level, "Wintun: {text}");
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
  text.as_ref().encode_wide().chain([0]).collect()
}

fn told(what: &str, error: &io::Error) -> io::Error {
  io::Error::new(error.kind(), format!("{what}: {error}"))
}

/// The GUID of the adapter `name`. Windows ties the network profile to it, and
/// with that the rules of the firewall, so a name always gets the same one.
fn guid(name: &str) -> GUID {
  let hash = Sha256::digest(format!("gpst adapter {name}"));
  let number = hash
    .iter()
    .take(16)
    .fold(0, |number: u128, byte| number << 8 | u128::from(*byte));
  // Version 8 and the variant of RFC 9562: a value of our own making.
  GUID::from_u128(number & !(0xf << 76 | 0b11 << 62) | 8 << 76 | 0b10 << 62)
}

/// The LUID of our adapter `name`, whichever process has it. Another one with
/// that name is not found, and neither is ours when it is gone.
pub fn find(name: &str) -> Option<u64> {
  let guid = guid(name);
  known(&guid).filter(|_| is_there(&device(&guid)))
}

/// The LUID of the interface with `guid`. Windows still knows some that are gone.
#[expect(unsafe_code, reason = "asks the system")]
fn known(guid: &GUID) -> Option<u64> {
  let mut luid = NET_LUID_LH::default();
  // SAFETY: two numbers, and each member of the answer is made of the same bytes.
  unsafe {
    let found = ConvertInterfaceGuidToLuid(guid, &raw mut luid) == NO_ERROR;
    found.then_some(luid.Value)
  }
}

/// The device that Wintun makes for the adapter with `guid`.
fn device(guid: &GUID) -> String {
  let GUID {
    data1,
    data2,
    data3,
    data4,
  } = guid;
  let [a, b, c, d, e, f, g, h] = data4;
  format!(
    r"SWD\Wintun\{{{data1:08X}-{data2:04X}-{data3:04X}-{a:02X}{b:02X}-{c:02X}{d:02X}{e:02X}{f:02X}{g:02X}{h:02X}}}"
  )
}

/// Whether Windows has `device` now. Its interface does not tell: after a kill of
/// the process it stays as one that is down, just like one that is disabled.
#[expect(unsafe_code, reason = "asks the system")]
fn is_there(device: &str) -> bool {
  let mut node = 0;
  // SAFETY: a text that ends with a zero, and a number for the answer.
  let found = unsafe { CM_Locate_DevNodeW(&raw mut node, wide(device).as_ptr(), CM_LOCATE_DEVNODE_NORMAL) };
  found != CR_NO_SUCH_DEVNODE
}

/// The LUID of the interface that has `name`, also of one that is gone.
#[expect(unsafe_code, reason = "asks the system")]
fn holder(name: &str) -> Option<u64> {
  let mut luid = NET_LUID_LH::default();
  // SAFETY: a text that ends with a zero, and a number for the answer, of which
  // each member is made of the same bytes.
  unsafe {
    let found = ConvertInterfaceAliasToLuid(wide(name).as_ptr(), &raw mut luid) == NO_ERROR;
    found.then_some(luid.Value)
  }
}

/// Waits until the adapter `name` can be made.
///
/// Wintun takes the name away from an adapter that has it, so when that is not
/// ours nothing is made. Ours goes a moment after the process that made it, and
/// is waited for until `limit`. When it stays, a process still uses it.
fn wait_for_place(name: &str, guid: &GUID, device: &str, limit: Duration) -> io::Result<()> {
  let start = Instant::now();
  loop {
    let ours = known(guid);
    let other = holder(name).filter(|holder| ours != Some(*holder));
    if other.is_some() {
      let text = format!("Another adapter has the name {name}");
      return Err(io::Error::new(io::ErrorKind::AlreadyExists, text));
    }
    if ours.is_none() || !is_there(device) {
      return Ok(());
    }
    if start.elapsed() >= limit {
      let text = format!("Another process has the adapter {name}");
      return Err(io::Error::new(io::ErrorKind::ResourceBusy, text));
    }
    thread::sleep(Duration::from_millis(50));
  }
}

/// Removes the driver, which stays when the last adapter goes. Another program
/// may use it as well: it fails while one does, and installs it again later.
#[expect(unsafe_code, reason = "calls a DLL")]
pub fn delete_driver() -> io::Result<()> {
  let wintun = Wintun::get()?;
  // SAFETY: it takes nothing.
  match unsafe { (wintun.delete_driver)() } {
    0 => Err(told("Cannot remove the driver", &io::Error::last_os_error())),
    _ => Ok(()),
  }
}

/// An adapter that this process made. It goes with it.
struct Adapter {
  wintun: &'static Wintun,
  handle: Handle,
}

impl Adapter {
  #[expect(unsafe_code, reason = "calls a DLL")]
  fn create(wintun: &'static Wintun, name: &str, guid: &GUID) -> io::Result<Adapter> {
    // SAFETY: texts that end with a zero, and live through the call as the GUID
    // does.
    let handle = unsafe { (wintun.create_adapter)(wide(name).as_ptr(), wide(KIND).as_ptr(), guid) };
    if handle.is_null() {
      return Err(told("Cannot make the adapter", &io::Error::last_os_error()));
    }
    Ok(Adapter { wintun, handle })
  }

  #[expect(unsafe_code, reason = "calls a DLL")]
  fn luid(&self) -> u64 {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: the adapter is open, and each member of the answer is made of the
    // same bytes.
    unsafe {
      (self.wintun.adapter_luid)(self.handle, &raw mut luid);
      luid.Value
    }
  }
}

impl Drop for Adapter {
  #[expect(unsafe_code, reason = "calls a DLL")]
  fn drop(&mut self) {
    // SAFETY: it is open, and its session ended before.
    unsafe { (self.wintun.close_adapter)(self.handle) };
  }
}

/// The two rings of an adapter, and the wait for the event of the one that is
/// read. An adapter has one session at a time.
struct Session {
  wintun: &'static Wintun,
  handle: Handle,
  wait: HANDLE,
  arrived: Arc<Notify>,
  /// The last read found nothing, so [`Device::readable`] waits for the event.
  drained: Cell<bool>,
}

/// Runs on a thread of the system for each time that the event is set.
#[expect(unsafe_code, reason = "Windows calls it")]
unsafe extern "system" fn on_arrival(arrived: *mut c_void, _timed_out: u8) {
  // SAFETY: the session keeps it until no call comes any more.
  unsafe { &*arrived.cast::<Notify>() }.notify_one();
}

impl Session {
  #[expect(unsafe_code, reason = "calls a DLL, and waits for its event")]
  fn start(adapter: &Adapter) -> io::Result<Session> {
    let wintun = adapter.wintun;
    // SAFETY: the adapter is open.
    let handle = unsafe { (wintun.start_session)(adapter.handle, RING) };
    if handle.is_null() {
      return Err(told("Cannot use the adapter", &io::Error::last_os_error()));
    }
    let mut session = Session {
      wintun,
      handle,
      wait: null_mut(),
      arrived: Arc::default(),
      drained: Cell::new(false),
    };
    // SAFETY: the event belongs to the session, and `drop` ends the wait before
    // that and what the call gets.
    let waits = unsafe {
      RegisterWaitForSingleObject(
        &raw mut session.wait,
        (wintun.read_wait_event)(handle),
        Some(on_arrival),
        Arc::as_ptr(&session.arrived).cast(),
        INFINITE,
        WT_EXECUTEINWAITTHREAD,
      )
    };
    if waits == 0 {
      return Err(told("Cannot wait for the adapter", &io::Error::last_os_error()));
    }
    Ok(session)
  }

  /// The next packet, or the error of Windows.
  #[expect(unsafe_code, reason = "calls a DLL")]
  fn receive(&self) -> Result<Received<'_>, WIN32_ERROR> {
    let mut len = 0;
    // SAFETY: the session is open. The bytes stay until they are released.
    unsafe {
      let data = (self.wintun.receive)(self.handle, &raw mut len);
      if data.is_null() {
        return Err(GetLastError());
      }
      Ok(Received {
        session: self,
        data: slice::from_raw_parts(data, len as usize),
      })
    }
  }
}

impl Drop for Session {
  /// When the adapter was disabled or removed, the driver has closed the handle
  /// of the session in this process. Wintun 0.14.1 would close the same number
  /// again, which can be that of a socket or file by now. So that session is not
  /// ended, and the memory of its rings stays until the process goes.
  #[expect(unsafe_code, reason = "calls a DLL, and ends the wait for its event")]
  fn drop(&mut self) {
    // SAFETY: first the wait with its last call, which only a wait that is none
    // refuses, then what it waits for. The event goes with the session.
    unsafe {
      if !self.wait.is_null() {
        UnregisterWaitEx(self.wait, INVALID_HANDLE_VALUE);
      }
      let taken_away = matches!(self.receive(), Err(ERROR_HANDLE_EOF));
      if !taken_away {
        (self.wintun.end_session)(self.handle);
      }
    }
  }
}

/// A packet in the ring, whose place is free again when this goes.
struct Received<'a> {
  session: &'a Session,
  data: &'a [u8],
}

impl Drop for Received<'_> {
  #[expect(unsafe_code, reason = "calls a DLL")]
  fn drop(&mut self) {
    // SAFETY: a packet of this session, released once.
    unsafe { (self.session.wintun.release)(self.session.handle, self.data.as_ptr()) };
  }
}

/// A tun device. The adapter goes with it, and with the process.
pub struct Device {
  /// Before the adapter, since what is first goes first. None once a new one did
  /// not start.
  session: Option<Session>,
  adapter: Adapter,
  /// When the ring was found damaged for the last time.
  restarted: Option<Instant>,
  /// When the last packet was written, until the driver was woken after it.
  written: Option<Instant>,
}

impl Device {
  /// Makes the adapter `name`, for an administrator only. It blocks: the first
  /// time Windows installs the driver.
  pub fn create(name: &str) -> io::Result<Device> {
    let wintun = Wintun::get()?;
    let guid = guid(name);
    wait_for_place(name, &guid, &device(&guid), LEAVES)?;
    let start = Instant::now();
    let device = Device::over(Adapter::create(wintun, name, &guid)?)?;
    info!(target: "gpst", "The adapter {name} was made in {} ms", start.elapsed().as_millis());
    Ok(device)
  }

  fn over(adapter: Adapter) -> io::Result<Device> {
    Ok(Device {
      session: Some(Session::start(&adapter)?),
      adapter,
      restarted: None,
      written: None,
    })
  }

  pub fn luid(&self) -> u64 {
    self.adapter.luid()
  }

  /// Waits until a read is worth a try.
  ///
  /// The event is set for each packet and forgets it once a wait saw it, and who
  /// reads may stop before the ring is empty. So this waits only after a read
  /// that found nothing.
  pub async fn readable(&self) {
    if let Some(session) = &self.session
      && session.drained.get()
    {
      session.arrived.notified().await;
      session.drained.set(false);
    }
  }

  /// Gives the next packet to `take`, or None when no more is here. One of more
  /// than `most` bytes is dropped: the adapter hands them out until it has its
  /// MTU. An error means that the device is gone.
  pub fn read<T>(&mut self, most: usize, take: impl FnOnce(&[u8]) -> T) -> io::Result<Option<T>> {
    loop {
      let session = self.session()?;
      let error = match session.receive() {
        Ok(packet) if packet.data.len() <= most => return Ok(Some(take(packet.data))),
        Ok(_) => continue,
        Err(ERROR_NO_MORE_ITEMS) => {
          session.drained.set(true);
          return Ok(None);
        }
        Err(error) => error,
      };
      // Wintun 0.14.1 can damage the ring when several programs send at once.
      let again = self.restarted.is_some_and(|at| at.elapsed() < RESTART_PAUSE);
      if error != ERROR_INVALID_DATA || again {
        return Err(gone(error));
      }
      warn!(target: "gpst", "The packets of the adapter are damaged, so it gets a new session");
      self.restart()?;
      self.restarted = Some(Instant::now());
    }
  }

  /// Gives the adapter a new session. What is in the rings is lost, and Windows
  /// sees the link go down and up.
  pub fn restart(&mut self) -> io::Result<()> {
    self.session = None;
    self.session = Some(Session::start(&self.adapter)?);
    Ok(())
  }

  /// Whether `packet` needs no further try: the device took it, or never will.
  /// Nothing tells when there is room again. An error means that the device is
  /// gone.
  #[expect(unsafe_code, reason = "calls a DLL")]
  pub fn write(&mut self, packet: &[u8]) -> io::Result<bool> {
    let session = self.session()?;
    let Some(len) = u32::try_from(packet.len())
      .ok()
      .filter(|len| (1..=PACKET_MAX).contains(len))
    else {
      return Ok(true);
    };
    // SAFETY: the session is open and gives room for `len` bytes, which it
    // sends once.
    unsafe {
      let room = (session.wintun.allocate)(session.handle, len);
      if room.is_null() {
        return match GetLastError() {
          ERROR_BUFFER_OVERFLOW => Ok(false),
          error => Err(gone(error)),
        };
      }
      room.copy_from_nonoverlapping(packet.as_ptr(), packet.len());
      (session.wintun.send)(session.handle, room);
    }
    self.written = Some(Instant::now());
    Ok(true)
  }

  /// Waits until [`wake`](Self::wake) is due, or for ever.
  pub async fn unwoken(&self) {
    match self.written {
      Some(at) => sleep(WAKE_AFTER.saturating_sub(at.elapsed())).await,
      None => pending().await,
    }
  }

  /// Wakes the driver, a moment after the last packet.
  ///
  /// `WintunSendPacket` of 0.14.1 can miss that the driver goes to sleep at the
  /// same moment, and the packet then waits for the next one. By now that sleep
  /// can be seen, so this one wakes the driver. When it goes to sleep only now, it
  /// has seen every packet before this one, and nothing but this one can wait.
  pub fn wake(&mut self) -> io::Result<()> {
    let woken = self.write(&WAKE)?;
    // Without room it is worth another try a little later.
    self.written = (!woken).then(Instant::now);
    Ok(())
  }

  fn session(&self) -> io::Result<&Session> {
    self.session.as_ref().ok_or_else(|| gone(ERROR_HANDLE_EOF))
  }
}

fn gone(error: WIN32_ERROR) -> io::Error {
  let what = match error {
    ERROR_HANDLE_EOF => "The adapter is gone",
    ERROR_INVALID_DATA => "The packets of the adapter are damaged again",
    _ => "The adapter failed",
  };
  told(what, &io::Error::from_raw_os_error(error.cast_signed()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::arithmetic_side_effects)]
mod tests;
