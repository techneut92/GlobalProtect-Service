//! An adapter without a driver, for tests: the functions of the DLL on packets
//! in memory. The event of its session is a real one, which resets itself.

use std::{
  collections::VecDeque,
  ptr::{null, null_mut},
  sync::{Arc, Mutex, MutexGuard},
  thread,
  time::Duration,
};

use windows_sys::{
  Win32::{
    Foundation::{
      CloseHandle, ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HANDLE, SetLastError,
      WAIT_OBJECT_0, WIN32_ERROR,
    },
    NetworkManagement::Ndis::NET_LUID_LH,
    System::Threading::{CreateEventW, SetEvent, WaitForSingleObject},
  },
  core::{BOOL, GUID, PCWSTR},
};

use super::{Adapter, Device, Handle, Logger, Wintun};

/// What the driver has at the other end of a [`Device`].
pub struct Fake(Arc<Mutex<State>>);

pub(super) const LUID: u64 = 4711;

pub(super) static WINTUN: Wintun = Wintun {
  create_adapter,
  close_adapter,
  adapter_luid,
  start_session,
  end_session,
  read_wait_event,
  receive,
  release,
  allocate,
  send,
  delete_driver,
  set_logger,
};

struct State {
  /// The address of the event, or 0 without a session.
  event: usize,
  packets: VecDeque<Vec<u8>>,
  /// Read, and not released yet.
  lent: Vec<Vec<u8>>,
  /// What a read gives in place of a packet.
  error: Option<WIN32_ERROR>,
  reads: usize,
  allocated: Option<Vec<u8>>,
  written: Vec<Vec<u8>>,
  /// How many of those the driver has seen.
  seen: usize,
  /// The driver goes to sleep just as the next packet is written.
  misses: bool,
  room: usize,
  calls: Vec<&'static str>,
}

impl Fake {
  pub fn device() -> (Device, Fake) {
    let state = Arc::new(Mutex::new(State {
      event: 0,
      packets: VecDeque::new(),
      lent: Vec::new(),
      error: None,
      reads: 0,
      allocated: None,
      written: Vec::new(),
      seen: 0,
      misses: false,
      room: usize::MAX,
      calls: Vec::new(),
    }));
    let adapter = Adapter {
      wintun: &WINTUN,
      handle: Arc::into_raw(Arc::clone(&state)).cast_mut().cast(),
    };
    (Device::over(adapter).unwrap(), Fake(state))
  }

  /// A packet comes from the system.
  pub fn arrives(&self, packet: &[u8]) {
    let mut state = self.0.lock().unwrap();
    state.packets.push_back(packet.to_vec());
    // SAFETY: the event of the session, which the lock keeps open.
    unsafe { SetEvent(state.event as HANDLE) };
  }

  /// Each read of the session gives `error` from now on.
  pub fn fails(&self, error: WIN32_ERROR) {
    let mut state = self.0.lock().unwrap();
    state.error = Some(error);
    // SAFETY: as in `arrives`.
    unsafe { SetEvent(state.event as HANDLE) };
  }

  /// The ring has room for this many packets that nobody took.
  pub fn has_room(&self, packets: usize) {
    self.0.lock().unwrap().room = packets;
  }

  /// The driver misses the next packet until another one is written.
  pub fn misses_the_next(&self) {
    self.0.lock().unwrap().misses = true;
  }

  /// Takes what was written and seen, and with that makes room.
  pub fn takes(&self) -> Vec<Vec<u8>> {
    let mut state = self.0.lock().unwrap();
    let seen = std::mem::take(&mut state.seen);
    state.written.drain(..seen).collect()
  }

  /// How often a packet was asked for.
  pub fn reads(&self) -> usize {
    self.0.lock().unwrap().reads
  }

  /// How many packets were read and not released.
  pub fn lent(&self) -> usize {
    self.0.lock().unwrap().lent.len()
  }

  /// The starts and ends so far.
  pub fn calls(&self) -> Vec<&'static str> {
    self.0.lock().unwrap().calls.clone()
  }
}

/// The state behind an adapter or a session, which are the same here.
///
/// # Safety
/// `handle` comes from [`Fake::device`], and is not closed.
unsafe fn state<'a>(handle: Handle) -> MutexGuard<'a, State> {
  // SAFETY: the adapter holds it until it is closed.
  unsafe { &*handle.cast::<Mutex<State>>() }.lock().unwrap()
}

/// Null, for the reason `error`.
fn refused<T>(error: WIN32_ERROR) -> *mut T {
  // SAFETY: a number.
  unsafe { SetLastError(error) };
  null_mut()
}

unsafe extern "system" fn create_adapter(_name: PCWSTR, _kind: PCWSTR, _guid: *const GUID) -> Handle {
  refused(ERROR_ACCESS_DENIED)
}

unsafe extern "system" fn close_adapter(adapter: Handle) {
  // SAFETY: `Fake::device` gave it one count, which goes here.
  let state = unsafe { Arc::from_raw(adapter.cast::<Mutex<State>>()) };
  let mut state = state.lock().unwrap();
  // Of a session that nobody ended.
  let event = state.event as HANDLE;
  // SAFETY: that session has its event still.
  let unwatched = event.is_null() || unsafe { unwatched(event) };
  state.calls.push(if unwatched { "close" } else { "close with a wait" });
}

/// Whether nobody waits for `event` any more: only then it stays set.
///
/// # Safety
/// It is open.
unsafe fn unwatched(event: HANDLE) -> bool {
  // SAFETY: as the caller says.
  unsafe {
    SetEvent(event);
    thread::sleep(Duration::from_millis(20));
    WaitForSingleObject(event, 0) == WAIT_OBJECT_0
  }
}

unsafe extern "system" fn adapter_luid(_adapter: Handle, luid: *mut NET_LUID_LH) {
  // SAFETY: the caller has room for it.
  unsafe { luid.write(NET_LUID_LH { Value: LUID }) };
}

unsafe extern "system" fn start_session(adapter: Handle, capacity: u32) -> Handle {
  assert!(capacity.is_power_of_two() && (0x2_0000..=0x400_0000).contains(&capacity));
  // SAFETY: an open adapter, and an event without a name that starts unset.
  let (mut state, event) = unsafe { (state(adapter), CreateEventW(null(), 0, 0, null())) };
  assert!(state.event == 0 && !event.is_null());
  state.event = event as usize;
  state.error = None;
  state.packets.clear();
  state.calls.push("start");
  adapter
}

unsafe extern "system" fn end_session(session: Handle) {
  // SAFETY: an open session with its event, which is closed once.
  unsafe {
    let mut state = state(session);
    let event = std::mem::take(&mut state.event) as HANDLE;
    state
      .calls
      .push(if unwatched(event) { "end" } else { "end with a wait" });
    assert!(CloseHandle(event) != 0, "the event was closed");
  }
}

unsafe extern "system" fn read_wait_event(session: Handle) -> HANDLE {
  // SAFETY: an open session.
  unsafe { state(session) }.event as HANDLE
}

unsafe extern "system" fn receive(session: Handle, len: *mut u32) -> *mut u8 {
  // SAFETY: an open session, and a caller with room for the length.
  unsafe {
    let mut state = state(session);
    assert!(state.event != 0, "the session has ended");
    state.reads += 1;
    if state.error.is_none()
      && let Some(mut packet) = state.packets.pop_front()
    {
      len.write(packet.len() as u32);
      let data = packet.as_mut_ptr();
      state.lent.push(packet);
      return data;
    }
    let error = state.error.unwrap_or(ERROR_NO_MORE_ITEMS);
    drop(state);
    refused(error)
  }
}

unsafe extern "system" fn release(session: Handle, packet: *const u8) {
  // SAFETY: an open session.
  let mut state = unsafe { state(session) };
  let at = state.lent.iter().position(|lent| lent.as_ptr() == packet);
  state.lent.swap_remove(at.expect("released twice"));
}

unsafe extern "system" fn allocate(session: Handle, len: u32) -> *mut u8 {
  assert!((1..=0xffff).contains(&len));
  // SAFETY: an open session.
  let mut state = unsafe { state(session) };
  if let Some(error) = state.error {
    drop(state);
    return refused(error);
  }
  if state.written.len() >= state.room {
    drop(state);
    return refused(ERROR_BUFFER_OVERFLOW);
  }
  let packet = state.allocated.insert(vec![0; len as usize]);
  packet.as_mut_ptr()
}

unsafe extern "system" fn send(session: Handle, packet: *const u8) {
  // SAFETY: an open session.
  let mut state = unsafe { state(session) };
  let sent = state.allocated.take().filter(|sent| sent.as_ptr() == packet);
  state.written.push(sent.expect("not allocated"));
  if !std::mem::take(&mut state.misses) {
    state.seen = state.written.len();
  }
}

unsafe extern "system" fn delete_driver() -> BOOL {
  unreachable!("no test removes a driver")
}

unsafe extern "system" fn set_logger(_logger: Option<Logger>) {}
