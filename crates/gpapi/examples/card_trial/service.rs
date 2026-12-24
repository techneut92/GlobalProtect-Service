//! The service of the trial: made, asked once and removed. A second process sees
//! to it that it goes, whatever becomes of the first one.

use std::{
  ffi::{OsStr, OsString},
  fs::File,
  io::{self, BufRead, BufReader, Write},
  os::windows::{
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::CommandExt,
  },
  process::{Child, Command, Stdio},
  sync::{OnceLock, mpsc},
  thread,
  time::{Duration, Instant},
};

use gpapi::utils::cng::{Algorithm, SmartCard};
use windows_service::{
  Error, define_windows_service,
  service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
  },
  service_control_handler::{self, ServiceControlHandlerResult},
  service_dispatcher,
  service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
  Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE},
  System::Threading::{
    CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
  },
};

use crate::{
  memory::Masked,
  part::{DryCard, Fault, Part, Work, sign_all, within},
  pipe,
};

pub const NAME: &str = "GPClientCardTest";
/// For the signatures in the service.
const SIGNS: Duration = Duration::from_secs(80);
/// The same in a dry run, where nobody touches a key.
pub const SIGNS_DRY: Duration = Duration::from_secs(15);
/// The service ends itself after this, so that it can always be removed.
pub const RUNS: Duration = Duration::from_secs(90);
/// The trial needs less, also when each of its steps comes to its own limit.
pub const WATCHDOG: Duration = Duration::from_secs(300);
/// For the service to end and to go.
const GOES: Duration = Duration::from_secs(100);

fn text(error: &Error) -> String {
  match error {
    Error::Winapi(error) => error.to_string(),
    error => error.to_string(),
  }
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, Error> {
  ServiceManager::local_computer(None::<&str>, access)
}

/// Whether this process may make a service.
pub fn is_administrator() -> bool {
  manager(ServiceManagerAccess::CREATE_SERVICE).is_ok()
}

pub fn is_there() -> bool {
  !is_gone(&manager(ServiceManagerAccess::CONNECT).and_then(|manager| {
    manager.open_service(NAME, ServiceAccess::QUERY_STATUS)?;
    Ok(())
  }))
}

fn is_gone<T>(opened: &Result<T, Error>) -> bool {
  let code = match opened {
    Err(Error::Winapi(error)) => error.raw_os_error(),
    _ => None,
  };
  code == Some(ERROR_SERVICE_DOES_NOT_EXIST.cast_signed())
}

/// Makes the service, which starts only when it is told to, and starts it. The
/// answer is its process.
pub fn start(pipe: &str) -> Result<u32, String> {
  let start = || {
    let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
      name: NAME.into(),
      display_name: "GP Client: trial of a smart card".into(),
      service_type: ServiceType::OWN_PROCESS,
      start_type: ServiceStartType::OnDemand,
      error_control: ServiceErrorControl::Normal,
      executable_path: std::env::current_exe().map_err(Error::Winapi)?,
      launch_arguments: vec!["service".into(), pipe.into()],
      dependencies: Vec::new(),
      // LocalSystem.
      account_name: None,
      account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    service.start::<&OsStr>(&[])?;
    let end = Instant::now() + Duration::from_secs(20);
    loop {
      let status = service.query_status()?;
      match (status.current_state, status.process_id) {
        (ServiceState::Running, Some(process)) => return Ok(process),
        (ServiceState::Stopped, _) => return Err(Error::Winapi(io::Error::other("it ended at once"))),
        _ if Instant::now() > end => return Err(Error::Winapi(io::Error::other("it does not start"))),
        _ => thread::sleep(Duration::from_millis(50)),
      }
    }
  };
  start().map_err(|error| format!("the test service did not start: {}", text(&error)))
}

/// Ends and deletes the service. The answer says whether there was one.
pub fn remove() -> Result<bool, String> {
  let remove = || {
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    let opened = manager.open_service(NAME, access);
    if is_gone(&opened) {
      return Ok(false);
    }
    let service = opened?;
    match service.delete() {
      // Somebody else did, and it goes when it has ended.
      Err(Error::Winapi(error)) if error.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE.cast_signed()) => {}
      deleted => deleted?,
    }
    if service.query_status()?.current_state != ServiceState::Stopped {
      // It can have ended meanwhile, and ends by itself if this fails.
      let _ = service.stop();
    }
    drop(service);
    let end = Instant::now() + GOES;
    while !is_gone(&manager.open_service(NAME, ServiceAccess::QUERY_STATUS)) {
      if Instant::now() > end {
        return Err(Error::Winapi(io::Error::other(
          "it is marked for deletion, and goes at the next restart at the latest",
        )));
      }
      thread::sleep(Duration::from_millis(100));
    }
    Ok(true)
  };
  remove().map_err(|error: Error| format!("the service {NAME} is still there: {}", text(&error)))
}

/// Starts the process that removes the service when this one ends, or after
/// [`WATCHDOG`]. The answer comes when it is on guard. In a dry run it looks
/// after nothing.
pub fn start_watchdog(dry: bool) -> Result<Child, String> {
  let start = || {
    let mut watchdog = Command::new(std::env::current_exe()?)
      .arg("watchdog")
      .arg(std::process::id().to_string())
      .arg(if dry { "nothing" } else { "service" })
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::null())
      // It stays when the window of this program is closed.
      .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
      .spawn()?;
    let output = watchdog.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let ready = within(Duration::from_secs(10), || {
      let mut line = String::new();
      BufReader::new(output).read_line(&mut line).map(|_| line)
    });
    match ready {
      Some(Ok(line)) if line.trim() == "on guard" => Ok(watchdog),
      _ => Err(io::Error::other("it does not say that it is there")),
    }
  };
  start().map_err(|error| format!("the watchdog did not start: {error}"))
}

/// The process of the watchdog, for the process `trial`.
pub fn watchdog(trial: u32, dry: bool) -> Result<(), String> {
  watch(trial, WATCHDOG, || {
    println!("on guard");
    let _ = io::stdout().flush();
  });
  if dry { Ok(()) } else { remove().map(|_| ()) }
}

/// Comes back when the process has ended, or at `limit`.
#[expect(unsafe_code, reason = "waits for a process")]
fn watch(process: u32, limit: Duration, ready: impl FnOnce()) {
  // SAFETY: a handle that is open while it is waited for, with one owner. When
  // there is no such process it has ended already.
  unsafe {
    let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, process);
    if process.is_null() {
      return;
    }
    let process = OwnedHandle::from_raw_handle(process);
    ready();
    WaitForSingleObject(process.as_raw_handle(), limit.as_millis() as u32);
  }
}

static PIPE: OnceLock<OsString> = OnceLock::new();

define_windows_service!(service_entry, service_main);

/// The process of the service.
pub fn run(pipe: OsString) -> Result<(), String> {
  let _ = PIPE.set(pipe);
  service_dispatcher::start(NAME, service_entry).map_err(|error| text(&error))
}

fn service_main(_: Vec<OsString>) {
  let (sender, end) = mpsc::channel();
  let stop = sender.clone();
  let handler = move |control| match control {
    ServiceControl::Stop | ServiceControl::Shutdown => {
      let _ = stop.send(());
      ServiceControlHandlerResult::NoError
    }
    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
    _ => ServiceControlHandlerResult::NotImplemented,
  };
  let Ok(status) = service_control_handler::register(NAME, handler) else {
    return;
  };
  let say = |state, accepted| {
    status.set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state: state,
      controls_accepted: accepted,
      exit_code: ServiceExitCode::Win32(0),
      checkpoint: 0,
      wait_hint: Duration::ZERO,
      process_id: None,
    })
  };
  if say(ServiceState::Running, ServiceControlAccept::STOP).is_err() {
    return;
  }
  // On another thread: the keys can lock up while a service starts, and nothing
  // may keep this one from its end.
  thread::spawn(move || {
    if let Some(name) = PIPE.get().and_then(|name| name.to_str()) {
      let _ = serve(name);
    }
    let _ = sender.send(());
  });
  let _ = end.recv_timeout(RUNS);
  let _ = say(ServiceState::Stopped, ServiceControlAccept::empty());
}

/// Answers the one request at the pipe `name`, with the card.
fn serve(name: &str) -> io::Result<()> {
  let pipe = pipe::open(name)?;
  let request = pipe::read_request(&pipe)?;
  let part = match SmartCard::new(&request.container, &request.work.leaf) {
    Ok(card) => sign_all(card, request.work, SIGNS, false),
    Err(error) => Part::failed(error.to_string()),
  };
  pipe::send_answer(&pipe, &part)
}

/// The same as a child of the trial, with a key in software of its own, which
/// says whether the PIN is still in its memory.
pub fn serve_dry(name: &str, fault: Option<Fault>) -> Result<(), String> {
  let serve = || -> io::Result<()> {
    let pipe: File = pipe::open(name)?;
    let request = pipe::read_request(&pipe)?;
    let masked = Masked::new(&request.work.pin);
    let (card, leaf) = DryCard::new(Algorithm::Rsa, fault).map_err(io::Error::other)?;
    let work = Work { leaf, ..request.work };
    let mut part = sign_all(card, work, SIGNS_DRY, false);
    // A call that hangs still has it.
    part.left = (!part.hung).then(|| masked.found());
    pipe::send_answer(&pipe, &part)
  };
  serve().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_watchdog_waits_for_the_end_of_the_trial_or_for_its_limit() {
    let timed = |process, limit| {
      let start = Instant::now();
      let mut ready = false;
      watch(process, Duration::from_millis(limit), || ready = true);
      (ready, start.elapsed())
    };
    let (ready, took) = timed(std::process::id(), 300);
    assert!(ready && took >= Duration::from_millis(290), "{took:?}");

    let mut child = Command::new("cmd")
      .args(["/c", "exit"])
      .stdin(Stdio::null())
      .spawn()
      .unwrap();
    let process = child.id();
    child.wait().unwrap();
    // The handle of the child keeps its number from being used again.
    let (_, took) = timed(process, 60_000);
    assert!(took < Duration::from_secs(30), "{took:?}");
  }

  #[test]
  fn each_limit_leaves_room_for_the_next() {
    let trial = crate::trial::Limits::real();
    assert!(trial.service > RUNS && RUNS > SIGNS);
    assert!(WATCHDOG > trial.connect + trial.service + Duration::from_secs(20));
    assert!(GOES > RUNS);
  }
}
