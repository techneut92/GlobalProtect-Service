//! The service of Windows: what its service manager starts, and what the
//! installer runs to make it, to update it and to remove it.
//!
//! A user who signs out needs nothing here. Windows ends the programs of that
//! user, and the tunnel ends with the pipe of the app. That of a user who locks
//! the screen, or lets somebody else in beside it, stays up.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs, io, thread};

use anyhow::{anyhow, bail, ensure};
use env_logger::Target;
use log::{Level, error, info, warn};
use tokio::sync::mpsc;
use tunnel_types::settings_file::Anchor;
use windows_service::service::{
  PowerEventParam, Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
  ServiceDependency, ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
  ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
  ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_READ};
use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
use windows_sys::Win32::System::Services::{
  QueryServiceStatusEx, SC_STATUS_PROCESS_INFO, SERVICE_RUNNING, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};

use crate::attempt::{Machine, TEARDOWN_LIMIT};
use crate::auth_flow::GatewayAuth;
use crate::cli::{self, VERSION};
use crate::folder;
use crate::log_file::LogFile;
use crate::network::TunnelNetwork;
use crate::pipe::Server;
use crate::update::{self, End, Host};
use crate::vpn_task::{Resumer, VpnTunnel};

/// A service of Windows with everything that has a name of its own.
pub(crate) struct Installation {
  /// Of the service, and of its pipe.
  pub(crate) name: &'static str,
  title: &'static str,
  /// In `%ProgramData%`.
  pub(crate) folder: &'static str,
  /// Its tunnels get the adapter for tests, and nothing outside 198.18.0.0/15.
  pub(crate) for_tests: bool,
}

impl Installation {
  /// What gpservice does `command` with for this one.
  fn arguments(&self, command: &str) -> Vec<OsString> {
    let test = self.for_tests.then_some("--test");
    [command].into_iter().chain(test).map(OsString::from).collect()
  }
}

/// The one that GP Client looks for.
pub(crate) static PRODUCT: Installation = Installation {
  name: "io.github.techneut92.GPService",
  title: "GP Client VPN service",
  folder: "GP Client",
  for_tests: false,
};
/// It shares nothing with the one above, so both can be there at a time.
pub(crate) static TESTS: Installation = Installation {
  name: "io.github.techneut92.GPService.Test",
  title: "GP Client VPN service for tests",
  folder: "GP Client Test",
  for_tests: true,
};

/// How long it can take from the order to stop until the process is gone: the
/// attempt with its logouts, the last messages to the clients, and [`LEFTOVERS`].
const STOPS: Duration = TEARDOWN_LIMIT.saturating_add(Duration::from_secs(5));
/// Before the pipe is there the service only takes back what an earlier one left.
const STARTS: Duration = Duration::from_secs(30);
/// For work that still runs when the service has stopped, such as a look at a
/// gateway that does not answer.
const LEFTOVERS: Duration = Duration::from_secs(2);
/// An adapter goes a moment after its process.
const ADAPTER_GOES: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(100);
/// How old the list of missing updates gets, and how often that is looked at: a
/// computer that sleeps does not count its nights.
const UPDATES_LAST: Duration = Duration::from_secs(24 * 60 * 60);
const UPDATES_LOOK: Duration = Duration::from_secs(60 * 60);
/// How long after a crash the service starts again: the first time, the second
/// and each later one. The count begins again after an hour without a crash.
const STARTS_AGAIN: [Duration; 3] = [Duration::from_secs(2), Duration::from_secs(10), Duration::from_secs(60)];

/// What the event log of Windows has when the service ends by itself. Its own log
/// says why.
const FAILED: ServiceExitCode = ServiceExitCode::ServiceSpecific(1);
/// It cannot open its log. `install` says so.
const NO_LOG: ServiceExitCode = ServiceExitCode::ServiceSpecific(2);

/// What Windows asks of the service while it runs.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Asked {
  Stop,
  Sleep,
  Resume,
}

/// What both the control handler and the service have of the service manager.
struct Manager {
  status: ServiceStatusHandle,
  asked: mpsc::UnboundedSender<Asked>,
}

impl Manager {
  fn tell(&self, state: ServiceState, exit: ServiceExitCode) -> windows_service::Result<()> {
    self.status.set_service_status(status(state, exit))
  }
}

/// Which service this process is.
static THIS: OnceLock<&'static Installation> = OnceLock::new();
static MANAGER: OnceLock<Manager> = OnceLock::new();

/// Serves as the service `installation`, which only the service manager can ask.
/// It returns when the service has stopped.
pub(crate) fn run(installation: &'static Installation) -> anyhow::Result<()> {
  let _ = THIS.set(installation);
  service_dispatcher::start(installation.name, begin)
    .map_err(|err| told("only Windows can start gpservice as a service", err))
}

define_windows_service!(begin, main);

fn main(_arguments: Vec<OsString>) {
  let Some(installation) = THIS.get() else { return };
  let (sender, asked) = mpsc::unbounded_channel();
  let Ok(status) = service_control_handler::register(installation.name, plain(handle)) else {
    return;
  };
  let manager = MANAGER.get_or_init(|| Manager { status, asked: sender });
  // When Windows takes no state it ends the service, and there is nobody to tell.
  let _ = manager.tell(ServiceState::StartPending, ServiceExitCode::NO_ERROR);
  folder::follow_no_links_of_users();
  let exit = if open_log(installation).is_err() {
    NO_LOG
  } else if let Err(err) = serve(installation, manager, asked) {
    error!("gpservice error: {err}");
    FAILED
  } else {
    ServiceExitCode::NO_ERROR
  };
  info!("gpservice stopped");
  // The process ends right after this.
  let _ = manager.tell(ServiceState::Stopped, exit);
}

fn open_log(installation: &Installation) -> io::Result<()> {
  let folders = folder::of_the_service(installation.folder)?;
  let log = LogFile::open(&folders.logs)?;
  cli::init_logger(Level::Info, Target::Pipe(Box::new(log)));
  folders.warn();
  Ok(())
}

/// Only a function that keeps nothing: windows-service frees its handler at the
/// order to stop, and calls it all the same when another one comes after that.
fn plain<F: FnMut(ServiceControl) -> ServiceControlHandlerResult>(handler: F) -> F {
  const { assert!(size_of::<F>() == 0) };
  handler
}

/// Windows waits for this, so it waits for nothing.
fn handle(control: ServiceControl) -> ServiceControlHandlerResult {
  let asked = match asked(&control) {
    Ok(asked) => asked,
    Err(result) => return result,
  };
  if let Some(manager) = MANAGER.get() {
    // From here on Windows sends nothing more, and gives the service its time.
    if asked == Asked::Stop {
      let _ = manager.tell(ServiceState::StopPending, ServiceExitCode::NO_ERROR);
    }
    let _ = manager.asked.send(asked);
  }
  ServiceControlHandlerResult::NoError
}

fn asked(control: &ServiceControl) -> Result<Asked, ServiceControlHandlerResult> {
  match control {
    ServiceControl::Stop | ServiceControl::Preshutdown => Ok(Asked::Stop),
    ServiceControl::PowerEvent(PowerEventParam::Suspend) => Ok(Asked::Sleep),
    // This one comes at each wake-up. `ResumeSuspend` follows it when a user is
    // there, and would be a second one.
    ServiceControl::PowerEvent(PowerEventParam::ResumeAutomatic) => Ok(Asked::Resume),
    ServiceControl::PowerEvent(_) | ServiceControl::Interrogate => Err(ServiceControlHandlerResult::NoError),
    _ => Err(ServiceControlHandlerResult::NotImplemented),
  }
}

fn status(state: ServiceState, exit_code: ServiceExitCode) -> ServiceStatus {
  let controls_accepted = match state {
    // Not the plain shutdown: Windows gives that 5 s, when the network goes too.
    ServiceState::Running => {
      ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN | ServiceControlAccept::POWER_EVENT
    }
    _ => ServiceControlAccept::empty(),
  };
  let wait_hint = match state {
    ServiceState::StartPending => STARTS,
    ServiceState::StopPending => STOPS,
    _ => Duration::ZERO,
  };
  ServiceStatus {
    service_type: ServiceType::OWN_PROCESS,
    current_state: state,
    controls_accepted,
    exit_code,
    checkpoint: 0,
    wait_hint,
    process_id: None,
  }
}

fn serve(installation: &Installation, manager: &Manager, asked: mpsc::UnboundedReceiver<Asked>) -> anyhow::Result<()> {
  info!("gpservice started: {}", *VERSION);
  // Not the runtime of the program, which waits as long as its work takes.
  let runtime = tokio::runtime::Runtime::new()?;
  let served = runtime.block_on(async {
    // It takes back what is left of an earlier tunnel, before a client can come.
    let network = TunnelNetwork::of(installation)?;
    let (machine, resumer) = machine(network);
    let server = Server::of(installation.name, machine)?;
    manager
      .tell(ServiceState::Running, ServiceExitCode::NO_ERROR)
      .map_err(|err| told("the service manager takes no state", err))?;
    if !installation.for_tests {
      thread::spawn(look_for_updates);
    }
    server.run(until_stopped(asked, resumer)).await;
    Ok(())
  });
  runtime.shutdown_timeout(LEFTOVERS);
  served
}

/// Without this a HIP report does not say which updates are missing: the search
/// takes minutes, so it cannot wait for a gateway that asks. The end of the
/// process ends it.
fn look_for_updates() {
  let mut found = None;
  loop {
    if is_old(found, SystemTime::now()) {
      match hip_report::search_updates() {
        Ok(()) => found = Some(SystemTime::now()),
        Err(err) => warn!("{err}. A HIP report leaves the missing updates out"),
      }
    }
    thread::sleep(UPDATES_LOOK);
  }
}

/// Also when the clock was set back since.
fn is_old(found: Option<SystemTime>, now: SystemTime) -> bool {
  found.is_none_or(|found| now.duration_since(found).map_or(true, |age| age >= UPDATES_LAST))
}

/// What serves each caller with tunnels in `network`, and what a wake-up of the
/// computer goes to.
pub(crate) fn machine(network: TunnelNetwork) -> (Machine, Resumer) {
  let auth = GatewayAuth {
    settings: Anchor::system(),
  };
  let tunnel = VpnTunnel::new(network);
  let resumer = tunnel.resumer();
  (Machine::new(auth, tunnel), resumer)
}

async fn until_stopped(mut asked: mpsc::UnboundedReceiver<Asked>, resumer: Resumer) {
  while let Some(asked) = asked.recv().await {
    match asked {
      Asked::Stop => return,
      Asked::Sleep => {
        info!("The computer goes to sleep");
        resumer.sleeps();
      }
      Asked::Resume => {
        info!("The computer woke up");
        // It can wait for the network, and a stop does not wait for that.
        let resumer = resumer.clone();
        tokio::spawn(async move { resumer.resume().await });
      }
    }
  }
}

/// Makes the service, or updates the one that is there, and starts it. Without
/// an error it runs.
pub(crate) fn install(installation: &Installation) -> anyhow::Result<()> {
  folder::follow_no_links_of_users();
  let program = program()?;
  let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
  // The service makes them too. Here it can be said what is wrong with one.
  let folders = folder::of_the_service(installation.folder)?;
  folders.warn();
  let access = ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP;
  let info = service_info(installation, program.clone());
  let service = match find(&manager, installation, access)? {
    Some(service) => {
      stop(&service)?;
      service.change_config(&info).map(|()| service)
    }
    None => manager.create_service(&info, access),
  };
  let service = service.map_err(|err| told("the service cannot be installed", err))?;
  configure(&service).map_err(|err| told("the service cannot be configured", err))?;
  start(&service, folders.logs.path()).map_err(|err| anyhow!("the service is installed and does not run: {err}"))?;
  info!("The service {} runs", installation.name);
  update::tidy(&program);
  Ok(())
}

pub(crate) fn service_info(installation: &Installation, program: PathBuf) -> ServiceInfo {
  ServiceInfo {
    name: installation.name.into(),
    display_name: installation.title.into(),
    service_type: ServiceType::OWN_PROCESS,
    start_type: ServiceStartType::AutoStart,
    error_control: ServiceErrorControl::Normal,
    executable_path: program,
    launch_arguments: installation.arguments("service"),
    // What it asks Windows for the routes with.
    dependencies: ["Nsi", "Tcpip"]
      .map(|name| ServiceDependency::Service(name.into()))
      .into(),
    // In full, since an update without a name would keep another account.
    account_name: Some("LocalSystem".into()),
    account_password: None,
  }
}

/// Who may do what with it stays as Windows chose: a user who could change the
/// service could run any program with all rights.
fn configure(service: &Service) -> windows_service::Result<()> {
  service.set_description("Runs the VPN connections of GP Client, which cannot connect without it.")?;
  let restart = |delay| ServiceAction {
    action_type: ServiceActionType::Restart,
    delay,
  };
  service.update_failure_actions(ServiceFailureActions {
    reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(60 * 60)),
    reboot_msg: None,
    command: None,
    actions: Some(STARTS_AGAIN.map(restart).into()),
  })?;
  service.set_failure_actions_on_non_crash_failures(true)?;
  service.set_preshutdown_timeout(STOPS)
}

fn start(service: &Service, logs: &Path) -> anyhow::Result<()> {
  match service.start::<&str>(&[]) {
    // After a crash Windows can be just before us.
    Err(err) if code(&err) != Some(ERROR_SERVICE_ALREADY_RUNNING) => {
      return Err(told("Windows does not start it", err));
    }
    _ => {}
  }
  let limit = Instant::now() + STARTS;
  loop {
    let status = service.query_status().map_err(|err| told("its state", err))?;
    match (status.current_state, status.exit_code) {
      (ServiceState::Running, _) => return Ok(()),
      (ServiceState::Stopped, exit) => bail!(ended(exit, logs)),
      _ => ensure!(Instant::now() < limit, "it takes too long to start. {}", see(logs)),
    }
    thread::sleep(POLL);
  }
}

fn ended(exit: ServiceExitCode, logs: &Path) -> String {
  match exit {
    NO_LOG => format!(
      "it cannot open its log in {}. Perhaps another program holds the file",
      logs.display()
    ),
    ServiceExitCode::Win32(code) | ServiceExitCode::ServiceSpecific(code) => {
      format!("it ended with code {code}. {}", see(logs))
    }
  }
}

/// Explorer would open the folder for all programs of the user.
fn see(logs: &Path) -> String {
  format!(
    "Its log is in {}: read it with a program that runs as administrator",
    logs.display()
  )
}

/// Puts this program in the place of that of the service, and lets it make the
/// service its own. GP Client starts it from a folder of the user. An error means
/// that nothing is changed.
pub(crate) fn update(installation: &Installation) -> anyhow::Result<End> {
  // Before it looks for its own file: a link above that can lead to another program
  // by now.
  folder::follow_no_links_of_users();
  let started = env::current_exe()?;
  let own = fs::canonicalize(&started).map_err(|err| anyhow!("{}: {err}", started.display()))?;
  // From here on nobody can put another file in its place.
  let mut new = File::options().read(true).share_mode(FILE_SHARE_READ).open(&own)?;
  let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
  let access = ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::STOP;
  let Some(service) = find(&manager, installation, access)? else {
    bail!(
      "there is no service {} to update. The installer of GP Client makes it",
      installation.name
    );
  };
  let config = service
    .query_config()
    .map_err(|err| told("the settings of the service", err))?;
  let program = within(&folder::of_programs()?, &program_in(&config.executable_path))
    .map_err(|err| anyhow!("the program of the service: {err}"))?;
  let _alone = alone(&program)?;
  let installed = Installed {
    installation,
    service,
    program,
  };
  if own == fs::canonicalize(&installed.program)? {
    let made = installed.install();
    let running = if made.is_ok() { End::Updated } else { End::AsBefore };
    return Ok(update::end(&installed, made, running));
  }
  Ok(update::update(&installed, &mut new, &installed.program))
}

/// From now on a DLL without a path is one of Windows, and never one that lies beside
/// the program: `gpservice update` runs as an administrator from a folder of the user.
/// It comes first of all, since `build.rs` has the program load nearly all of them
/// after it.
#[expect(unsafe_code, reason = "the standard library has no call for it")]
pub fn load_only_dlls_of_windows() -> io::Result<()> {
  // SAFETY: the call takes a number.
  if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(())
}

/// The program in `line`, the command line of a service, as [`install`] has it
/// written: in quotation marks when there is a space in it.
fn program_in(line: &Path) -> PathBuf {
  let line = line.to_string_lossy();
  let program = match line.strip_prefix('"') {
    Some(quoted) => quoted.split('"').next(),
    None => line.split(' ').next(),
  };
  program.unwrap_or_default().into()
}

/// One update at a time. Windows removes the file when the update ends, however that
/// happens.
fn alone(program: &Path) -> anyhow::Result<File> {
  let mut options = File::options();
  options.write(true).create(true).truncate(false);
  options.share_mode(0).custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
  let lock = options.open(update::lock(program));
  lock.map_err(|err| anyhow!("perhaps another update of the service runs: {err}"))
}

/// The service that is there, for an update.
struct Installed<'a> {
  installation: &'a Installation,
  service: Service,
  program: PathBuf,
}

impl Host for Installed<'_> {
  fn stop(&self) -> anyhow::Result<()> {
    stop(&self.service)
  }

  fn install(&self) -> anyhow::Result<()> {
    let mut command = Command::new(&self.program);
    command.args(self.installation.arguments("install"));
    // GP Client can have started this one without a console, and then it would get
    // one of its own.
    command.creation_flags(CREATE_NO_WINDOW);
    let output = update::patiently(|| command.output())
      .map_err(|err| anyhow!("{} does not start: {err}", self.program.display()))?;
    let _ = io::stderr().write_all(&output.stderr);
    ensure!(
      output.status.success(),
      "{} cannot make the service: {}",
      self.program.display(),
      output.status
    );
    Ok(())
  }

  fn runs(&self) -> bool {
    status_of(&self.service).is_ok_and(|status| status.dwCurrentState == SERVICE_RUNNING)
  }
}

/// Removes the service and what it made, but for the driver of Wintun. An error
/// says what is still there, and the same again can then remove that. Without a
/// service it is no error.
pub(crate) fn uninstall(installation: &Installation) -> anyhow::Result<()> {
  folder::follow_no_links_of_users();
  // Only an administrator may create a service. To others the folder of ours
  // would look like one that somebody else closed.
  let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
  let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
  match find(&manager, installation, access)? {
    None => info!("There is no service {}", installation.name),
    Some(service) => {
      stop(&service)?;
      deleted(service.delete())?;
      drop(service);
      if matches!(find(&manager, installation, ServiceAccess::QUERY_STATUS), Ok(None)) {
        info!("The service {} is removed", installation.name);
      } else {
        warn!(
          "The service {} goes when no program looks at it any more, such as the window Services",
          installation.name
        );
      }
    }
  }
  match folder::find(installation.folder)? {
    Some(folder) if folder::is_ours(&folder)? => {
      // The journal of the routes is in that folder. It stays as long as one does.
      take_back(installation)?;
      fs::remove_dir_all(&folder).map_err(|err| anyhow!("the folder {} is still there: {err}", folder.display()))?;
      info!("The folder {} is removed", folder.display());
    }
    Some(folder) => warn!("{} stays: it is not from the service", folder.display()),
    None => {}
  }
  if let Ok(program) = program() {
    update::tidy(&program);
  }
  info!("If a tunnel installed the driver of Wintun, that stays: other programs can use it");
  Ok(())
}

/// Whether the service goes. An earlier `uninstall` that failed further on has
/// asked for that already.
fn deleted(answer: windows_service::Result<()>) -> anyhow::Result<()> {
  match answer {
    Err(err) if code(&err) != Some(ERROR_SERVICE_MARKED_FOR_DELETE) => Err(told("the service cannot be removed", err)),
    _ => Ok(()),
  }
}

fn take_back(installation: &Installation) -> anyhow::Result<()> {
  let network = TunnelNetwork::of(installation)?;
  ensure!(
    network.repair(),
    "a route or a DNS rule of an earlier tunnel is still there, see above. Try it again"
  );
  let limit = Instant::now() + ADAPTER_GOES;
  while network.has_adapter() {
    ensure!(
      Instant::now() < limit,
      "the adapter {} is still there: another program has it",
      network.adapter()
    );
    thread::sleep(POLL);
  }
  Ok(())
}

/// This program, as the service will run it. That has all rights on this
/// computer, so it may lie only where no user can put another one in its place.
fn program() -> anyhow::Result<PathBuf> {
  within(&folder::of_programs()?, &env::current_exe()?)
}

fn within(place: &Path, program: &Path) -> anyhow::Result<PathBuf> {
  // Both without a link, a short name or other capitals in them.
  let inside = fs::canonicalize(program)?
    .strip_prefix(fs::canonicalize(place)?)
    .map(|inside| place.join(inside));
  inside.map_err(|_| {
    anyhow!(
      "{} is not in {}. The service runs with all rights, so its program has to lie where only administrators can \
       change it",
      program.display(),
      place.display()
    )
  })
}

fn manager(access: ServiceManagerAccess) -> anyhow::Result<ServiceManager> {
  ServiceManager::local_computer(None::<&str>, access)
    .map_err(|err| told("this needs the rights of an administrator", err))
}

fn find(
  manager: &ServiceManager,
  installation: &Installation,
  access: ServiceAccess,
) -> anyhow::Result<Option<Service>> {
  match manager.open_service(installation.name, access) {
    Ok(service) => Ok(Some(service)),
    Err(err) if code(&err) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
    Err(err) => Err(told(&format!("the service {}", installation.name), err)),
  }
}

/// Stops `service` and waits until its process is gone, which has the program and
/// the journal for a moment longer.
fn stop(service: &Service) -> anyhow::Result<()> {
  let mut last = None;
  let limit = Instant::now() + STARTS + STOPS;
  loop {
    let status = status_of(service).map_err(|err| anyhow!("the state of the service: {err}"))?;
    // It can be another one by now: Windows starts the service again after a crash.
    last = process_in(&status).and_then(process).or(last);
    if status.dwCurrentState == SERVICE_STOPPED {
      break;
    }
    ensure!(
      Instant::now() < limit,
      "the service does not stop. Restart the computer and try it again"
    );
    // It takes no order while it starts, or when it stops already.
    let _ = service.stop();
    thread::sleep(POLL);
  }
  ensure!(
    last.is_none_or(|process| ends(&process, STOPS)),
    "the program of the service does not end. Restart the computer and try it again"
  );
  Ok(())
}

#[expect(
  unsafe_code,
  reason = "windows-service tells the process of a service only while that runs"
)]
fn status_of(service: &Service) -> io::Result<SERVICE_STATUS_PROCESS> {
  let mut status = SERVICE_STATUS_PROCESS::default();
  let mut needed = 0;
  // SAFETY: the handle is open, and the call writes at most the size it is told.
  let read = unsafe {
    QueryServiceStatusEx(
      service.raw_handle(),
      SC_STATUS_PROCESS_INFO,
      (&raw mut status).cast(),
      size_of::<SERVICE_STATUS_PROCESS>() as u32,
      &raw mut needed,
    )
  };
  if read == 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(status)
}

/// It has one too while it starts, and while it stops.
fn process_in(status: &SERVICE_STATUS_PROCESS) -> Option<u32> {
  (status.dwProcessId != 0).then_some(status.dwProcessId)
}

/// To wait for the process `id`. None when it is gone.
#[expect(unsafe_code, reason = "the standard library opens no process")]
fn process(id: u32) -> Option<OwnedHandle> {
  // SAFETY: the call takes numbers, and a handle that it gives is ours to close.
  unsafe {
    let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, id);
    (!process.is_null()).then(|| OwnedHandle::from_raw_handle(process))
  }
}

#[expect(unsafe_code, reason = "the standard library waits only for a child")]
fn ends(process: &OwnedHandle, limit: Duration) -> bool {
  // SAFETY: the handle is open.
  unsafe { WaitForSingleObject(process.as_raw_handle(), limit.as_millis() as u32) == WAIT_OBJECT_0 }
}

fn code(err: &windows_service::Error) -> Option<u32> {
  match err {
    windows_service::Error::Winapi(err) => err.raw_os_error().map(i32::cast_unsigned),
    _ => None,
  }
}

/// The text of windows-service does not have what Windows says.
fn told(what: &str, err: windows_service::Error) -> anyhow::Error {
  let hint = match code(&err) {
    Some(ERROR_SERVICE_MARKED_FOR_DELETE) => ". Close the window Services, or restart the computer",
    _ => "",
  };
  match err {
    windows_service::Error::Winapi(err) => anyhow!("{what}: {err}{hint}"),
    err => anyhow!("{what}: {err}"),
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use tempfile::tempdir;
  use tokio::time::{sleep, timeout};
  use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING};

  use super::*;
  use crate::network::fake::FakeNetwork;

  #[test]
  fn windows_asks_to_stop_and_tells_of_a_wake_up_once() {
    let power = ServiceControl::PowerEvent;
    for (control, expected) in [
      (ServiceControl::Stop, Asked::Stop),
      (ServiceControl::Preshutdown, Asked::Stop),
      (power(PowerEventParam::Suspend), Asked::Sleep),
      (power(PowerEventParam::ResumeAutomatic), Asked::Resume),
    ] {
      assert_eq!(asked(&control).unwrap(), expected, "{control:?}");
    }
    for control in [
      power(PowerEventParam::ResumeSuspend),
      power(PowerEventParam::PowerStatusChange),
      ServiceControl::Interrogate,
    ] {
      let answer = asked(&control).unwrap_err();
      assert!(matches!(answer, ServiceControlHandlerResult::NoError), "{control:?}");
    }
    let answer = asked(&ServiceControl::Pause).unwrap_err();
    assert!(matches!(answer, ServiceControlHandlerResult::NotImplemented));
  }

  #[test]
  fn only_a_service_that_runs_takes_an_order_and_the_others_say_how_long_it_takes() {
    let of = |state| {
      let status = status(state, ServiceExitCode::NO_ERROR);
      (status.controls_accepted, status.wait_hint)
    };
    let nothing = ServiceControlAccept::empty();
    // Windows sends no other: without the second there is no logout before a
    // shutdown, and without the third no new connection after a sleep.
    let all = ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN | ServiceControlAccept::POWER_EVENT;
    assert_eq!(of(ServiceState::StartPending), (nothing, STARTS));
    assert_eq!(of(ServiceState::Running), (all, Duration::ZERO));
    assert_eq!(of(ServiceState::StopPending), (nothing, STOPS));
    assert_eq!(of(ServiceState::Stopped), (nothing, Duration::ZERO));
    // The installer gives the process 20 s to go.
    assert!(STOPS < Duration::from_secs(20), "{STOPS:?}");
  }

  #[test]
  fn each_wake_up_goes_to_the_tunnel_once_and_a_stop_waits_for_none() {
    const LIMIT: Duration = Duration::from_secs(20);
    let network = Arc::<FakeNetwork>::default();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let gone = network.gone.lock().unwrap();
    runtime.block_on(async {
      let fake = TunnelNetwork::fake(Arc::clone(&network) as _, || None);
      let (_machine, resumer) = machine(fake);
      let (sender, asked) = mpsc::unbounded_channel();
      for asked in [
        Asked::Sleep,
        Asked::Resume,
        Asked::Sleep,
        Asked::Resume,
        Asked::Stop,
        Asked::Resume,
      ] {
        sender.send(asked).unwrap();
      }
      let stopped = timeout(LIMIT, until_stopped(asked, resumer)).await;
      stopped.expect("the stop waits for a network that is gone");
      let both = async {
        while network.asked().len() < 2 {
          sleep(POLL).await;
        }
      };
      timeout(LIMIT, both).await.expect("a wake-up is lost");
    });
    drop(gone);
    drop(runtime);
    assert_eq!(network.asked(), ["repair", "repair"]);
  }

  #[test]
  fn the_missing_updates_are_searched_again_after_a_day_by_the_clock() {
    let now = SystemTime::now();
    let hour = Duration::from_secs(60 * 60);
    for (found, old) in [
      (None, true),
      (Some(now), false),
      (Some(now - 23 * hour), false),
      (Some(now - 24 * hour), true),
      (Some(now + hour), true),
    ] {
      assert_eq!(is_old(found, now), old, "{found:?}");
    }
  }

  #[test]
  fn the_service_for_tests_shares_no_name_with_the_other() {
    let names = |installation: &Installation| [installation.name, installation.title, installation.folder];
    for (product, tests) in names(&PRODUCT).into_iter().zip(names(&TESTS)) {
      assert!(!product.eq_ignore_ascii_case(tests), "{product}");
    }
    assert!(TESTS.for_tests && !PRODUCT.for_tests);
  }

  #[test]
  fn windows_starts_it_with_the_computer_as_the_system() {
    let program = PathBuf::from(r"C:\Program Files\GP Client\gpservice.exe");
    let info = service_info(&PRODUCT, program.clone());
    assert_eq!(info.executable_path, program);
    assert_eq!(info.start_type, ServiceStartType::AutoStart);
    assert_eq!(info.account_name, Some("LocalSystem".into()));
    assert_eq!(info.name, "io.github.techneut92.GPService");
  }

  #[test]
  fn a_program_that_users_could_replace_is_no_service() {
    let (programs, other) = (tempdir().unwrap(), tempdir().unwrap());
    let place = |root: &Path| {
      fs::create_dir(root.join("GP Client")).unwrap();
      let program = root.join(r"GP Client\gpservice.exe");
      fs::write(&program, "").unwrap();
      program
    };
    let program = place(programs.path());
    // Windows starts it by this path, so it has no \\?\ before it.
    assert_eq!(within(programs.path(), &program).unwrap(), program);
    let shouted = PathBuf::from(program.to_str().unwrap().to_uppercase());
    assert_eq!(within(programs.path(), &shouted).unwrap(), program);

    let copy = place(other.path());
    let around = programs.path().join("..").join(other.path().file_name().unwrap());
    for program in [copy, around.join(r"GP Client\gpservice.exe")] {
      let refused = within(programs.path(), &program).unwrap_err().to_string();
      assert!(refused.contains("has to lie where only administrators"), "{refused}");
      assert!(refused.starts_with(program.to_str().unwrap()), "{refused}");
    }
  }

  #[test]
  fn an_update_finds_the_program_that_the_service_manager_has() {
    for (line, expected) in [
      (
        r#""C:\Program Files\GP Client\gpservice.exe" service"#,
        r"C:\Program Files\GP Client\gpservice.exe",
      ),
      (
        r"C:\Programs\gpservice.exe service --test",
        r"C:\Programs\gpservice.exe",
      ),
      (r"C:\Programs\gpservice.exe", r"C:\Programs\gpservice.exe"),
      ("", ""),
    ] {
      assert_eq!(program_in(Path::new(line)), Path::new(expected), "{line}");
    }
  }

  #[test]
  fn two_updates_do_not_run_at_once() {
    let folder = tempdir().unwrap();
    let program = folder.path().join("gpservice.exe");
    let first = alone(&program).unwrap();
    let second = alone(&program).unwrap_err().to_string();
    assert!(second.starts_with("perhaps another update"), "{second}");
    drop(first);
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
    // What stays when the power goes.
    fs::write(update::lock(&program), "").unwrap();
    drop(alone(&program).unwrap());
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
  }

  #[test]
  fn an_error_has_what_windows_says_and_what_helps() {
    let of = |code: u32| windows_service::Error::Winapi(io::Error::from_raw_os_error(code.cast_signed()));
    let marked = told("the service cannot be installed", of(ERROR_SERVICE_MARKED_FOR_DELETE)).to_string();
    assert!(marked.starts_with("the service cannot be installed: "), "{marked}");
    assert!(marked.contains("(os error 1072)"), "{marked}");
    assert!(
      marked.ends_with("Close the window Services, or restart the computer"),
      "{marked}"
    );
    let denied = told("this needs the rights of an administrator", of(5)).to_string();
    assert!(denied.ends_with("(os error 5)"), "{denied}");
  }

  #[test]
  fn the_text_of_a_service_that_ended_says_where_to_look() {
    let logs = Path::new(r"C:\ProgramData\GP Client\logs");
    let failed = ended(FAILED, logs);
    assert_eq!(
      failed,
      r"it ended with code 1. Its log is in C:\ProgramData\GP Client\logs: read it with a program that runs as administrator"
    );
    // There is nothing about it in that log.
    let no_log = ended(NO_LOG, logs);
    assert!(
      no_log.starts_with("it cannot open its log in ") && !no_log.contains("code"),
      "{no_log}"
    );
    // The same number, and an error of Windows itself.
    assert!(ended(ServiceExitCode::Win32(2), logs).contains("code 2"));
  }

  #[test]
  fn a_service_that_goes_already_is_no_error_and_the_rest_can_follow() {
    let answer = |code: u32| {
      let err = io::Error::from_raw_os_error(code.cast_signed());
      deleted(Err(windows_service::Error::Winapi(err)))
    };
    deleted(Ok(())).unwrap();
    answer(ERROR_SERVICE_MARKED_FOR_DELETE).unwrap();
    let denied = answer(5).unwrap_err().to_string();
    assert!(denied.starts_with("the service cannot be removed: "), "{denied}");
  }

  /// It only looks at a service that every Windows runs.
  #[test]
  fn the_process_of_a_service_is_known_in_each_state() {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).unwrap();
    let service = manager.open_service("RpcSs", ServiceAccess::QUERY_STATUS).unwrap();
    let mut status = status_of(&service).unwrap();
    let known = service.query_status().unwrap().process_id;
    assert!(known.is_some());
    for state in [SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING] {
      status.dwCurrentState = state;
      assert_eq!(process_in(&status), known);
    }
    assert_eq!(process_in(&SERVICE_STATUS_PROCESS::default()), None);
  }

  /// It needs no service: a process of our own stands for its program.
  #[test]
  fn it_waits_for_the_end_of_a_process() {
    let mut child = std::process::Command::new(r"C:\Windows\System32\ping.exe")
      .args(["-n", "60", "127.0.0.1"])
      .stdout(std::process::Stdio::null())
      .spawn()
      .unwrap();
    let process = process(child.id()).unwrap();
    assert!(!ends(&process, Duration::from_millis(50)));
    child.kill().unwrap();
    assert!(ends(&process, Duration::from_secs(10)));
    child.wait().unwrap();
  }
}
