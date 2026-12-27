//! The built program in a console on Windows, as a client on its pipe has it.
#![cfg(windows)]

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs};

use gp_protocol::pipe::RANGE;
use gp_testgw::{ConfigTemplate, Gateway, RequestKind, Setup};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::time::{sleep, timeout};
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

const PASSWORD: &str = "the password of a test";
/// What gp-testgw gives as the session.
const COOKIE: &str = "0123456789abcdef";
const WAIT: Duration = Duration::from_secs(60);

fn gpservice(args: &[&str]) -> Command {
  let mut command = Command::new(env!("CARGO_BIN_EXE_gpservice"));
  command.args(args).stdin(Stdio::null());
  command.stdout(Stdio::piped()).stderr(Stdio::piped());
  command
}

fn said(output: &Output) -> String {
  String::from_utf8_lossy(&[&*output.stdout, &*output.stderr].concat()).into_owned()
}

/// Stops the program when the test fails, and shows what it said.
struct Running(Option<Child>);

impl Drop for Running {
  fn drop(&mut self) {
    if let Some(mut child) = self.0.take() {
      let _ = child.kill();
      eprintln!(
        "{}",
        child.wait_with_output().map(|output| said(&output)).unwrap_or_default()
      );
    }
  }
}

async fn open(path: &str) -> NamedPipeClient {
  let try_it = async {
    loop {
      match ClientOptions::new().open(path) {
        Ok(pipe) => break pipe,
        Err(_) => sleep(Duration::from_millis(20)).await,
      }
    }
  };
  timeout(WAIT, try_it).await.expect("the program makes no pipe")
}

async fn read(pipe: &mut NamedPipeClient) -> Value {
  let message = async {
    let mut message = vec![0; pipe.read_u32_le().await.unwrap() as usize];
    pipe.read_exact(&mut message).await.unwrap();
    serde_json::from_slice(&message).unwrap()
  };
  timeout(WAIT, message).await.expect("no message comes")
}

/// The reply to a call, with the states that came before it.
async fn call(pipe: &mut NamedPipeClient, method: &str, params: Value) -> (Value, Vec<Value>) {
  let request = json!({"id": 5, "method": method, "params": params}).to_string();
  let frame = [&(request.len() as u32).to_le_bytes(), request.as_bytes()].concat();
  pipe.write_all(&frame).await.unwrap();
  let mut states = Vec::new();
  loop {
    let mut message = read(pipe).await;
    if message["event"] == "StateChanged" {
      states.push(message["data"].take());
    } else {
      assert_eq!(message["id"], 5, "{message}");
      return (message, states);
    }
  }
}

fn sign_in(gateway: &Gateway) -> Value {
  json!({
    "target": {
      "server": format!("127.0.0.1:{}", gateway.port()),
      "asGateway": true,
      "clientCertificate": null,
      "ignoreTlsErrors": true,
      "profile": {"os": "windows", "osVersion": null, "userAgent": null, "clientVersion": null},
      "sso": "embedded",
    },
    "credential": {"kind": "password", "username": "jdoe", "password": PASSWORD},
    "gateway": {"mode": "auto"},
    "rememberSignIn": false,
    "tunnel": {
      "mtu": 0, "reconnectTimeoutSecs": 0, "forceDpdSecs": 0, "disableIpv6": false, "noDtls": false,
      "noXmlpost": false, "localHostname": null, "vpncScript": null, "dnsDomains": [], "hip": false,
      "gatewayIp": "auto", "autoExtendSession": false,
    },
  })
}

/// Ctrl+Break for the program, which can only be sent in the same console.
/// Ctrl+C cannot be sent to one program alone.
#[expect(unsafe_code, reason = "the standard library has no call for it")]
fn send_ctrl_break(child: &Child) -> bool {
  // SAFETY: the call takes numbers only.
  unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) != 0 }
}

fn pipe_name() -> String {
  let random = RandomState::new().build_hasher().finish();
  format!("gpservice-test.{}.{random:x}", std::process::id())
}

/// Signs in to `gateway` as the app does, with `request`. Returns the states
/// until the tunnel is up or the attempt has ended.
async fn attempt(pipe: &mut NamedPipeClient, request: Value) -> Vec<Value> {
  // The gateway answers one prelogin, which this takes.
  let (probe, _) = call(pipe, "Probe", json!({ "target": request["target"] })).await;
  assert_eq!(probe["result"]["prompt"]["kind"], "password", "{probe}");
  let (started, mut states) = call(pipe, "ConnectAuth", request).await;
  assert!(started["result"].is_number(), "{started}");
  while !ended(&states) && kind(&states) != "connected" {
    states.push(read(pipe).await["data"].take());
  }
  states
}

fn kind(states: &[Value]) -> &str {
  let last = states.last();
  last.map_or("", |state| state["state"]["kind"].as_str().unwrap())
}

fn ended(states: &[Value]) -> bool {
  kind(states) == "disconnected"
}

/// Why it failed, for the log of the app.
fn detail(states: &[Value]) -> String {
  let end = &states.last().unwrap()["state"]["reason"];
  assert_eq!(end["kind"], "failed", "{end}");
  assert_eq!(end["failure"]["kind"]["code"], "tunnelFailed", "{end}");
  end["failure"]["detail"].as_str().unwrap().to_owned()
}

/// The program, which has no `--real-network`, refuses these gateways before
/// there is an adapter.
#[tokio::test]
async fn a_client_signs_in_through_the_program_in_a_console() {
  let name = pipe_name();
  let folder = tempfile::tempdir().unwrap();
  let state = folder.path().join("state");
  let child = gpservice(&["--console", "--pipe", &name, "--state", state.to_str().unwrap()])
    .creation_flags(CREATE_NEW_PROCESS_GROUP)
    .spawn()
    .unwrap();
  let mut running = Running(Some(child));
  let mut pipe = open(&format!(r"\\.\pipe\{name}")).await;
  assert!(state.join("routes.journal").exists(), "it keeps its journal elsewhere");

  let (hello, _) = call(&mut pipe, "Hello", json!({ "range": RANGE })).await;
  assert_eq!(hello["result"]["range"], json!(RANGE), "{hello}");
  let version = hello["result"]["version"].as_str().unwrap();
  let expected = format!("{} (", common::constants::VERSION);
  assert!(version.starts_with(&expected), "{hello}");
  let (state, _) = call(&mut pipe, "State", Value::Null).await;
  let idle = json!({"attempt": 0, "state": {"kind": "disconnected", "reason": {"kind": "idle"}}});
  assert_eq!(state["result"], idle);

  for (config, refused) in [
    (
      ConfigTemplate {
        ip_address: Some("10.0.0.2".into()),
        ..ConfigTemplate::on_an_adapter()
      },
      "the address 10.0.0.2/32",
    ),
    (
      ConfigTemplate {
        access_routes: Vec::new(),
        ..ConfigTemplate::on_an_adapter()
      },
      "the default route of IPv4",
    ),
  ] {
    let gateway = Gateway::start(Setup::default().config(|_| config).sign_in());
    let mut request = sign_in(&gateway);
    // Nothing that a client sends gives it more, whatever it calls that.
    for name in ["realNetwork", "real-network", "network", "interface", "state"] {
      request[name] = json!(true);
      request["tunnel"][name] = json!("GP Client");
    }
    let states = attempt(&mut pipe, request).await;
    let seen = |kind: &str| states.iter().any(|state| state["state"]["kind"] == kind);
    assert!(seen("authenticating") && seen("connecting"), "{states:#?}");
    let detail = detail(&states);
    let expected = format!("this run is not allowed to set {refused} (1 refused)");
    assert!(detail.ends_with(&expected), "{detail}");
    // The engine logs out before it ends. The service does so as well, beside the
    // attempt, since the tunnel never came up: that one can come later.
    assert!(gateway.records().count(RequestKind::Logout) >= 1);
    let (state, _) = call(&mut pipe, "State", Value::Null).await;
    assert_eq!(state["result"], *states.last().unwrap());
  }

  let mut child = running.0.take().unwrap();
  let asked = send_ctrl_break(&child);
  if !asked {
    println!("Without a console, so it is not asked to stop");
    child.kill().unwrap();
  }
  let ended = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap());
  let output = timeout(WAIT, ended).await.expect("the program does not stop").unwrap();
  let said = said(&output);
  assert!(!asked || output.status.success(), "{said}");
  assert!(!asked || said.contains("gpservice stopped"), "{said}");
  assert!(!said.contains(PASSWORD) && !said.contains(COOKIE), "{said}");
  assert!(said.contains(&name), "{said}");
}

/// A copy of the program in a folder of its own, so that the DLL of Wintun is
/// surely not beside it. Everything the gateway asks for is allowed here, and no
/// adapter can come up.
#[tokio::test]
async fn without_the_dll_of_the_adapter_it_says_which_file_is_wrong() {
  let folder = tempfile::tempdir().unwrap();
  let program = folder.path().join("gpservice.exe");
  let dll = folder.path().join("wintun.dll");
  fs::copy(env!("CARGO_BIN_EXE_gpservice"), &program).unwrap();
  let name = pipe_name();
  let child = Command::new(&program)
    .args(["--console", "--pipe", &name, "--state"])
    .arg(folder.path().join("state"))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let _running = Running(Some(child));
  let mut pipe = open(&format!(r"\\.\pipe\{name}")).await;
  call(&mut pipe, "Hello", json!({ "range": RANGE })).await;
  for other in [false, true] {
    if other {
      fs::write(&dll, "another version").unwrap();
    }
    let gateway = Gateway::start(Setup::default().config(|_| ConfigTemplate::on_an_adapter()).sign_in());
    let detail = detail(&attempt(&mut pipe, sign_in(&gateway)).await);
    let named = format!(
      "The adapter of the tunnel cannot be opened: Cannot load {}: ",
      dll.display()
    );
    assert!(detail.starts_with(&named), "{detail}");
    let version = detail.contains("it is not the DLL of Wintun 0.14.1 for x64");
    assert_eq!(version, other, "{detail}");
  }
}

/// A build with `panic = "abort"`, as a release is, ends after the second one.
#[test]
fn a_console_takes_a_wake_up_and_logs_a_panic_without_what_is_secret() {
  let folder = tempfile::tempdir().unwrap();
  let mut child = gpservice(&["--console", "--pipe", &pipe_name(), "--state"])
    .arg(folder.path())
    .stdin(Stdio::piped())
    .spawn()
    .unwrap();
  let mut typed = child.stdin.take().unwrap();
  let mut log = BufReader::new(child.stderr.take().unwrap()).lines().map(Result::unwrap);
  let _running = Running(Some(child));
  let mut after = |word: &str, expected: &str| {
    writeln!(typed, "{word}").unwrap();
    let line = log.find(|line| line.contains(expected));
    line.unwrap_or_else(|| panic!("it ends without {expected}"))
  };
  after("resume", "nothing to reconnect after the resume");
  after("panic", "gpservice panicked at ");
  let message = after("", "on purpose");
  assert_eq!(message, "on purpose, with passwd=[**********]&user=[**********]");
}

/// The real program with a real adapter, in 198.18.0.0/15 only, once over ESP and
/// once over HTTPS. It needs an administrator, `wintun.dll` beside gpservice.exe
/// and no other program that uses the adapter "GP Client Test".
#[tokio::test]
#[ignore = "makes an adapter"]
async fn two_tunnels_come_up_on_a_real_adapter_and_leave_nothing() {
  let name = pipe_name();
  let folder = tempfile::tempdir().unwrap();
  let child = gpservice(&["--console", "--pipe", &name, "--state"])
    .arg(folder.path())
    .spawn()
    .unwrap();
  let _running = Running(Some(child));
  let mut pipe = open(&format!(r"\\.\pipe\{name}")).await;
  call(&mut pipe, "Hello", json!({ "range": RANGE })).await;
  for (no_dtls, transport) in [(false, "esp"), (true, "tls")] {
    let gateway = Gateway::start(Setup::default().config(|_| ConfigTemplate::on_an_adapter()).sign_in());
    let mut request = sign_in(&gateway);
    request["tunnel"]["noDtls"] = json!(no_dtls);
    let mut states = attempt(&mut pipe, request).await;
    assert_eq!(kind(&states), "connected", "{states:#?}");

    let ping = Command::new("ping").args(["-n", "4", "198.18.0.9"]).output().unwrap();
    // The same in each language of Windows.
    assert!(said(&ping).contains("TTL="), "{}", said(&ping));
    let (counters, more) = call(&mut pipe, "Statistics", Value::Null).await;
    assert!(counters["result"]["rxBytes"].as_u64() > Some(0), "{counters}");
    states.extend(more);
    let carrier = |state: &Value| state["state"]["info"]["transport"].clone();
    assert_eq!(carrier(states.last().unwrap()), transport, "{states:#?}");

    let (stopped, more) = call(&mut pipe, "Disconnect", Value::Null).await;
    assert!(stopped["error"].is_null(), "{stopped}");
    states.extend(more);
    while !ended(&states) {
      states.push(read(&mut pipe).await["data"].take());
    }
    assert!(UdpSocket::bind("198.18.0.2:0").is_err(), "the address is still there");
  }
}

/// It opens no key before the service has named one.
#[test]
fn the_command_for_a_smart_card_does_nothing_for_a_user() {
  for typed in ["", "hello\r\n"] {
    let mut child = gpservice(&["smart-card"]).stdin(Stdio::piped()).spawn().unwrap();
    // It can have ended by then.
    let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
    let output = child.wait_with_output().unwrap();
    let said = said(&output);
    assert!(!output.status.success() && output.stdout.is_empty(), "{said}");
    assert!(said.starts_with("gpservice error: "), "{said}");
  }
}

#[test]
fn without_a_console_it_says_what_it_is() {
  for (args, expected) in [
    (&[][..], "gpservice --console --pipe NAME"),
    (&["--console"], "--pipe"),
    (&["--pipe", "gpservice-test"], "--console"),
    (&["service", "--test"], "only Windows can start gpservice as a service"),
    // This one is not where a service has to be, and it looks at that first.
    (
      &["install", "--test"],
      "The service runs with all rights, so its program has to lie where only administrators can change it",
    ),
    (
      &["--console", "--pipe", "io.github.techneut92.GPService"],
      "the pipe of the installed service",
    ),
  ] {
    let output = gpservice(args).output().unwrap();
    let said = said(&output);
    assert!(!output.status.success() && said.contains(expected), "{args:?}: {said}");
  }
}

/// The service for tests is not installed here.
#[test]
fn an_update_needs_a_service_and_the_rights_for_it() {
  let output = gpservice(&["update", "--test"]).output().unwrap();
  let refused = said(&output);
  assert_eq!(output.status.code(), Some(1), "{refused}");
  let why = ["there is no service", "needs the rights of an administrator"];
  assert!(why.iter().any(|why| refused.contains(why)), "{refused}");
  let output = gpservice(&["update", "--console"]).output().unwrap();
  assert_eq!(output.status.code(), Some(2), "{}", said(&output));
}

const SERVICE: &str = "io.github.techneut92.GPService.Test";
const ADDRESS: &str = "198.18.0.2:0";
/// The users of this machine, a group that every machine has.
const USERS: &str = "*S-1-5-32-545";

/// What the service for tests has, and nothing else does. All of it goes at the
/// end of the test, also when it fails.
struct Installed {
  program: PathBuf,
  data: PathBuf,
}

impl Installed {
  /// The program goes where the service may be: a folder of its own for programs.
  fn new() -> Self {
    let known = |name: &str| PathBuf::from(env::var_os(name).unwrap()).join("GP Client Test");
    let (programs, data) = (known("ProgramFiles"), known("ProgramData"));
    assert!(
      !programs.exists() && !data.exists(),
      "remove what an earlier test left first"
    );
    fs::create_dir(&programs).expect("this test needs an administrator");
    let installed = Self {
      program: programs.join("gpservice.exe"),
      data,
    };
    let built = Path::new(env!("CARGO_BIN_EXE_gpservice"));
    fs::copy(built, &installed.program).unwrap();
    let dll = "wintun.dll";
    fs::copy(built.with_file_name(dll), programs.join(dll)).expect("wintun.dll has to be beside gpservice.exe");
    installed
  }

  /// `install` or `uninstall`, which has to succeed.
  fn run(&self, command: &str) -> String {
    let (code, said) = self.ask(command);
    assert_eq!(code, Some(0), "{command}: {said}");
    said
  }

  fn ask(&self, command: &str) -> (Option<i32>, String) {
    let started = Instant::now();
    let output = Command::new(&self.program).args([command, "--test"]).output().unwrap();
    let said = said(&output);
    println!("{command} took {:?}: {said}", started.elapsed());
    (output.status.code(), said)
  }

  fn log(&self) -> String {
    fs::read_to_string(self.data.join(r"logs\gpservice.log")).unwrap()
  }

  /// As "Continue" in Explorer does for the user who looks for the log.
  fn open_up(&self) {
    let folder = self.data.to_str().unwrap();
    windows("icacls", &[folder, "/grant", &format!("{USERS}:F"), "/T"]);
  }
}

impl Drop for Installed {
  fn drop(&mut self) {
    if std::thread::panicking() {
      eprintln!(
        "{}",
        fs::read_to_string(self.data.join(r"logs\gpservice.log")).unwrap_or_default()
      );
    }
    let _ = Command::new(&self.program).args(["uninstall", "--test"]).output();
    // Only the empty one that a test made.
    let _ = fs::remove_dir(&self.data);
    let _ = fs::remove_dir_all(self.program.parent().unwrap());
  }
}

/// The app of a user, which has said `Hello`, and the process of the service.
async fn app() -> (NamedPipeClient, u32) {
  let mut pipe = open(&format!(r"\\.\pipe\{SERVICE}")).await;
  call(&mut pipe, "Hello", json!({ "range": RANGE })).await;
  let id = process_of(&pipe);
  (pipe, id)
}

#[expect(unsafe_code, reason = "the standard library has no call for it")]
fn process_of(pipe: &NamedPipeClient) -> u32 {
  let mut id = 0;
  // SAFETY: the handle is open, and the call sets the number.
  assert_ne!(
    unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut id) },
    0
  );
  id
}

/// A tunnel that a ping goes through.
async fn connect(pipe: &mut NamedPipeClient, gateway: &Gateway) {
  // The address goes before the logout of the attempt before this one.
  let ends = async {
    while call(pipe, "State", Value::Null).await.0["result"]["state"]["kind"] != "disconnected" {
      sleep(Duration::from_millis(20)).await;
    }
  };
  timeout(WAIT, ends)
    .await
    .expect("the attempt before this one does not end");
  let states = attempt(pipe, sign_in(gateway)).await;
  assert_eq!(kind(&states), "connected", "{states:#?}");
  assert!(windows("ping", &["-n", "2", "198.18.0.9"]).contains("TTL="));
}

/// A program of Windows, which has to succeed.
fn windows(program: &str, args: &[&str]) -> String {
  let output = Command::new(program).args(args).output().unwrap();
  assert!(output.status.success(), "{program} {args:?}: {}", said(&output));
  said(&output)
}

/// What the service manager says when it is asked for the service.
fn query() -> Option<i32> {
  Command::new("sc")
    .args(["query", SERVICE])
    .output()
    .unwrap()
    .status
    .code()
}

/// The address goes with the adapter of the tunnel.
async fn until_the_address_is_gone() {
  let gone = async {
    while UdpSocket::bind(ADDRESS).is_ok() {
      sleep(Duration::from_millis(20)).await;
    }
  };
  timeout(WAIT, gone).await.expect("the address of the tunnel stays");
}

/// The whole life of the installed service, under its names for tests: installed,
/// updated while it runs by the installer and by itself, left by its client, killed
/// and stopped under a tunnel, removed. It needs an administrator and `wintun.dll`
/// beside gpservice.exe.
#[tokio::test]
#[ignore = "installs a service and makes an adapter"]
async fn the_service_lives_from_install_to_uninstall_and_leaves_nothing() {
  let gateway = || Gateway::start(Setup::default().config(|_| ConfigTemplate::on_an_adapter()).sign_in());
  let installed = Installed::new();
  installed.run("install");
  let (_pipe, first) = app().await;

  // As the installer does, over the one that runs.
  installed.run("install");
  let (_pipe, second) = app().await;
  assert_ne!(first, second);
  // As GP Client does, with the program from another folder.
  let updated = gpservice(&["update", "--test"]).output().unwrap();
  assert!(updated.status.success(), "{}", said(&updated));
  let (mut pipe, third) = app().await;
  assert_ne!(second, third);
  let gateways = [gateway(), gateway(), gateway(), gateway()];
  let logouts = |of: usize| gateways[of].records().count(RequestKind::Logout);
  connect(&mut pipe, &gateways[0]).await;

  // Windows does this when the app is killed or the user signs out.
  drop(pipe);
  until_the_address_is_gone().await;
  assert!(logouts(0) >= 1, "it did not log out when the app was gone");

  let (mut pipe, _) = app().await;
  connect(&mut pipe, &gateways[1]).await;
  windows("taskkill", &["/F", "/PID", &third.to_string()]);
  let killed = Instant::now();
  until_the_address_is_gone().await;
  let (mut pipe, fourth) = app().await;
  println!("after the kill it was back in {:?}", killed.elapsed());
  assert_ne!(third, fourth);

  // As the installer does it.
  connect(&mut pipe, &gateways[2]).await;
  let asked = Instant::now();
  windows("net", &["stop", SERVICE]);
  println!("it stopped in {:?}", asked.elapsed());
  let mut states = Vec::new();
  while !ended(&states) {
    states.push(read(&mut pipe).await["data"].take());
  }
  assert!(logouts(2) >= 1, "it did not log out when it stopped");
  until_the_address_is_gone().await;
  let taken_back = "Users could change the folder";
  assert!(!installed.log().contains(taken_back));
  installed.open_up();
  windows("net", &["start", SERVICE]);
  let (mut pipe, _) = app().await;

  let log = installed.log();
  assert_eq!(log.matches(taken_back).count(), 1, "{log}");
  for said in ["The controller pipe:", "gpservice stopped", "gpservice started"] {
    assert!(log.contains(said), "no {said:?} in {log}");
  }
  for secret in ["S-1-5-", "jdoe", PASSWORD, COOKIE] {
    assert!(!log.contains(secret), "{secret:?} is in {log}");
  }
  if let Some(user) = env::var("USERNAME").ok().filter(|user| !user.is_empty()) {
    // Not in the text of a failure either.
    assert!(!log.contains(&user), "the name of the user is in the log");
  }

  // While it stops already, and somebody has the window Services open.
  connect(&mut pipe, &gateways[3]).await;
  let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).unwrap();
  let window = manager.open_service(SERVICE, ServiceAccess::QUERY_STATUS).unwrap();
  installed.open_up();
  windows("sc", &["stop", SERVICE]);
  let said = installed.run("uninstall");
  assert!(said.contains("goes when no program looks at it") && said.contains(taken_back));
  assert!(logouts(3) >= 1, "it did not log out before it was removed");
  assert!(!installed.data.exists(), "its folder is still there");
  // The same again finds a service that goes already.
  installed.run("uninstall");
  drop(window);
  assert_eq!(query(), Some(1060));
  // There is nothing any more, and that is no error.
  installed.run("uninstall");
}

/// Every user can make the folder of the service before it is installed. Then
/// there is no service, and the program can still be removed.
#[test]
#[ignore = "makes a folder in the folder for the data of programs"]
fn a_folder_of_somebody_else_stops_the_installation_and_not_the_removal() {
  let installed = Installed::new();
  fs::create_dir(&installed.data).unwrap();
  let folder = installed.data.to_str().unwrap();
  windows("icacls", &[folder, "/setowner", USERS]);
  let (code, said) = installed.ask("install");
  let refused = said.contains(folder) && said.contains("somebody else owns it");
  assert!(code == Some(1) && refused, "{code:?}: {said}");
  assert_eq!(query(), Some(1060));
  let said = installed.run("uninstall");
  assert!(said.contains(&format!("{folder} stays")), "{said}");
  // It is empty, as it was made.
  fs::remove_dir(&installed.data).unwrap();
}
