//! The built program in a console on Windows, as a client on its pipe has it.
#![cfg(windows)]

use std::fs;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::UdpSocket;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use gp_protocol::pipe::RANGE;
use gp_testgw::{ConfigTemplate, Gateway, RequestKind, Setup};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::time::{sleep, timeout};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

const PASSWORD: &str = "the password of a test";
/// What gp-testgw gives as the session.
const COOKIE: &str = "0123456789abcdef";
const WAIT: Duration = Duration::from_secs(60);

fn gpservice(args: &[&str]) -> Command {
  let mut command = Command::new(env!("CARGO_BIN_EXE_gpservice"));
  command.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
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
  assert!(version.starts_with(env!("CARGO_PKG_VERSION")), "{hello}");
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

#[test]
fn without_a_console_it_says_what_it_is() {
  for (args, expected) in [
    (&[][..], "gpservice --console --pipe NAME"),
    (&["--console"], "--pipe"),
    (&["--pipe", "gpservice-test"], "--console"),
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
