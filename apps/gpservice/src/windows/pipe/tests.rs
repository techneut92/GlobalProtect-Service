//! The pipe over the fake sign-in and tunnel. Each test has a pipe of its own.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::TcpListener;
use std::time::Instant;

use gp_protocol::pipe::ServiceMessage;
use gp_protocol::{DisconnectReason, FailureKind, PROTOCOL_MAX, PROTOCOL_MIN};
use serde_json::{Value, json};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::task::JoinHandle;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED};
use windows_sys::Win32::Security::Authorization::{
  ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

use super::*;
use crate::attempt::TunnelEvent;
use crate::attempt::fake::{self, Rig, SAML_SENTINEL, SECRET_SENTINELS, Step};
use crate::vpn_task::engine_tests::{keep_log, logged};

#[path = "tunnel_tests.rs"]
mod tunnel;

const UID: u32 = 4242;
/// For what has to come at once, also on a machine with much to do.
const WAIT: Duration = Duration::from_secs(20);
/// What a pipe of tokio holds of the bytes that its client did not read.
const BUFFER: usize = 64 * 1024;

fn me() -> Caller {
  Caller::fake(UID)
}

fn another() -> Caller {
  Caller::fake(UID + 1)
}

/// With one thread for the work that can block, so that [`hold_up`] stops all of it.
fn block_on<F: Future>(future: F) -> F::Output {
  tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .max_blocking_threads(1)
    .enable_all()
    .build()
    .unwrap()
    .block_on(future)
}

/// Let no check of a request and no counting begin until what it returns drops.
fn hold_up() -> std::sync::mpsc::Sender<()> {
  let (go_on, held) = std::sync::mpsc::channel();
  tokio::task::spawn_blocking(move || held.recv());
  go_on
}

async fn within<T>(wait: impl Future<Output = T>) -> T {
  timeout(WAIT, wait).await.expect("nothing came")
}

async fn wait_until(what: &str, holds: impl Fn() -> bool) {
  let deadline = Instant::now() + WAIT;
  while !holds() {
    assert!(Instant::now() < deadline, "{what}");
    sleep(Duration::from_millis(2)).await;
  }
}

fn name() -> String {
  let random = RandomState::new().build_hasher().finish();
  format!("gpservice-test.{}.{random:x}", std::process::id())
}

fn path(name: &str) -> String {
  format!(r"\\.\pipe\{name}")
}

struct Front<R = Rig> {
  rig: R,
  name: String,
  shared: Arc<Shared>,
  /// Who the next client is that says `Hello`.
  user: Arc<Mutex<Option<Caller>>>,
  stop: oneshot::Sender<()>,
  running: JoinHandle<()>,
}

fn front() -> Front {
  let rig = fake::rig(true);
  let machine = rig.machine.clone();
  front_of(rig, machine)
}

/// Serves `machine`. `rig` is what the test drives it with.
fn front_of<R>(rig: R, machine: Machine) -> Front<R> {
  let name = name();
  let user = Arc::new(Mutex::new(None));
  let told = Arc::clone(&user);
  let api = Api::new(machine, fake::no_settings());
  let identify = move |_: BorrowedHandle<'_>| {
    let user: Option<Caller> = *locked(&told);
    user.ok_or_else(|| ErrorKind::PermissionDenied.into())
  };
  let server = Server::new(&name, api, Box::new(identify)).unwrap();
  let shared = Arc::clone(&server.shared);
  let (stop, stopped) = oneshot::channel::<()>();
  let running = tokio::spawn(server.run(async {
    let _ = stopped.await;
  }));
  Front {
    rig,
    name,
    shared,
    user,
    stop,
    running,
  }
}

impl<R> Front<R> {
  /// A client that said nothing yet.
  async fn open(&self) -> App {
    let deadline = Instant::now() + WAIT;
    loop {
      match ClientOptions::new().open(path(&self.name)) {
        Ok(pipe) => {
          return App {
            pipe,
            calls: 0,
            states: Vec::new(),
          };
        }
        // The next pipe is on its way. No other error may show.
        Err(err) => assert_eq!(err.raw_os_error(), Some(ERROR_PIPE_BUSY as i32), "{err}"),
      }
      assert!(Instant::now() < deadline, "no free pipe");
      sleep(Duration::from_millis(1)).await;
    }
  }

  /// The answer to the `Hello` of `user`, with the versions `range`.
  async fn hello(&self, user: Option<Caller>, range: (u32, u32)) -> (App, Result<Value, Refusal>) {
    *locked(&self.user) = user;
    let mut app = self.open().await;
    let answer = app.call(Method::Hello, json!({ "range": range })).await;
    (app, answer)
  }

  async fn app(&self, user: Caller) -> App {
    let (app, answer) = self.hello(Some(user), RANGE).await;
    answer.unwrap();
    app
  }
}

impl Front {
  /// An app of `me` with an attempt whose tunnel is up.
  async fn connected(&self) -> App {
    let mut app = self.app(me()).await;
    app.sign_in().await.unwrap();
    self.rig.step(Step::Succeed);
    app.until("connecting").await;
    wait_until("no tunnel started", || self.rig.tunnel(fake::up("tun0"))).await;
    app.until("connected").await;
    app
  }

  /// The states of `n` failed tries of the tunnel to come back.
  fn retry(&self, n: u32) {
    let gives_up_at = 4_102_444_800;
    assert!(self.rig.tunnel(TunnelEvent::Reconnecting { retry: n, gives_up_at }));
  }
}

struct App {
  pipe: NamedPipeClient,
  calls: u64,
  /// The states that came and that no [`until`](Self::until) took.
  states: Vec<ServiceState>,
}

impl App {
  async fn send_bytes(&mut self, frame: &[u8]) {
    let length = u32::try_from(frame.len()).unwrap().to_le_bytes();
    self.pipe.write_all(&[&length, frame].concat()).await.unwrap();
  }

  async fn send(&mut self, method: Method, params: Value) -> u64 {
    self.calls += 1;
    let request = json!({"id": self.calls, "method": method, "params": params});
    self.send_bytes(request.to_string().as_bytes()).await;
    self.calls
  }

  async fn next(&mut self) -> io::Result<ServiceMessage<Value>> {
    let frame = within(read_frame(&mut self.pipe)).await?;
    let text = std::str::from_utf8(&frame).unwrap();
    let whole: Value = serde_json::from_str(text).unwrap();
    // The app reads a reply without either as a broken one.
    assert!(
      ["result", "error", "event"].iter().any(|key| whole.get(key).is_some()),
      "{text}"
    );
    Ok(serde_json::from_str(text).unwrap())
  }

  async fn reply(&mut self, id: u64) -> Result<Value, Refusal> {
    loop {
      match self.next().await.expect("the pipe ended before the reply") {
        ServiceMessage::Reply(reply) => {
          assert_eq!(reply.id, id);
          return reply.outcome;
        }
        ServiceMessage::Event(event) => self.states.push(serde_json::from_value(event.data).unwrap()),
      }
    }
  }

  async fn call(&mut self, method: Method, params: Value) -> Result<Value, Refusal> {
    let id = self.send(method, params).await;
    self.reply(id).await
  }

  async fn refused(&mut self, method: Method, params: Value) -> ErrorCode {
    self.call(method, params).await.unwrap_err().code
  }

  async fn sign_in(&mut self) -> Result<Value, Refusal> {
    self
      .call(Method::ConnectAuth, serde_json::to_value(fake::request()).unwrap())
      .await
  }

  async fn state(&mut self) -> ServiceState {
    let state = self.call(Method::State, Value::Null).await.unwrap();
    serde_json::from_value(state).unwrap()
  }

  /// The next state of this kind, of those that came already too.
  async fn until(&mut self, kind: &str) -> ServiceState {
    loop {
      while !self.states.is_empty() {
        let state = self.states.remove(0);
        if fake::kind(&state.state) == kind {
          return state;
        }
      }
      match self.next().await.expect("the pipe ended before the state") {
        ServiceMessage::Event(event) => self.states.push(serde_json::from_value(event.data).unwrap()),
        ServiceMessage::Reply(reply) => panic!("{reply:?} in place of a state"),
      }
    }
  }

  /// The states that come before the last of `replies`.
  async fn states_among(&mut self, mut replies: u64) -> Vec<ServiceState> {
    let mut states = Vec::new();
    while replies > 0 {
      match self.next().await.unwrap() {
        ServiceMessage::Reply(_) => replies -= 1,
        ServiceMessage::Event(event) => states.push(serde_json::from_value(event.data).unwrap()),
      }
    }
    states
  }

  /// Nothing more comes before the end of the pipe.
  async fn assert_ended(&mut self) {
    let end = within(self.pipe.read_u8()).await.unwrap_err();
    let cut_off = end.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32);
    assert!(cut_off || end.kind() == ErrorKind::UnexpectedEof, "{end}");
  }
}

fn idle() -> ServiceState {
  ServiceState {
    attempt: 0,
    state: VpnState::Disconnected {
      reason: DisconnectReason::Idle,
    },
  }
}

fn reason(state: &ServiceState) -> &DisconnectReason {
  match &state.state {
    VpnState::Disconnected { reason } => reason,
    other => panic!("{other:?}"),
  }
}

/// How often the attempt ended, and as what.
fn ends(rig: &Rig) -> Vec<DisconnectReason> {
  let ended = |state: ServiceState| match state.state {
    VpnState::Disconnected { reason } => Some(reason),
    _ => None,
  };
  rig.machine.history().into_iter().filter_map(ended).collect()
}

fn probe(server: &str) -> Value {
  let mut target = fake::request().target;
  target.server = server.into();
  target.client_certificate = None;
  json!({ "target": target })
}

#[test]
fn nothing_is_sent_before_the_hello_and_a_client_without_one_is_not_kept() {
  block_on(async {
    let front = front();
    let started = Instant::now();
    let mut silent = front.open().await;
    let mut slow = front.open().await;
    slow.pipe.write_all(&40u32.to_le_bytes()).await.unwrap();
    silent.assert_ended().await;
    slow.assert_ended().await;
    assert!(started.elapsed() >= HELLO_LIMIT, "{:?}", started.elapsed());
  });
}

#[test]
fn a_pipe_that_does_not_begin_with_a_hello_ends_without_an_answer() {
  block_on(async {
    let front = front();
    *locked(&front.user) = Some(me());
    let state = json!({"id": 1, "method": "State", "params": null}).to_string();
    for first in [state.as_bytes(), b"Hello", b"\xff\xff", b""] {
      let mut app = front.open().await;
      app.send_bytes(first).await;
      app.assert_ended().await;
    }
    let mut app = front.open().await;
    let too_long = MAX_FRAME_LEN as u32 + 1;
    app.pipe.write_all(&too_long.to_le_bytes()).await.unwrap();
    app.assert_ended().await;
  });
}

#[test]
fn the_hello_is_answered_also_when_the_versions_do_not_meet() {
  block_on(async {
    let front = front();
    let expected = json!({
      "range": [PROTOCOL_MIN, PROTOCOL_MAX], "version": *VERSION, "features": ["tunnelEngine", "proxy"],
    });
    for (range, served) in [
      (RANGE, true),
      ((PROTOCOL_MIN - 1, PROTOCOL_MAX + 1), true),
      ((PROTOCOL_MIN - 1, PROTOCOL_MIN - 1), false),
      ((PROTOCOL_MAX + 1, PROTOCOL_MAX + 2), false),
    ] {
      let (mut app, answer) = front.hello(Some(me()), range).await;
      assert_eq!(answer.unwrap(), expected, "{range:?}");
      if served {
        assert_eq!(app.state().await, idle());
      } else {
        app.assert_ended().await;
      }
    }
  });
}

#[test]
fn a_client_that_windows_does_not_name_is_refused() {
  block_on(async {
    let front = front();
    let (mut app, answer) = front.hello(None, RANGE).await;
    assert_eq!(answer.unwrap_err().code, ErrorCode::NotAuthorized);
    app.assert_ended().await;
    assert!(locked(&front.shared.users).is_empty());
  });
}

#[test]
fn the_user_of_a_real_client_is_that_of_this_process() {
  block_on(async {
    let rig = fake::rig(false);
    let name = name();
    let server = Server::in_console(ConsoleName::new(&name).unwrap(), rig.machine.clone()).unwrap();
    let shared = Arc::clone(&server.shared);
    tokio::spawn(server.run(std::future::pending()));
    let mut app = App {
      pipe: ClientOptions::new().open(path(&name)).unwrap(),
      calls: 0,
      states: Vec::new(),
    };
    app.call(Method::Hello, json!({ "range": RANGE })).await.unwrap();
    app.sign_in().await.unwrap();
    assert_eq!(shared.api.clients().owner, Some(identity::own().unwrap().uid));
  });
}

#[test]
fn a_message_that_is_no_request_ends_the_pipe() {
  block_on(async {
    let front = front();
    for message in [
      &b"State"[..],
      br#"{"id": 1}"#,
      b"[1]",
      b"{\"id\": 1, \"method\": \"State\", \"params\": \"\xff\"}",
    ] {
      let mut app = front.app(me()).await;
      app.send_bytes(message).await;
      app.assert_ended().await;
    }
    let mut app = front.app(me()).await;
    let too_long = MAX_FRAME_LEN as u32 + 1;
    app.pipe.write_all(&too_long.to_le_bytes()).await.unwrap();
    app.assert_ended().await;

    let mut app = front.app(me()).await;
    let start = br#"{"id": 7, "method": "Probe", "params": ""#;
    let mut longest = vec![b'x'; MAX_FRAME_LEN];
    longest[..start.len()].copy_from_slice(start);
    longest[MAX_FRAME_LEN - 2..].copy_from_slice(b"\"}");
    app.send_bytes(&longest).await;
    assert_eq!(app.reply(7).await.unwrap_err().code, ErrorCode::InvalidRequest);
  });
}

#[test]
fn a_call_that_is_wrong_has_an_answer_that_repeats_nothing_of_it() {
  const CANARY: &str = "canary-in-the-pipe";
  keep_log();
  block_on(async {
    let front = front();
    let mut app = front.app(me()).await;
    app
      .send_bytes(br#"{"id": 9, "method": "OfALaterVersion", "params": {"x": 1}}"#)
      .await;
    assert_eq!(app.reply(9).await.unwrap_err().code, ErrorCode::InvalidRequest);
    let mut request = serde_json::to_value(fake::request()).unwrap();
    request["credential"]["password"] = CANARY.into();
    request["tunnel"]["mtu"] = CANARY.into();
    for (method, params) in [
      (Method::Hello, json!({ "range": RANGE })),
      (Method::ConnectAuth, request),
      (Method::Probe, json!(CANARY)),
      (Method::TakeIssuedSignIn, json!(CANARY)),
      (Method::PromptDetails, json!(CANARY)),
    ] {
      let refused = app.call(method, params).await.unwrap_err();
      assert_eq!(refused.code, ErrorCode::InvalidRequest, "{method:?}");
      assert!(!refused.message.contains(CANARY), "{refused:?}");
    }
    // Who may not answer is not told more than that.
    assert_eq!(
      app.refused(Method::Answer, json!(CANARY)).await,
      ErrorCode::NotController
    );
    app.send_bytes(format!("{{\"id\": {CANARY}").as_bytes()).await;
    app.assert_ended().await;
    assert_eq!(logged(CANARY), Vec::<String>::new());
  });
}

#[test]
fn a_request_that_is_not_allowed_gives_its_failure() {
  block_on(async {
    let front = front();
    let mut app = front.app(me()).await;
    let mut request = fake::request();
    request.tunnel.vpnc_script = Some(r"C:\script.cmd".into());
    let refused = app
      .call(Method::ConnectAuth, serde_json::to_value(request).unwrap())
      .await
      .unwrap_err();
    assert_eq!(refused.code, ErrorCode::Rejected);
    let failure: gp_protocol::Failure = serde_json::from_str(&refused.message).unwrap();
    assert!(
      matches!(failure.kind, FailureKind::RequestRejected { .. }),
      "{failure:?}"
    );
  });
}

#[test]
fn an_attempt_goes_from_its_request_to_its_end() {
  block_on(async {
    let front = front();
    let mut app = front.app(me()).await;
    let mut listener = front.app(me()).await;
    assert_eq!(app.state().await, idle());
    assert_eq!(app.call(Method::VpncScripts, Value::Null).await.unwrap(), json!([]));
    assert_eq!(app.call(Method::Statistics, Value::Null).await.unwrap(), Value::Null);
    assert_eq!(app.call(Method::Disconnect, Value::Null).await.unwrap(), Value::Null);

    assert_eq!(app.sign_in().await.unwrap(), json!(1));
    assert_eq!(app.until("authenticating").await.attempt, 1);
    assert_eq!(app.sign_in().await.unwrap_err().code, ErrorCode::Busy);

    front.rig.step(Step::AuthRequired);
    let prompt = fake::prompt_id(&app.until("authRequired").await.state).unwrap();
    let details = app.call(Method::PromptDetails, json!(prompt)).await.unwrap();
    assert!(details.to_string().contains(SAML_SENTINEL), "{details}");
    let credential = &serde_json::to_value(fake::request()).unwrap()["credential"];
    let answer = json!({"promptId": prompt, "answer": {"kind": "credential", "credential": credential}});
    assert_eq!(
      listener.refused(Method::Answer, answer.clone()).await,
      ErrorCode::NotController
    );
    assert_eq!(app.call(Method::Answer, answer.clone()).await.unwrap(), Value::Null);
    assert_eq!(app.refused(Method::Answer, answer).await, ErrorCode::StalePrompt);
    assert_eq!(
      app.refused(Method::PromptDetails, json!(prompt)).await,
      ErrorCode::StalePrompt
    );
    assert_eq!(
      app.refused(Method::ExtendSession, Value::Null).await,
      ErrorCode::NotConnected
    );

    front.rig.step(Step::Succeed);
    app.until("connecting").await;
    wait_until("no tunnel started", || front.rig.tunnel(fake::up("tun0"))).await;
    app.until("connected").await;
    let counters = app.call(Method::Statistics, Value::Null).await.unwrap();
    assert_eq!(counters["rxBytes"], 1, "{counters}");
    let issued = app.call(Method::TakeIssuedSignIn, json!(1)).await.unwrap();
    assert!(issued.to_string().contains(SECRET_SENTINELS[0]));
    assert_eq!(app.call(Method::TakeIssuedSignIn, json!(1)).await.unwrap(), Value::Null);

    // The states that a call makes come before its reply.
    app.states.clear();
    assert_eq!(app.call(Method::Disconnect, Value::Null).await.unwrap(), Value::Null);
    assert_eq!(
      app.states.first().map(|state| fake::kind(&state.state)).as_deref(),
      Some("disconnecting")
    );
    assert_eq!(reason(&app.until("disconnected").await), &DisconnectReason::User);
    assert_eq!(reason(&listener.until("disconnected").await), &DisconnectReason::User);
    assert_eq!(app.state().await, front.rig.machine.current());
  });
}

#[test]
fn another_user_is_shown_nothing_and_ends_nothing() {
  block_on(async {
    let front = front();
    let mut app = front.connected().await;
    let mut other = front.app(another()).await;
    let mut administrator = front.app(Caller::fake(0)).await;
    assert_eq!(other.state().await, idle());
    assert_eq!(other.call(Method::Statistics, Value::Null).await.unwrap(), Value::Null);
    for (method, params, code) in [
      (
        Method::ConnectAuth,
        serde_json::to_value(fake::request()).unwrap(),
        ErrorCode::Busy,
      ),
      (Method::Probe, probe("127.0.0.1:1"), ErrorCode::Busy),
      (Method::Disconnect, Value::Null, ErrorCode::NotController),
      (Method::ExtendSession, Value::Null, ErrorCode::NotController),
      (Method::TakeIssuedSignIn, json!(1), ErrorCode::NotController),
      (Method::PromptDetails, json!(1), ErrorCode::NotController),
    ] {
      assert_eq!(other.refused(method, params).await, code, "{method:?}");
    }
    assert_eq!(administrator.state().await, front.rig.machine.current());
    assert_eq!(
      administrator.call(Method::Disconnect, Value::Null).await.unwrap(),
      Value::Null
    );
    let end = app.until("disconnected").await;
    assert_eq!(reason(&end), &DisconnectReason::ExternalRequest);
    assert_eq!(administrator.until("disconnected").await, end);

    // Its own attempt is the first thing that the other user is told of.
    wait_until("the machine stays busy", || !front.rig.machine.busy()).await;
    assert_eq!(other.sign_in().await.unwrap(), json!(2));
    assert!(
      other.states.iter().all(|state| state.attempt == 2),
      "{:?}",
      other.states
    );
    assert_eq!(app.state().await, idle());
    assert!(app.states.iter().all(|state| state.attempt == 1), "{:?}", app.states);
  });
}

#[test]
fn the_attempt_ends_with_the_pipe_of_its_controller_and_with_no_other() {
  block_on(async {
    let front = front();
    let app = front.connected().await;
    let mut listener = front.app(me()).await;
    drop(front.app(me()).await);
    drop(front.app(another()).await);
    assert_eq!(fake::kind(&listener.state().await.state), "connected");
    drop(app);
    let end = listener.until("disconnected").await;
    assert_eq!(reason(&end), &DisconnectReason::ControllerLost);
    assert_eq!(ends(&front.rig), [DisconnectReason::ControllerLost]);
  });
}

#[test]
fn the_attempt_ends_with_the_pipe_also_when_a_call_of_it_still_runs() {
  block_on(async {
    let front = front();
    let mut app = front.connected().await;
    let counting = hold_up();
    app.send(Method::Statistics, Value::Null).await;
    app.state().await;
    drop(app);
    wait_until("the attempt goes on", || front.rig.kind() == "disconnected").await;
    drop(counting);
    assert_eq!(ends(&front.rig), [DisconnectReason::ControllerLost]);
    wait_until("a pipe stays counted", || {
      locked(&front.shared.users)[&UID].available_permits() == PIPES
    })
    .await;

    // While its request is checked, nothing has started and nothing will.
    let mut app = front.app(me()).await;
    let checking = hold_up();
    let request = serde_json::to_value(fake::request()).unwrap();
    app.send(Method::ConnectAuth, request).await;
    app.state().await;
    drop(app);
    wait_until("the connection stays", || {
      front.shared.api.clients().connections.is_empty()
    })
    .await;
    drop(checking);
    wait_until("the call does not end", || {
      locked(&front.shared.users)[&UID].available_permits() == PIPES
    })
    .await;
    assert_eq!(front.rig.machine.current().attempt, 1);
  });
}

#[test]
fn the_attempt_ends_with_the_pipe_also_when_the_client_never_read() {
  block_on(async {
    let front = front();
    let mut app = front.connected().await;
    overfeed(&mut app).await;
    drop(app);
    wait_until("the attempt goes on", || front.rig.kind() == "disconnected").await;
    assert_eq!(ends(&front.rig), [DisconnectReason::ControllerLost]);
  });
}

/// The disconnect stops the watch on its controller before it ends the attempt.
/// So one that was dropped half way would leave the attempt to nobody.
#[test]
fn a_disconnect_that_nobody_waits_for_is_done_all_the_same() {
  block_on(async {
    let front = front();
    let mut app = front.app(me()).await;
    app.sign_in().await.unwrap();
    let starting = front.rig.hold_gate().await;
    app.send(Method::Disconnect, Value::Null).await;
    app.state().await;
    drop(app);
    wait_until("the connection stays", || {
      front.shared.api.clients().connections.is_empty()
    })
    .await;
    assert!(front.rig.machine.busy());
    drop(starting);
    wait_until("the attempt goes on", || !front.rig.machine.busy()).await;
    assert_eq!(ends(&front.rig), [DisconnectReason::User]);
  });
}

#[test]
fn a_probe_that_waits_holds_up_no_other_call() {
  block_on(async {
    let front = front();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap().to_string();
    let mut app = front.connected().await;
    let probing = app.send(Method::Probe, probe(&address)).await;
    let (waits, _) = tokio::task::block_in_place(|| server.accept()).unwrap();
    for _ in 0..3 {
      assert_eq!(app.call(Method::Statistics, Value::Null).await.unwrap()["rxBytes"], 1);
      assert_eq!(fake::kind(&app.state().await.state), "connected");
    }
    app.call(Method::Disconnect, Value::Null).await.unwrap();
    app.until("disconnected").await;
    drop((waits, server));
    assert_eq!(app.reply(probing).await.unwrap()["kind"], "error");
  });
}

fn retry(state: &VpnState) -> u32 {
  match state {
    VpnState::Reconnecting { retry, .. } => *retry,
    VpnState::Connected { .. } => 0,
    other => panic!("{other:?}"),
  }
}

#[test]
fn no_older_state_follows_a_newer_one_in_a_storm() {
  block_on(async {
    let front = Arc::new(front());
    let mut app = front.connected().await;
    let enough = CancellationToken::new();
    let storm = tokio::spawn({
      let (front, enough) = (Arc::clone(&front), enough.clone());
      async move {
        let mut changes = 0;
        while !enough.is_cancelled() {
          // More at once than the channel of the states holds.
          for _ in 0..100 {
            changes += 1;
            front.retry(changes);
          }
          wait_until("the changes are not made", || {
            retry(&front.rig.machine.current().state) == changes
          })
          .await;
        }
        changes
      }
    });
    let (mut last, mut replies) = (0, 0);
    while last < 2000 || replies < 400 {
      // Some at a time, so that there is always one in the way of the changes.
      let mut open = 0;
      for _ in 0..4 {
        app.send(Method::State, Value::Null).await;
        open += 1;
      }
      while open > 0 {
        let state = match app.next().await.unwrap() {
          ServiceMessage::Reply(reply) => {
            open -= 1;
            replies += 1;
            reply.outcome.unwrap()
          }
          ServiceMessage::Event(event) => event.data,
        };
        let state: ServiceState = serde_json::from_value(state).unwrap();
        let now = retry(&state.state);
        assert!(now >= last, "{now} after {last}");
        last = now;
      }
    }
    enough.cancel();
    let changes = storm.await.unwrap();
    while last < changes {
      last = match app.next().await.unwrap() {
        ServiceMessage::Event(event) => retry(&serde_json::from_value::<ServiceState>(event.data).unwrap().state),
        ServiceMessage::Reply(reply) => panic!("{reply:?}"),
      };
    }
  });
}

/// Sends calls that all go in, with more to answer than the pipe holds, and
/// reads nothing. A client in the middle of a write would keep its end of the
/// pipe open after its drop.
async fn overfeed(app: &mut App) {
  for _ in 0..800 {
    app.send(Method::State, Value::Null).await;
  }
}

/// Sends calls and reads nothing until no more go in. The number of calls.
async fn stuff(app: &mut App) -> u64 {
  let before = app.calls;
  while timeout(Duration::from_secs(1), app.send(Method::State, Value::Null))
    .await
    .is_ok()
  {
    assert!(app.calls < 100_000, "the service takes calls without an end");
  }
  app.calls - before
}

#[test]
fn a_client_that_reads_nothing_is_waited_for_and_costs_no_more_than_its_calls() {
  block_on(async {
    let front = front();
    let mut app = front.connected().await;
    let sent = stuff(&mut app).await;
    for n in 1..=200 {
      front.retry(n);
    }
    // It holds up nobody else.
    let mut listener = front.app(me()).await;
    wait_until("the changes are not made", || {
      retry(&front.rig.machine.current().state) == 200
    })
    .await;
    assert_eq!(retry(&listener.state().await.state), 200);

    // Then it reads: every call has its answer but the last, whose frame is cut
    // off, and the newest state comes without the row of those before it.
    let (mut replies, mut busy, mut states) = (Vec::new(), 0, Vec::new());
    while states.last() != Some(&200) || (replies.len() as u64) < sent - 1 {
      match app.next().await.unwrap() {
        ServiceMessage::Reply(reply) => {
          replies.push(reply.id);
          busy += u32::from(reply.outcome.is_err());
        }
        ServiceMessage::Event(event) => {
          let state: ServiceState = serde_json::from_value(event.data).unwrap();
          states.push(retry(&state.state));
        }
      }
    }
    assert!(busy > 0, "no call was above the limit");
    assert!(states.len() < 10, "{states:?}");
    let calls = replies.len();
    replies.sort_unstable();
    replies.dedup();
    assert_eq!(replies.len(), calls, "a call was answered twice");
  });
}

#[test]
fn the_end_of_an_attempt_is_sent_also_when_another_user_connects_at_once() {
  block_on(async {
    let front = front();
    let mut app = front.connected().await;
    let sent = stuff(&mut app).await;
    drop(front.rig.events.lock().unwrap().take());
    wait_until("the attempt goes on", || !front.rig.machine.busy()).await;
    let mut other = front.app(another()).await;
    assert_eq!(other.sign_in().await.unwrap(), json!(2));

    let states = app.states_among(sent - 1).await;
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].attempt, 1);
    assert!(matches!(reason(&states[0]), DisconnectReason::Dropped { .. }));
  });
}

/// The same for who may see the next attempt too, with more changes that wait
/// than the channel of the states holds.
#[test]
fn the_end_of_an_attempt_is_sent_before_the_next_one_that_the_client_sees() {
  for caller in [me(), Caller::fake(0)] {
    block_on(async {
      let front = front();
      let _controller = front.connected().await;
      let mut app = front.app(caller).await;
      assert_eq!(app.state().await.attempt, 1);
      let sent = stuff(&mut app).await;
      for n in 1..=100 {
        front.retry(n);
      }
      wait_until("the changes are not made", || {
        retry(&front.rig.machine.current().state) == 100
      })
      .await;
      let mut second = front.app(me()).await;
      second.call(Method::Disconnect, Value::Null).await.unwrap();
      wait_until("the attempt goes on", || !front.rig.machine.busy()).await;
      assert_eq!(second.sign_in().await.unwrap(), json!(2));

      let states = app.states_among(sent - 1).await;
      let seen: Vec<_> = states
        .iter()
        .map(|state| (state.attempt, fake::kind(&state.state)))
        .collect();
      assert_eq!(seen, [(1, "disconnected".to_owned()), (2, "authenticating".to_owned())]);
    });
  }
}

/// A call can make a change after the writer looked for one and before it takes
/// the reply.
#[test]
fn a_reply_goes_out_after_the_states_that_wait() {
  block_on(async {
    let front = front();
    let mut app = front.app(me()).await;
    let path = path(&name());
    let server = ServerOptions::new().create(&path).unwrap();
    let mut client = App {
      pipe: ClientOptions::new().open(&path).unwrap(),
      calls: 0,
      states: Vec::new(),
    };
    server.connect().await.unwrap();
    let mut writer = Writer {
      client: Arc::new(Client {
        shared: Arc::clone(&front.shared),
        name: "test".into(),
        connection: front.shared.api.connection("test"),
        caller: me(),
        _place: front.shared.place(UID).unwrap(),
      }),
      pipe: tokio::io::split(server).1,
      events: front.rig.machine.events(),
      last: None,
    };
    app.sign_in().await.unwrap();
    writer.reply(Content::Ready(reply(1, Ok(())))).await.unwrap();
    assert_eq!(client.reply(1).await.unwrap(), Value::Null);
    assert_eq!(client.states, [front.rig.machine.current()]);
  });
}

/// The bytes that wait in the pipe for its client.
#[expect(unsafe_code, reason = "tokio has no call for it")]
fn unread(client: &NamedPipeClient) -> usize {
  let mut bytes = 0;
  let handle = client.as_raw_handle();
  // SAFETY: the handle is open, and the call sets the number only.
  let told = unsafe { PeekNamedPipe(handle, null_mut(), 0, null_mut(), &raw mut bytes, null_mut()) };
  assert_ne!(told, 0, "{}", io::Error::last_os_error());
  bytes as usize
}

/// A write that waits for the client would keep the pipe open for as long as the
/// client likes, and no limit counts it any more.
#[test]
fn a_pipe_that_the_service_ends_is_gone_also_when_its_client_does_not_read() {
  block_on(async {
    let front = front();
    let mut app = front.connected().await;
    app.send(Method::State, Value::Null).await;
    let reply = size_of::<u32>() + within(read_frame(&mut app.pipe)).await.unwrap().len();
    // One call at a time, so that no call waits, and the service still reads when a
    // reply does not fit any more. The first one is in the client already.
    let mut replies = 0;
    while unread(&app.pipe) <= BUFFER {
      app.send(Method::State, Value::Null).await;
      wait_until("no reply comes", || unread(&app.pipe) >= replies * reply).await;
      replies += 1;
    }
    app.send_bytes(b"").await;
    wait_until("the pipe stays counted", || {
      locked(&front.shared.users)[&UID].available_permits() == PIPES
    })
    .await;
    let end = within(app.pipe.read_to_end(&mut Vec::new())).await;
    let end = end.expect_err("the client reads on");
    assert_eq!(end.raw_os_error(), Some(ERROR_PIPE_NOT_CONNECTED as i32), "{end}");
    wait_until("the attempt goes on", || front.rig.kind() == "disconnected").await;
    assert_eq!(ends(&front.rig), [DisconnectReason::ControllerLost]);
  });
}

#[test]
fn one_user_has_so_many_pipes_and_takes_none_of_another() {
  block_on(async {
    let front = front();
    let mut apps = Vec::new();
    for _ in 0..PIPES {
      apps.push(front.app(me()).await);
    }
    let (mut refused, answer) = front.hello(Some(me()), RANGE).await;
    assert_eq!(answer.unwrap_err().code, ErrorCode::Busy);
    refused.assert_ended().await;
    front.app(another()).await.state().await;
    apps[0].state().await;

    apps.pop();
    wait_until("the place stays taken", || {
      locked(&front.shared.users)[&UID].available_permits() == 1
    })
    .await;
    front.app(me()).await.state().await;
  });
}

#[test]
fn pipes_that_say_nothing_keep_nobody_out() {
  block_on(async {
    let front = front();
    let started = Instant::now();
    let mut silent = Vec::new();
    for _ in 0..SILENT + 3 {
      silent.push(front.open().await);
    }
    for app in &mut silent[..3] {
      app.assert_ended().await;
    }
    front.app(me()).await.state().await;
    silent[3].assert_ended().await;
    assert!(started.elapsed() < HELLO_LIMIT, "they ended by their own limit");
    // Those that are left are served as soon as they say it.
    for app in &mut silent[4..8] {
      app.call(Method::Hello, json!({ "range": RANGE })).await.unwrap();
    }
  });
}

#[test]
fn a_call_above_the_limit_is_refused_and_the_others_go_on() {
  block_on(async {
    let front = front();
    let mut app = front.app(me()).await;
    let checking = hold_up();
    let mut refused_by_the_check = probe("127.0.0.1:1");
    refused_by_the_check["target"]["server"] = "x\0".into();
    let mut open: Vec<u64> = Vec::new();
    for _ in 0..CALLS {
      open.push(app.send(Method::Probe, refused_by_the_check.clone()).await);
    }
    assert_eq!(app.refused(Method::State, Value::Null).await, ErrorCode::Busy);
    drop(checking);
    while !open.is_empty() {
      let ServiceMessage::Reply(reply) = app.next().await.unwrap() else {
        panic!("a state without an attempt");
      };
      assert_eq!(reply.outcome.unwrap_err().code, ErrorCode::InvalidRequest);
      open.retain(|id| *id != reply.id);
    }
    assert_eq!(app.state().await, idle());
  });
}

#[test]
fn a_name_that_a_program_has_is_not_served() {
  block_on(async {
    let denied = |name: &str| {
      let rig = fake::rig(false);
      let api = Api::new(rig.machine.clone(), fake::no_settings());
      let refused = Server::new(name, api, Box::new(|_| Ok(me()))).err().unwrap();
      assert_eq!(refused.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32), "{refused}");
      let said = Server::in_console(ConsoleName::new(name).unwrap(), rig.machine)
        .err()
        .unwrap()
        .to_string();
      assert!(said.contains(name), "{said}");
    };
    let front = front();
    denied(&front.name);

    // One that lets everybody in, also as a second server.
    let taken = name();
    let other = ServerOptions::new().create(path(&taken)).unwrap();
    denied(&taken);
    drop(other);
    let rig = fake::rig(false);
    Server::in_console(ConsoleName::new(&taken).unwrap(), rig.machine).unwrap();
  });
}

#[test]
fn the_name_is_never_free_while_the_service_runs() {
  block_on(async {
    let front = Arc::new(front());
    let clients: Vec<_> = (0..4)
      .map(|_| {
        let front = Arc::clone(&front);
        tokio::spawn(async move {
          for _ in 0..100 {
            drop(front.open().await);
            let taken = ServerOptions::new()
              .first_pipe_instance(true)
              .create(path(&front.name))
              .unwrap_err();
            assert_eq!(taken.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
          }
        })
      })
      .collect();
    for client in clients {
      client.await.unwrap();
    }
    front.app(me()).await.state().await;
  });
}

/// The access list of the pipe behind `handle`, as Windows has it.
#[expect(unsafe_code, reason = "Windows has no other way to read it")]
fn access_of(handle: &impl AsRawHandle) -> String {
  let (mut descriptor, mut text, mut length) = (null_mut(), null_mut(), 0);
  // SAFETY: the handle is open, the calls set the pointers and the length, and
  // what they allocate is freed once.
  unsafe {
    let handle = handle.as_raw_handle();
    let read = GetSecurityInfo(
      handle,
      SE_KERNEL_OBJECT,
      DACL_SECURITY_INFORMATION,
      null_mut(),
      null_mut(),
      null_mut(),
      null_mut(),
      &raw mut descriptor,
    );
    assert_eq!(read, 0);
    let made = ConvertSecurityDescriptorToStringSecurityDescriptorW(
      descriptor,
      SDDL_REVISION_1,
      DACL_SECURITY_INFORMATION,
      &raw mut text,
      &raw mut length,
    );
    assert_ne!(made, 0);
    let list = String::from_utf16_lossy(std::slice::from_raw_parts(text, length as usize));
    LocalFree(descriptor);
    LocalFree(text.cast());
    list.trim_end_matches('\0').to_owned()
  }
}

#[test]
fn the_access_list_gives_users_no_right_to_make_a_pipe() {
  const LIST: &str = "D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)";
  assert_eq!(access(SYSTEM, true), format!("O:SY{LIST}"));
  assert_eq!(access("S-1-5-21-1", true), LIST);
  assert_eq!(access("S-1-5-21-1", false), format!("{LIST}(A;;FA;;;S-1-5-21-1)"));

  block_on(async {
    let own = identity::own().unwrap();
    let expected = if own.privileged() {
      LIST.to_owned()
    } else {
      println!("Not elevated, so the pipe has the list of a test");
      format!("{LIST}(A;;FA;;;{})", own.sid())
    };
    let front = front();
    let first = front.open().await;
    let second = front.open().await;
    assert_eq!(
      [access_of(&first.pipe), access_of(&second.pipe)],
      [expected.clone(), expected]
    );
  });
}

#[test]
fn a_console_does_not_take_the_name_of_the_installed_service() {
  let refused = |name: &str| ConsoleName::new(name).err().unwrap().to_string();
  for name in [
    service::PRODUCT.name,
    service::TESTS.name,
    "IO.GitHub.Techneut92.gpservice",
  ] {
    let said = refused(name);
    assert!(said.contains("the installed service"), "{said}");
  }
  for name in [
    "",
    "io.github.techneut92.GPService.",
    "io.github.techneut92.GPService ",
    r"x\..\io.github.techneut92.GPService",
    "./io.github.techneut92.GPService",
    r"ProtectedPrefix\Administrators\x",
    "gps\u{212a}",
  ] {
    let said = refused(name);
    assert!(said.contains("letters, digits"), "{name}: {said}");
  }
}

#[test]
fn at_the_end_of_the_service_each_client_gets_what_waits_for_it() {
  block_on(async {
    let front = front();
    *front.rig.stop_delay.lock().unwrap() = Duration::from_millis(300);
    let mut app = front.connected().await;
    let mut listener = front.app(me()).await;
    let mut deaf = front.app(me()).await;
    overfeed(&mut deaf).await;

    let stopped = Instant::now();
    front.stop.send(()).unwrap();
    for app in [&mut app, &mut listener] {
      app.until("disconnecting").await;
      let end = app.until("disconnected").await;
      assert_eq!(reason(&end), &DisconnectReason::ExternalRequest);
      app.assert_ended().await;
    }
    within(front.running).await.unwrap();
    let took = stopped.elapsed();
    assert!(took >= LAST_WORDS, "nothing waited for the client that does not read");
    assert!(took < LAST_WORDS + Duration::from_secs(3), "{took:?}");
    drop(deaf);
    wait_until("the pipe stays", || {
      let open = ClientOptions::new().open(path(&front.name));
      open.is_err_and(|err| err.kind() == ErrorKind::NotFound)
    })
    .await;
  });
}

#[test]
fn a_pipe_that_says_nothing_does_not_hold_up_the_end_of_the_service() {
  block_on(async {
    let front = front();
    let mut silent = front.open().await;
    // The service has the first pipe by the time that it serves this one.
    let mut app = front.app(me()).await;
    app.state().await;
    let stopped = Instant::now();
    front.stop.send(()).unwrap();
    within(front.running).await.unwrap();
    let took = stopped.elapsed();
    assert!(took < LAST_WORDS, "{took:?}");
    silent.assert_ended().await;
    app.assert_ended().await;
  });
}
