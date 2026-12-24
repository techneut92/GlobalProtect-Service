//! The named pipe through which callers reach the service on Windows, with the
//! frames of `gp_protocol::pipe` over the calls of [`Api`]. One pipe is one
//! connection: Windows tells who is at its other end once, after the `Hello`,
//! and when the pipe ends the connection is gone.
//!
//! Requests and replies lie here in buffers that are wiped. tokio copies what
//! goes through a pipe into buffers of its own, and frees them without that.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::{self, ErrorKind};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::pin::pin;
use std::ptr::null_mut;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::ensure;
use futures::poll;
use gp_protocol::pipe::{
  Answer, Error as Refusal, ErrorCode, Event, EventKind, Hello, HelloReply, MAX_FRAME_LEN, Method, RANGE, Reply,
  Request,
};
use gp_protocol::{Compat, ServiceState, VpnState, negotiate};
use log::{debug, info, warn};
use serde::Serialize;
use serde_json::value::RawValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::select;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tunnel_types::settings_file::Anchor;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
  ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use zeroize::Zeroizing;

use crate::api::{self, Api, Connection, parse};
use crate::attempt::Machine;
use crate::caller::Caller;
use crate::cli::VERSION;
use crate::{identity, service};

#[cfg(test)]
#[path = "pipe/tests.rs"]
mod tests;

/// A logon over the network gets nothing, the system and the administrators get
/// everything, and users at this machine may read and write. `0x12019b` is that
/// without `0x4`, with which a user could add a pipe of the same name and be
/// sent what others send to the service.
const ACCESS: &str = "D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)";
const SYSTEM: &str = "S-1-5-18";
const HELLO_LIMIT: Duration = Duration::from_secs(5);
/// The pipes that said no `Hello` yet. Who is behind them is not known, so one
/// more ends the oldest: nobody keeps other users out with pipes that wait.
const SILENT: usize = 16;
/// The pipes of one user.
const PIPES: usize = 8;
/// The calls of one pipe, each until its reply is written. So a client that
/// sends and does not read is read no further either.
const CALLS: usize = 32;
/// For what still has to go out when the service stops.
const LAST_WORDS: Duration = Duration::from_secs(1);
/// Before another try to make a pipe.
const RETRY: Duration = Duration::from_secs(1);

/// Who is at the other end of a pipe of which a message was read.
type Identify = Box<dyn Fn(BorrowedHandle<'_>) -> io::Result<Caller> + Send + Sync>;

pub(crate) struct Server {
  shared: Arc<Shared>,
  /// The pipe that the next client gets.
  free: NamedPipeServer,
}

/// The name of the pipe of a service in a console, which is another one than those
/// of the services that can be installed. The name of a file can have it too.
pub(crate) struct ConsoleName(String);

impl ConsoleName {
  pub(crate) fn new(name: &str) -> anyhow::Result<Self> {
    // Windows would read other characters as another name, such as a dot at the
    // end, which it leaves out.
    let plain = name
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
    ensure!(
      plain && !name.is_empty() && !name.ends_with('.'),
      "the name of the pipe may have letters, digits, dots, dashes and underscores, and no dot at its end"
    );
    for installed in [&service::PRODUCT, &service::TESTS] {
      ensure!(
        !name.eq_ignore_ascii_case(installed.name),
        "{} is the pipe of the installed service: choose another name",
        installed.name
      );
    }
    Ok(Self(name.to_owned()))
  }
}

struct Shared {
  api: Api,
  identify: Identify,
  path: String,
  access: String,
  /// The pipes without a `Hello`, the oldest first. One whose sender is dropped
  /// ends.
  silent: Mutex<VecDeque<oneshot::Sender<()>>>,
  /// How many pipes each user may still have.
  users: Mutex<HashMap<u32, Arc<Semaphore>>>,
  /// The pipes end, once what waits for them is written.
  stopping: CancellationToken,
}

impl Server {
  /// For a service in a console.
  pub(crate) fn in_console(ConsoleName(name): ConsoleName, machine: Machine) -> anyhow::Result<Self> {
    Self::of(&name, machine)
  }

  /// For the service `name`, whose pipe has the same name.
  pub(crate) fn of(name: &str, machine: Machine) -> anyhow::Result<Self> {
    let api = Api::new(machine, Anchor::system());
    Self::new(name, api, Box::new(identity::of_client)).map_err(|err| {
      anyhow::anyhow!("the service cannot make the pipe {name}, which another program may have already: {err}")
    })
  }

  fn new(name: &str, api: Api, identify: Identify) -> io::Result<Self> {
    let own = identity::own()?;
    let shared = Shared {
      api,
      identify,
      path: format!(r"\\.\pipe\{name}"),
      access: access(own.sid(), own.privileged()),
      silent: Mutex::default(),
      users: Mutex::default(),
      stopping: CancellationToken::new(),
    };
    let free = shared.pipe(true)?;
    let who = match own.sid() {
      SYSTEM => "the system",
      _ if own.privileged() => "an administrator",
      _ => "a normal user",
    };
    info!("gpservice serves {} as {who}", shared.path);
    Ok(Self {
      shared: Arc::new(shared),
      free,
    })
  }

  /// Serves until `stop`. Then it ends the attempt and lets each client have
  /// what waits for it, the end of the attempt too.
  pub(crate) async fn run(self, stop: impl Future<Output = ()>) {
    let Self { shared, mut free } = self;
    let mut stop = pin!(stop);
    let mut pipes = JoinSet::new();
    let mut count = 0u64;
    loop {
      let connected = select! {
        () = &mut stop => break,
        connected = shared.accept(&mut free) => connected,
      };
      while pipes.try_join_next().is_some() {}
      match connected {
        Ok(pipe) => {
          count += 1;
          let open = Open {
            shared: Arc::clone(&shared),
            name: format!("pipe:{count}"),
          };
          let connection = shared.api.connection(&open.name);
          pipes.spawn(open.serve(pipe, connection, shared.silent()));
        }
        Err(err) => debug!("a client left before it was served: {err}"),
      }
    }
    info!("gpservice stops");
    shared.api.close();
    shared.api.machine.shutdown().await;
    shared.stopping.cancel();
    let ended = async { while pipes.join_next().await.is_some() {} };
    if timeout(LAST_WORDS, ended).await.is_err() {
      warn!("a client did not read the last messages of the service");
    }
  }
}

/// The access list of the pipes of a service that runs as the user `own`. Only
/// the system may name itself as the owner. A service without the rights of an
/// administrator is one in a test, whose user has to have all rights to its
/// pipe, or it could make no second one.
fn access(own: &str, administrator: bool) -> String {
  match own {
    SYSTEM => format!("O:SY{ACCESS}"),
    _ if administrator => ACCESS.to_owned(),
    _ => format!("{ACCESS}(A;;FA;;;{own})"),
  }
}

impl Shared {
  /// Another pipe of the name. The `first` one fails when any program has a pipe
  /// of it. Without that it would join that one, with the access list of that
  /// program.
  #[expect(unsafe_code, reason = "tokio takes an access list only as a pointer")]
  fn pipe(&self, first: bool) -> io::Result<NamedPipeServer> {
    let access: Vec<u16> = self.access.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: the text ends in a zero, and the call sets the pointer.
    let made = unsafe {
      ConvertStringSecurityDescriptorToSecurityDescriptorW(
        access.as_ptr(),
        SDDL_REVISION_1,
        &raw mut descriptor,
        null_mut(),
      )
    };
    if made == 0 {
      return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
      nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
      lpSecurityDescriptor: descriptor,
      bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first).reject_remote_clients(true);
    // SAFETY: the attributes and the descriptor outlive the call, and the
    // descriptor is ours to free, once.
    unsafe {
      let pipe = options.create_with_security_attributes_raw(&self.path, (&raw mut attributes).cast());
      LocalFree(descriptor);
      pipe
    }
  }

  /// The pipe of the next client. `free` is another one by then, so that the
  /// name is ours all the time. A client that comes before that finds none that
  /// is free (`ERROR_PIPE_BUSY`) and has to try again.
  async fn accept(&self, free: &mut NamedPipeServer) -> io::Result<NamedPipeServer> {
    let connected = free.connect().await;
    let next = loop {
      match self.pipe(false) {
        Ok(next) => break next,
        Err(err) => warn!("cannot make a pipe for the next client: {err}"),
      }
      sleep(RETRY).await;
    };
    let pipe = std::mem::replace(free, next);
    connected.map(|()| pipe)
  }

  /// Counts a new pipe among the silent ones until what this returns is dropped.
  /// It resolves when the pipe has to end for a newer one.
  fn silent(&self) -> oneshot::Receiver<()> {
    let (stay, ended) = oneshot::channel();
    let mut silent = locked(&self.silent);
    silent.retain(|other| !other.is_closed());
    if silent.len() == SILENT {
      silent.pop_front();
    }
    silent.push_back(stay);
    ended
  }

  /// A place among the pipes of the user, until it is dropped.
  fn place(&self, uid: u32) -> Option<OwnedSemaphorePermit> {
    let mut users = locked(&self.users);
    let user = users.entry(uid).or_insert_with(|| Arc::new(Semaphore::new(PIPES)));
    Arc::clone(user).try_acquire_owned().ok()
  }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A pipe from its accept on. However it ends, this drops, and then the
/// connection is gone.
struct Open {
  shared: Arc<Shared>,
  name: String,
}

impl Drop for Open {
  fn drop(&mut self) {
    let shared = Arc::clone(&self.shared);
    let name = std::mem::take(&mut self.name);
    self.shared.api.tokio.spawn(async move {
      if shared.api.gone(&name).await {
        info!("The controller {name} went away; ended its attempt");
      }
    });
  }
}

/// A reply that waits for the writer, with the place of its call.
type Waiting = (Content, Option<OwnedSemaphorePermit>);

enum Content {
  Ready(Frame),
  /// The reply to `State` with this id: only the writer knows which state is the
  /// newest one that goes out.
  State(u64),
}

impl Open {
  async fn serve(self, mut pipe: NamedPipeServer, connection: Connection, pushed_out: oneshot::Receiver<()>) {
    let Some((caller, place)) = self.greet(&mut pipe, pushed_out).await else {
      return;
    };
    info!("{} is {caller}", self.name);
    let client = Arc::new(Client {
      shared: Arc::clone(&self.shared),
      name: self.name.clone(),
      connection,
      caller,
      _place: place,
    });
    let events = self.shared.api.machine.events();
    let (mut reader, pipe) = tokio::io::split(pipe);
    let (replies, queue) = mpsc::channel(1);
    let mut writer = Writer {
      client: Arc::clone(&client),
      pipe,
      events,
      last: None,
    };
    let ended = select! {
      ended = client.read(&mut reader, replies) => ended,
      ended = writer.run(queue) => ended,
    };
    info!("{} of {caller} ended: {ended}", self.name);
    // What waits when the service stops is for the client to read. At any other end
    // a write that it does not read would keep the pipe open, while that counts for
    // its user no longer.
    if !self.shared.stopping.is_cancelled() {
      let _ = reader.unsplit(writer.pipe).disconnect();
    }
  }

  /// Answers the `Hello`, which has to come first and in time. `None`: the pipe
  /// ends here.
  async fn greet(
    &self,
    pipe: &mut NamedPipeServer,
    pushed_out: oneshot::Receiver<()>,
  ) -> Option<(Caller, OwnedSemaphorePermit)> {
    let hello = select! {
      _ = pushed_out => return None,
      () = self.shared.stopping.cancelled() => return None,
      hello = timeout(HELLO_LIMIT, read_frame(pipe)) => hello.ok()?.ok()?,
    };
    let hello: Request<&RawValue> = serde_json::from_slice(&hello).ok()?;
    if hello.method != Method::Hello {
      return None;
    }
    let (outcome, admitted) = match self.admit(pipe, hello.params.get()) {
      Ok((caller, place, range)) => {
        let reply = HelloReply {
          range: RANGE,
          version: VERSION.to_owned(),
          features: api::FEATURES.map(str::to_owned).to_vec(),
        };
        let agreed = matches!(negotiate(range.0, range.1), Compat::Ok(_));
        (Ok(reply), agreed.then_some((caller, place)))
      }
      Err(refusal) => {
        warn!("refused {}: {}", self.name, refusal.message);
        (Err(refusal), None)
      }
    };
    let reply = frame(&Reply { id: hello.id, outcome }).ok()?;
    pipe.write_all(&reply).await.ok()?;
    admitted
  }

  /// Who said this `Hello`, with a place among the pipes of that user and the
  /// protocol versions it speaks.
  #[expect(unsafe_code, reason = "tokio's pipe gives no borrowed handle")]
  fn admit(&self, pipe: &NamedPipeServer, hello: &str) -> Result<(Caller, OwnedSemaphorePermit, (u32, u32)), Refusal> {
    // SAFETY: the pipe is open for as long as it is borrowed.
    let handle = unsafe { BorrowedHandle::borrow_raw(pipe.as_raw_handle()) };
    let caller = (self.shared.identify)(handle).map_err(|err| {
      refusal(
        ErrorCode::NotAuthorized,
        format!("Windows does not tell who calls: {err}"),
      )
    })?;
    let Hello { range } = parse(hello, "Hello").map_err(refused)?;
    let place = self
      .shared
      .place(caller.uid)
      .ok_or_else(|| refusal(ErrorCode::Busy, format!("{caller} has {PIPES} connections already")))?;
    Ok((caller, place, range))
  }
}

/// The user and the connection of a pipe. Its calls share it, and can outlive
/// the pipe: a disconnect that has begun is done to its end.
struct Client {
  shared: Arc<Shared>,
  name: String,
  connection: Connection,
  caller: Caller,
  _place: OwnedSemaphorePermit,
}

impl Client {
  /// Reads the calls and runs them beside each other. Returns why the pipe ended.
  async fn read(self: &Arc<Self>, pipe: &mut ReadHalf<NamedPipeServer>, replies: mpsc::Sender<Waiting>) -> io::Error {
    let places = Arc::new(Semaphore::new(CALLS));
    loop {
      let frame = match read_frame(pipe).await {
        Ok(frame) => frame,
        Err(err) => return err,
      };
      let Request { id, method, params } = match serde_json::from_slice::<Request<&RawValue>>(&frame) {
        Ok(request) => request,
        // Not the text of the error, which can quote the frame.
        Err(err) => return invalid(format!("a message that is no request ({:?})", err.classify())),
      };
      let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
        let busy = refusal(ErrorCode::Busy, format!("{CALLS} calls of this connection still run"));
        if replies
          .send((Content::Ready(reply::<()>(id, Err(busy))), None))
          .await
          .is_err()
        {
          return ErrorKind::BrokenPipe.into();
        }
        continue;
      };
      let params = Zeroizing::new(params.get().to_owned());
      let (client, replies) = (Arc::clone(self), replies.clone());
      let mut call = Box::pin(async move {
        let content = match method {
          Method::State => Content::State(id),
          _ => Content::Ready(client.call(id, method, &params).await),
        };
        let _ = replies.send((content, Some(place))).await;
      });
      // Each call begins before the next one is read, so they act in their order.
      if poll!(&mut call).is_pending() {
        tokio::spawn(call);
      }
    }
  }

  /// Runs a call to its end and gives the frame of its reply.
  async fn call(&self, id: u64, method: Method, params: &str) -> Frame {
    let (api, name, caller) = (&self.shared.api, &*self.name, self.caller);
    match method {
      Method::Probe => {
        let outcome = async { api.probe(caller, parse(params, "ProbeRequest")?).await };
        reply(id, outcome.await.map_err(refused))
      }
      Method::ConnectAuth => {
        let outcome = async {
          let request = parse(params, "ConnectAuthRequest")?;
          api.connect_auth(&self.connection, caller, request).await
        };
        reply(id, outcome.await.map_err(refused))
      }
      Method::Disconnect => reply(id, api.disconnect(name, caller).await.map_err(refused)),
      Method::Answer => reply(id, self.answer(params).map_err(refused)),
      Method::ExtendSession => reply(id, api.extend_session(name).map_err(refused)),
      Method::TakeIssuedSignIn => {
        let issued = parse(params, "attempt id").and_then(|attempt| api.take_issued_sign_in(name, attempt));
        reply(id, issued.map_err(refused))
      }
      Method::PromptDetails => {
        let prompt = parse(params, "prompt id").and_then(|prompt| api.prompt_details(name, prompt));
        reply(id, prompt.map_err(refused))
      }
      Method::Statistics => reply(id, Ok(api.statistics(Some(caller)).await)),
      Method::VpncScripts => reply(id, api.vpnc_scripts().await.map_err(refused)),
      Method::Hello | Method::State | Method::Unknown => {
        let message = "this method does not exist, or not at this moment".to_owned();
        reply::<()>(id, Err(refusal(ErrorCode::InvalidRequest, message)))
      }
    }
  }

  fn answer(&self, params: &str) -> api::Result<()> {
    let api = &self.shared.api;
    // Before the answer is read: who may not answer is told only that.
    api.controller(&self.name, None)?;
    let Answer { prompt_id, answer } = parse(params, "Answer")?;
    api.answer(&self.name, self.caller, prompt_id, answer)
  }

  /// The state of now, as far as this user may see it.
  fn state(&self) -> ServiceState {
    self.shared.api.visible(Some(self.caller))
  }
}

/// Writes everything that goes to one client, so that no state follows a newer
/// one. It waits for a client that does not read as long as that takes: Windows
/// stops the programs of the desktop in standby, and their VPN stays up.
struct Writer {
  client: Arc<Client>,
  pipe: WriteHalf<NamedPipeServer>,
  events: broadcast::Receiver<ServiceState>,
  /// The last state written.
  last: Option<ServiceState>,
}

impl Writer {
  /// Returns why the pipe ended.
  async fn run(&mut self, mut queue: mpsc::Receiver<Waiting>) -> io::Error {
    loop {
      let written = select! {
        biased;
        () = self.client.shared.stopping.cancelled() => {
          let written = self.finish(queue).await;
          return written.err().unwrap_or_else(|| io::Error::other("the service stops"));
        }
        event = self.events.recv() => self.changed(event.ok()).await,
        Some((content, _place)) = queue.recv() => self.reply(content).await,
      };
      if let Err(err) = written {
        return err;
      }
    }
  }

  /// Writes the state after a change: that of now, which can be a later one, so
  /// that a slow client gets no row of old ones. `None`: changes were missed, and
  /// the ones after them still come.
  ///
  /// The end of an attempt that the client was shown goes out all the same, when
  /// another attempt has begun since. The client would wait for it, and cannot
  /// ask for it any more. So the state of a later attempt waits for the change
  /// that began it. What another user does is shown as attempt 0, which no
  /// change is about.
  async fn changed(&mut self, event: Option<ServiceState>) -> io::Result<()> {
    let Some(event) = event else { return Ok(()) };
    if matches!(event.state, VpnState::Disconnected { .. })
      && self.last.as_ref().is_some_and(|last| last.attempt == event.attempt)
    {
      return self.show(event).await;
    }
    let now = self.client.state();
    if now.attempt == event.attempt {
      self.show(now).await
    } else {
      Ok(())
    }
  }

  async fn show(&mut self, state: ServiceState) -> io::Result<()> {
    if self.last.as_ref() == Some(&state) {
      return Ok(());
    }
    let event = frame(&Event {
      event: EventKind::StateChanged,
      data: &state,
    })?;
    self.last = Some(state);
    self.pipe.write_all(&event).await
  }

  async fn catch_up(&mut self) -> io::Result<()> {
    while !self.events.is_empty() {
      let event = self.events.try_recv().ok();
      self.changed(event).await?;
    }
    Ok(())
  }

  /// Writes a reply after the states that came before it, those that its call
  /// made too.
  async fn reply(&mut self, content: Content) -> io::Result<()> {
    self.catch_up().await?;
    let reply = match content {
      Content::Ready(reply) => reply,
      Content::State(id) => {
        let state = loop {
          let state = self.client.state();
          // Otherwise a change that waits can be the end of an attempt before the
          // one in this state, which the client would not get any more.
          if self.events.is_empty() {
            break state;
          }
          self.catch_up().await?;
        };
        let reply = reply(id, Ok(&state));
        self.last = Some(state);
        reply
      }
    };
    self.pipe.write_all(&reply).await
  }

  /// Writes what still waits, as the service stops.
  async fn finish(&mut self, mut queue: mpsc::Receiver<Waiting>) -> io::Result<()> {
    self.catch_up().await?;
    while let Ok((content, _)) = queue.try_recv() {
      self.reply(content).await?;
    }
    // Nothing is written while something before it is on its way, so this returns
    // when the pipe has it all, which keeps it for the client when we are gone.
    self.pipe.write(&[]).await.map(|_| ())
  }
}

/// A length, little endian, and that many bytes of JSON.
type Frame = Zeroizing<Vec<u8>>;

/// Two passes, so that no buffer that grew leaves a copy of a secret behind.
fn frame(message: &impl Serialize) -> io::Result<Frame> {
  let mut length = ByteCount(0);
  serde_json::to_writer(&mut length, message)?;
  if length.0 > MAX_FRAME_LEN {
    return Err(invalid(format!("a message of {} bytes, which is too long", length.0)));
  }
  let mut frame = Zeroizing::new(Vec::with_capacity(size_of::<u32>() + length.0));
  frame.extend_from_slice(&(length.0 as u32).to_le_bytes());
  serde_json::to_writer(&mut *frame, message)?;
  Ok(frame)
}

struct ByteCount(usize);

impl io::Write for ByteCount {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    self.0 += buf.len();
    Ok(buf.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

async fn read_frame(pipe: &mut (impl AsyncRead + Unpin)) -> io::Result<Frame> {
  let length = pipe.read_u32_le().await? as usize;
  if length > MAX_FRAME_LEN {
    return Err(invalid(format!("a message of {length} bytes, which is too long")));
  }
  let mut frame = Zeroizing::new(vec![0; length]);
  pipe.read_exact(&mut frame).await?;
  Ok(frame)
}

/// One that cannot be sent becomes an error of the service, so that the call
/// has its answer.
fn reply<R: Serialize>(id: u64, outcome: Result<R, Refusal>) -> Frame {
  frame(&Reply { id, outcome }).unwrap_or_else(|err| {
    let outcome: Result<(), _> = Err(refusal(ErrorCode::Internal, format!("no reply: {err}")));
    frame(&Reply { id, outcome }).unwrap_or_default()
  })
}

fn refusal(code: ErrorCode, message: String) -> Refusal {
  Refusal { code, message }
}

fn refused(error: api::Error) -> Refusal {
  let (code, message) = match error {
    api::Error::Busy(message) => (ErrorCode::Busy, message),
    api::Error::NotController(message) => (ErrorCode::NotController, message),
    api::Error::StalePrompt(message) => (ErrorCode::StalePrompt, message),
    api::Error::InvalidRequest(message) => (ErrorCode::InvalidRequest, message),
    api::Error::Rejected(failure) => (ErrorCode::Rejected, serde_json::to_string(&failure).unwrap_or_default()),
    api::Error::NotConnected(message) => (ErrorCode::NotConnected, message),
    api::Error::NotAllowed(message) => (ErrorCode::NotAllowed, message),
    api::Error::Internal(message) => (ErrorCode::Internal, message),
  };
  refusal(code, message)
}

fn invalid(what: String) -> io::Error {
  io::Error::new(ErrorKind::InvalidData, what)
}
