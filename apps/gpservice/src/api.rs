//! What the service does for its callers, whatever carries the calls: the
//! methods of protocol 6 on the one attempt state, and who may do what with
//! it (design 3.3). A front, such as [`crate::dbus`], says who calls and
//! translates.
//!
//! The service serves one user at a time, as 1.6.1 did: while a user's
//! attempt runs, only that user and root may end it or read its state, and
//! another user's sign-in or probe is refused, as it is while another user's
//! probe runs. The connection that started the attempt controls it: only that
//! one answers its prompts and gets its secrets, and when it goes away the
//! attempt ends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use gp_protocol::{
  AuthCredential, AuthPrompt, ConnectAuthRequest, DisconnectReason, Failure, ProbeReply, ProbeRequest, PromptAnswer,
  SavedSignIn, ServiceState, TunnelStatistics, VpnState,
};
use log::{info, warn};
use serde::de::DeserializeOwned;
use tunnel_types::settings_file::Anchor;

use crate::attempt::{AnswerError, AttemptFlags, AttemptInput, ExtendError, Machine, Request};
use crate::auth_flow;
use crate::caller::Caller;
use crate::guard::{self, Refusal, Rejection};

#[cfg(test)]
mod tests;

/// What this backend can do within its protocol version.
pub(crate) const FEATURES: [&str; 2] = [gp_protocol::features::TUNNEL_ENGINE, gp_protocol::features::PROXY];
pub(crate) const IN_USE: &str = "Another user is using the VPN. Try again once their connection has ended.";

/// Why a call failed, by the names of protocol 6. The front itself refuses a
/// caller that it does not admit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
  Busy(String),
  NotController(String),
  StalePrompt(String),
  InvalidRequest(String),
  Rejected(Failure),
  NotConnected(String),
  NotAllowed(String),
  /// A fault of the service, which the protocol has no name for.
  Internal(String),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

impl From<Refusal> for Error {
  fn from(refusal: Refusal) -> Self {
    match refusal {
      Refusal::Rejected(failure) => Self::Rejected(failure),
      Refusal::Invalid(message) => Self::InvalidRequest(message),
    }
  }
}

fn in_use() -> Error {
  Error::Busy(IN_USE.into())
}

fn running() -> Error {
  Error::Busy("An attempt is running".into())
}

fn unchecked() -> Error {
  Error::Internal("request check failed".into())
}

/// The `kind` of request in a JSON text. The error repeats nothing of it.
pub(crate) fn parse<T: DeserializeOwned>(request: &str, kind: &str) -> Result<T> {
  serde_json::from_str(request).map_err(|e| {
    Error::InvalidRequest(format!(
      "invalid {kind}: {:?} at line {} column {}",
      e.classify(),
      e.line(),
      e.column()
    ))
  })
}

/// Refuse an answer with a control character in what reaches a server.
fn plain_answer(answer: &PromptAnswer) -> std::result::Result<(), Rejection> {
  match answer {
    PromptAnswer::Gateway { address } => guard::plain("gateway", address),
    PromptAnswer::Credential {
      credential: AuthCredential::Password { username, .. } | AuthCredential::Saml { username, .. },
    } => guard::plain("username", username),
    _ => Ok(()),
  }
}

/// The uid that started the attempt the state describes, which changes only
/// while no other user's attempt runs, the connection that started it, the
/// probes running, by uid, and the connections that may start an attempt.
///
/// An attempt starts under the lock on this. So what is decided under it about
/// the attempt that runs has to be done under it as well, or name the attempt.
#[derive(Default)]
pub(crate) struct Clients {
  pub owner: Option<u32>,
  /// The connection that started the last attempt, and that attempt.
  pub controller: Option<(String, u64)>,
  /// The controller whose going away ends its attempt; an explicit
  /// `Disconnect` stops the watch.
  pub watched: Option<String>,
  pub probing: HashMap<u32, usize>,
  pub connections: Vec<Arc<str>>,
}

impl Clients {
  /// Whether a user other than `uid` has an attempt (`busy`) or a probe
  /// running. Either can keep a PKCS#11 token unlocked for the whole
  /// process, so two users never overlap.
  fn used_by_other(&self, uid: u32, busy: bool) -> bool {
    (busy && self.owner.is_some_and(|owner| owner != uid)) || self.probing.keys().any(|&other| other != uid)
  }

  /// Whether `caller` may read the state: its user started the attempt it
  /// describes, or it is root.
  fn sees(&self, caller: Caller) -> bool {
    caller.privileged() || self.owner == Some(caller.uid)
  }

  /// Whether `caller` may act on the attempt: none runs, or `caller`
  /// [`sees`](Self::sees) it.
  pub(crate) fn controls(&self, caller: Caller, busy: bool) -> bool {
    !busy || self.sees(caller)
  }

  fn is_controller(&self, name: &str, attempt: Option<u64>) -> bool {
    self
      .controller
      .as_ref()
      .is_some_and(|(controller, of)| controller == name && attempt.is_none_or(|attempt| attempt == *of))
  }
}

/// The connection of a caller, which may start attempts until this drops or
/// [`Api::gone`] is told its name. The front makes it before a call of the
/// connection runs, and before it asks the system who calls: a `gone` that came
/// sooner would be missed. An attempt runs on when this drops.
pub(crate) struct Connection {
  clients: Arc<Mutex<Clients>>,
  name: Arc<str>,
}

impl Drop for Connection {
  fn drop(&mut self) {
    let mut clients = self.clients.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    clients.connections.retain(|other| !Arc::ptr_eq(other, &self.name));
  }
}

/// A probe counted in [`Clients::probing`] until it drops, with the probe's
/// thread: [`auth_flow::probe_target`] takes it, so the call cannot keep it.
pub(crate) struct Probing {
  clients: Arc<Mutex<Clients>>,
  uid: u32,
}

impl Drop for Probing {
  fn drop(&mut self) {
    let mut clients = self.clients.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(count) = clients.probing.get_mut(&self.uid) {
      *count -= 1;
      if *count == 0 {
        clients.probing.remove(&self.uid);
      }
    }
  }
}

/// Why an attempt did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotStarted {
  /// Another user's attempt or probe runs.
  InUse,
  /// An attempt runs.
  Busy,
  /// The connection went away.
  Gone,
}

/// The calls, each from an admitted caller but for `visible`, `statistics` and
/// `vpnc_scripts`. `name` is the caller's connection, by a name that no other
/// one gets.
pub(crate) struct Api {
  pub machine: Machine,
  clients: Arc<Mutex<Clients>>,
  /// The calls can come from another runtime.
  pub tokio: tokio::runtime::Handle,
  /// Where `tunnel.conf` is, for the probes.
  pub settings: Anchor,
}

impl Api {
  pub(crate) fn new(machine: Machine, settings: Anchor) -> Self {
    Self {
      machine,
      clients: Arc::default(),
      tokio: tokio::runtime::Handle::current(),
      settings,
    }
  }

  pub(crate) fn clients(&self) -> MutexGuard<'_, Clients> {
    self.clients.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  pub(crate) fn connection(&self, name: &str) -> Connection {
    let name = Arc::<str>::from(name);
    self.clients().connections.push(Arc::clone(&name));
    Connection {
      clients: Arc::clone(&self.clients),
      name,
    }
  }

  /// Prelogin only: what the server asks for. Never changes the state.
  pub(crate) async fn probe(&self, caller: Caller, request: ProbeRequest) -> Result<ProbeReply> {
    let probing = self.start_probe(caller).ok_or_else(in_use)?;
    let target = self
      .vet(move || guard::vet_target(&request.target, caller).map(|()| request.target))
      .await
      .ok_or_else(unchecked)??;
    self
      .tokio
      .spawn(auth_flow::probe_target(target, caller, self.settings.clone(), probing))
      .await
      .map_err(|e| Error::Internal(format!("probe task failed: {e}")))
  }

  /// Start an attempt; the caller becomes its controller.
  pub(crate) async fn connect_auth(
    &self,
    from: &Connection,
    caller: Caller,
    request: ConnectAuthRequest,
  ) -> Result<u64> {
    if self.machine.active().is_some() {
      return Err(running());
    }
    let request = self
      .vet(move || {
        let mut request = request;
        guard::vet_sign_in(&mut request, caller).map(|()| request)
      })
      .await
      .ok_or_else(unchecked)??;
    let input = AttemptInput {
      request: Request::SignIn(Box::new(request)),
      flags: AttemptFlags::default(),
      caller,
    };
    self.start(from, caller, input).map_err(|not| match not {
      NotStarted::InUse => in_use(),
      NotStarted::Busy => running(),
      NotStarted::Gone => Error::NotController("The connection of the caller is gone".into()),
    })
  }

  /// End the attempt: `user` from its controller, `externalRequest` from
  /// anyone else of its user or root. Without an attempt, nothing happens.
  pub(crate) async fn disconnect(&self, name: &str, caller: Caller) -> Result<()> {
    if let Some((attempt, reason)) = self.may_end(name, caller)? {
      self.machine.end(attempt, reason).await;
    }
    Ok(())
  }

  /// The attempt that a disconnect from `caller` ends, and as what.
  fn may_end(&self, name: &str, caller: Caller) -> Result<Option<(u64, DisconnectReason)>> {
    let mut clients = self.clients();
    if !clients.controls(caller, self.machine.busy()) {
      warn!("refused a disconnect from {caller} of another user's attempt");
      return Err(Error::NotController(IN_USE.into()));
    }
    clients.watched = None;
    let reason = if clients.is_controller(name, None) {
      DisconnectReason::User
    } else {
      DisconnectReason::ExternalRequest
    };
    Ok(self.machine.active().map(|attempt| (attempt, reason)))
  }

  pub(crate) fn answer(&self, name: &str, caller: Caller, prompt_id: u64, answer: PromptAnswer) -> Result<()> {
    self.controller(name, None)?;
    plain_answer(&answer).map_err(|err| {
      warn!("rejected an answer from {caller}: {}", err.logged());
      Error::InvalidRequest(err.to_string())
    })?;
    self.machine.answer(prompt_id, answer).map_err(|err| match err {
      AnswerError::Stale => stale(prompt_id),
      AnswerError::Invalid => Error::InvalidRequest(format!("The answer does not fit prompt {prompt_id}")),
    })
  }

  pub(crate) fn extend_session(&self, name: &str) -> Result<()> {
    self.controller(name, None)?;
    self.machine.extend().map_err(|err| match err {
      ExtendError::NotConnected => Error::NotConnected("No tunnel is up".into()),
      ExtendError::NotAllowed => Error::NotAllowed("The portal does not allow extending this session".into()),
      ExtendError::Busy => Error::Busy("An extension is running".into()),
    })
  }

  /// The portal cookies `attempt` was issued, once.
  pub(crate) fn take_issued_sign_in(&self, name: &str, attempt: u64) -> Result<Option<SavedSignIn>> {
    self.controller(name, Some(attempt))?;
    Ok(self.machine.take_issued(attempt))
  }

  /// The full prompt of the current `authRequired`.
  pub(crate) fn prompt_details(&self, name: &str, prompt_id: u64) -> Result<AuthPrompt> {
    self.controller(name, None)?;
    self.machine.prompt_details(prompt_id).map_err(|_| stale(prompt_id))
  }

  /// The state as `caller` may see it: another user's attempt is not shown.
  pub(crate) fn visible(&self, caller: Option<Caller>) -> ServiceState {
    if let Some(_clients) = self.seen_by(caller) {
      self.machine.current()
    } else {
      ServiceState {
        attempt: 0,
        state: VpnState::Disconnected {
          reason: DisconnectReason::Idle,
        },
      }
    }
  }

  /// The tunnel's counters, `None` unless connected or reconnecting.
  pub(crate) async fn statistics(&self, caller: Option<Caller>) -> Option<TunnelStatistics> {
    let attempt = {
      let _clients = self.seen_by(caller)?;
      self.machine.active()?
    };
    let machine = self.machine.clone();
    let counters = self.tokio.spawn_blocking(move || machine.statistics(attempt));
    counters.await.ok().flatten()
  }

  /// The vpnc-scripts a request may name.
  pub(crate) async fn vpnc_scripts(&self) -> Result<Vec<String>> {
    let scripts = self.tokio.spawn_blocking(guard::vpnc_scripts);
    scripts
      .await
      .map_err(|_| Error::Internal("listing the scripts failed".into()))
  }

  /// The connection `name` went away without a call to tell: a GUI that
  /// crashed or was killed. When it controls the attempt, that ends; whether
  /// it did. A call of it that still runs starts none any more.
  pub(crate) async fn gone(&self, name: &str) -> bool {
    let lost = {
      let mut clients = self.clients();
      clients.connections.retain(|other| **other != *name);
      let watched = clients.watched.take_if(|watched| watched == name);
      watched.and(clients.controller.as_ref()).map(|(_, attempt)| *attempt)
    };
    match lost {
      Some(attempt) => self.machine.end(attempt, DisconnectReason::ControllerLost).await,
      None => false,
    }
  }

  /// No attempt starts any more for the connections that there are.
  #[cfg(windows)]
  pub(crate) fn close(&self) {
    self.clients().connections.clear();
  }

  /// Start an attempt for `caller`: its user becomes the owner, whose
  /// callers receive the state, and its connection the controller.
  pub(crate) fn start(
    &self,
    from: &Connection,
    caller: Caller,
    input: AttemptInput,
  ) -> std::result::Result<u64, NotStarted> {
    // Held over the start, so that the first state already has its owner.
    let mut clients = self.clients();
    if !clients.connections.iter().any(|there| Arc::ptr_eq(there, &from.name)) {
      info!("The connection {} went away before its attempt started", from.name);
      return Err(NotStarted::Gone);
    }
    if clients.used_by_other(caller.uid, self.machine.busy()) {
      warn!("refused a sign-in from {caller} while another user uses the VPN");
      return Err(NotStarted::InUse);
    }
    let attempt = self.machine.begin(input).map_err(|_| NotStarted::Busy)?;
    clients.owner = Some(caller.uid);
    clients.controller = Some((from.name.to_string(), attempt));
    clients.watched = Some(from.name.to_string());
    Ok(attempt)
  }

  /// Count a probe from `caller` until the returned guard drops. Refused
  /// while another user uses the VPN.
  pub(crate) fn start_probe(&self, caller: Caller) -> Option<Probing> {
    let mut clients = self.clients();
    if clients.used_by_other(caller.uid, self.machine.busy()) {
      warn!("refused a probe from {caller} while another user uses the VPN");
      return None;
    }
    *clients.probing.entry(caller.uid).or_default() += 1;
    Some(Probing {
      clients: Arc::clone(&self.clients),
      uid: caller.uid,
    })
  }

  /// Run `check` on tokio's blocking pool: the checks open caller paths,
  /// which can stall (e.g. on a FUSE mount the caller serves), and must not
  /// hold up the other calls.
  pub(crate) async fn vet<T: Send + 'static, E: Send + 'static>(
    &self,
    check: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
  ) -> Option<std::result::Result<T, E>> {
    self.tokio.spawn_blocking(check).await.ok()
  }

  /// Fails unless the connection `name` started `attempt`, or the current one.
  pub(crate) fn controller(&self, name: &str, attempt: Option<u64>) -> Result<()> {
    let attempt = attempt.or_else(|| Some(self.machine.current().attempt));
    if self.clients().is_controller(name, attempt) {
      Ok(())
    } else {
      Err(Error::NotController(
        "Only the caller that started the attempt may do this".into(),
      ))
    }
  }

  /// The lock, if `caller` may read the state: as long as it is held, the
  /// state stays that of an attempt which `caller` may see.
  fn seen_by(&self, caller: Option<Caller>) -> Option<MutexGuard<'_, Clients>> {
    let clients = self.clients();
    caller.is_some_and(|caller| clients.sees(caller)).then_some(clients)
  }
}

fn stale(prompt_id: u64) -> Error {
  Error::StalePrompt(format!("Prompt {prompt_id} is not the current one"))
}
