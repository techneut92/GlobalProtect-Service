//! `GPService2`, wire protocol 6 (design 3.3): JSON in `s` arguments, typed
//! errors under `io.github.techneut92.GPService2.Error`.

use std::sync::Arc;

use gp_protocol::{ConnectAuthRequest, ProbeRequest, PromptAnswer};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;

use super::{Active, Core, Interface, RESTARTING, Refused, sender, state_json};
use crate::api::{self, FEATURES, parse};
use crate::caller::Caller;
use crate::cli::VERSION;

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.techneut92.GPService2.Error")]
pub(crate) enum V6Error {
  #[zbus(error)]
  ZBus(zbus::Error),
  NotAuthorized(String),
  Busy(String),
  NotController(String),
  StalePrompt(String),
  InvalidRequest(String),
  /// The description is the `Failure` JSON.
  Rejected(String),
  NotConnected(String),
  NotAllowed(String),
}

impl From<api::Error> for V6Error {
  fn from(error: api::Error) -> Self {
    match error {
      api::Error::Busy(message) => Self::Busy(message),
      api::Error::NotController(message) => Self::NotController(message),
      api::Error::StalePrompt(message) => Self::StalePrompt(message),
      api::Error::InvalidRequest(message) => Self::InvalidRequest(message),
      api::Error::Rejected(failure) => Self::Rejected(serde_json::to_string(&failure).unwrap_or_default()),
      api::Error::NotConnected(message) => Self::NotConnected(message),
      api::Error::NotAllowed(message) => Self::NotAllowed(message),
      api::Error::Internal(message) => Self::ZBus(zbus::Error::Failure(message)),
    }
  }
}

type Result<T> = std::result::Result<T, V6Error>;

pub(crate) struct Service2 {
  core: Arc<Core>,
}

impl Service2 {
  pub(crate) fn new(core: Arc<Core>) -> Self {
    Self { core }
  }

  async fn admit(&self, header: &Header<'_>) -> Result<(Caller, Active)> {
    self
      .core
      .admit(header, Interface::V6)
      .await
      .map_err(|refused| match refused {
        Refused::Denied => V6Error::NotAuthorized("Not authorised to manage the VPN".into()),
        Refused::Closing => V6Error::Busy(RESTARTING.into()),
      })
  }
}

fn json<T: serde::Serialize>(value: &T) -> Result<String> {
  serde_json::to_string(value).map_err(|e| V6Error::ZBus(zbus::Error::Failure(e.to_string())))
}

#[zbus::interface(name = "io.github.techneut92.GPService2")]
impl Service2 {
  /// Prelogin only: what the server asks for. Never changes the state.
  pub(crate) async fn probe(&self, #[zbus(header)] header: Header<'_>, request: String) -> Result<String> {
    let (caller, _active) = self.admit(&header).await?;
    let request: ProbeRequest = parse(&request, "ProbeRequest")?;
    json(&self.core.api.probe(caller, request).await?)
  }

  /// Start an attempt; the caller becomes its controller.
  pub(crate) async fn connect_auth(&self, #[zbus(header)] header: Header<'_>, request: String) -> Result<u64> {
    let (caller, active) = self.admit(&header).await?;
    let request: ConnectAuthRequest = parse(&request, "ConnectAuthRequest")?;
    Ok(self.core.api.connect_auth(&active.connection, caller, request).await?)
  }

  /// End the attempt: `user` from its controller, `externalRequest` from
  /// anyone else. Without an attempt, nothing happens.
  pub(crate) async fn disconnect(&self, #[zbus(header)] header: Header<'_>) -> Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    Ok(self.core.api.disconnect(sender(&header), caller).await?)
  }

  pub(crate) async fn answer(&self, #[zbus(header)] header: Header<'_>, prompt_id: u64, answer: String) -> Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    // Before the answer is read: who may not answer is told only that.
    self.core.api.controller(sender(&header), None)?;
    let answer: PromptAnswer = parse(&answer, "PromptAnswer")?;
    Ok(self.core.api.answer(sender(&header), caller, prompt_id, answer)?)
  }

  pub(crate) async fn extend_session(&self, #[zbus(header)] header: Header<'_>) -> Result<()> {
    let (_caller, _active) = self.admit(&header).await?;
    Ok(self.core.api.extend_session(sender(&header))?)
  }

  /// The portal cookies `attempt` was issued, once: JSON `SavedSignIn` or
  /// `null`.
  pub(crate) async fn take_issued_sign_in(&self, #[zbus(header)] header: Header<'_>, attempt: u64) -> Result<String> {
    let (_caller, _active) = self.admit(&header).await?;
    json(&self.core.api.take_issued_sign_in(sender(&header), attempt)?)
  }

  /// The full prompt of the current `authRequired`, as JSON `AuthPrompt`.
  pub(crate) async fn prompt_details(&self, #[zbus(header)] header: Header<'_>, prompt_id: u64) -> Result<String> {
    let (_caller, _active) = self.admit(&header).await?;
    json(&self.core.api.prompt_details(sender(&header), prompt_id)?)
  }

  /// The state as JSON `ServiceState`. Another user's attempt is not shown.
  pub(crate) async fn state(&self, #[zbus(header)] header: Header<'_>) -> Result<String> {
    let caller = self.core.identify(&header, Interface::V6).await;
    Ok(state_json(&self.core.api.visible(caller)))
  }

  /// The tunnel's counters as JSON, `null` unless connected or reconnecting.
  pub(crate) async fn statistics(&self, #[zbus(header)] header: Header<'_>) -> Result<String> {
    let caller = self.core.gate.identify(self.core.conn.get(), &header).await.ok();
    json(&self.core.api.statistics(caller).await)
  }

  /// The vpnc-scripts a request may name.
  pub(crate) async fn vpnc_scripts(&self) -> Result<Vec<String>> {
    Ok(self.core.api.vpnc_scripts().await?)
  }

  #[zbus(property(emits_changed_signal = "const"))]
  pub(crate) fn protocol_range(&self) -> (u32, u32) {
    (gp_protocol::v5::PROTOCOL_MIN, gp_protocol::PROTOCOL_MAX)
  }

  /// What this backend can do within its protocol version.
  #[zbus(property(emits_changed_signal = "const"))]
  pub(crate) fn features(&self) -> Vec<&'static str> {
    FEATURES.to_vec()
  }

  #[zbus(property(emits_changed_signal = "const"))]
  pub(crate) fn version(&self) -> String {
    VERSION.to_string()
  }

  #[zbus(signal)]
  pub(crate) async fn state_changed(emitter: &SignalEmitter<'_>, state: &str) -> zbus::Result<()>;
}
