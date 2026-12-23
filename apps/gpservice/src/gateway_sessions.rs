//! The ledger of issued gateway sessions (design 3.7, invariant 3): each
//! cookie a gateway login issues is registered at once and then either handed
//! to the tunnel, whose engine logs it out itself, or logged out here within
//! [`LOGOUT_LIMIT`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::future::BoxFuture;
use gp_protocol::Secret;
use gpapi::gateway::gateway_logout;
use log::{info, warn};

use crate::attempt::LOGOUT_LIMIT;
use crate::auth_flow::Client;

/// One gateway session: the cookie and how to end it.
pub(crate) struct Ticket {
  gateway: String,
  cookie: Secret,
  /// Who signed in for it. `None` for a cookie the caller brought (the v5
  /// `Connect`), which the service did not issue and never ends.
  client: Option<Arc<Client>>,
  handed: AtomicBool,
  ended: bool,
}

impl Ticket {
  /// A session a gateway login issued for the service.
  pub(crate) fn issued(gateway: &str, cookie: String, client: Arc<Client>) -> Self {
    Self {
      gateway: gateway.to_string(),
      cookie: Secret::new(cookie),
      client: Some(client),
      handed: AtomicBool::new(false),
      ended: false,
    }
  }

  /// A cookie the caller signed in for itself.
  pub(crate) fn given(gateway: &str, cookie: &str) -> Self {
    Self {
      gateway: gateway.to_string(),
      cookie: Secret::new(cookie),
      client: None,
      handed: AtomicBool::new(false),
      ended: false,
    }
  }

  pub(crate) fn gateway(&self) -> &str {
    &self.gateway
  }

  pub(crate) fn cookie(&self) -> &str {
    self.cookie.expose()
  }

  /// The tunnel connected with the cookie and now owns its logout.
  pub(crate) fn hand_over(&self) {
    if !self.handed.swap(true, Ordering::SeqCst) && self.client.is_some() {
      info!("The session on {} now belongs to the tunnel", self.gateway);
    }
  }

  pub(crate) fn handed(&self) -> bool {
    self.handed.load(Ordering::SeqCst)
  }

  /// Ends the session unless the tunnel owns it or the service did not
  /// issue it. The caller bounds the future to [`LOGOUT_LIMIT`].
  pub(crate) fn logout(mut self) -> BoxFuture<'static, ()> {
    self.ended = true;
    match self.ending() {
      Some(logout) => logout,
      None => Box::pin(async {}),
    }
  }

  fn ending(&self) -> Option<BoxFuture<'static, ()>> {
    let client = Arc::clone(self.client.as_ref().filter(|_| !self.handed())?);
    let gateway = self.gateway.clone();
    let cookie = self.cookie.clone();
    Some(Box::pin(async move {
      match gateway_logout(&gateway, cookie.expose(), &client.logout_params()).await {
        Ok(()) => info!("Logged out the unused session on {gateway}"),
        Err(err) => warn!("Gateway logout of {gateway} failed: {err:#}"),
      }
    }))
  }
}

/// A session dropped without a logout, such as inside a sign-in the runner
/// dropped, is logged out on the runtime it was dropped on.
impl Drop for Ticket {
  fn drop(&mut self) {
    if self.ended {
      return;
    }
    let Some(logout) = self.ending() else {
      return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
      warn!("The unused session on {} was left to expire: no runtime", self.gateway);
      return;
    };
    let gateway = self.gateway.clone();
    runtime.spawn(async move {
      if tokio::time::timeout(LOGOUT_LIMIT, logout).await.is_err() {
        warn!("The logout of the unused session on {gateway} did not finish within {LOGOUT_LIMIT:?}");
      }
    });
  }
}

impl std::fmt::Debug for Ticket {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Ticket")
      .field("gateway", &self.gateway)
      .field("issued", &self.client.is_some())
      .field("handed", &self.handed())
      .finish_non_exhaustive()
  }
}
