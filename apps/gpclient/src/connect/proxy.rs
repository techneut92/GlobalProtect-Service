//! The proxy of a connect (design 3.19), for every request and the tunnel: of
//! `--proxy`, or else of `tunnel.conf`.

use std::{env, ffi::OsString, fmt};

use log::{info, warn};
use tunnel_types::{
  Proxy, WITHOUT_A_PIN, proxy_credentials,
  settings_file::{AttemptProxy, Choice},
};

use super::{ConnectHandler, get_uid};

/// The engine of the gateway cannot use the proxy, and this is the line about
/// it. Neither another sign-in nor the server as a gateway would help.
#[derive(Debug)]
pub(super) struct ProxyRefused(pub(super) String);

impl fmt::Display for ProxyRefused {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for ProxyRefused {}

impl ConnectHandler<'_> {
  /// Settles on the proxy. Fails when it cannot be used or no engine that the
  /// connect can get takes one, since nothing may go past it.
  pub(super) fn settle_proxy(&self) -> anyhow::Result<()> {
    let given = self.args.proxy.as_deref().map(|url| {
      let caller = caller(uzers::get_effective_uid(), || get_uid(&None))?;
      let credentials = self.args.proxy_credentials.as_deref();
      proxy_credentials::from_options(url, credentials, caller).map_err(anyhow::Error::msg)
    });
    let (proxy, warnings) =
      AttemptProxy::choose(&self.files.settings, given.transpose()?, self.requested()).map_err(anyhow::Error::msg)?;
    for warning in warnings {
      warn!("{warning}");
    }
    match &proxy {
      Some(AttemptProxy { chosen, .. }) => info!(
        "The sign-in and the tunnel go through the proxy {} (from {})",
        chosen.proxy, chosen.from
      ),
      None => {
        if let Some(variable) = proxy_variable(|name| env::var_os(name)) {
          info!("{variable} applies to the sign-in only; use --proxy for the tunnel as well");
        }
      }
    }
    self.proxy.replace(proxy);
    self.proxy_allowed(self.args.as_gateway.then_some(&self.args.server))
  }

  pub(super) fn proxy(&self) -> Option<Proxy> {
    self.proxy.borrow().as_ref().map(|proxy| proxy.chosen.proxy.clone())
  }

  /// Fails when the engine for `gateway` cannot use the proxy, or without a
  /// gateway, when none of them can.
  pub(super) fn proxy_allowed(&self, gateway: Option<&str>) -> anyhow::Result<()> {
    self.refused(|proxy| proxy.refusal(gateway))
  }

  /// The same for the engine that the tunnel is about to start on.
  pub(super) fn proxy_fits(&self, choice: &Choice) -> anyhow::Result<()> {
    self.refused(|proxy| choice.refusal(&proxy.chosen))
  }

  fn refused(&self, by: impl FnOnce(&AttemptProxy) -> Option<String>) -> anyhow::Result<()> {
    let refusal = self.proxy.borrow().as_ref().and_then(by);
    refusal.map_or(Ok(()), |refusal| Err(ProxyRefused(refusal).into()))
  }

  /// What to say when the tunnel, with this pin of the sign-in, refuses the
  /// certificate of the gateway.
  pub(super) fn certificate_hint(&self, pin: Option<&str>) -> Option<&'static str> {
    (self.proxy.borrow().is_some() && pin.is_none()).then_some(WITHOUT_A_PIN)
  }
}

/// Who has to own the file of `--proxy-credentials`, unless root does: with
/// sudo, the user who ran it.
fn caller(effective: u32, behind_sudo: impl FnOnce() -> anyhow::Result<u32>) -> anyhow::Result<u32> {
  if effective == 0 { behind_sudo() } else { Ok(effective) }
}

/// The variable by which the sign-in finds a proxy, as reqwest looks for one:
/// the first of a pair that is set counts, also when it is empty.
fn proxy_variable(value: impl Fn(&str) -> Option<OsString>) -> Option<&'static str> {
  let variables = [["HTTPS_PROXY", "https_proxy"], ["ALL_PROXY", "all_proxy"]];
  variables.into_iter().find_map(|pair| {
    let (name, value) = pair.into_iter().find_map(|name| Some((name, value(name)?)))?;
    (!value.is_empty()).then_some(name)
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_owner_of_the_credentials_is_the_user_behind_sudo() {
    assert_eq!(caller(0, || Ok(1000)).unwrap(), 1000);
    assert_eq!(caller(0, || Ok(0)).unwrap(), 0, "root itself");
    assert_eq!(caller(1000, || panic!("nobody ran sudo")).unwrap(), 1000);
  }

  #[test]
  fn the_variable_of_the_sign_in_is_the_one_that_reqwest_takes() {
    let set = |names: &'static [&str]| move |name: &str| names.contains(&name).then(|| OsString::from("x"));
    assert_eq!(
      proxy_variable(set(&["ALL_PROXY", "https_proxy", "HTTPS_PROXY"])),
      Some("HTTPS_PROXY")
    );
    assert_eq!(proxy_variable(set(&["all_proxy", "https_proxy"])), Some("https_proxy"));
    assert_eq!(proxy_variable(set(&["all_proxy"])), Some("all_proxy"));
    assert_eq!(
      proxy_variable(set(&["http_proxy", "NO_PROXY"])),
      None,
      "a sign-in is over TLS"
    );
    assert_eq!(proxy_variable(|_| Some(OsString::new())), None);
    let emptied =
      |name: &str| (name != "ALL_PROXY").then(|| OsString::from(if name == "HTTPS_PROXY" { "" } else { "x" }));
    assert_eq!(proxy_variable(emptied), Some("all_proxy"));
  }
}
