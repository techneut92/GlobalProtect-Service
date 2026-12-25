//! The proxy of a connect (design 3.19), for every request and the tunnel: of
//! `--proxy`, or else of `tunnel.conf`.

use std::{env, ffi::OsString};

use log::{info, warn};
use tunnel_types::{Proxy, WITHOUT_A_PIN, proxy_credentials, settings_file::ChosenProxy};

use super::{ConnectHandler, get_uid};

impl ConnectHandler<'_> {
  /// Settles on the proxy. Fails when it cannot be used, since nothing may go
  /// past it.
  pub(super) fn settle_proxy(&self) -> anyhow::Result<()> {
    let given = self.args.proxy.as_deref().map(|url| {
      let caller = caller(uzers::get_effective_uid(), || get_uid(&None))?;
      let credentials = self.args.proxy_credentials.as_deref();
      proxy_credentials::from_options(url, credentials, caller).map_err(anyhow::Error::msg)
    });
    let (proxy, warnings) =
      ChosenProxy::choose(&self.files.settings, given.transpose()?, true).map_err(anyhow::Error::msg)?;
    for warning in warnings {
      warn!("{warning}");
    }
    match &proxy {
      Some(ChosenProxy { proxy, from }) => {
        info!("The sign-in and the tunnel go through the proxy {proxy} (from {from})")
      }
      None => {
        if let Some(variable) = proxy_variable(|name| env::var_os(name)) {
          info!("{variable} applies to the sign-in only; use --proxy for the tunnel as well");
        }
      }
    }
    self.proxy.replace(proxy);
    Ok(())
  }

  pub(super) fn proxy(&self) -> Option<Proxy> {
    self.proxy.borrow().as_ref().map(|chosen| chosen.proxy.clone())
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
