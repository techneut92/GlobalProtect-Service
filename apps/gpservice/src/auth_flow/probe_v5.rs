//! The `Probe` of protocol 5: the prelogin of GP Client 1.6.1.

use std::time::Duration;

use gp_protocol::v5;
use gp_protocol::{Failure, FailureKind};
use gpapi::error::ServerTlsErrorKind;
use gpapi::gp_params::GpParams;
use gpapi::portal::{Prelogin, prelogin};
use log::warn;
use tunnel_types::Proxy;
use tunnel_types::settings_file::{Anchor, Requested};

use super::{PROBES, ProbeFailed, probe_within};
use crate::api::Probing;
use crate::compat_v5;
use crate::guard::Vetted;
use crate::proxy;

/// How long a v5 probe may take, so neither a server that never answers nor
/// a token that stops responding keeps the call or another user's connect
/// waiting.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

impl ProbeFailed for v5::ProbeReply {
  fn probe_failed(_kind: FailureKind, message: String, _server: &str) -> Self {
    v5::ProbeReply::Error {
      message,
      cert_needed: false,
    }
  }
}

/// The proxy of a v5 probe: `tunnel.conf` alone says it, and the engine too.
fn v5_proxy(req: &v5::ProbeRequest, settings: &Anchor) -> Result<Option<Proxy>, Failure> {
  let Some(proxy) = proxy::choose(settings, None, Requested::default())? else {
    return Ok(None);
  };
  proxy::allowed(&proxy, req.as_gateway.then_some(&req.server))?;
  Ok(Some(proxy.chosen.proxy))
}

/// The v5 `Probe`: the 1.6.1 prelogin, within [`PROBE_TIMEOUT`]. `probing`
/// goes with the probe's thread, which a blocking token call can keep past
/// the reply.
pub(crate) async fn probe(req: v5::ProbeRequest, vetted: Vetted, settings: Anchor, probing: Probing) -> v5::ProbeReply {
  let server = req.server.clone();
  probe_within(&PROBES, PROBE_TIMEOUT, &server, probing, move || async move {
    match v5_proxy(&req, &settings) {
      Ok(proxy) => v5_prelogin_reply(&req, &vetted, proxy).await,
      Err(failure) => {
        warn!("Refused a probe of {}: {}", req.server, failure.detail);
        v5::ProbeReply::Error {
          message: failure.detail,
          cert_needed: false,
        }
      }
    }
  })
  .await
}

/// The 1.6.1 prelogin parameters of a v5 request.
fn v5_params(vetted: &Vetted, req: &v5::ProbeRequest, proxy: Option<Proxy>) -> GpParams {
  let mut builder = GpParams::builder();
  if let Some(user_agent) = req.user_agent.as_deref() {
    builder.user_agent(user_agent);
  }
  if let Some(os) = &req.os {
    builder.client_os(compat_v5::client_os(os));
  }
  builder
    .os_version(req.os_version.clone())
    .ignore_tls_errors(vetted.ignore_tls_errors)
    .certificate(vetted.certificate_arg())
    .sslkey(vetted.sslkey_arg())
    .key_password(req.key_password.clone())
    .pkcs11_user(vetted.uid)
    .is_gateway(req.as_gateway)
    .proxy(proxy);
  builder.build()
}

async fn v5_prelogin_reply(req: &v5::ProbeRequest, vetted: &Vetted, proxy: Option<Proxy>) -> v5::ProbeReply {
  match prelogin(&req.server, &v5_params(vetted, req, proxy)).await {
    Ok(Prelogin::Saml(saml)) => v5::ProbeReply::Saml {
      saml_request: saml.saml_request().to_string(),
      supports_browser: saml.support_default_browser(),
    },
    Ok(Prelogin::Standard(standard)) => v5::ProbeReply::Standard {
      username_label: standard.label_username().to_string(),
      password_label: standard.label_password().to_string(),
    },
    Err(err) => {
      let message = err.to_string();
      let cert_needed = match ServerTlsErrorKind::from_error(&err) {
        Some(kind) => kind == ServerTlsErrorKind::ClientCertificateRequired,
        None => message.to_lowercase().contains("certificate"),
      };
      v5::ProbeReply::Error { message, cert_needed }
    }
  }
}
