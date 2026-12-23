//! openconnect as a [`Link`]: what a [`TunnelSpec`] is for it, and a [`Vpn`]
//! behind gpservice's trait.

use std::sync::Arc;

use openconnect::{Vpn, VpnBuilder};
use tunnel_types::{Configuration, ConnectEnd, PeerCertRejection, Statistics, Transport};

use crate::vpn_task::{Link, OnConnected, Openconnect, TunnelSpec, scoped_dns_domains};

impl Link for Vpn {
  fn connect(&self, on_connected: OnConnected) -> ConnectEnd {
    Vpn::connect(self, on_connected)
  }

  fn set_on_reconnected(&self, callback: Box<dyn Fn() + Send + Sync>) {
    Vpn::set_on_reconnected(self, callback);
  }

  fn set_on_transport_changed(&self, callback: Box<dyn Fn(Transport) + Send + Sync>) {
    Vpn::set_on_transport_changed(self, callback);
  }

  fn disconnect(&self) {
    Vpn::disconnect(self);
  }

  fn pause(&self) {
    Vpn::pause(self);
  }

  fn configuration(&self) -> Option<Configuration> {
    Vpn::configuration(self)
  }

  fn transport(&self) -> Option<Transport> {
    Vpn::transport(self)
  }

  fn statistics(&self) -> Option<Statistics> {
    Vpn::statistics(self)
  }

  fn last_error_line(&self) -> Option<String> {
    Vpn::last_error_line(self)
  }

  fn peer_cert_rejection(&self) -> Option<PeerCertRejection> {
    Vpn::peer_cert_rejection(self)
  }
}

/// The openconnect settings of `spec`.
pub(crate) fn vpn_builder(spec: &TunnelSpec) -> VpnBuilder {
  let vetted = &spec.vetted;
  Vpn::builder(&spec.gateway, spec.cookie.expose())
    .script(vetted.vpnc_script.clone())
    .user_agent(spec.user_agent.clone())
    .os(spec.os.clone())
    .os_version(spec.os_version.clone())
    .client_version(spec.client_version.clone())
    .certificate(vetted.certificate_arg())
    .sslkey(vetted.sslkey_arg())
    .key_password(spec.key_password.as_ref().map(|password| password.expose().to_string()))
    .hip(spec.hip)
    .csd_uid(vetted.uid)
    .csd_wrapper(vetted.csd_wrapper.clone())
    .ignore_tls_errors(vetted.ignore_tls_errors)
    .reconnect_timeout(spec.reconnect_timeout)
    .mtu(spec.mtu)
    .disable_ipv6(spec.disable_ipv6)
    .no_dtls(spec.no_dtls)
    .local_hostname(spec.local_hostname.clone())
    .dpd_interval(spec.dpd_interval)
    .no_xmlpost(spec.no_xmlpost)
    .dns_domains(scoped_dns_domains(&spec.dns_domains))
    .gateway_ip_family(spec.gateway_ip_family)
    .peer_cert_pin(spec.peer_cert_pin.clone())
    .host_id(spec.host_id.clone())
}

/// Builds the tunnels of openconnect.
pub(crate) struct Library;

impl Openconnect for Library {
  fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String> {
    // `launch` refuses it before; without this it would connect past the proxy.
    if spec.proxy.is_some() {
      return Err("openconnect cannot use a proxy".to_string());
    }
    let vpn = vpn_builder(spec).build().map_err(|err| err.to_string())?;
    Ok(Arc::new(vpn))
  }
}
