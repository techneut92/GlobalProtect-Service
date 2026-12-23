//! The route to the gateway over the physical interface, which a reconnect after
//! a resume needs. Nothing changes a route on Windows yet, so there is none to
//! capture and none to set again.

#[derive(Clone)]
#[cfg_attr(not(test), expect(dead_code, reason = "no route is captured yet"))]
pub(crate) struct GatewayRoute {
  gw_ip: String,
}

impl GatewayRoute {
  pub fn capture(_gw_ip: &str) -> Option<Self> {
    None
  }

  pub fn reassert(&self) -> bool {
    true
  }

  #[cfg(test)]
  pub(crate) fn fixed(gw_ip: &str, _dev: &str) -> Self {
    Self {
      gw_ip: gw_ip.to_string(),
    }
  }

  #[cfg(test)]
  pub(crate) fn gateway_ip(&self) -> &str {
    &self.gw_ip
  }
}
