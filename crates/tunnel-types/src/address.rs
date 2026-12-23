/// The host and the port of a gateway address such as `gw.example.com`,
/// `gw.example.com:4443`, `https://gw.example.com:4443/ssl-vpn` or
/// `[2001:db8::1]:443`; the port is 443 when none is named.
pub fn host_port(server: &str) -> (String, u16) {
  const HTTPS: u16 = 443;
  let rest = server.split_once("://").map_or(server, |(_, rest)| rest);
  let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
  let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
  if let Some((host, rest)) = authority
    .strip_prefix('[')
    .and_then(|bracketed| bracketed.split_once(']'))
  {
    let port = rest
      .strip_prefix(':')
      .and_then(|port| port.parse().ok())
      .unwrap_or(HTTPS);
    return (host.to_string(), port);
  }
  match authority.rsplit_once(':') {
    Some((host, port)) if !host.contains(':') => (host.to_string(), port.parse().unwrap_or(HTTPS)),
    _ => (authority.to_string(), HTTPS),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_gateways_port_comes_from_its_address() {
    for (server, host, port) in [
      ("gw.example.com", "gw.example.com", 443),
      ("gw.example.com:4443", "gw.example.com", 4443),
      ("https://gw.example.com:8443/ssl-vpn/", "gw.example.com", 8443),
      ("https://gw.example.com", "gw.example.com", 443),
      ("[2001:db8::1]:10443", "2001:db8::1", 10443),
      ("https://[2001:db8::1]/", "2001:db8::1", 443),
      ("2001:db8::1", "2001:db8::1", 443),
      ("192.0.2.1:not-a-port", "192.0.2.1", 443),
    ] {
      assert_eq!(host_port(server), (host.to_string(), port), "{server}");
    }
  }
}
