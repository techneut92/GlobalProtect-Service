//! The rows through a proxy. Without ESP, unless a scenario says otherwise,
//! as no UDP goes through these proxies.

use std::net::{IpAddr, Ipv6Addr};

use super::{disconnect_at, rekey, scenario, secs, with_hip, with_window};
use crate::{
  Answer, At, Fault, Location, RequestKind, Scenario, Setup,
  certs::HOST,
  proxy::{Access, After407, Credentials, ProxyFault, ProxyKind, ProxySetup},
};

/// How long the names are to which the gateway redirects a client. SOCKS5 has
/// one byte for the length.
pub const LONG_NAMES: [usize; 3] = [255, 256, 1100];

const DIGEST: &str = "Digest realm=\"proxy\", nonce=\"00\"";

/// The user name and password of the proxies, with characters that a URL and
/// base64 have a use for: no secret of anyone.
pub fn login() -> Credentials {
  Credentials::new("EXAMPLE\\jdoe", "granite:otter/7%41 \u{e9}@+marble?")
}

/// What the client has instead in `proxy_wrong_password`.
pub fn wrong_login() -> Credentials {
  Credentials::new("EXAMPLE\\jdoe", "copper lantern 93")
}

fn http() -> ProxySetup {
  ProxySetup::new(ProxyKind::Http)
}

fn socks5() -> ProxySetup {
  ProxySetup::new(ProxyKind::Socks5)
}

/// `scenario` through `proxy`, by the name that only the proxy knows.
fn through(mut scenario: Scenario, proxy: ProxySetup) -> Scenario {
  scenario.client.host = Some(HOST.to_owned());
  scenario.client.no_esp = true;
  if let Access::Password(credentials) = &proxy.access {
    scenario.client.proxy_login = Some(credentials.clone());
  }
  scenario.proxy = Some(proxy);
  scenario
}

/// Long enough for a tunnel, some pings and a logout.
fn brief(name: &str, proxy: ProxySetup) -> Scenario {
  through(scenario(name, 3, Setup::tls_only()), proxy)
}

/// One that fails while it sets the tunnel up, at the latest when the 30 s of
/// a request are over.
fn failing(name: &str, proxy: ProxySetup) -> Scenario {
  through(scenario(name, 40, Setup::tls_only()), proxy)
}

/// A HIP check at 8 s and a rekey at 12 s, from a gateway that takes 2 s for
/// the first answer on a connection and wants a HIP report. Neither runs into
/// the other, and the next HIP check comes after the end.
fn working(name: &str, proxy: ProxySetup) -> Scenario {
  let setup = Setup::tls_only()
    .config(rekey(12))
    .fault(super::delay(2))
    .fault(Fault::HipReportNeeded);
  with_hip(through(scenario(name, 15, setup), proxy), 8)
}

fn with_login(mut scenario: Scenario, login: Option<Credentials>) -> Scenario {
  scenario.client.proxy_login = login;
  scenario
}

fn by_host(mut scenario: Scenario, host: &str) -> Scenario {
  scenario.client.host = Some(host.to_owned());
  scenario
}

fn with_esp(mut scenario: Scenario) -> Scenario {
  scenario.client.no_esp = false;
  scenario
}

fn tunnel_closed_at_3_s() -> Fault {
  Fault::CloseTunnel { at: At::secs(3) }
}

/// The gateway closes the tunnel at 3 s, and the proxy takes no password
/// until 8 s.
fn password_refused_once(name: &str, proxy: ProxySetup) -> Scenario {
  let setup = Setup::tls_only().fault(tunnel_closed_at_3_s());
  let refusal = ProxyFault::PasswordRefused {
    from: secs(2),
    until: secs(8),
  };
  let mut scenario = through(scenario(name, 16, setup), proxy.fault(refusal));
  scenario.client.reconnect_timeout = 20;
  with_window(scenario, At::secs(3), Some(At::secs(14)))
}

pub(super) fn scenarios(row: &str) -> Option<Vec<Scenario>> {
  let password = || Access::Password(login());
  let on_ipv6 = |mut proxy: ProxySetup| {
    proxy.ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    proxy
  };
  let scenarios = match row {
    "proxy_http" => vec![
      working(row, http()),
      working("proxy_http_with_a_password", http().access(password())),
    ],
    "proxy_socks5" => vec![
      working(row, socks5()),
      working("proxy_socks5_with_a_password", socks5().access(password())),
    ],
    "proxy_addresses" => vec![
      by_host(brief("proxy_http_for_an_ipv4_address", http()), "127.0.0.1"),
      by_host(brief("proxy_http_for_an_ipv6_address", http()), "[::1]"),
      by_host(brief("proxy_socks5_for_an_ipv4_address", socks5()), "127.0.0.1"),
      by_host(brief("proxy_socks5_for_an_ipv6_address", socks5()), "[::1]"),
      brief("proxy_http_on_ipv6", on_ipv6(http())),
      brief("proxy_socks5_on_ipv6", on_ipv6(socks5())),
    ],
    "proxy_407_forms" => {
      let form = |name, after| brief(name, http().access(password()).after_407(after));
      vec![
        form("proxy_407_in_chunks", After407::StaysChunked),
        form("proxy_407_closes", After407::Closes),
        form(
          "proxy_407_closes_by_proxy_connection",
          After407::ClosesByProxyConnection,
        ),
        form("proxy_407_without_length", After407::StaysWithoutLength),
        form("proxy_407_closes_without_length", After407::ClosesWithoutLength),
        form("proxy_407_closes_unsaid", After407::ClosesUnsaid),
        form("proxy_407_of_http_1_0", After407::ClosesHttp10),
      ]
    }
    "proxy_answer_forms" => {
      let bytewise = |proxy: ProxySetup| proxy.access(password()).fault(ProxyFault::ByteByByte);
      let bound = |bound| socks5().fault(bound);
      let cookie = ProxyFault::Headers(vec!["Set-Cookie: proxy=visited; path=/".to_owned()]);
      vec![
        brief("proxy_http_byte_by_byte", bytewise(http())),
        brief("proxy_socks5_byte_by_byte", bytewise(socks5())),
        brief("proxy_socks5_bound_to_ipv6", bound(ProxyFault::BoundToIpv6)),
        brief(
          "proxy_socks5_bound_to_a_name_of_127",
          bound(ProxyFault::BoundToName(127)),
        ),
        brief(
          "proxy_socks5_bound_to_a_name_of_128",
          bound(ProxyFault::BoundToName(128)),
        ),
        brief(
          "proxy_socks5_bound_to_a_name_of_255",
          bound(ProxyFault::BoundToName(255)),
        ),
        brief(
          "proxy_http_answers_in_http_1_0",
          http().fault(ProxyFault::OpensInHttp10),
        ),
        brief("proxy_http_answers_with_a_cookie", http().fault(cookie)),
      ]
    }
    "proxy_names_another_host" => {
      let refusal = Fault::on_later_connections(RequestKind::Getconfig, Answer::Status(512), Some(1));
      let setup = Setup::tls_only().fault(tunnel_closed_at_3_s()).fault(refusal);
      let proxy = http().fault(ProxyFault::NamesAnotherHost);
      let mut scenario = through(scenario(row, 16, setup), proxy);
      scenario.client.reconnect_timeout = 20;
      vec![with_window(scenario, At::secs(3), Some(At::secs(14)))]
    }
    "proxy_redirected_to_a_long_name" => {
      let scenarios = LONG_NAMES.map(|len| {
        let host = "n".repeat(len);
        let answer = Answer::Redirect(Location::ThisPort {
          host: host.clone(),
          path: "/".to_owned(),
        });
        let redirect = Fault::on_later_connections(RequestKind::Getconfig, answer, None);
        let setup = Setup::tls_only().fault(tunnel_closed_at_3_s()).fault(redirect);
        let proxy = socks5().fault(ProxyFault::CannotFind(host));
        let mut scenario = through(
          scenario(&format!("proxy_redirected_to_a_name_of_{len}"), 16, setup),
          proxy,
        );
        scenario.client.reconnect_timeout = 5;
        with_window(scenario, At::secs(3), None)
      });
      scenarios.to_vec()
    }
    "proxy_bytes_behind_the_answer" => {
      let bytes = |bytes: &[u8]| ProxyFault::BytesBehindTheAnswer(bytes.to_vec());
      let length = ProxyFault::Headers(vec!["Content-Length: 5".to_owned()]);
      vec![
        failing("proxy_http_bytes_behind_the_answer", http().fault(bytes(b"hello"))),
        failing("proxy_socks5_bytes_behind_the_answer", socks5().fault(bytes(b"hello"))),
        failing(
          "proxy_http_body_behind_the_answer",
          http().fault(length).fault(bytes(b"hello")),
        ),
      ]
    }
    "proxy_wrong_password" => vec![
      with_login(
        failing("proxy_http_wrong_password", http().access(password())),
        Some(wrong_login()),
      ),
      with_login(
        failing("proxy_socks5_wrong_password", socks5().access(password())),
        Some(wrong_login()),
      ),
    ],
    "proxy_asks_for_a_login" => vec![
      with_login(
        failing("proxy_http_asks_for_a_password", http().access(password())),
        None,
      ),
      with_login(
        failing("proxy_socks5_asks_for_a_password", socks5().access(password())),
        None,
      ),
      with_login(
        failing(
          "proxy_http_asks_for_ntlm_or_digest",
          http().access(Access::Nobody).schemes(&["NTLM", DIGEST]),
        ),
        Some(login()),
      ),
      with_login(
        failing("proxy_socks5_takes_no_method", socks5().access(Access::Nobody)),
        Some(login()),
      ),
      brief(
        "proxy_http_asks_for_basic_among_others",
        http()
          .access(password())
          .schemes(&["Negotiate", "NTLM", DIGEST, "Basic"]),
      ),
    ],
    "proxy_refuses" => {
      let refuses = |code| ProxyFault::Refuses { code };
      vec![
        failing("proxy_http_answers_502", http().fault(refuses(502))),
        failing("proxy_socks5_answers_5", socks5().fault(refuses(5))),
      ]
    }
    "proxy_closes" => vec![
      failing("proxy_http_closes_at_accept", http().fault(ProxyFault::ClosedAtAccept)),
      failing(
        "proxy_socks5_closes_at_accept",
        socks5().fault(ProxyFault::ClosedAtAccept),
      ),
      failing(
        "proxy_http_closes_at_the_request",
        http().fault(ProxyFault::ClosedAtRequest),
      ),
      failing(
        "proxy_socks5_closes_at_the_request",
        socks5().fault(ProxyFault::ClosedAtRequest),
      ),
    ],
    "proxy_silent" => {
      let silent = |proxy: ProxySetup| proxy.fault(ProxyFault::Silent);
      vec![
        failing("proxy_http_silent", silent(http())),
        failing("proxy_socks5_silent", silent(socks5())),
        disconnect_at(failing("proxy_http_silent_and_a_disconnect", silent(http())), 2),
        disconnect_at(failing("proxy_socks5_silent_and_a_disconnect", silent(socks5())), 2),
      ]
    }
    "proxy_gone_for_18_s" => {
      let (from, until) = (secs(3), secs(21));
      let proxy = http().access(password()).fault(ProxyFault::Gone { from, until });
      vec![with_window(
        through(scenario(row, 36, Setup::tls_only()), proxy),
        At::Start(from),
        Some(At::Start(until)),
      )]
    }
    "proxy_password_refused_once" => vec![
      password_refused_once("proxy_http_password_refused_once", http().access(password())),
      password_refused_once("proxy_socks5_password_refused_once", socks5().access(password())),
    ],
    "proxy_esp" => {
      let esp = |name: &str, proxy| with_esp(through(scenario(name, 9, Setup::default()), proxy));
      let mut closed = socks5();
      closed.swallows_datagrams = false;
      vec![esp(row, http()), esp("proxy_esp_port_closed", closed)]
    }
    _ => return None,
  };
  Some(scenarios)
}
