//! The requests of the engine against openconnect's, captured by
//! tunnel-compare: equal byte for byte (design §8.7).

mod common;

use gpst_core::{
  ClientOs, Cookie, CoreConfig,
  codec::{http, tunnel_get, xml::STANDARD_TUNNEL_PATH},
  form,
};

/// The client's IPv4 and IPv6 address.
type Addresses = (Option<&'static str>, Option<&'static str>);
/// What the capture's gateway gave the client.
const ADDRESS: Addresses = (Some("10.0.0.2"), None);
/// What it gave the client of an NLB gateway, in the getconfig and then in the
/// `110 ` line.
const NLB_ADDRESSES: [Addresses; 2] = [
  (Some("10.0.0.2"), Some("fd00::2")),
  (Some("10.107.0.108"), Some("fd00:107::108")),
];
/// The HIP report the capture's wrapper wrote.
const REPORT: &[u8] = b"<hip-report name=\"hip-report\"><md5-sum>0123456789abcdef0123456789abcdef</md5-sum>\
<user-name>jdoe</user-name><domain>EXAMPLE</domain><host-name>host</host-name><ip-address>10.0.0.2</ip-address>\
<categories></categories></hip-report>\n";

fn client(name: &str, cookie: Cookie) -> CoreConfig {
  let mut config = CoreConfig::new("{gateway}", cookie);
  config.app_version = "6.3.0-33".into();
  match name {
    "linux" | "client" => config.os_version = "linux".into(),
    "linux-cookie-fields" => {
      config.os_version = "linux".into();
      config.host_id = Some("deadbeef-0000-4000-8000-000000000002".into());
    }
    "windows" => {
      config.client_os = ClientOs::Windows;
      config.os_version = "Microsoft Windows 11 Pro , 64-bit".into();
      config.host_id = Some("deadbeef-0000-4000-8000-000000000001".into());
    }
    "mac" => {
      config.client_os = ClientOs::Mac;
      config.os_version = "Apple Mac OS X 14.5.0".into();
    }
    other => panic!("no client settings for {other}"),
  }
  config
}

fn post(config: &CoreConfig, path: &str, body: &[u8]) -> Vec<u8> {
  http::post(
    &config.host,
    config.port,
    &config.user_agent,
    &http::CookieJar::default(),
    path,
    body,
  )
}

#[test]
fn requests_equal_openconnects_byte_for_byte() {
  let nlb = common::files("nlb", "txt")
    .into_iter()
    .filter(|file| file.ends_with("client.txt"));
  for file in common::files("requests", "txt").into_iter().chain(nlb) {
    let name = file.file_stem().unwrap().to_str().unwrap().to_owned();
    let text = common::read(&file);
    let blocks = common::blocks(&text);
    let (header, requests) = blocks.split_first().unwrap();
    let cookie = header[0].strip_prefix("cookie ").expect("the cookie line first");
    let config = client(&name, Cookie::new(cookie));
    let csd_token = config.cookie.csd_token();
    let nlb = name == "client";
    let mut addresses = if nlb { NLB_ADDRESSES[0] } else { ADDRESS };
    let mut configured = false;
    for request in requests {
      let (title, lines) = request.split_first().unwrap();
      let kind = title.rsplit(' ').next().unwrap();
      let expected = common::unescape(&lines.join("\n"));
      let (address, address6) = addresses;
      let actual = match kind {
        "Getconfig" => {
          let previous = configured.then_some(addresses);
          configured = true;
          post(&config, "ssl-vpn/getconfig.esp", &form::getconfig(&config, previous))
        }
        "HipCheck" => post(
          &config,
          "ssl-vpn/hipreportcheck.esp",
          &form::hip_check(&config.cookie, &csd_token, address, address6),
        ),
        "HipReport" => post(
          &config,
          "ssl-vpn/hipreport.esp",
          &form::hip_report(&config.cookie, REPORT, address, address6).unwrap(),
        ),
        "TunnelGet" => {
          let preferred = nlb.then_some(addresses);
          if nlb {
            addresses = NLB_ADDRESSES[1];
          }
          tunnel_get::request(STANDARD_TUNNEL_PATH, &config.cookie, preferred).to_vec()
        }
        "Logout" => post(&config, "ssl-vpn/logout.esp", &form::logout(&config.cookie)),
        other => panic!("{name}: unknown request {other}"),
      };
      assert_eq!(
        String::from_utf8_lossy(&actual),
        String::from_utf8_lossy(&expected),
        "{name}: {title}"
      );
      assert_eq!(actual, expected, "{name}: {title}");
    }
  }
}
