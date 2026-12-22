//! The requests of the engine against openconnect's, captured by
//! tunnel-compare: equal byte for byte (design §8.7).

mod common;

use gpst_core::{
  ClientOs, Cookie, CoreConfig,
  codec::{http, tunnel_get, xml::STANDARD_TUNNEL_PATH},
  form,
};

/// The address the capture's gateway gave the client.
const ADDRESS: &str = "10.0.0.2";
/// The HIP report the capture's wrapper wrote.
const REPORT: &[u8] = b"<hip-report name=\"hip-report\"><md5-sum>0123456789abcdef0123456789abcdef</md5-sum>\
<user-name>jdoe</user-name><domain>EXAMPLE</domain><host-name>host</host-name><ip-address>10.0.0.2</ip-address>\
<categories></categories></hip-report>\n";

fn client(name: &str, cookie: Cookie) -> CoreConfig {
  let mut config = CoreConfig::new("{gateway}", cookie);
  config.app_version = "6.3.0-33".into();
  match name {
    "linux" => config.os_version = "linux".into(),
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
  for file in common::files("requests", "txt") {
    let name = file.file_stem().unwrap().to_str().unwrap().to_owned();
    let text = common::read(&file);
    let blocks = common::blocks(&text);
    let (header, requests) = blocks.split_first().unwrap();
    let cookie = header[0].strip_prefix("cookie ").expect("the cookie line first");
    let config = client(&name, Cookie::new(cookie));
    let csd_token = config.cookie.csd_token();
    let mut configured = false;
    for request in requests {
      let (title, lines) = request.split_first().unwrap();
      let kind = title.rsplit(' ').next().unwrap();
      let expected = common::unescape(&lines.join("\n"));
      let address = Some(ADDRESS);
      let actual = match kind {
        "Getconfig" => {
          let previous = configured.then_some((address, None));
          configured = true;
          post(&config, "ssl-vpn/getconfig.esp", &form::getconfig(&config, previous))
        }
        "HipCheck" => post(
          &config,
          "ssl-vpn/hipreportcheck.esp",
          &form::hip_check(&config.cookie, &csd_token, address, None),
        ),
        "HipReport" => post(
          &config,
          "ssl-vpn/hipreport.esp",
          &form::hip_report(&config.cookie, REPORT, address, None).unwrap(),
        ),
        "TunnelGet" => tunnel_get::request(STANDARD_TUNNEL_PATH, &config.cookie),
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
