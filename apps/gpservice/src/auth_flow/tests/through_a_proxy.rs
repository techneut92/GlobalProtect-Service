//! Attempts with a proxy, of the request or of `tunnel.conf`: nothing goes past
//! it, and what cannot use it asks nothing.

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use gp_protocol::{ProxyOptions, TunnelTransport};
use gp_testgw::certs::HOST;
use gp_testgw::proxy::{Access, Credentials, Exchange, ProxyKind as TestKind, ProxySetup};
use gp_testgw::{Answer as TestAnswer, Conns, Fault, Gateway as TestGateway, RequestKind, Setup};
use gpapi::testing::{ProxyDoes, TestProxy};
use gpst::{HipWrapper, Network};
use tempfile::TempDir;
use tunnel_types::ProxyKind;
use tunnel_types::testing::ways;

use super::*;
use crate::proxy::fake::options;
use crate::vpn_task::engine_tests::script;

/// Names that no resolver has: whoever looks them up gets nowhere.
const PORTAL: &str = "https://portal.gp-proxied.invalid";
const GATEWAYS: [&str; 2] = [
  "https://gateway1.gp-proxied.invalid",
  "https://gateway2.gp-proxied.invalid",
];
const USER: &str = "corp\\proxy-user-0451";
const PASSWORD: &str = "Pr0xy=#\u{e9}%41/-0451";

/// Where the proxy of an attempt comes from.
#[derive(Debug, Clone, Copy, PartialEq)]
enum From {
  Request,
  File,
}

/// Each kind of proxy, without and with a login, from either place.
fn every_way() -> impl Iterator<Item = (ProxyKind, bool, From)> {
  [ProxyKind::Http, ProxyKind::Socks5].into_iter().flat_map(|kind| {
    [false, true]
      .into_iter()
      .flat_map(move |login| [From::Request, From::File].map(|from| (kind, login, from)))
  })
}

/// A machine whose `tunnel.conf` has `text`, and a file with the login if
/// there is one.
fn machine(text: &str, login: bool) -> (TempDir, Anchor) {
  let (root, settings) = fake::settings_file(text, 0o644);
  if login {
    let file = root.path().join("etc/gpservice/proxy-credentials");
    fs::write(&file, format!("username = {USER}\npassword = {PASSWORD}\n")).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
  }
  (root, settings)
}

/// The machine and the option of the request that give the proxy at `url`.
fn given(url: &str, login: bool, from: From) -> (TempDir, Anchor, Option<ProxyOptions>) {
  match from {
    From::File => {
      let (root, settings) = machine(&format!("proxy = {url}\n"), login);
      (root, settings, None)
    }
    From::Request => {
      let (root, settings) = machine("", false);
      let login = login.then_some((USER, PASSWORD));
      let options = options(url, login.map(|login| login.0), login.map(|login| login.1));
      (root, settings, Some(options))
    }
  }
}

fn has_the_login(text: &str) -> bool {
  let credentials = Credentials::new(USER, PASSWORD);
  text.contains("proxy-user-0451") || credentials.found_in(text).is_some() || text.contains(&credentials.basic())
}

/// Nothing that the service says has the login of the proxy.
fn says_no_login(machine: &Machine) {
  assert!(has_the_login(&format!("x {USER}")) && has_the_login(&format!("[{PASSWORD}]")));
  for line in logged("") {
    assert!(!has_the_login(&line), "{line}");
  }
  let states = serde_json::to_string(&machine.history()).unwrap();
  assert!(!has_the_login(&states), "{states}");
}

/// A portal and its gateways on one address, as the proxy leads to one, with
/// what the first gateway answers.
fn everything() -> (Server, SocketAddr) {
  let config = config(&GATEWAYS);
  let signed_in = |form: &str| {
    ["passwd=hunter2-pw", "portal-userauthcookie=SAVED-COOKIE"]
      .iter()
      .any(|credential| form.contains(credential))
  };
  let server = Server::start_tls(move |path, form| match path {
    PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
    CONFIG if signed_in(form) => Answer::Ok(config.clone()),
    LOGIN if form.contains("portal-userauthcookie=PORTAL-COOKIE") => Answer::Ok(session("PROXIED")),
    LOGOUT => Answer::Ok(String::new()),
    _ => Answer::Refused,
  });
  let address = server.url.strip_prefix("https://").unwrap().parse().unwrap();
  (server, address)
}

/// A gateway that signs anyone in, for a tunnel as well.
fn signs_in(setup: Setup) -> TestGateway {
  TestGateway::start(setup.fault(Fault::Answer {
    request: RequestKind::Other,
    connections: Conns::All,
    opening_only: false,
    times: None,
    answer: TestAnswer::Body(session("PROXIED")),
  }))
}

fn sign_in_through(server: &str, mode: GatewayMode, proxy: Option<ProxyOptions>) -> ConnectAuthRequest {
  let mut request = sign_in(server, mode);
  request.target.ignore_tls_errors = true;
  request.target.proxy = proxy;
  request
}

/// The hosts that `proxy` was asked for, without the port.
fn asked(proxy: &TestProxy) -> Vec<String> {
  let asked = proxy.asked().into_iter().filter_map(|asked| asked.target);
  asked
    .map(|target| format!("https://{}", target.strip_suffix(":443").unwrap()))
    .collect()
}

#[test]
fn the_sign_in_the_extension_and_the_logout_go_through_the_proxy() {
  keep_log();
  for (kind, login, from) in every_way() {
    runtime().block_on(async {
      let (server, address) = everything();
      let wanted = login.then(|| format!("{USER}:{PASSWORD}"));
      let proxy = TestProxy::start(kind, wanted.as_deref(), address, ProxyDoes::Connects);
      let url = proxy.setting(None).to_string();
      let (_root, settings, option) = given(&url, login, from);
      let rig = rig_with(GatewayAuth { settings });
      let fixed = GatewayMode::Fixed {
        address: GATEWAYS[0].to_string(),
      };
      let request = sign_in_through(PORTAL, fixed, option);
      rig.machine.begin(input(request.clone(), false)).unwrap();
      rig.connecting_to(GATEWAYS[0]).await;
      rig.connected().await;
      rig.machine.extend().unwrap();
      rig
        .until("extended", |state| {
          matches!(state, VpnState::Connected { info }
            if matches!(info.session.as_ref().map(|session| &session.extension), Some(Extension::Extended { .. })))
        })
        .await;
      let extended = server.seen(LOGIN);
      assert!(extended[1].contains("extend-lifetime=true"), "{}", extended[1]);
      rig.machine.disconnect(DisconnectReason::User).await;
      rig.idle().await;

      // A session that no tunnel took over is the service's to end.
      rig.machine.begin(input(request, false)).unwrap();
      rig.connecting_to(GATEWAYS[0]).await;
      let ended = failure::of(FailureKind::TunnelFailed, "the tunnel ended", None);
      rig.tunnel(TunnelEvent::Ended(TunnelEnd::Failed(ended))).await;
      assert_eq!(rig.failed().await, FailureKind::TunnelFailed);
      server.requested(LOGOUT, 1).await;

      let (portal, gateway) = (PORTAL.to_string(), GATEWAYS[0].to_string());
      let mut hosts = asked(&proxy);
      hosts.dedup();
      assert_eq!(
        hosts,
        [&portal, &gateway, &portal, &gateway].map(String::clone),
        "{kind:?} {login} {from:?}"
      );
      for asked in proxy.asked() {
        assert!(asked.named, "the proxy looks the name up");
        assert_eq!(asked.login, wanted);
      }
      let place = match from {
        From::Request => "the request",
        From::File => "tunnel.conf",
      };
      let line = format!("INFO Attempt 1: the sign-in and the tunnel go through the proxy {url} (from {place})");
      assert_eq!(logged(&url), [line.clone(), line.replace("Attempt 1", "Attempt 2")]);
      says_no_login(&rig.machine);
    });
  }
}

/// A whole attempt: the sign-in, the tunnel, a HIP check, a reconnect, a proxy
/// that goes away, and the logout.
#[test]
fn the_proxy_reaches_the_sign_in_and_the_tunnel() {
  keep_log();
  for (kind, login, from) in every_way() {
    runtime().block_on(async {
      let gateway = signs_in(Setup::default().fault(Fault::HipReportNeeded));
      let credentials = Credentials::new(USER, PASSWORD);
      let setup = ProxySetup::new(match kind {
        ProxyKind::Http => TestKind::Http,
        ProxyKind::Socks5 => TestKind::Socks5,
      });
      let setup = setup.access(if login {
        Access::Password(credentials.clone())
      } else {
        Access::Open
      });
      let proxy = gp_testgw::proxy::Proxy::start(setup, &gateway);
      let (_root, settings, option) = given(&proxy.url(), login, from);

      let directory = tempfile::tempdir().unwrap();
      let children = directory.path().join("children");
      let note = format!("{{ echo \"$0 $*\"; env; }} >>'{}'", children.display());
      let vpnc_script = script(directory.path(), "vpnc-script", &note);
      let report = format!("{note}\necho '<hip-report></hip-report>'");
      let wrapper = script(directory.path(), "hipreport", &report);
      let resolved = Arc::<Mutex<Vec<String>>>::default();
      let names = Arc::clone(&resolved);
      let native = Native::to(&gateway, move |spec, hooks| {
        let Network::Injected { script, .. } = &mut spec.network else {
          unreachable!();
        };
        *script = Some(vpnc_script.clone());
        spec.hip = Some(HipWrapper {
          program: wrapper.clone(),
          uid: uzers::get_current_uid(),
        });
        let names = Arc::clone(&names);
        hooks.resolve = Some(Arc::new(move |host, port| {
          names.lock().unwrap().push(host.to_string());
          Ok(vec![(host.parse::<std::net::IpAddr>().unwrap(), port).into()])
        }));
      });
      let joined = joined_with(GatewayAuth { settings }, native, Arc::default());

      let server = format!("{HOST}:{}", gateway.port());
      let mut request = sign_in_through(&server, GatewayMode::Ask, option);
      request.target.as_gateway = true;
      request.tunnel.vpnc_script = Some("/bin/sh".into());
      joined.rig.machine.begin(input(request, false)).unwrap();
      let connected = async |what: &str| {
        let state = joined
          .rig
          .until(what, |state| matches!(state, VpnState::Connected { .. }))
          .await;
        match state {
          VpnState::Connected { info } => info,
          _ => unreachable!(),
        }
      };
      let info = connected("connected").await;
      assert_eq!(
        info.tunnel.gateway_ip, "127.0.0.2",
        "the proxy stays outside the tunnel"
      );
      let reports = || gateway.records().count(RequestKind::HipReport) == 1;
      wait_until(reports, "no HIP report");
      assert_eq!(connected("connected").await.transport, TunnelTransport::Tls);

      joined.resumer.resume().await;
      let tunnels = || {
        let connections = gateway.records().connections;
        connections
          .iter()
          .filter(|connection| connection.tunnel.is_some())
          .count()
      };
      wait_until(|| tunnels() == 2, "no second tunnel");
      connected("connected again").await;
      let host = joined.host.log();
      assert!(
        !host
          .iter()
          .any(|entry| entry.starts_with("capture") || entry.starts_with("pin")),
        "a proxy on this machine has no route to hold: {host:?}"
      );

      joined.disconnect().await;
      let seen = gateway.records();
      assert_eq!((seen.count(RequestKind::Logout), tunnels()), (1, 2));
      assert!(seen.esp_up.is_none() && seen.arrivals.iter().all(|arrival| !arrival.probe));
      let records = proxy.records();
      assert_eq!(records.violations, [""; 0]);
      assert_eq!(
        records.opened.len(),
        seen.connections.len(),
        "each one came from the proxy"
      );
      assert_eq!(records.datagrams.as_deref(), Some(&[][..]));
      let logins = records.requests.iter().filter_map(|request| match &request.exchange {
        Exchange::Connect { login, .. } | Exchange::Socks5 { login, .. } => *login,
      });
      let logins: Vec<_> = logins.collect();
      assert!(
        logins
          .iter()
          .all(|given| given.taken && given.hash == credentials.hash())
      );
      assert_eq!(!logins.is_empty(), login);
      assert!(
        resolved.lock().unwrap().iter().all(|name| name == "127.0.0.2"),
        "{resolved:?}"
      );
      let children = fs::read_to_string(children).unwrap();
      for told in ["vpnc-script", "hipreport", "VPNGATEWAY=127.0.0.2"] {
        assert!(children.contains(told), "{told}: {children}");
      }
      assert!(!has_the_login(&children), "{children}");
      says_no_login(&joined.rig.machine);
    });
  }
}

/// The log is the one of the whole process, so this needs one of its own.
#[test]
fn without_a_proxy_no_line_names_one() {
  let test = "auth_flow::tests::through_a_proxy::an_attempt_without_a_proxy";
  let mut alone = Command::new(std::env::current_exe().unwrap());
  let output = alone.args(["--ignored", "--exact", test]).output().unwrap();
  let output = String::from_utf8_lossy(&output.stdout);
  assert!(output.contains("1 passed; 0 failed"), "{output}");
}

#[test]
#[ignore = "started by without_a_proxy_no_line_names_one"]
fn an_attempt_without_a_proxy() {
  keep_log();
  runtime().block_on(async {
    let gateway = signs_in(Setup::tls_only());
    let (_root, settings) = machine("engine = native\n", false);
    let joined = joined_with(
      GatewayAuth { settings },
      Native::to(&gateway, |_, _| ()),
      Arc::default(),
    );
    let server = format!("127.0.0.1:{}", gateway.port());
    let mut request = sign_in_through(&server, GatewayMode::Ask, None);
    request.target.as_gateway = true;
    request.tunnel.vpnc_script = Some("/bin/sh".into());
    joined.rig.machine.begin(input(request, false)).unwrap();
    joined
      .rig
      .until("connected", |state| matches!(state, VpnState::Connected { .. }))
      .await;
    joined.disconnect().await;
    let lines = logged("");
    assert!(
      lines.iter().any(|line| line.contains("tunnel engine native")),
      "{lines:?}"
    );
    assert!(
      !lines.iter().any(|line| line.to_lowercase().contains("proxy")),
      "{lines:?}"
    );
  });
}

/// A saved sign-in of the portal to its first gateway.
fn saved_through(mode: GatewayMode, proxy: Option<ProxyOptions>) -> ConnectAuthRequest {
  let mut request = with_saved(PORTAL, mode, saved(PORTAL, GATEWAYS[0]));
  request.target.ignore_tls_errors = true;
  request.target.proxy = proxy;
  request
}

/// Each kind of sign-in stops at the first request that the proxy refuses, or
/// that does not get to it: a second one would send the login again, and an
/// account locks after a few that are wrong.
#[test]
fn a_proxy_that_is_gone_leaves_the_attempt_no_other_way() {
  keep_log();
  for (kind, login, from) in every_way() {
    runtime().block_on(async {
      let gateway = signs_in(Setup::tls_only());
      let setup = ProxySetup::new(match kind {
        ProxyKind::Http => TestKind::Http,
        ProxyKind::Socks5 => TestKind::Socks5,
      });
      let setup = setup.access(Access::Password(Credentials::new(USER, "another")));
      let proxy = gp_testgw::proxy::Proxy::start(setup, &gateway);
      let (_root, settings, option) = given(&proxy.url(), login, from);
      let server = format!("127.0.0.1:{}", gateway.port());
      let mut to_a_gateway = sign_in_through(&server, GatewayMode::Ask, option.clone());
      to_a_gateway.target.as_gateway = true;
      let requests = [
        (to_a_gateway, server.as_str()),
        (sign_in_through(PORTAL, GatewayMode::Ask, option.clone()), PORTAL),
        (sign_in_through(PORTAL, GatewayMode::Auto, option.clone()), PORTAL),
        (saved_through(GatewayMode::Ask, option.clone()), GATEWAYS[0]),
        (saved_through(GatewayMode::Auto, option), GATEWAYS[0]),
      ];
      let connections = || proxy.records().connections.len();
      let all_fail = async |line: &str, at_the_proxy: usize| {
        for (request, asked) in &requests {
          let native = Native::to(&gateway, |_, _| ());
          let auth = GatewayAuth {
            settings: settings.clone(),
          };
          let joined = joined_with(auth, native, Arc::default());
          let before = connections();
          joined.rig.machine.begin(input(request.clone(), false)).unwrap();
          let failure = joined.rig.failure().await;
          let what = format!("{kind:?} {login} {from:?} {asked}: {}", failure.detail);
          assert_eq!(failure.kind, FailureKind::Network, "{what}");
          assert!(failure.detail.starts_with(line) && !has_the_login(&what), "{what}");
          assert_eq!(failure.server.as_deref(), Some(*asked), "{what}");
          assert_eq!(connections() - before, at_the_proxy, "one try: {what}");
        }
      };
      let at = proxy.address();
      let refused = match login {
        true => format!("The proxy {at} refused the user name or password"),
        false => format!("The proxy {at} asks for a user name and password"),
      };
      all_fail(&refused, 1).await;
      proxy.take_away();
      let gone = format!("The proxy {at} cannot be reached");
      all_fail(&gone, 0).await;
      assert!(gateway.records().connections.is_empty(), "nothing went past it");
      for line in [refused, gone] {
        let went_on = logged(&format!("gave no region: {line}"));
        assert_eq!(went_on, [""; 0]);
      }
    });
  }
}

/// The controls: it is the gateway that cannot be reached here, or the portal
/// that answers no prelogin.
#[test]
fn a_proxy_that_works_leaves_the_attempt_its_other_ways() {
  let [first, second] = GATEWAYS;
  let name = |url: &'static str| url.strip_prefix("https://").unwrap();
  let login = format!("{USER}:{PASSWORD}");
  for kind in [ProxyKind::Http, ProxyKind::Socks5] {
    let option = |proxy: &TestProxy| {
      let url = proxy.setting(None).to_string();
      Some(options(&url, Some(USER), Some(PASSWORD)))
    };
    for (saved_sign_in, mode) in [
      (true, GatewayMode::Ask),
      (true, GatewayMode::Auto),
      (false, GatewayMode::Auto),
    ] {
      runtime().block_on(async {
        let (_server, address) = everything();
        let does = ProxyDoes::ConnectsBut(name(first));
        let proxy = TestProxy::start(kind, Some(&login), address, does);
        let request = if saved_sign_in {
          saved_through(mode, option(&proxy))
        } else {
          sign_in_through(PORTAL, mode, option(&proxy))
        };
        let rig = rig();
        rig.machine.begin(input(request, false)).unwrap();
        rig.connecting_to(second).await;
        let info = rig.connected().await;
        let skipped = info.skipped.iter();
        let skipped: Vec<_> = skipped
          .map(|skipped| (skipped.gateway.address.as_str(), skipped.reason))
          .collect();
        assert_eq!(skipped, [(first, SkipReason::Unreachable)]);
        let mut hosts = asked(&proxy);
        hosts.dedup();
        let expected = if saved_sign_in {
          [first, PORTAL, second]
        } else {
          [PORTAL, first, second]
        };
        assert_eq!(hosts, expected, "{kind:?}");
      });
    }

    runtime().block_on(async {
      let config = config(&GATEWAYS);
      let server = Server::start_tls(move |path, _| match path {
        CONFIG => Answer::Ok(config.clone()),
        LOGIN => Answer::Ok(session("PROXIED")),
        _ => Answer::Refused,
      });
      let address = server.url.strip_prefix("https://").unwrap().parse().unwrap();
      let proxy = TestProxy::start(kind, Some(&login), address, ProxyDoes::Connects);
      let rig = rig();
      let request = sign_in_through(PORTAL, GatewayMode::Auto, option(&proxy));
      rig.machine.begin(input(request, false)).unwrap();
      rig.connecting_to(first).await;
      assert_eq!((server.seen(PRELOGIN).len(), server.seen(CONFIG).len()), (1, 1));
    });
  }
}

/// The proxy took the login for the portal, and refuses it from then on.
#[test]
fn automatic_mode_gives_a_login_that_the_proxy_refused_to_no_other_gateway() {
  for kind in [ProxyKind::Http, ProxyKind::Socks5] {
    runtime().block_on(async {
      let (server, address) = everything();
      let login = format!("{USER}:{PASSWORD}");
      let proxy = TestProxy::start(kind, Some(&login), address, ProxyDoes::Connects);
      proxy.takes_logins(2);
      let setting = proxy.setting(None);
      let option = options(&setting.to_string(), Some(USER), Some(PASSWORD));
      let rig = rig();
      let request = sign_in_through(PORTAL, GatewayMode::Auto, Some(option));
      rig.machine.begin(input(request, false)).unwrap();
      let failure = rig.failure().await;
      let refused = format!("The proxy {} refused the user name or password", setting.address());
      assert!(failure.detail.starts_with(&refused), "{}", failure.detail);
      assert_eq!(
        (failure.kind, failure.server.as_deref()),
        (FailureKind::Network, Some(GATEWAYS[0]))
      );
      assert_eq!((server.seen(CONFIG).len(), server.seen(LOGIN).len()), (1, 0));
      let targets: Vec<_> = proxy.asked().into_iter().map(|asked| asked.target).collect();
      let portal = Some(format!("{}:443", PORTAL.strip_prefix("https://").unwrap()));
      assert_eq!(targets, [portal.clone(), portal, None], "{kind:?}");
    });
  }
}

/// Neither protocol asks the portal, or starts a tunnel with the cookie it came
/// with. The probes are in `dbus`.
#[test]
fn a_proxy_line_that_cannot_be_used_ends_an_attempt_before_its_first_request() {
  let not_one = "line 1 is not \"proxy = http://host:port\" or \"proxy = socks5://host:port\"";
  for (text, mode, why) in [
    (
      "proxy = https://127.0.0.1:9\n",
      0o644,
      Some("it does not start with http:// or socks5://"),
    ),
    ("\0proxy = http://127.0.0.1:9\n", 0o644, Some(not_one)),
    // The controls: a file that names none, and one that is not trusted.
    ("engine = openconnect\n", 0o644, None),
    ("proxy = socks5://127.0.0.1:9\n", 0o666, None),
  ] {
    let (_root, settings) = fake::settings_file(text, mode);
    let failures = attempts(&settings, None);
    for (asked, failure) in failures {
      match (failure, why) {
        (Some(failure), Some(why)) => {
          let said = format!("Cannot use the proxy in /etc/gpservice/tunnel.conf: {why}");
          assert_eq!((failure.kind, failure.detail), (FailureKind::Internal, said));
          assert_eq!((failure.server, asked), (None, 0), "{text:?}");
        }
        (failure, why) => assert_eq!((failure, why), (None, None), "{text:?}"),
      }
    }
  }
}

/// The v5 `Connect` of a client that signed in itself.
fn with_a_cookie() -> AttemptInput {
  let vetted = Vetted {
    certificate: None,
    sslkey: None,
    vpnc_script: None,
    csd_wrapper: None,
    uid: CALLER,
    ignore_tls_errors: false,
  };
  let request = Request::GatewayCookie {
    portal: "vpn.example.com".to_string(),
    gateway: fake::gateway(1),
    gateways: vec![fake::gateway(1)],
    tunnel: Box::new(TunnelSpec::new(
      "gw1.example.com",
      Secret::new("authcookie=GIVEN"),
      vetted,
    )),
  };
  AttemptInput {
    request,
    flags: AttemptFlags { v5: true },
    caller: Caller { uid: CALLER },
  }
}

/// The requests at the portal and the failure, if any, of a sign-in of either
/// protocol that asks for `engine` and one that comes with a cookie.
fn attempts(settings: &Anchor, engine: Option<Engine>) -> Vec<(usize, Option<Failure>)> {
  runtime().block_on(async {
    let gateway = gateway("COOKIE");
    let portal = portal(&[&gateway.url]);
    let mut signing_in = sign_in(&portal.url, GatewayMode::Ask);
    signing_in.tunnel.engine = engine.map(|engine| match engine {
      Engine::Openconnect => TunnelEngine::Openconnect,
      Engine::Native => TunnelEngine::Native,
    });
    let mut attempts = Vec::new();
    for input in [
      input(signing_in.clone(), false),
      input(signing_in, true),
      with_a_cookie(),
    ] {
      let rig = rig_with(GatewayAuth {
        settings: settings.clone(),
      });
      let before = portal.seen(PRELOGIN).len();
      rig.machine.begin(input).unwrap();
      let state = rig.until("refused or on its way", |state| {
        matches!(state, VpnState::Disconnected { .. } | VpnState::Connecting { .. })
      });
      let failure = match state.await {
        VpnState::Disconnected {
          reason: DisconnectReason::Failed { failure },
        } => {
          assert!(rig.log.lock().unwrap().starts.is_empty(), "a tunnel started");
          Some(failure)
        }
        _ => None,
      };
      attempts.push((portal.seen(PRELOGIN).len() - before, failure));
    }
    attempts
  })
}

/// Whatever chose openconnect. The proxy is one that nobody has, so an attempt
/// that is not refused fails at it.
#[test]
fn an_attempt_on_openconnect_with_a_proxy_ends_before_its_first_request() {
  keep_log();
  let url = format!("http://{}", closed().strip_prefix("http://").unwrap());
  for way in ways("vpn.example.com") {
    let (_root, settings) = machine(way.file.as_deref().unwrap_or_default(), false);
    runtime().block_on(async {
      let gateway = gateway("COOKIE");
      let portal = portal(&[&gateway.url]);
      let fixed = GatewayMode::Fixed {
        address: "vpn.example.com".to_string(),
      };
      let mut request = sign_in_through(&portal.url, fixed, Some(options(&url, None, None)));
      request.tunnel.engine = way.asked.map(|engine| match engine {
        Engine::Openconnect => TunnelEngine::Openconnect,
        Engine::Native => TunnelEngine::Native,
      });
      let rig = rig_with(GatewayAuth { settings });
      rig.machine.begin(input(request, false)).unwrap();
      let failure = rig.failure().await;
      match &way.proxy_refused {
        Some([refusal, _]) => {
          assert_eq!((failure.kind, &failure.detail), (FailureKind::TunnelFailed, refusal));
          assert!(!logged(&format!("WARN Attempt 1 is refused: {refusal}")).is_empty());
        }
        None => assert_eq!(failure.kind, FailureKind::Network, "{:?}: {}", way.file, failure.detail),
      }
      assert!(portal.seen.lock().unwrap().is_empty(), "nothing went past the proxy");
      assert!(rig.log.lock().unwrap().starts.is_empty());
    });
  }

  // The proxy of the file, for each kind of attempt.
  for (text, asked, taken) in [
    ("engine = openconnect\n", None, "remove the proxy line"),
    ("native = off\n", Some(Engine::Native), "remove the proxy line"),
  ] {
    let (_root, settings) = machine(&format!("{text}proxy = {url}\n"), false);
    for (asked, failure) in attempts(&settings, asked) {
      let failure = failure.unwrap();
      assert_eq!((failure.kind, asked), (FailureKind::TunnelFailed, 0));
      assert!(failure.detail.contains(taken), "{}", failure.detail);
    }
  }
}

/// A gateway of the portal is known only after the portal answered.
#[test]
fn a_gateway_whose_engine_cannot_use_the_proxy_gets_no_request() {
  keep_log();
  let [first, second] = GATEWAYS;
  let on_openconnect = |gateways: &[&str]| format!("engine = openconnect\ngateways = {}\n", gateways.join(" "));
  let hosts = GATEWAYS.map(|gateway| gateway.strip_prefix("https://").unwrap());
  let refusal = "A proxy needs the native tunnel engine, and this connection would use openconnect. To change to the \
                 native engine, remove engine = openconnect from /etc/gpservice/tunnel.conf. To connect without a \
                 proxy, take it out in the app";
  let fixed = || GatewayMode::Fixed {
    address: first.to_string(),
  };
  for (mode, listed, portal_asked, connects) in [
    (GatewayMode::Auto, &hosts[..1], true, Some(second)),
    (GatewayMode::Auto, &hosts[1..], true, Some(first)),
    (GatewayMode::Auto, &hosts[..], true, None),
    (GatewayMode::Ask, &hosts[..1], true, None),
    (fixed(), &hosts[..1], false, None),
    (fixed(), &hosts[1..], true, Some(first)),
  ] {
    runtime().block_on(async {
      let (server, address) = everything();
      let proxy = TestProxy::start(ProxyKind::Http, None, address, ProxyDoes::Connects);
      let url = proxy.setting(None).to_string();
      let (_root, settings) = machine(&on_openconnect(listed), false);
      let rig = rig_with(GatewayAuth { settings });
      let asks = mode == GatewayMode::Ask;
      let auto = mode == GatewayMode::Auto;
      let request = sign_in_through(PORTAL, mode, Some(options(&url, None, None)));
      rig.machine.begin(input(request, false)).unwrap();
      if asks {
        let prompt = rig
          .prompt("asking for a gateway", |state| {
            matches!(state, VpnState::GatewaySelect { .. })
          })
          .await;
        let address = first.to_string();
        rig.machine.answer(prompt, PromptAnswer::Gateway { address }).unwrap();
      }
      let mut hosts = asked(&proxy);
      match connects {
        Some(gateway) => {
          rig.connecting_to(gateway).await;
          let info = rig.connected().await;
          let skipped: Vec<_> = info
            .skipped
            .iter()
            .map(|skipped| (skipped.gateway.address.as_str(), skipped.reason))
            .collect();
          let expected = (auto && gateway == second).then_some((first, SkipReason::TunnelFailed));
          assert_eq!(skipped, Vec::from_iter(expected));
          hosts = asked(&proxy);
          assert_eq!(hosts.last().map(String::as_str), Some(gateway));
        }
        None => {
          let failure = rig.failure().await;
          hosts.clear();
          hosts.extend(asked(&proxy));
          if auto {
            assert_eq!(failure.kind, FailureKind::AllGatewaysFailed { count: 2 });
            let told = format!("{refusal}. No gateway could be used: {first} (tunnel failed), ");
            assert!(failure.detail.starts_with(&told), "{}", failure.detail);
            assert_eq!(failure.detail.matches("A proxy needs").count(), 1);
          } else {
            assert_eq!(
              (failure.kind, failure.detail.as_str()),
              (FailureKind::TunnelFailed, refusal)
            );
          }
        }
      }
      hosts.dedup();
      let expected = portal_asked.then_some(PORTAL).into_iter().chain(connects);
      assert_eq!(hosts, expected.collect::<Vec<_>>());
      drop(server);
    });
  }
}

/// It names its gateway itself, so no request goes out for it either.
#[test]
fn a_saved_sign_in_whose_gateway_is_on_openconnect_is_refused_with_a_proxy() {
  runtime().block_on(async {
    let gateway = gateway("COOKIE");
    let (_root, settings) = machine("engine = openconnect\ngateways = 127.0.0.1\n", false);
    for proxy in [Some(options(&closed(), None, None)), None] {
      let refused = proxy.is_some();
      let mut request = with_saved(PORTAL, GatewayMode::Auto, saved(PORTAL, &gateway.url));
      request.target.proxy = proxy;
      let rig = rig_with(GatewayAuth {
        settings: settings.clone(),
      });
      rig.machine.begin(input(request, false)).unwrap();
      if refused {
        let failure = rig.failure().await;
        assert_eq!(failure.kind, FailureKind::TunnelFailed, "the sign-in stays saved");
        assert!(failure.detail.starts_with("A proxy needs the native tunnel engine"));
        assert!(gateway.seen.lock().unwrap().is_empty());
      } else {
        // This gateway knows no saved sign-in.
        assert_eq!(rig.failed().await, FailureKind::SavedSignInRejected);
        assert_eq!(gateway.seen(LOGIN).len(), 1);
      }
    }
  });
}

/// The administrator's line is not lost without a word.
#[test]
fn the_proxy_of_the_request_goes_before_the_one_of_the_file() {
  keep_log();
  for line in ["proxy = http://127.0.0.1:9", "proxy = https://127.0.0.1:9"] {
    runtime().block_on(async {
      let (_server, address) = everything();
      let proxy = TestProxy::start(ProxyKind::Socks5, None, address, ProxyDoes::Connects);
      let url = proxy.setting(None).to_string();
      let (_root, settings) = machine(line, true);
      let rig = rig_with(GatewayAuth { settings });
      let request = sign_in_through(PORTAL, GatewayMode::Auto, Some(options(&url, None, None)));
      let told = "WARN The proxy in /etc/gpservice/tunnel.conf does not count, as the request names one";
      let before = logged(told).len();
      rig.machine.begin(input(request, false)).unwrap();
      rig.connecting_to(GATEWAYS[0]).await;
      assert!(proxy.asked().iter().all(|asked| asked.login.is_none()));
      assert!(logged(told).len() > before, "{line}");
      assert_eq!(logged(&format!("proxy {url} (from the request)")).len(), 1);
    });
  }
}

/// An HTTP proxy hides the certificate from the sign-in, so the tunnel has only
/// the system's store to check it by.
#[test]
fn the_tunnel_gets_the_proxy_and_the_pin_that_the_sign_in_could_take() {
  for (kind, pin) in [(ProxyKind::Http, None), (ProxyKind::Socks5, Some(GATEWAY_PIN))] {
    runtime().block_on(async {
      let (_server, address) = everything();
      let login = format!("{USER}:{PASSWORD}");
      let proxy = TestProxy::start(kind, Some(&login), address, ProxyDoes::Connects);
      let (_root, settings, option) = given(&proxy.setting(None).to_string(), true, From::Request);
      let either = Arc::new(FakeOpenconnect::default());
      let joined = joined_with(GatewayAuth { settings }, Arc::clone(&either) as _, either);
      let request = sign_in_through(PORTAL, GatewayMode::Auto, option);
      joined.rig.machine.begin(input(request, false)).unwrap();
      joined.openconnect.link(0).await;
      let spec = joined.openconnect.spec(0);
      assert_eq!(spec.proxy.unwrap().proxy, proxy.setting(Some(&login)));
      assert_eq!(spec.peer_cert_pin.as_deref(), pin, "{kind:?}");
      joined.disconnect().await;
    });
  }
}

#[test]
fn a_tunnel_with_a_cookie_of_a_v5_client_goes_through_the_proxy_of_the_machine() {
  let (_root, settings) = machine("proxy = socks5://127.0.0.1:9\n", true);
  runtime().block_on(async {
    let either = Arc::new(FakeOpenconnect::default());
    let joined = joined_with(GatewayAuth { settings }, Arc::clone(&either) as _, either);
    joined.rig.machine.begin(with_a_cookie()).unwrap();
    joined.openconnect.link(0).await;
    let spec = joined.openconnect.spec(0);
    assert_eq!(spec.cookie.expose(), "authcookie=GIVEN");
    let proxy = spec.proxy.unwrap().proxy;
    assert_eq!(proxy.to_string(), "socks5://127.0.0.1:9");
    let login = proxy.login().map(|login| (login.username(), login.password()));
    assert_eq!(login, Some((USER, PASSWORD)));
    joined.disconnect().await;
  });
}
