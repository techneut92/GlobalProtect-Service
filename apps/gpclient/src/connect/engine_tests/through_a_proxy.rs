//! Connects with a proxy, of `--proxy` or of `tunnel.conf`: nothing goes past
//! it, and what cannot use it asks nothing.

use gp_testgw::{
  Fault,
  certs::HOST,
  proxy::{Access, Credentials, Exchange, Proxy, ProxyKind, ProxySetup},
  scenario::At,
};
use gpapi::{
  gateway::SessionContext,
  session::SessionRequestArgs,
  testing::{ProxyDoes, TestProxy},
};

use super::*;
use crate::{connect::proxy::ProxyRefused, session::extend};

const USER: &str = "corp\\proxy-user-0451";
const PASSWORD: &str = "Pr0xy=#\u{e9}%41/-0451";
const KINDS: [ProxyKind; 2] = [ProxyKind::Http, ProxyKind::Socks5];

/// Where the proxy of a connect comes from.
#[derive(Debug, Clone, Copy, PartialEq)]
enum From {
  Option,
  File,
}

fn has_the_login(text: &str) -> bool {
  let credentials = Credentials::new(USER, PASSWORD);
  text.contains("proxy-user-0451") || credentials.found_in(text).is_some() || text.contains(&credentials.basic())
}

/// A file with `text` that only its owner can read.
fn private(path: &Path, text: &str) {
  fs::write(path, text).unwrap();
  fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn login() -> String {
  format!("username = {USER}\npassword = {PASSWORD}\n")
}

fn proxy(kind: ProxyKind, access: Access, gateway: &Gateway) -> Proxy {
  Proxy::start(ProxySetup::new(kind).access(access), gateway)
}

/// The address of `gateway` by the name that only the proxy knows.
fn named(gateway: &Gateway) -> String {
  format!("https://{HOST}:{}", gateway.port())
}

/// The arguments of `pid` and its environment.
fn told(pid: impl std::fmt::Display) -> String {
  let read = |name| fs::read(format!("/proc/{pid}/{name}")).unwrap();
  let told = [read("cmdline"), read("environ")].concat();
  assert!(!told.is_empty());
  String::from_utf8_lossy(&told).replace('\0', "\n")
}

/// The sign-in, the tunnel, a HIP check, a reconnect and the logout.
#[test]
fn a_whole_connect_goes_through_the_proxy_and_shows_its_login_nowhere() {
  assert!(has_the_login(&format!("x {USER}")) && has_the_login(&format!("[{PASSWORD}]")));
  let run = |kind, login: bool, from| {
    let what = format!("{kind:?}, login {login}, {from:?}");
    let closed = Fault::CloseTunnel {
      at: At::Config(1, Duration::from_millis(200)),
    };
    let gateway = Gateway::start(Setup::default().sign_in().fault(Fault::HipReportNeeded).fault(closed));
    let credentials = Credentials::new(USER, PASSWORD);
    let access = if login {
      Access::Password(credentials.clone())
    } else {
      Access::Open
    };
    let proxy = proxy(kind, access, &gateway);

    let root = tempfile::tempdir().unwrap();
    let (children, wrapper, file) = (
      root.path().join("children"),
      root.path().join("hipreport"),
      root.path().join("login"),
    );
    let note = format!("{{ echo \"$0 $*\"; env; }} >>'{}'", children.display());
    let report = format!("#!/bin/sh\n{note}\necho '<hip-report></hip-report>'\n");
    fs::write(&wrapper, report).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    let url = proxy.url();
    let mut args = vec!["--hip", wrapper.to_str().unwrap()];
    match from {
      From::Option => {
        write_settings(root.path(), "proxy = http://127.0.0.1:9\n");
        args.extend(["--proxy", &url]);
        if login {
          private(&file, &self::login());
          args.extend(["--proxy-credentials", file.to_str().unwrap()]);
        }
      }
      From::File => {
        write_settings(root.path(), &format!("proxy = {url}\n"));
        if login {
          private(&root.path().join("etc/gpservice/proxy-credentials"), &self::login());
        }
      }
    }
    let client = Client::start_in(root, &named(&gateway), &args, None);
    client.up();
    client.wait("the reconnect", || (gateway.records().configs.len() >= 2).then_some(()));
    let before = gateway.records().data().count();
    client.wait("data after the reconnect", || {
      (gateway.records().data().count() >= before + 5).then_some(())
    });
    let mut told = vec![told(client.child.id()), told(client.program())];
    told.push(fs::read_to_string(&children).unwrap());
    signal(client.child.id().try_into().unwrap(), libc::SIGINT);
    let ended = client.ended();
    assert!(ended.status.success(), "{what}: {}", ended.output);

    let place = match from {
      From::Option => "the command line",
      From::File => "tunnel.conf",
    };
    let line = format!("The sign-in and the tunnel go through the proxy {url} (from {place})\n");
    assert_eq!(ended.output.matches(&line).count(), 1, "{what}: {}", ended.output);
    let line = "The proxy in /etc/gpservice/tunnel.conf does not count, as the command line names one\n";
    assert_eq!(ended.output.contains(line), from == From::Option, "{}", ended.output);
    assert!(!has_the_login(&ended.output), "{what}: {}", ended.output);
    assert!(told[1].contains("VPNGATEWAY=127.0.0.2"), "{what}: {}", told[1]);
    assert!(told[2].contains("hipreport"), "{what}: {}", told[2]);
    for told in told {
      assert!(!has_the_login(&told), "{what}: {told}");
    }

    let seen = gateway.records();
    assert!(seen.count(RequestKind::HipReport) >= 1, "{what}");
    assert_eq!(seen.count(RequestKind::Logout), 1, "{what}");
    assert_eq!(seen.violations, [""; 0], "{what}");
    assert!(seen.esp_up.is_none() && seen.arrivals.iter().all(|arrival| !arrival.probe));
    let records = proxy.records();
    assert_eq!(records.violations, [""; 0], "{what}");
    assert_eq!(records.datagrams.as_deref(), Some(&[][..]), "{what}");
    assert_eq!(
      records.opened.len(),
      seen.connections.len(),
      "{what}: each one came from the proxy"
    );
    let logins = records.requests.iter().filter_map(|request| match &request.exchange {
      Exchange::Connect { login, .. } | Exchange::Socks5 { login, .. } => *login,
    });
    let logins: Vec<_> = logins.collect();
    assert_eq!(!logins.is_empty(), login, "{what}");
    let right = credentials.hash();
    assert!(
      logins.iter().all(|given| given.taken && given.hash == right),
      "{what}: {logins:?}"
    );
  };
  thread::scope(|scope| {
    for kind in KINDS {
      for (login, from) in [
        (false, From::Option),
        (true, From::Option),
        (false, From::File),
        (true, From::File),
      ] {
        let run = &run;
        scope.spawn(move || run(kind, login, from));
      }
    }
  });
}

#[test]
fn a_proxy_that_does_not_connect_leaves_the_connect_no_other_way() {
  let run = |kind| {
    let gateway = Gateway::start(Setup::tls_only().sign_in());
    // It has another name here than at the proxy, to be found without it.
    let url = gateway.url();
    let proxy = proxy(kind, Access::Password(Credentials::new(USER, "another")), &gateway);
    let (at, through) = (proxy.address(), proxy.url());
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("login");
    private(&file, &login());
    let file = file.to_str().unwrap();
    let fails = |args: &[&str], why: String| {
      let ended = Client::start(&url, args, None, None).ended();
      assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
      let errors = ended.output.split_once("Error: ").unwrap().1;
      assert!(errors.contains(&why), "{}", ended.output);
      assert!(!has_the_login(&ended.output), "{}", ended.output);
      assert!(gateway.records().connections.is_empty(), "nothing went past it");
    };
    fails(
      &["--proxy", &through],
      format!("The proxy {at} asks for a user name and password"),
    );
    fails(
      &["--proxy", &through, "--proxy-credentials", file],
      format!("The proxy {at} refused the user name or password"),
    );
    assert_eq!(proxy.records().connections.len(), 2, "one login, and no second one");
    proxy.take_away();
    fails(&["--proxy", &through], format!("The proxy {at} cannot be reached"));

    // One that goes away under the tunnel.
    let gateway = Gateway::start(Setup::tls_only().sign_in());
    let proxy = self::proxy(kind, Access::Open, &gateway);
    let client = Client::start(&named(&gateway), &["--proxy", &proxy.url()], None, None);
    client.up();
    proxy.take_away();
    let line = format!("The proxy {}", proxy.address());
    client.wait("a line about the proxy", || {
      client.read("output").contains(&line).then_some(())
    });
    signal(client.child.id().try_into().unwrap(), libc::SIGINT);
    client.ended();
    let seen = gateway.records();
    assert_eq!(proxy.records().opened.len(), seen.connections.len());
    assert_eq!(seen.configs.len(), 1);
  };
  thread::scope(|scope| {
    for kind in KINDS {
      scope.spawn(move || run(kind));
    }
  });
}

/// Through an HTTP proxy the sign-in does not learn the certificate, so the
/// tunnel is on its own with it.
#[test]
fn a_certificate_refused_without_a_pin_is_explained() {
  let hint = "Through this proxy the sign-in could not remember the certificate of the gateway";
  let run = |kind, refused| {
    let certificates = Certificates::issue();
    let ca = certificates.ca.cert.to_pem().unwrap();
    let gateway = gateway(move |conn| {
      let tunnel = refused && conn >= 2;
      acceptor(if tunnel {
        &certificates.self_signed
      } else {
        &certificates.valid
      })
    });
    let through = proxy(kind, Access::Open, &gateway);
    let root = tempfile::tempdir().unwrap();
    let client = Client::start_in(root, &named(&gateway), &["--proxy", &through.url()], Some(&ca));
    if !refused {
      client.up();
      signal(client.child.id().try_into().unwrap(), libc::SIGINT);
      assert!(client.ended().status.success());
      return;
    }
    let ended = client.ended();
    assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
    let line = format!("the TLS certificate of {} failed verification", named(&gateway));
    assert!(ended.output.contains(&line), "{}", ended.output);
    assert_eq!(ended.output.contains(hint), kind == ProxyKind::Http, "{}", ended.output);
    assert_eq!(gateway.records().configs.len(), 0);
  };
  thread::scope(|scope| {
    for kind in KINDS {
      for refused in [true, false] {
        scope.spawn(move || run(kind, refused));
      }
    }
  });
}

/// The other engine would need the proxy gone too.
#[test]
fn a_gateway_the_engine_cannot_serve_is_an_error_that_takes_the_proxy_into_account() {
  let gateway = gateway_without_a_common_suite();
  let through = proxy(ProxyKind::Http, Access::Open, &gateway);
  let ended = Client::start(&named(&gateway), &["--proxy", &through.url()], None, None).ended();
  assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
  let line = ended
    .output
    .split_once("The native tunnel engine cannot serve this gateway: ");
  let advice = line.unwrap().1.lines().next().unwrap().split_once(". ").unwrap().1;
  assert_eq!(
    advice,
    "To connect, take the proxy out and change to the openconnect engine, which cannot use one"
  );
}

async fn failure(args: &[&str], settings: Option<&str>) -> anyhow::Error {
  connect(args, settings, async |handler, _| handler.handle().await.unwrap_err()).await
}

/// The URL of a proxy that nobody has.
fn nobody() -> String {
  let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  format!("http://{}", closed.local_addr().unwrap())
}

/// Whatever chose openconnect. A connect that is not refused fails at the
/// proxy.
#[tokio::test]
async fn a_connect_on_openconnect_with_a_proxy_ends_before_its_first_request() {
  let url = nobody();
  let server = ["vpn.example.com", "--as-gateway"];
  for way in ways("vpn.example.com") {
    let engine = way.asked.map(|engine| engine.to_string());
    let engine = engine.as_deref().map_or(vec![], |engine| vec!["--engine", engine]);
    let args = [&server[..], &["--proxy", &url], &engine].concat();
    let error = failure(&args, way.file.as_deref()).await;
    match &way.proxy_refused {
      Some([_, refusal]) => assert_eq!(&error.to_string(), refusal),
      None => assert!(ProxyError::from_error(&error).is_some(), "{:?}: {error:?}", way.file),
    }
    assert_eq!(error.is::<ProxyRefused>(), way.proxy_refused.is_some());

    // The proxy of the file.
    let file = format!("{}\nproxy = {url}\n", way.file.unwrap_or_default());
    let args = [&server[..], &engine].concat();
    let error = failure(&args, Some(&file)).await;
    assert_eq!(
      error.is::<ProxyRefused>(),
      way.proxy_refused.is_some(),
      "{file}: {error:?}"
    );
    let way_out = "To connect without a proxy, remove the proxy line from /etc/gpservice/tunnel.conf";
    assert_eq!(
      error.to_string().ends_with(way_out),
      way.proxy_refused.is_some(),
      "{error}"
    );
  }
}

const PORTAL: &str = "http://portal.gp-proxied.invalid";
const GATEWAY: &str = "gateway.gp-proxied.invalid";
const PORTAL_PRELOGIN: &str = "<prelogin-response><status>Success</status><region>NL</region></prelogin-response>";

/// The answer of a portal with one gateway.
fn portal_config(gateway: &str) -> String {
  format!(
    "<policy><portal-userauthcookie>PORTAL-COOKIE</portal-userauthcookie><gateways><external><list>\
     <entry name=\"{gateway}\"><description>GW</description></entry></list></external></gateways></policy>"
  )
}

/// The hosts that `proxy` was asked for.
fn asked(proxy: &TestProxy) -> Vec<String> {
  proxy.asked().into_iter().filter_map(|asked| asked.target).collect()
}

/// The gateway of a portal is known only after the portal answered, and the
/// one of a cached cookie before anything.
#[tokio::test]
async fn a_gateway_whose_engine_cannot_use_the_proxy_gets_no_request() {
  use tests::{answer, serve};

  let config = portal_config(&format!("http://{GATEWAY}"));
  let answers = || vec![answer("200 OK", PORTAL_PRELOGIN), answer("200 OK", &config)];
  let start = |answers| {
    let (address, requests) = serve(answers);
    let address = address.strip_prefix("http://").unwrap().parse().unwrap();
    let proxy = TestProxy::start(tunnel_types::ProxyKind::Http, None, address, ProxyDoes::Connects);
    (proxy, requests)
  };
  let refused_at = |listed: &str| format!("engine = openconnect\ngateways = {listed}\n");

  let (proxy, requests) = start(answers());
  let url = proxy.setting(None).to_string();
  let error = failure(&[PORTAL, "--proxy", &url], Some(&refused_at(GATEWAY))).await;
  assert!(error.is::<ProxyRefused>(), "{error:?}");
  assert_eq!(asked(&proxy), ["portal.gp-proxied.invalid"; 2]);
  assert_eq!(requests.iter().count(), 2);

  // The control: the portal's gateway may use it.
  let mut all = answers();
  all.extend([answer("512 Custom", "no"), answer("512 Custom", "no")]);
  let (proxy, _requests) = start(all);
  let url = proxy.setting(None).to_string();
  let error = failure(&[PORTAL, "--proxy", &url], Some(&refused_at("other.invalid"))).await;
  assert!(!error.is::<ProxyRefused>(), "{error:?}");
  assert_eq!(asked(&proxy)[2..], [GATEWAY; 2]);

  for (listed, refused) in [(GATEWAY, true), ("other.invalid", false)] {
    let (proxy, _requests) = start(vec![answer("512 Custom", "Invalid Credential")]);
    let url = proxy.setting(None).to_string();
    let directory = tempfile::tempdir().unwrap();
    let cache = directory.path().join("cookie.json");
    let option = format!("--cookie-cache={}", cache.display());
    let args = [PORTAL, "--proxy", &url, &option];
    connect(&args, Some(&refused_at(listed)), async |handler, _| {
      handler.settle_proxy().unwrap();
      let stored = cookie_store::StoredCookie::new(
        PORTAL.to_owned(),
        "jdoe".to_owned(),
        handler.build_gp_params().host_id().to_owned(),
        format!("http://{GATEWAY}"),
        AuthCookieCredential::new("jdoe", "user-auth", "prelogon-auth"),
      );
      cookie_store::save(&cache, &stored).unwrap();
      let result = handler.try_cached_cookie(PORTAL).await;
      if refused {
        let error = result.unwrap().unwrap_err();
        assert!(error.is::<ProxyRefused>(), "{error:?}");
        assert_eq!(asked(&proxy), [""; 0]);
      } else {
        assert!(result.is_none(), "{result:?}");
        assert_eq!(asked(&proxy), [GATEWAY]);
      }
      assert_eq!(cache.exists(), refused);
    })
    .await;
  }
}

/// The proxy took the login for the portal, and refuses it for the gateway. The
/// gateway's own sign-in would send it again. The control: a gateway that the
/// proxy cannot reach still gets that sign-in.
#[tokio::test]
async fn a_login_that_the_proxy_refuses_after_the_portal_is_not_sent_again() {
  use tests::{answer, serve};
  use tunnel_types::ProxyKind;

  let files = tempfile::tempdir().unwrap();
  let file = files.path().join("login");
  private(&file, &login());
  let wanted = format!("{USER}:{PASSWORD}");
  for kind in [ProxyKind::Http, ProxyKind::Socks5] {
    for refuses in [true, false] {
      let answers = vec![
        answer("200 OK", PORTAL_PRELOGIN),
        answer("200 OK", &portal_config(&format!("https://{GATEWAY}"))),
      ];
      let (address, _requests) = serve(answers);
      let address = address.strip_prefix("http://").unwrap().parse().unwrap();
      let proxy = TestProxy::start(kind, Some(&wanted), address, ProxyDoes::ConnectsBut(GATEWAY));
      if refuses {
        proxy.takes_logins(2);
      }
      let url = proxy.setting(None).to_string();
      let args = [PORTAL, "--proxy", &url, "--proxy-credentials", file.to_str().unwrap()];
      let error = failure(&args, None).await;
      let refused = ProxyError::from_error(&error).unwrap().to_string();
      assert_eq!(
        refused.ends_with("refused the user name or password"),
        refuses,
        "{refused}"
      );
      let targets: Vec<_> = proxy.asked().into_iter().map(|asked| asked.target).collect();
      let gateway = Some(format!("{GATEWAY}:443"));
      let expected = if refuses {
        vec![None]
      } else {
        vec![gateway.clone(), gateway]
      };
      assert_eq!(targets[2..], expected, "{kind:?}, after the two of the portal");
    }
  }
}

/// Both requests that extend a session.
#[tokio::test]
async fn the_extension_goes_through_the_proxy() {
  use tests::{answer, jnlp, serve};
  use tunnel_types::ProxyKind;

  let files = tempfile::tempdir().unwrap();
  let file = files.path().join("login");
  private(&file, &login());
  let wanted = format!("{USER}:{PASSWORD}");
  for (kind, login) in [
    (ProxyKind::Http, Some(wanted.as_str())),
    (ProxyKind::Socks5, Some(&wanted)),
    (ProxyKind::Http, None),
    (ProxyKind::Socks5, None),
  ] {
    let signed_in = || answer("200 OK", &jnlp("tunnel", "jdoe"));
    let extended = answer("200 OK", "<response status=\"success\"/>");
    let (address, requests) = serve(vec![signed_in(), signed_in(), extended]);
    let address = address.strip_prefix("http://").unwrap().parse().unwrap();
    let proxy = TestProxy::start(kind, login, address, ProxyDoes::Connects);
    let (server, url) = (format!("http://{GATEWAY}"), proxy.setting(None).to_string());
    let mut args = vec![&server, "-S", "-s", "true", "--proxy", &url];
    if login.is_some() {
      args.extend(["--proxy-credentials", file.to_str().unwrap()]);
    }
    connect(&args, None, async |handler, _| {
      handler.settle_proxy().unwrap();
      let credential = PasswordCredential::new("jdoe", "secret").into();
      let params = handler.build_gp_params();
      let session = handler
        .login_gateway(&server, &credential, &params, None)
        .await
        .unwrap();
      let cookie = "authcookie=x&user=jdoe";
      let link = handler.tunnel(GATEWAY, cookie, None, "6.3.0").unwrap();
      let args = SessionRequestArgs::new(cookie.to_owned());
      let context = SessionContext::new(server.clone(), server.clone(), args);
      extend(&context.with_extension_auth(session.extension_auth), &link)
        .await
        .unwrap();
    })
    .await;
    let requests: Vec<_> = requests.iter().collect();
    assert!(requests[2].contains("/ssl-vpn/agentmessage.esp"), "{requests:?}");
    let asked = proxy.asked();
    assert_eq!(asked.len(), 3, "{asked:?}");
    for asked in asked {
      assert!(asked.named && asked.target.unwrap().starts_with(GATEWAY));
      assert_eq!(asked.login.as_deref(), login);
    }
  }
}

/// `tunnel.conf` is read again for the tunnel, and the session of the sign-in
/// does not outlive a refusal.
#[tokio::test(flavor = "multi_thread")]
async fn an_engine_changed_after_the_sign_in_gets_no_tunnel_past_the_proxy() {
  for kind in KINDS {
    let gateway = Gateway::start(Setup::tls_only().sign_in());
    let proxy = proxy(kind, Access::Open, &gateway);
    let (server, url) = (named(&gateway), proxy.url());
    connect(&[&server, "--proxy", &url], None, async |handler, root| {
      handler.settle_proxy().unwrap();
      let params = handler.build_gp_params();
      prelogin(&server, &params).await.unwrap();
      let credential = PasswordCredential::new("jdoe", "secret").into();
      let session = handler
        .login_gateway(&server, &credential, &params, None)
        .await
        .unwrap();
      write_settings(root, "engine = openconnect\n");
      let connected = handler.connect_gateway(&server, &server, session, None, false).await;
      let error = connected.unwrap_err();
      assert!(error.is::<ProxyRefused>(), "{error:?}");
    })
    .await;
    let seen = gateway.records();
    assert_eq!((seen.configs.len(), seen.count(RequestKind::Logout)), (0, 1));
    let records = proxy.records();
    assert_eq!(
      (records.opened.len(), records.violations),
      (seen.connections.len(), vec![])
    );
  }
}

#[tokio::test]
async fn a_proxy_that_cannot_be_used_is_an_error_before_the_first_request() {
  let gateway = Gateway::start(Setup::tls_only().sign_in());
  let server = gateway.url();
  let files = tempfile::tempdir().unwrap();
  let file = |name: &str, text: &str| {
    let path = files.path().join(name);
    private(&path, text);
    path.to_str().unwrap().to_owned()
  };
  let empty = file("empty", "username = alice\npassword =\n");
  let open = file("open", "username = alice\npassword = hunter2-pw\n");
  fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
  let url = nobody();
  let socks5 = url.replace("http://", "socks5://");
  let with_a_login = url.replace("http://", "http://alice:hunter2-pw@");
  let with_a_login = with_a_login.as_str();
  for (args, settings, why) in [
    (
      vec!["--proxy", with_a_login],
      None,
      "but into a file for --proxy-credentials".to_owned(),
    ),
    (
      vec!["--proxy", "hunter2-pw.example.com:3128"],
      None,
      "Cannot use --proxy: it does not start with http:// or socks5://".to_owned(),
    ),
    (
      vec!["--proxy", &url, "--proxy-credentials", &open],
      None,
      format!("Cannot use {open}: "),
    ),
    (
      vec!["--proxy", &socks5, "--proxy-credentials", &empty],
      None,
      format!("Cannot use {empty}: a SOCKS5 proxy takes no user name without a password"),
    ),
    (
      vec![],
      Some(format!("proxy = {with_a_login}\n")),
      "Cannot use the proxy in /etc/gpservice/tunnel.conf: ".to_owned(),
    ),
    (
      vec![],
      Some(format!("\0proxy = {url}\n")),
      "Cannot use the proxy in /etc/gpservice/tunnel.conf: line 1 is not ".to_owned(),
    ),
  ] {
    let args = [&[server.as_str(), "--as-gateway"], &args[..]].concat();
    let error = failure(&args, settings.as_deref()).await;
    let error = format!("{error:?}");
    assert!(error.contains(&why), "{error}");
    assert!(!error.contains("hunter2-pw") && !error.contains("alice"), "{error}");
  }
  assert!(gateway.records().connections.is_empty());
  assert!(tests::connect_args(&[&server, "--proxy-credentials", &open]).is_err());
}
