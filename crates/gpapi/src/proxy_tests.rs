//! The sign-in through a proxy (design §3.19): every request of this crate, to
//! a portal whose name nobody here can look up.

use std::{
  io::Write,
  net::{SocketAddr, TcpListener, TcpStream},
  path::{Path, PathBuf},
  sync::{Arc, Mutex},
  thread,
  time::Duration,
};

use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
use reqwest::{Client, Url};
use tunnel_types::{Proxy, ProxyKind, ProxyLogin};

use crate::{
  credential::{Credential, PasswordCredential},
  error::{CertificateReason, PortalError, ProxyError, ProxyErrorKind, ServerTlsErrorKind},
  gateway::{
    Gateway, GatewayAuthentication, GatewayLogin, GatewayLoginContext, GatewaySelection, SessionContext,
    SessionExtensionAuth, extend_session, gateway_login, gateway_logout, hip::hip_report,
  },
  gp_params::{GpParams, GpParamsBuilder},
  portal::{PortalConfigResult, prelogin, retrieve_config},
  session::SessionRequestArgs,
  test_support::{http_response, logged, read_request, serve_client_auth},
  testing::{Asked, Issued, ProxyDoes, TestCard, TestProxy, issue},
  utils::base64,
};

const HOST: &str = "portal.gp-proxy.test";
/// With all that a URL, Basic or SOCKS5 could trip over.
const LOGIN: &str = "corp\\zoë:pä ss%41:#/@?w=1 ";
const KINDS: [ProxyKind; 2] = [ProxyKind::Http, ProxyKind::Socks5];
const PRELOGIN: &str = "/global-protect/prelogin.esp";
const COOKIE: &str = "authcookie=COOKIE&user=alice";

type Requests = Arc<Mutex<Vec<(SocketAddr, String, String)>>>;

/// A portal and gateway in one, with `certificate` or without TLS.
struct Portal {
  address: SocketAddr,
  scheme: &'static str,
  requests: Requests,
}

impl Portal {
  fn start(certificate: Option<&Issued>, answer: impl Fn(&str) -> String + Send + Sync + 'static) -> Portal {
    let acceptor = certificate.map(|issued| {
      let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
      acceptor.set_private_key(&issued.key).unwrap();
      acceptor.set_certificate(&issued.cert).unwrap();
      acceptor.build()
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Requests::default();
    let seen = Arc::clone(&requests);
    let scheme = if acceptor.is_some() { "https" } else { "http" };
    thread::spawn(move || {
      while let Ok((mut stream, peer)) = listener.accept() {
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let answer = |(line, body): (String, String)| {
          let target = line.split(' ').nth(1).unwrap();
          let path = Url::parse(target).map_or_else(|_| target.to_owned(), |url| url.path().to_owned());
          let answer = answer(&path);
          seen.lock().unwrap().push((peer, path, body));
          answer
        };
        match &acceptor {
          Some(acceptor) => {
            let Ok(mut tls) = acceptor.accept(stream) else {
              continue;
            };
            let answer = answer(read_request(&mut tls));
            let _ = tls.write_all(answer.as_bytes());
            let _ = tls.shutdown();
          }
          None => {
            let answer = answer(read_request(&mut stream));
            let _ = stream.write_all(answer.as_bytes());
          }
        }
      }
    });
    Portal {
      address,
      scheme,
      requests,
    }
  }

  fn answering(certificate: Option<&Issued>) -> Portal {
    Portal::start(certificate, |path| http_response("200 OK", &body(path)))
  }

  /// Its URL under a name that only the proxy knows.
  fn url(&self) -> String {
    self.url_at(HOST)
  }

  fn url_at(&self, host: &str) -> String {
    format!("{}://{host}:{}", self.scheme, self.address.port())
  }

  fn paths(&self) -> Vec<String> {
    let requests = self.requests.lock().unwrap();
    requests.iter().map(|(_, path, _)| path.clone()).collect()
  }

  /// The requests that did not come from `proxy`.
  fn past(&self, proxy: &TestProxy) -> usize {
    let requests = self.requests.lock().unwrap();
    requests.iter().filter(|(peer, ..)| !proxy.opened(*peer)).count()
  }
}

fn body(path: &str) -> String {
  match path {
    PRELOGIN | "/ssl-vpn/prelogin.esp" => {
      "<prelogin-response><status>Success</status><region>NL</region></prelogin-response>".to_owned()
    }
    "/global-protect/getconfig.esp" => {
      "<policy><portal-userauthcookie>PORTAL-COOKIE</portal-userauthcookie></policy>".to_owned()
    }
    "/ssl-vpn/login.esp" => {
      let mut arguments = [""; 16];
      (arguments[1], arguments[4], arguments[12]) = ("COOKIE", "alice", "tunnel");
      let arguments = arguments.map(|argument| format!("<argument>{argument}</argument>"));
      format!(
        "<jnlp><application-desc>{}</application-desc></jnlp>",
        arguments.concat()
      )
    }
    "/ssl-vpn/agentmessage.esp" => "<response status=\"success\"/>".to_owned(),
    "/ssl-vpn/getconfig.esp" => "<response><ip-address>10.0.0.2</ip-address></response>".to_owned(),
    "/ssl-vpn/hipreportcheck.esp" => "<response><hip-report-needed>yes</hip-report-needed></response>".to_owned(),
    _ => "<response/>".to_owned(),
  }
}

fn certificate() -> Issued {
  issue(HOST, (-1, 1), None, false)
}

fn password() -> Credential {
  PasswordCredential::new("alice", "hunter2-pw").into()
}

fn through(proxy: Proxy) -> GpParamsBuilder {
  let mut builder = GpParams::builder();
  builder.ignore_tls_errors(true).proxy(Some(proxy));
  builder
}

/// Where nothing listens.
fn closed() -> SocketAddr {
  TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
  let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
  runtime.unwrap().block_on(future)
}

async fn login(gateway: &str, params: &GpParams, context: Option<&GatewayLoginContext>) -> GatewayAuthentication {
  match gateway_login(gateway, &password(), params, context).await.unwrap() {
    GatewayLogin::Authenticated(authentication) => authentication,
    GatewayLogin::Mfa(..) => panic!("a question"),
  }
}

/// A program in `directory` that writes a report.
fn wrapper(directory: &Path) -> PathBuf {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;

    let wrapper = directory.join("wrapper");
    std::fs::write(&wrapper, "#!/bin/sh\necho '<hip-report/>'\n").unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    wrapper
  }
  #[cfg(windows)]
  {
    let wrapper = directory.join("wrapper.cmd");
    std::fs::write(&wrapper, "@echo ^<hip-report/^>\r\n").unwrap();
    wrapper
  }
}

/// Every request that this crate can make to `portal`, and their paths.
async fn sign_in(portal: &Portal, params: &GpParams) -> Vec<&'static str> {
  let url = portal.url();
  let mut to_gateway = params.clone();
  to_gateway.set_is_gateway(true);
  prelogin(&url, params).await.unwrap();
  prelogin(&url, &to_gateway).await.unwrap();
  let config = retrieve_config(&url, &password(), params).await.unwrap();
  assert!(matches!(config, PortalConfigResult::Config(_)));
  let gateway = Gateway::new("gateway".to_owned(), url.clone());
  let context = GatewayLoginContext::new(&gateway, false, GatewaySelection::Auto, None);
  login(&url, params, Some(&context)).await;
  gateway_logout(&url, COOKIE, params).await.unwrap();

  let directory = tempfile::tempdir().unwrap();
  let wrapper = wrapper(directory.path());

  hip_report(&url, COOKIE, wrapper.to_str().unwrap(), params)
    .await
    .unwrap();

  let mut paths = vec![
    PRELOGIN,
    "/ssl-vpn/prelogin.esp",
    "/global-protect/getconfig.esp",
    "/ssl-vpn/login.esp",
    "/ssl-vpn/logout.esp",
    "/ssl-vpn/getconfig.esp",
    "/ssl-vpn/hipreportcheck.esp",
    "/ssl-vpn/hipreport.esp",
  ];
  // Its second request checks the certificate whatever `params` say.
  if portal.scheme == "http" {
    let auth = SessionExtensionAuth::new(password(), params.clone());
    let args = SessionRequestArgs::new(COOKIE.to_owned());
    let context = SessionContext::new(url.clone(), url, args).with_extension_auth(auth);
    extend_session(&context).await.unwrap();
    paths.extend(["/ssl-vpn/login.esp", "/ssl-vpn/agentmessage.esp"]);
  }
  paths
}

#[tokio::test]
async fn every_request_goes_through_the_proxy_which_looks_the_name_up() {
  let certificate = certificate();
  for certificate in [Some(&certificate), None] {
    for (kind, wanted) in KINDS.into_iter().flat_map(|kind| [(kind, None), (kind, Some(LOGIN))]) {
      let portal = Portal::answering(certificate);
      let proxy = TestProxy::start(kind, wanted, portal.address, ProxyDoes::Connects);
      let params = through(proxy.setting(wanted)).build();
      let paths = sign_in(&portal, &params).await;

      let shown = format!("{kind:?} {} {}", portal.scheme, wanted.is_some());
      assert_eq!(portal.paths(), paths, "{shown}");
      assert_eq!(portal.past(&proxy), 0, "{shown}");
      let asked = Asked {
        target: Some(format!("{HOST}:{}", portal.address.port())),
        named: true,
        login: wanted.map(str::to_owned),
      };
      assert_eq!(proxy.asked(), vec![asked; paths.len()], "{shown}");

      // What both checks see of a request that goes past the proxy, and of an
      // address in the place of a name.
      let direct = GpParams::builder().ignore_tls_errors(true).build();
      prelogin(&portal.url_at("127.0.0.1"), &direct).await.unwrap();
      assert_eq!(portal.past(&proxy), 1, "{shown}");
      prelogin(&portal.url_at("127.0.0.1"), &params).await.unwrap();
      let last = proxy.asked().pop().unwrap();
      assert_eq!(last.named, kind == ProxyKind::Http, "{shown}: {last:?}");
    }
  }
}

#[tokio::test]
async fn a_redirect_goes_through_the_proxy_too() {
  let certificate = certificate();
  for kind in KINDS {
    let portal = Portal::start(Some(&certificate), |path| match path {
      PRELOGIN => "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.gp-proxy.test/moved\r\n\
                   Content-Length: 0\r\nConnection: close\r\n\r\n"
        .to_owned(),
      _ => http_response("200 OK", &body(PRELOGIN)),
    });
    let proxy = TestProxy::start(kind, None, portal.address, ProxyDoes::Connects);
    prelogin(&portal.url(), &through(proxy.setting(None)).build())
      .await
      .unwrap();
    assert_eq!(portal.paths(), [PRELOGIN, "/moved"]);
    assert_eq!(portal.past(&proxy), 0);
    let targets = proxy.asked().into_iter().map(|asked| asked.target.unwrap());
    let first = format!("{HOST}:{}", portal.address.port());
    assert_eq!(targets.collect::<Vec<_>>(), [first.as_str(), "other.gp-proxy.test:443"]);
  }
}

#[tokio::test]
async fn a_login_reports_no_address_that_was_looked_up_here() {
  for kind in KINDS {
    let portal = Portal::answering(None);
    let proxy = TestProxy::start(kind, None, portal.address, ProxyDoes::Connects);
    // A name that this machine knows without asking anybody.
    let url = portal.url_at("localhost");
    let gateway = Gateway::new("gateway".to_owned(), url.clone());
    let context = GatewayLoginContext::new(&gateway, false, GatewaySelection::Auto, None);
    login(&url, &through(proxy.setting(None)).build(), Some(&context)).await;
    login(&url, &GpParams::builder().build(), Some(&context)).await;
    let requests = portal.requests.lock().unwrap();
    let named = format!("&server=localhost%3A{}&", portal.address.port());
    assert!(requests[0].2.contains(&named) && !requests[0].2.contains("client-ip="));
    assert!(requests[1].2.contains("&server=127.0.0.1&") && requests[1].2.contains("client-ip=127.0.0.1"));
  }
}

/// The control finds the name that this machine has for 127.0.0.1.
#[tokio::test]
async fn the_internal_gateways_are_not_looked_for_past_the_proxy() {
  let host = crate::utils::reverse_dns::lookup_addr(&"127.0.0.1".parse().unwrap()).unwrap();
  let gateways = "</internal-host-detection><gateways>\
    <internal><list><entry name=\"internal.gp-proxy.test\"><description>Internal</description></entry></list></internal>\
    <external><list><entry name=\"external.gp-proxy.test\"><description>External</description></entry></list></external>\
    </gateways></policy>";
  let detection = format!("<internal-host-detection><ip-address>127.0.0.1</ip-address><host>{host}</host>");
  let config = format!("<policy>{detection}{gateways}");
  let portal = Portal::start(None, move |_| http_response("200 OK", &config));
  let gateway = async |portal: &str, params: &GpParams| {
    let config = retrieve_config(portal, &password(), params).await.unwrap();
    let PortalConfigResult::Config(config) = config else {
      panic!("a challenge");
    };
    config.gateways()[0].server().to_owned()
  };
  let direct = GpParams::builder().build();
  let past = portal.url_at("127.0.0.1");
  assert_eq!(gateway(&past, &direct).await, "internal.gp-proxy.test");
  for kind in KINDS {
    let proxy = TestProxy::start(kind, None, portal.address, ProxyDoes::Connects);
    let params = through(proxy.setting(None)).build();
    assert_eq!(
      gateway(&portal.url(), &params).await,
      "external.gp-proxy.test",
      "{kind:?}"
    );
  }
}

#[test]
fn a_client_certificate_reaches_the_portal_through_the_proxy() {
  let ca = issue("Test CA", (-1, 30), None, true);
  let client = issue("client", (-1, 1), Some(&ca), false);
  let directory = tempfile::tempdir().unwrap();
  let file = directory.path().join("client.pem");
  let mut pem = client.cert.to_pem().unwrap();
  pem.extend(client.key.private_key_to_pem_pkcs8().unwrap());
  std::fs::write(&file, pem).unwrap();
  let file = file.to_str().unwrap().to_owned();
  let card = TestCard::insert();

  for (kind, wanted) in KINDS.into_iter().flat_map(|kind| [(kind, None), (kind, Some(LOGIN))]) {
    for (certificate, pin) in [(file.clone(), None), (card.uri(), Some(TestCard::PIN))] {
      let mut proxy = None;
      // The card's own certificate is not of the CA.
      let taken_by_the_portal = |acceptor: &mut openssl::ssl::SslAcceptorBuilder| {
        let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
        acceptor.set_verify_callback(mode, |_, _| true);
      };
      let seen = serve_client_auth(&ca, taken_by_the_portal, |portal| {
        let running = TestProxy::start(kind, wanted, portal, ProxyDoes::Connects);
        let params = through(running.setting(wanted))
          .certificate(certificate.clone())
          .key_password(pin.map(str::to_owned))
          .build();
        // Its answer is no prelogin, but the handshake is done by then.
        let answer = block_on(prelogin(&format!("https://{HOST}:{}", portal.port()), &params));
        assert!(ProxyError::from_error(&answer.unwrap_err()).is_none());
        proxy = Some(running);
        Ok(())
      });
      let presented = &seen.unwrap().certificates[0];
      assert_eq!(*presented == client.cert.to_der().unwrap(), pin.is_none());
      assert_eq!(proxy.unwrap().asked().len(), 1);
    }
  }
  assert!(card.logins() > 0);
}

/// What a client gets for the certificate of a portal is about the portal.
#[tokio::test]
async fn a_certificate_that_is_refused_through_the_proxy_is_the_portals() {
  let certificate = certificate();
  for kind in KINDS {
    let portal = Portal::answering(Some(&certificate));
    let proxy = TestProxy::start(kind, None, portal.address, ProxyDoes::Connects);
    let params = GpParams::builder().proxy(Some(proxy.setting(None))).build();
    let error = prelogin(&portal.url(), &params).await.unwrap_err();
    let untrusted = ServerTlsErrorKind::ServerCertificate(CertificateReason::Untrusted);
    assert_eq!(ServerTlsErrorKind::from_error(&error), Some(untrusted));
    assert_eq!(ProxyError::from_error(&error), None);
    assert_eq!(proxy.asked().len(), 1);
  }
}

/// reqwest drops the certificate of the server behind an HTTP proxy, so that
/// the tunnel gets no pin of it (§3.19). With rustls, on Windows, it does so
/// behind each proxy. A change here is good news.
#[tokio::test]
async fn only_socks5_leaves_the_certificate_of_the_gateway_to_the_tunnel() {
  let certificate = certificate();
  for kind in KINDS {
    let portal = Portal::answering(Some(&certificate));
    let proxy = TestProxy::start(kind, None, portal.address, ProxyDoes::Connects);
    let session = login(&portal.url(), &through(proxy.setting(None)).build(), None).await;
    let left = kind == ProxyKind::Socks5 && !cfg!(windows);
    assert_eq!(session.peer_cert_pin().is_some(), left, "{kind:?}");
  }
}

/// The parts of [`LOGIN`] as they are, as a URL has them and as Basic does.
fn finds_the_login(text: &str) -> bool {
  let basic = base64::encode(LOGIN.as_bytes());
  ["zoë", "zo%C3%AB", "pä ss", "p%C3%A4", "%2541", &basic[..16]]
    .iter()
    .any(|part| text.contains(part))
}

const REPLY: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

/// The answer of a SOCKS5 proxy with this status.
const fn reply(status: u8) -> &'static [u8] {
  const REPLIES: [[u8; 10]; 10] = {
    let mut replies = [REPLY; 10];
    let mut status = 0;
    while status < 10 {
      replies[status][1] = status as u8;
      status += 1;
    }
    replies
  };
  &REPLIES[status as usize]
}

#[test]
fn a_failure_of_the_proxy_reads_as_one_and_holds_no_login() {
  use ProxyDoes::{Answers, Connects, Hangs};
  use ProxyErrorKind::{Interrupted, LoginNotTaken, LoginRefused, LoginRequired, NotConnected};
  use ProxyKind::{Http, Socks5};

  const CLOSED: &str = "it closed the connection";
  let (login, wrong) = (Some(LOGIN), Some("corp\\zoë:pä ss%41"));
  let not_200 = Err(NotConnected("its answer was not 200"));
  let not_socks5 = Err(NotConnected("its answer was not one of a SOCKS5 proxy"));
  let status = |why| Err(NotConnected(why));
  let certificate = certificate();
  for (kind, wants, gets, does, https, http) in [
    (Http, login, login, Connects, Ok(()), Ok(())),
    (Http, login, wrong, Connects, Err(LoginRefused), Err(LoginRefused)),
    (Http, login, None, Connects, Err(LoginRequired), Err(LoginRequired)),
    // An HTTP proxy ignores a login that it did not ask for.
    (Http, None, login, Connects, Ok(()), Ok(())),
    (Socks5, login, login, Connects, Ok(()), Ok(())),
    (Socks5, login, wrong, Connects, Err(LoginRefused), Err(LoginRefused)),
    (Socks5, login, None, Connects, Err(LoginRequired), Err(LoginRequired)),
    (Socks5, None, login, Connects, Err(LoginNotTaken), Err(LoginNotTaken)),
    (Http, None, None, Hangs, Err(Interrupted), Ok(())),
    (Socks5, None, None, Hangs, Err(Interrupted), Ok(())),
    (Http, None, None, Answers(b""), Err(NotConnected(CLOSED)), Ok(())),
    (
      Http,
      None,
      login,
      Answers(b"HTTP/1.0 407 No\r\n\r\n"),
      Err(LoginRefused),
      Err(LoginRefused),
    ),
    (Http, None, None, Answers(b"HTTP/1.1 503 No\r\n\r\n"), not_200, Ok(())),
    (Http, None, None, Answers(b"SSH-2.0-server\r\n"), not_200, Ok(())),
    (
      Socks5,
      None,
      None,
      Answers(b""),
      Err(NotConnected(CLOSED)),
      Err(NotConnected(CLOSED)),
    ),
    (
      Socks5,
      login,
      login,
      Answers(b"HTTP/1.1 400 No\r\n\r\n"),
      not_socks5,
      not_socks5,
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(1)),
      status("general failure"),
      status("general failure"),
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(2)),
      status("its rules do not allow the connection"),
      status("its rules do not allow the connection"),
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(3)),
      status("network unreachable"),
      status("network unreachable"),
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(4)),
      status("host unreachable"),
      status("host unreachable"),
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(5)),
      status("connection refused"),
      status("connection refused"),
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(6)),
      status("the TTL expired"),
      status("the TTL expired"),
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(7)),
      status("it does not know the CONNECT command"),
      status("it does not know the CONNECT command"),
    ),
    (
      Socks5,
      None,
      None,
      Answers(reply(8)),
      status("it does not take this type of address"),
      status("it does not take this type of address"),
    ),
    (Socks5, None, None, Answers(reply(9)), not_socks5, not_socks5),
  ] {
    for (certificate, expected) in [(Some(&certificate), https), (None, http)] {
      let portal = Portal::answering(certificate);
      let proxy = TestProxy::start(kind, wants, portal.address, does);
      let params = through(proxy.setting(gets)).build();
      let (answer, lines) = logged(|| block_on(prelogin(&portal.url(), &params)));
      let shown = format!("{kind:?} {} {does:?} {:?}", portal.scheme, gets.is_some());
      let failed = answer.as_ref().err().and_then(ProxyError::from_error);
      assert_eq!(failed.map(|failed| failed.kind), expected.err(), "{shown}: {answer:?}");
      assert_eq!(portal.past(&proxy), 0, "{shown}");
      assert_eq!(proxy.asked().len(), 1, "{shown}: one try");
      let Err(error) = answer else {
        assert_eq!(portal.paths(), [PRELOGIN], "{shown}");
        continue;
      };
      assert_eq!(portal.paths(), [""; 0], "{shown}");
      assert_eq!(ServerTlsErrorKind::from_error(&error), None, "{shown}");
      for text in [format!("{error:#}"), format!("{error:?}"), lines.join("\n")] {
        assert!(!finds_the_login(&text), "{shown}: {text}");
      }
      if let Some(failed) = failed_at(&error) {
        assert_eq!(failed.proxy, proxy.setting(None).address());
        assert!(format!("{error:#}").starts_with(&failed.to_string()), "{error:#}");
      }
    }
  }
}

fn failed_at(error: &anyhow::Error) -> Option<&ProxyError> {
  ProxyError::from_error(error)
}

#[test]
fn a_proxy_that_is_gone_is_named() {
  let certificate = certificate();
  for certificate in [Some(&certificate), None] {
    let portal = Portal::answering(certificate);
    for scheme in ["http", "socks5"] {
      let address = closed();
      let proxy = Proxy::parse(&format!("{scheme}://{address}")).unwrap();
      let (username, password) = LOGIN.split_once(':').unwrap();
      let proxy = proxy
        .with_login(ProxyLogin::new(username, password.to_owned()))
        .unwrap();
      let (answer, lines) = logged(|| block_on(prelogin(&portal.url(), &through(proxy).build())));
      let error = answer.unwrap_err();
      let text = format!("{error:#}");
      let said = format!(
        "The proxy {address} cannot be reached: error sending request for url ({}{PRELOGIN})",
        portal.url()
      );
      assert!(text.starts_with(&said), "{text}");
      assert!(matches!(error.downcast_ref(), Some(PortalError::NetworkError(_))));
      assert!(!finds_the_login(&(text + &lines.join("\n"))));
      assert_eq!(portal.paths(), [""; 0]);
    }
  }
}

/// What the server says is the server's, also with the number of a proxy.
#[tokio::test]
async fn a_407_of_the_portal_is_not_one_of_the_proxy() {
  let certificate = certificate();
  for (kind, certificate) in [
    (ProxyKind::Http, Some(&certificate)),
    (ProxyKind::Socks5, Some(&certificate)),
    (ProxyKind::Socks5, None),
  ] {
    let portal = Portal::start(certificate, |_| http_response("407 Proxy Authentication Required", ""));
    let proxy = TestProxy::start(kind, None, portal.address, ProxyDoes::Connects);
    let error = prelogin(&portal.url(), &through(proxy.setting(None)).build())
      .await
      .unwrap_err();
    assert_eq!(ProxyError::from_error(&error), None, "{error:#}");
    assert!(error.to_string().starts_with("Prelogin error"), "{error:#}");
  }
}

#[test]
fn nothing_logs_the_login_of_the_proxy() {
  let certificate = certificate();
  for certificate in [Some(&certificate), None] {
    for kind in KINDS {
      let portal = Portal::answering(certificate);
      let proxy = TestProxy::start(kind, Some(LOGIN), portal.address, ProxyDoes::Connects);
      let params = through(proxy.setting(Some(LOGIN))).build();
      let (_, mut lines) = logged(|| {
        log::debug!("{params:?}");
        block_on(sign_in(&portal, &params))
      });
      let intercepted = lines.iter().filter(|line| line.contains("intercepts")).count();
      assert!(
        intercepted >= proxy.asked().len(),
        "reqwest logs what it does: {lines:#?}"
      );
      assert!(!finds_the_login(&lines.join("\n")), "{lines:#?}");

      // The way that would have shown it: reqwest's own setting.
      let (username, password) = LOGIN.split_once(':').unwrap();
      let setting = reqwest::Proxy::all("http://p:1")
        .unwrap()
        .basic_auth(username, password);
      lines = logged(|| log::trace!("{setting:?}")).1;
      assert!(finds_the_login(&lines.join("\n")), "{lines:#?}");
    }
  }
  // No request carries it either, nor what is stored or sent of the settings.
  let proxy = Proxy::parse("http://p:1").unwrap();
  let params = through(proxy.with_login(ProxyLogin::new("zoë", "pä ss".to_owned())).unwrap()).build();
  let stored = serde_json::to_string(&params).unwrap();
  assert!(!stored.contains("proxy") && !finds_the_login(&stored), "{stored}");
}

/// Basic has a user without a password. SOCKS5 has none.
#[tokio::test]
async fn an_empty_password_reaches_an_http_proxy() {
  let portal = Portal::answering(None);
  let proxy = TestProxy::start(ProxyKind::Http, Some("alice:"), portal.address, ProxyDoes::Connects);
  let params = through(proxy.setting(Some("alice:"))).build();
  prelogin(&portal.url(), &params).await.unwrap();
  assert_eq!(proxy.asked()[0].login.as_deref(), Some("alice:"));
  assert_eq!(portal.past(&proxy), 0);
}

/// The longest login of each kind arrives whole. One that reqwest cannot carry
/// is an error: at a length of 64 KiB for its URL, reqwest would connect past
/// the proxy without a word.
#[tokio::test]
async fn a_long_login_arrives_whole_or_not_at_all() {
  // Each character becomes the most characters in a URL.
  let long = |bytes| "é".repeat(bytes / 2) + &"x".repeat(bytes % 2);
  let portal = Portal::answering(None);
  let name = format!("{HOST}:{}", portal.address.port());

  let http = format!("{}:{}", long(4096), long(4096));
  let proxy = TestProxy::start(ProxyKind::Http, Some(&http), portal.address, ProxyDoes::Connects);
  prelogin(&portal.url(), &through(proxy.setting(Some(&http))).build())
    .await
    .unwrap();
  assert_eq!((proxy.asked().len(), portal.past(&proxy)), (1, 0));

  // hyper-util has room for 249 bytes, of which the name takes some.
  let room = 249 - HOST.len();
  for (length, fits) in [(room, true), (room + 1, false), (510, false)] {
    let username = length / 2;
    let socks5 = format!("{}:{}", long(username), long(length - username));
    let proxy = TestProxy::start(ProxyKind::Socks5, Some(&socks5), portal.address, ProxyDoes::Connects);
    let requests = portal.paths().len();
    let answer = prelogin(&portal.url(), &through(proxy.setting(Some(&socks5))).build()).await;
    assert_eq!(answer.is_ok(), fits, "{length}: {answer:?}");
    assert_eq!(portal.paths().len(), requests + usize::from(fits));
    if let Err(error) = answer {
      let why = "the user name, the password and the name of the server have more than 249 bytes together";
      assert_eq!(failed_at(&error).unwrap().kind, ProxyErrorKind::NotConnected(why));
    } else {
      assert_eq!(proxy.asked().pop().unwrap().target.as_deref(), Some(name.as_str()));
    }
  }
}

/// A name that DNS could have, but SOCKS5 or hyper-util not.
#[tokio::test]
async fn a_name_that_is_too_long_for_socks5_is_an_error() {
  let portal = Portal::answering(None);
  let proxy = TestProxy::start(ProxyKind::Socks5, None, portal.address, ProxyDoes::Connects);
  let params = through(proxy.setting(None)).build();
  for (length, fits) in [(252, true), (253, false), (255, false), (256, false), (1000, false)] {
    let host = "a.".repeat(length / 2) + if length % 2 == 1 { "a" } else { "" };
    let answer = prelogin(&portal.url_at(&host), &params).await;
    assert_eq!(answer.is_ok(), fits, "{length}: {answer:?}");
    if let Err(error) = answer {
      let why = ProxyErrorKind::NotConnected("the name of the server is too long for a SOCKS5 proxy");
      assert_eq!(
        failed_at(&error).map(|failed| failed.kind),
        Some(why),
        "{length}: {error:#}"
      );
    }
  }
  assert_eq!(portal.past(&proxy), 0);
}

#[test]
fn an_address_that_reqwest_cannot_use_is_an_error_and_not_a_way_past_the_proxy() {
  for url in ["http://192.0.2.256:3128", "http://1.2.3.4.5:3128"] {
    let params = through(Proxy::parse(url).unwrap()).build();
    let error = Client::try_from(&params).unwrap_err().to_string();
    let address = url.strip_prefix("http://").unwrap();
    assert_eq!(error, format!("The proxy {address} has an address that cannot be used"));
  }
}

/// Neither the proxies of the environment nor what it takes out of them count.
#[cfg(target_os = "linux")]
#[test]
fn a_proxy_of_the_settings_goes_before_the_environment() {
  let through_the_setting = ["proxy_tests::a_client_with_a_proxy_ignores_the_environment"];
  assert_eq!(
    crate::testing::connections_to_a_proxy_of_the_machine(&through_the_setting),
    0
  );
}

/// The control of the environment itself is
/// `a_client_uses_the_proxy_that_the_environment_names`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "started by a_proxy_of_the_settings_goes_before_the_environment"]
fn a_client_with_a_proxy_ignores_the_environment() {
  let given = std::fs::read_to_string("/proc/self/environ").unwrap();
  let mut variables = given.split('\0');
  let Some(machine) = variables.find_map(|variable| variable.strip_prefix("http_proxy=")) else {
    return; // Started by hand, beside other tests.
  };
  for exempt in [None, Some("*"), Some(HOST)] {
    for name in ["http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY"] {
      // SAFETY: that test starts a process for this one alone.
      unsafe { std::env::set_var(name, machine) };
    }
    if let Some(exempt) = exempt {
      // SAFETY: as above; the threads of the last round wait in `accept`.
      unsafe { std::env::set_var("NO_PROXY", exempt) };
    }
    let certificate = certificate();
    for (kind, certificate) in KINDS
      .into_iter()
      .flat_map(|kind| [(kind, None), (kind, Some(&certificate))])
    {
      let portal = Portal::answering(certificate);
      let proxy = TestProxy::start(kind, None, portal.address, ProxyDoes::Connects);
      block_on(prelogin(&portal.url(), &through(proxy.setting(None)).build())).unwrap();
      assert_eq!((portal.paths().len(), portal.past(&proxy)), (1, 0));
    }
  }
}

/// Without a setting the environment counts as it did, and with reqwest's
/// `socks` feature also when it names a SOCKS5 proxy.
#[cfg(target_os = "linux")]
#[test]
fn without_a_setting_a_socks5_proxy_of_the_environment_works() {
  let of_the_environment = ["proxy_tests::a_client_uses_the_socks5_proxy_that_the_environment_names"];
  assert_eq!(
    crate::testing::connections_to_a_proxy_of_the_machine(&of_the_environment),
    0
  );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "started by without_a_setting_a_socks5_proxy_of_the_environment_works"]
fn a_client_uses_the_socks5_proxy_that_the_environment_names() {
  let given = std::fs::read_to_string("/proc/self/environ").unwrap();
  if !given.contains("http_proxy=") {
    return; // Started by hand, beside other tests.
  }
  let certificate = certificate();
  let params = GpParams::builder().ignore_tls_errors(true).build();
  for certificate in [Some(&certificate), None] {
    let portal = Portal::answering(certificate);
    let proxy = TestProxy::start(ProxyKind::Socks5, None, portal.address, ProxyDoes::Connects);
    // SAFETY: that test starts a process for this one alone, and the threads
    // of the last round wait in `accept`.
    unsafe { std::env::set_var("ALL_PROXY", proxy.setting(None).to_string()) };
    block_on(prelogin(&portal.url_at("127.0.0.1"), &params)).unwrap();
    assert_eq!((portal.paths().len(), portal.past(&proxy)), (1, 0));
  }
}

/// The connection to the proxy itself, for a proxy on an IPv6 address.
#[tokio::test]
async fn a_proxy_can_have_an_ipv6_address() {
  let Ok(listener) = TcpListener::bind("[::1]:0") else {
    eprintln!("no IPv6 on this machine");
    return;
  };
  let address = listener.local_addr().unwrap();
  for scheme in ["http", "socks5"] {
    let proxy = Proxy::parse(&format!("{scheme}://{address}")).unwrap();
    let accepted = listener.try_clone().unwrap();
    let client = thread::spawn(move || {
      let (client, _): (TcpStream, _) = accepted.accept().unwrap();
      client.peer_addr().unwrap()
    });
    let error = prelogin("https://portal.gp-proxy.test", &through(proxy).build())
      .await
      .unwrap_err();
    assert!(client.join().unwrap().is_ipv6());
    let failed = failed_at(&error).unwrap();
    assert_eq!(failed.proxy, address.to_string());
  }
}
