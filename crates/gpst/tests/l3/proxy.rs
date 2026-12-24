//! A tunnel through an HTTP or a SOCKS5 proxy (design §3.19).

#[cfg(unix)]
use std::fs;
use std::{
  io,
  net::{Ipv4Addr, SocketAddr},
  sync::{Arc, Mutex},
  thread,
  time::Duration,
};

use gp_testgw::{
  Fault, Gateway, RequestKind, Setup, Suite,
  certs::HOST,
  proxy::{
    Access, After407, Credentials, Exchange, Proxy as TestProxy, ProxyFault, ProxyKind, ProxyRecords, ProxySetup,
  },
};
use gpst::{ConnectEnd, Proxy, ProxyLogin, RekeyPolicy, Spec, TestHooks, Transport};
use log::Level;

#[cfg(windows)]
use crate::support::value_of;
use crate::{
  signer::{Token, demanding},
  support::{CODE_IO, LONG, Run, Script, Seen, limits, quick},
};

/// A name that no resolver but the test's has.
const PROXY: &str = "proxy.gp-testgw.test";
const KINDS: [ProxyKind; 2] = [ProxyKind::Http, ProxyKind::Socks5];

/// No secret of anyone.
pub fn login() -> Credentials {
  Credentials::new("EXAMPLE\\proxy-user", "granite otter 7%41")
}

fn setups() -> impl Iterator<Item = ProxySetup> {
  let access = [Access::Open, Access::Password(login())];
  let both = KINDS.map(|kind| access.clone().map(|access| ProxySetup::new(kind).access(access)));
  both.into_iter().flatten()
}

type Lookups = Arc<Mutex<Vec<String>>>;

/// Sends an attempt through `proxy`, and gives what each lookup asks for.
pub fn through(proxy: &TestProxy, login: Option<&Credentials>, spec: &mut Spec, hooks: &mut TestHooks) -> Lookups {
  let address = proxy.address();
  let url = proxy.url().replace(&address.ip().to_string(), PROXY);
  let set = Proxy::parse(&url).unwrap();
  spec.proxy = Some(match login {
    Some(login) => {
      let login = ProxyLogin::new(login.user.as_str(), login.password.clone());
      set.with_login(login).unwrap()
    }
    None => set,
  });
  let lookups = Lookups::default();
  let asked = Arc::clone(&lookups);
  hooks.resolve = Some(Arc::new(move |host, port| {
    asked.lock().unwrap().push(format!("{host}:{port}"));
    if host != PROXY {
      return Err(io::Error::other("nobody has this name"));
    }
    Ok(vec![SocketAddr::new(address.ip(), port)])
  }));
  lookups
}

/// The records of a proxy that was asked for nothing but the gateway.
fn stopped(proxy: TestProxy) -> ProxyRecords {
  let records = proxy.stop();
  assert!(records.violations.is_empty(), "{:?}", records.violations);
  records
}

/// Where each request to connect went, and whether it was granted.
fn asked_for(records: &ProxyRecords) -> Vec<(String, bool)> {
  let asked = records.requests.iter().map(|request| match &request.exchange {
    Exchange::Connect { target, answer, .. } => (target.clone(), *answer == Some(200)),
    Exchange::Socks5 { target, answer, .. } => {
      let target = target.as_ref().map(|(_, target)| target.clone());
      (target.unwrap_or_default(), *answer == Some(0))
    }
  });
  asked.collect()
}

/// Whether the proxy took each login that it got.
fn logins(records: &ProxyRecords) -> impl Iterator<Item = bool> {
  let logins = records.requests.iter().filter_map(|request| match &request.exchange {
    Exchange::Connect { login, .. } | Exchange::Socks5 { login, .. } => login.as_ref(),
  });
  logins.map(|login| login.taken)
}

/// All at the same time, as each waits for the clock.
fn beside_each_other<T: Send>(cases: impl IntoIterator<Item = T>, test: impl Fn(T) + Sync) {
  thread::scope(|scope| {
    for case in cases {
      scope.spawn(|| test(case));
    }
  });
}

#[test]
fn everything_goes_through_the_proxy() {
  let cases = setups().flat_map(|setup| [(setup.clone(), false), (setup, true)]);
  beside_each_other(cases, |(setup, on_a_token)| {
    // ESP is on offer, and stays unused.
    let gateway = Setup::esp(Suite::Aes128Gcm16)
      .strict()
      .config(|config| config.rekey_every(Duration::from_secs(1)))
      .fault(Fault::HipReportNeeded);
    let gateway = if on_a_token {
      demanding(gateway)
    } else {
      Gateway::start(gateway)
    };
    let proxy = TestProxy::start(setup.clone(), &gateway);
    let login = (setup.access != Access::Open).then(login);
    // What any program sees of this one and of the scripts.
    #[cfg(unix)]
    let seen =
      "for pid in $PPID $$; do tr '\\0' '\\n' < /proc/$pid/cmdline; done >> \"$DIR/seen\"; env >> \"$DIR/seen\"";
    #[cfg(unix)]
    let wrapper = Script::new(&format!("{seen}\necho '<hip-report/>'"));
    #[cfg(unix)]
    let script = Script::new(&format!("{seen}\necho \"$VPNGATEWAY\" >> \"$DIR/gateway\""));
    #[cfg(windows)]
    let script = Script::new(|script, reason, env| {
      script.append_env("seen", reason, env, "\n");
      script.append("gateway", &format!("{}\n", value_of(env, "VPNGATEWAY")));
      gpst::ScriptStatus::Exited(0)
    });
    let mut lookups = None;
    let run = Run::start(&gateway, |spec, hooks| {
      lookups = Some(through(&proxy, login.as_ref(), spec, hooks));
      hooks.limits = limits(quick);
      hooks.client_cert = on_a_token.then(Token::working);
      #[cfg(unix)]
      let hip = wrapper.hip();
      #[cfg(windows)]
      let hip = script.hip(|script, args| {
        script.append("seen", &args.join("\n"));
        Ok(b"<hip-report/>".to_vec())
      });
      spec.hip = Some(hip);
      spec.rekey = RekeyPolicy::Gateway;
      script.beside(&mut spec.network);
    });
    run.carries(Transport::Tls);
    let address = proxy.address();
    let ip = address.ip().to_string();
    assert_eq!(run.tunnel.configuration().unwrap().gateway_ip.as_ref(), Some(&ip));
    let device = run.ping(&gateway, Duration::from_millis(5));
    let answers = |what: &str| {
      let since = device.log().answers.len();
      run.wait(what, || (device.log().answers.len() > since + 20).then_some(()));
    };
    run.wait("the rekey", || (run.count(&Seen::Reconnected) > 0).then_some(()));
    answers("answers after the rekey");
    let before = proxy.records().opened.len();
    run.tunnel.pause();
    run.wait("a new connection", || {
      (proxy.records().opened.len() > before).then_some(())
    });
    answers("answers after the pause");
    drop(device);
    let ended = run.disconnect();
    assert!(ended.has(Level::Info, "Logout successful."), "{:#?}", ended.lines);

    let records = gateway.stop();
    let by_proxy = stopped(proxy);
    // The gateway's name is never looked up, and the proxy's once.
    let lookups = lookups.unwrap().lock().unwrap().clone();
    assert_eq!(lookups, [format!("{PROXY}:{}", address.port())], "{setup:?}");
    assert!(records.violations.is_empty(), "{:?}", records.violations);
    assert_eq!(records.connections.len(), by_proxy.opened.len(), "{setup:?}");
    assert_eq!(by_proxy.datagrams.as_deref(), Some(&[][..]));
    assert!(
      records
        .arrivals
        .iter()
        .all(|packet| packet.spi.is_none() && !packet.probe)
    );
    let per_connection = records.requests_per_connection();
    let with = |kind| {
      per_connection
        .iter()
        .filter(|requests| requests.contains(&kind))
        .count()
    };
    assert!(with(RequestKind::TunnelGet) >= 3, "{per_connection:?}");
    assert!(with(RequestKind::HipReport) >= 1, "{per_connection:?}");
    assert_eq!(with(RequestKind::Logout), 1, "{per_connection:?}");
    assert!(
      asked_for(&by_proxy)
        .iter()
        .all(|(target, _)| target.starts_with(&format!("{HOST}:")))
    );
    let granted = asked_for(&by_proxy).iter().filter(|(_, granted)| *granted).count();
    assert_eq!(granted, records.connections.len());

    assert!(script.read("gateway").lines().all(|line| line == ip));
    let scheme = if setup.kind == ProxyKind::Http {
      "http"
    } else {
      "socks5"
    };
    let with = if login.is_some() { "with" } else { "without" };
    for line in [
      format!("PROXY: {scheme}://{PROXY}:{}, {with} a password", address.port()),
      "A proxy is set, so ESP is off and the tunnel runs over TLS".to_owned(),
    ] {
      assert!(ended.has(Level::Info, &line), "{line}: {:#?}", ended.lines);
    }
    #[cfg(unix)]
    let own = fs::read_to_string("/proc/self/cmdline").unwrap();
    #[cfg(windows)]
    let own = std::env::args().collect::<String>();
    let lines: String = ended.lines.iter().map(|line| format!("{}\n", line.text)).collect();
    // A failure names the text and does not print it: it holds this
    // machine's environment.
    for (name, text) in [
      ("the scripts' arguments and environment", script.read("seen")),
      #[cfg(unix)]
      ("the HIP report's arguments and environment", wrapper.read("seen")),
      ("this program's arguments", own),
      ("the log", lines),
    ] {
      assert!(!text.is_empty(), "{name}");
      assert_eq!(self::login().found_in(&text), None, "{name}");
      assert!(!text.contains("proxy-user"), "{name}");
    }
  });
}

#[test]
fn each_refusal_has_its_line_and_ends_a_first_setup() {
  let password = || Access::Password(login());
  let http = || ProxySetup::new(ProxyKind::Http);
  let socks5 = || ProxySetup::new(ProxyKind::Socks5);
  let wrong = Credentials::new("EXAMPLE\\proxy-user", "copper lantern 93");
  let refuses = |code| ProxyFault::Refuses { code };
  let closed = "did not connect to the gateway: it closed the connection";
  let needed = "asks for a user name and password";
  let refused = "refused the user name or password";
  for (setup, login, reason) in [
    (http().access(password()), Some(&wrong), refused),
    (
      http().access(password()).after_407(After407::ClosesUnsaid),
      Some(&wrong),
      refused,
    ),
    (socks5().access(password()), Some(&wrong), refused),
    (http().access(password()), None, needed),
    (socks5().access(password()), None, needed),
    (
      http().access(Access::Nobody).schemes(&["NTLM", "Digest realm=\"x\""]),
      Some(&wrong),
      "asks for NTLM or Digest authentication, which is not supported",
    ),
    (
      http().fault(refuses(502)),
      None,
      "did not connect to the gateway: HTTP 502 Bad Gateway",
    ),
    (
      socks5().fault(refuses(5)),
      None,
      "did not connect to the gateway: SOCKS5 error 5, connection refused by destination host",
    ),
    (http().fault(ProxyFault::ClosedAtAccept), None, closed),
    (socks5().fault(ProxyFault::ClosedAtAccept), None, closed),
    (http().fault(ProxyFault::ClosedAtRequest), None, closed),
    (socks5().fault(ProxyFault::ClosedAtRequest), None, closed),
  ] {
    let gateway = Gateway::start(Setup::tls_only());
    let proxy = TestProxy::start(setup.clone(), &gateway);
    let run = Run::start(&gateway, |spec, hooks| {
      through(&proxy, login, spec, hooks);
    });
    let ended = run.ended();
    let line = format!("The proxy {PROXY}:{} {reason}", proxy.address().port());
    assert_eq!(ended.end, CODE_IO, "{line}");
    assert!(ended.has(Level::Warn, &line), "{line}: {:#?}", ended.lines);
    assert_eq!(ended.tunnel.last_error_line(), Some(line));
    assert!(
      !ended
        .lines
        .iter()
        .any(|line| line.text.starts_with("SSL negotiation") || wrong.found_in(&line.text).is_some())
    );
    assert!(gateway.stop().connections.is_empty());
    stopped(proxy);
  }
}

/// What stands behind the proxy's answer is the gateway's first word.
#[test]
fn bytes_behind_the_answer_go_to_tls() {
  for kind in KINDS {
    let gateway = Gateway::start(Setup::tls_only());
    let behind = ProxyFault::BytesBehindTheAnswer(b"hello".to_vec());
    let proxy = TestProxy::start(ProxySetup::new(kind).fault(behind), &gateway);
    let run = Run::start(&gateway, |spec, hooks| {
      through(&proxy, None, spec, hooks);
    });
    let ended = run.ended();
    assert_eq!(ended.end, CODE_IO);
    let failed = ended.position("SSL connection failure");
    assert!(ended.position("SSL negotiation with") < failed);
    assert!(!ended.lines.iter().any(|line| line.text.starts_with("The proxy ")));
  }
}

/// It ends at once, before the 30 s of the request are over, and so does a
/// pause, which ends a first setup.
#[test]
fn a_disconnect_ends_the_handshake_of_the_proxy() {
  for (kind, paused) in KINDS.into_iter().flat_map(|kind| [(kind, false), (kind, true)]) {
    let gateway = Gateway::start(Setup::tls_only());
    let proxy = TestProxy::start(ProxySetup::new(kind).fault(ProxyFault::Silent), &gateway);
    let run = Run::start(&gateway, |spec, hooks| {
      through(&proxy, Some(&login()), spec, hooks);
    });
    run.wait_line(" proxy connection to ");
    let asked = |records: &ProxyRecords| (!records.connections.is_empty()).then_some(());
    proxy.wait(LONG, asked).unwrap();
    let ended = if paused {
      run.tunnel.pause();
      run.ended()
    } else {
      run.disconnect()
    };
    let interrupted = ConnectEnd::Exited(-libc::EINTR);
    assert_eq!(ended.end, if paused { interrupted } else { ConnectEnd::Cancelled });
    assert!(!ended.lines.iter().any(|line| line.text.contains("did not answer")));
    assert!(gateway.stop().connections.is_empty());
    assert_eq!(stopped(proxy).connections.len(), 1);
  }
}

/// The proxy goes and comes back, and the tunnel tries until then.
#[test]
fn a_tunnel_outlives_its_proxy() {
  for kind in KINDS {
    let gateway = Gateway::start(Setup::tls_only().strict());
    let password = Access::Password(login());
    let proxy = TestProxy::start(ProxySetup::new(kind).access(password), &gateway);
    let run = Run::start(&gateway, |spec, hooks| {
      through(&proxy, Some(&login()), spec, hooks);
      hooks.limits = limits(quick);
    });
    run.up();
    let device = run.ping(&gateway, Duration::from_millis(5));
    proxy.take_away();
    run.wait_line(&format!("Failed to reconnect to proxy {PROXY}: "));
    proxy.bring_back();
    run.wait_line("Tunnel re-established");
    let since = device.log().answers.len();
    run.wait("answers", || (device.log().answers.len() > since + 20).then_some(()));
    drop(device);
    let ended = run.disconnect();
    assert!(ended.has(Level::Info, "Logout successful."), "{:#?}", ended.lines);
    assert_eq!(gateway.stop().count(RequestKind::Logout), 1);
    stopped(proxy);
  }
}

/// Each refusal at a reconnect is told, and the tunnel tries again.
#[test]
fn a_password_that_is_refused_for_a_while_ends_no_tunnel() {
  for kind in KINDS {
    let gateway = Gateway::start(Setup::tls_only().strict());
    let password = Access::Password(login());
    let proxy = TestProxy::start(ProxySetup::new(kind).access(password), &gateway);
    let run = Run::start(&gateway, |spec, hooks| {
      through(&proxy, Some(&login()), spec, hooks);
      hooks.limits = limits(quick);
    });
    run.up();
    proxy.refuse_passwords();
    run.tunnel.pause();
    run.wait_line(" refused the user name or password");
    proxy.take_passwords();
    run.wait_line("Tunnel re-established");
    let ended = run.disconnect();
    assert!(ended.has(Level::Info, "Logout successful."), "{:#?}", ended.lines);
    assert!(gateway.stop().count(RequestKind::TunnelGet) >= 2);
    let taken: Vec<bool> = logins(&stopped(proxy)).collect();
    let refused = taken.iter().filter(|taken| !**taken).count();
    // The first setup, the refusals, the reconnect and the logout.
    let expected = [vec![true], vec![false; refused], vec![true; 2]].concat();
    assert!(refused > 0 && taken == expected, "{kind:?}: {taken:?}");
  }
}

/// The first of its addresses that takes a connection is kept.
#[test]
fn an_address_of_the_proxy_that_takes_nothing_is_passed_over() {
  let gateway = Gateway::start(Setup::tls_only().strict());
  let proxy = TestProxy::start(ProxySetup::new(ProxyKind::Http), &gateway);
  let nobody = Ipv4Addr::new(127, 0, 0, 3);
  let run = Run::start(&gateway, |spec, hooks| {
    through(&proxy, None, spec, hooks);
    hooks.limits = limits(quick);
    let address = proxy.address();
    let addrs = vec![SocketAddr::from((nobody, address.port())), address];
    hooks.resolve = Some(Arc::new(move |_, _| Ok(addrs.clone())));
  });
  run.up();
  run.tunnel.pause();
  run.wait_line("Tunnel re-established");
  let ended = run.disconnect();
  let failed = format!("Failed to connect to {nobody}:");
  let failed = ended.lines.iter().filter(|line| line.text.starts_with(&failed));
  assert_eq!(failed.count(), 1, "{:#?}", ended.lines);
  stopped(proxy);
}
