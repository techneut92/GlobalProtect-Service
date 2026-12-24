//! The two engines behind the tunnel: the real native one against gp-testgw
//! on loopback, with one end of a pair of sockets for its tun device, and the
//! choice between them with fakes. What chooses openconnect in a file, and
//! openconnect itself, are only there on Unix.

use std::env;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::OnceLock;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::object::{Attribute, CertificateType, KeyType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use gp_protocol::{ConnectedInfo, DisconnectReason, SecretBytes, VpnState};
use gp_testgw::certs::{HOST, pin};
use gp_testgw::proxy::{Proxy, ProxyKind, ProxySetup};
use gp_testgw::{Answer, CertKind, Certificates, Conns, Fault, Gateway, Nlb, Parts, RequestKind, Setup, device, nlb};
use gpapi::testing::issue;
use gpapi::utils::pkcs11::TokenError;
use gpst::{ClientCert, ClientOs, IpFamily, Network, Spec, TestHooks};
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{OtherError, SignatureAlgorithm, SignatureScheme};
use tunnel_types::settings_file::{TO_USE_OPENCONNECT, TO_USE_OPENCONNECT_WITHOUT_PROXY};

use super::openconnect_fake::*;
use super::tests::{Rig, rig_with, runtime, spec};
use super::*;
use crate::attempt::fake;
use crate::client_identity::RefusedPin;
use crate::guard;
use crate::proxy::fake::{chosen, options};
#[cfg(windows)]
use {
  crate::network::fake::FakeNetwork,
  gpst::{ScriptReason, ScriptStatus},
};
#[cfg(unix)]
use {
  crate::{
    attempt::Request,
    library::{Library, vpn_builder},
  },
  gpst::HipWrapper,
  openconnect::{Vpn, VpnBuilder},
  std::os::unix::fs::PermissionsExt,
  tunnel_types::testing::ways,
};

/// A cookie as gpapi builds it, no secret of anyone.
const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=&portal=portal.example.com&\
                      user=jdoe&domain=EXAMPLE&preferred-ip=&preferred-ipv6=&computer=host";
/// The code of an engine for a PIN that the card refused.
const EKEYREJECTED: i32 = 129;
/// Longer than anything here takes, on a busy machine too.
const LONG: Duration = Duration::from_secs(30);

/// The builder of the service.
fn builder() -> native::Builder {
  #[cfg(unix)]
  return native::Builder::default();
  #[cfg(windows)]
  native::Builder::new(TunnelNetwork::fake(Arc::<FakeNetwork>::default(), || None))
}

fn gpst_spec(spec: &TunnelSpec) -> Result<Spec, String> {
  native::gpst_spec(
    spec,
    #[cfg(windows)]
    &TunnelNetwork::fake(Arc::<FakeNetwork>::default(), || None),
  )
}

/// Builds native tunnels to `gateway`, whatever gateway their spec names,
/// with `change`, and counts them.
pub(crate) struct Native {
  builder: native::Builder,
  pub(crate) built: Arc<AtomicUsize>,
  /// Of the last spec.
  refused_pin: Mutex<RefusedPin>,
}

impl Native {
  /// Without the certificate of the spec, so that no test asks a real token.
  pub(crate) fn to(
    gateway: &Gateway,
    change: impl Fn(&mut Spec, &mut TestHooks) + Send + Sync + 'static,
  ) -> Arc<Native> {
    Native::with_identity(gateway, move |spec, hooks| {
      spec.client_cert = None;
      change(spec, hooks);
    })
  }

  pub(crate) fn with_identity(
    gateway: &Gateway,
    change: impl Fn(&mut Spec, &mut TestHooks) + Send + Sync + 'static,
  ) -> Arc<Native> {
    let roots = vec![CertificateDer::from(gateway.certificates().ca_der())];
    let port = gateway.port();
    let built = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&built);
    // The other ends of the pairs, which the tunnels need open.
    let devices = Mutex::new(Vec::new());
    let inject = move |spec: &mut Spec| {
      count.fetch_add(1, Ordering::SeqCst);
      let (tun, device) = device::pair().unwrap();
      locked(&devices).push(device);
      spec.server = format!("{HOST}:{port}");
      spec.network = Network::Injected {
        fd: tun.into(),
        script: None,
      };
      let mut hooks = TestHooks {
        roots: Some(roots.clone()),
        // A name is the gateway's; an address can be its proxy's.
        resolve: Some(Arc::new(|host, port| {
          let ip = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
          Ok(vec![(ip, port).into()])
        })),
        ..TestHooks::default()
      };
      change(spec, &mut hooks);
      hooks
    };
    Arc::new(Native {
      builder: builder().injected(Box::new(inject)),
      built,
      refused_pin: Mutex::default(),
    })
  }

  fn built(&self) -> usize {
    self.built.load(Ordering::SeqCst)
  }
}

impl Openconnect for Native {
  fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String> {
    *locked(&self.refused_pin) = spec.refused_pin.clone();
    self.builder.build(spec)
  }
}

/// A P-256 key as one on a smart card, whose PIN is taken for the first
/// signatures and refused from then on.
#[derive(Clone)]
pub(crate) struct Card {
  key: Arc<dyn SigningKey>,
  cert: CertificateDer<'static>,
  taken: usize,
  failure: TokenErrorKind,
  pub(crate) asked: Arc<AtomicUsize>,
}

impl fmt::Debug for Card {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Card")
  }
}

impl Card {
  pub(crate) fn refusing_after(taken: usize, failure: TokenErrorKind) -> Card {
    let client = issue("client", (-1, 90), None, false);
    let key = PrivatePkcs8KeyDer::from(client.key.private_key_to_pkcs8().unwrap());
    Card {
      key: rustls::crypto::ring::sign::any_supported_type(&key.into()).unwrap(),
      cert: client.cert.to_der().unwrap().into(),
      taken,
      failure,
      asked: Arc::default(),
    }
  }

  pub(crate) fn resolver(&self) -> Arc<dyn ResolvesClientCert> {
    let certified = CertifiedKey::new(vec![self.cert.clone()], Arc::new(self.clone()));
    Arc::new(SingleCertAndKey::from(certified))
  }

  pub(crate) fn asked(&self) -> usize {
    self.asked.load(Ordering::SeqCst)
  }
}

impl SigningKey for Card {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    offered.contains(&self.scheme()).then(|| Box::new(self.clone()) as _)
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    SignatureAlgorithm::ECDSA
  }
}

impl Signer for Card {
  fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    if self.asked.fetch_add(1, Ordering::SeqCst) >= self.taken {
      let refused = TokenError::new(self.failure, "C_Login failed");
      return Err(rustls::Error::Other(OtherError(Arc::new(refused))));
    }
    self.key.choose_scheme(&[self.scheme()]).unwrap().sign(message)
  }

  fn scheme(&self) -> SignatureScheme {
    SignatureScheme::ECDSA_NISTP256_SHA256
  }
}

/// A gateway that demands a client certificate, whoever issued it.
pub(crate) fn demanding(setup: Setup) -> Gateway {
  gateway_with(setup, demand)
}

fn demand(acceptor: &mut SslAcceptorBuilder) {
  let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
  acceptor.set_verify_callback(mode, |_, _| true);
}

/// A gateway with `change` on the TLS side of its connections.
fn gateway_with(setup: Setup, change: impl Fn(&mut SslAcceptorBuilder) + Send + Sync + 'static) -> Gateway {
  let certificates = Arc::new(Certificates::issue());
  let issued = Arc::clone(&certificates);
  let acceptor = move |_| {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_private_key(&issued.valid.key).unwrap();
    acceptor.set_certificate(&issued.valid.cert).unwrap();
    change(&mut acceptor);
    acceptor.build()
  };
  let parts = Parts {
    certificates: Some(certificates),
    acceptor: Some(Arc::new(acceptor)),
    ..Parts::default()
  };
  Gateway::with_parts(setup, parts)
}

/// The lines of this process that contain `key`, which only one test uses.
pub(crate) fn logged(key: &str) -> Vec<String> {
  locked(&LOG.lines)
    .iter()
    .filter(|line| line.contains(key))
    .cloned()
    .collect()
}

/// Keeps every line that is logged from now on.
pub(crate) fn keep_log() {
  static KEPT: OnceLock<()> = OnceLock::new();
  KEPT.get_or_init(|| {
    log::set_logger(&LOG).unwrap();
    log::set_max_level(log::LevelFilter::Info);
  });
}

struct Log {
  lines: Mutex<Vec<String>>,
}

static LOG: Log = Log {
  lines: Mutex::new(Vec::new()),
};

impl log::Log for Log {
  fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
    metadata.level() <= log::Level::Info
  }

  fn log(&self, record: &log::Record<'_>) {
    if self.enabled(record.metadata()) {
      locked(&self.lines).push(format!("{} {}", record.level(), record.args()));
    }
  }

  fn flush(&self) {}
}

fn choosing(engine: Engine) -> EngineSettings {
  EngineSettings {
    engine: Some(engine),
    ..EngineSettings::default()
  }
}

pub(crate) fn choose(host: &FakeHost, engine: Engine) {
  *locked(&host.settings) = choosing(engine);
}

/// The attempt of a user whose file chooses the native engine.
fn native_rig(native: Arc<dyn Openconnect>) -> Rig {
  let rig = rig_with(native);
  choose(&rig.host, Engine::Native);
  rig
}

/// Ends as an attempt that the engine cannot serve.
pub(crate) fn cannot_serve(link: &FakeLink) {
  cannot_serve_for(link, "no cipher suite in common");
}

pub(crate) fn cannot_serve_for(link: &FakeLink, reason: &str) {
  *locked(&link.unsupported) = Some(reason.to_string());
  *locked(&link.error_line) = Some(format!(
    "The native tunnel engine cannot serve this gateway: {reason}. {TO_USE_OPENCONNECT}"
  ));
  link.act(Act::End(ConnectEnd::Exited(-libc::EOPNOTSUPP)));
}

fn failure_of(reason: DisconnectReason) -> Failure {
  match reason {
    DisconnectReason::Failed { failure }
    | DisconnectReason::Dropped {
      failure: Some(failure), ..
    } => failure,
    reason => panic!("no failure: {reason:?}"),
  }
}

/// Waits on this thread.
fn wait<T>(what: &str, mut found: impl FnMut() -> Option<T>) -> T {
  let deadline = Instant::now() + LONG;
  loop {
    if let Some(value) = found() {
      return value;
    }
    assert!(Instant::now() < deadline, "waited too long for {what}");
    thread::sleep(Duration::from_millis(1));
  }
}

fn logouts(gateway: &Gateway) -> usize {
  gateway.records().count(RequestKind::Logout)
}

/// A spec for `gateway` that either engine connects with: the test CA is not
/// in the system's store, so the pin of the sign-in lets it pass.
fn pinned(gateway: &Gateway) -> TunnelSpec {
  let mut spec = spec();
  spec.gateway = format!("127.0.0.1:{}", gateway.port());
  spec.cookie = Secret::new(COOKIE);
  spec.hip = false;
  spec.peer_cert_pin = Some(pin(&gateway.certificates().valid.cert));
  spec
}

/// A real openconnect that hands its packets to a program, so that it needs
/// no tun device.
#[cfg(unix)]
fn openconnect_link(spec: &TunnelSpec) -> Arc<dyn Link> {
  let builder = vpn_builder(spec).script("exec sleep 600".to_string()).script_tun(true);
  Arc::new(builder.build().unwrap())
}

/// The native engine for the same spec: the address and the pin decide.
fn native_link(gateway: &Gateway, spec: &TunnelSpec) -> Arc<dyn Link> {
  let server = spec.gateway.clone();
  let native = Native::to(gateway, move |spec, hooks| {
    spec.server = server.clone();
    hooks.roots = Some(Vec::new());
  });
  native.build(spec).unwrap()
}

#[derive(Debug, Clone, PartialEq)]
enum Seen {
  Up(VpnSessionInfo),
  Reconnected,
  Transport(Transport),
}

/// An attempt of `link` on a thread of its own, with what its callbacks saw.
struct Attempted {
  link: Arc<dyn Link>,
  seen: Arc<Mutex<Vec<Seen>>>,
  thread: Option<thread::JoinHandle<ConnectEnd>>,
}

impl Attempted {
  fn start(link: Arc<dyn Link>) -> Attempted {
    let seen = Arc::<Mutex<Vec<Seen>>>::default();
    let note = |seen: &Arc<Mutex<Vec<Seen>>>| {
      let seen = Arc::clone(seen);
      move |what| locked(&seen).push(what)
    };
    let (up, reconnected, transport) = (note(&seen), note(&seen), note(&seen));
    link.set_on_reconnected(Box::new(move || reconnected(Seen::Reconnected)));
    link.set_on_transport_changed(Box::new(move |to| transport(Seen::Transport(to))));
    let running = Arc::clone(&link);
    let thread = thread::spawn(move || running.connect(Box::new(move |info| up(Seen::Up(info)))));
    Attempted {
      link,
      seen,
      thread: Some(thread),
    }
  }

  fn seen(&self) -> Vec<Seen> {
    locked(&self.seen).clone()
  }

  fn until(&self, what: &str, done: impl Fn(&[Seen]) -> bool) {
    let deadline = Instant::now() + LONG;
    loop {
      let ended = self.thread.as_ref().unwrap().is_finished();
      let seen = self.seen();
      if done(&seen) {
        return;
      }
      let waits = !ended && Instant::now() < deadline;
      assert!(waits, "not {what}: {seen:?}, {:?}", self.link.last_error_line());
      thread::sleep(Duration::from_millis(1));
    }
  }

  fn ended(mut self) -> ConnectEnd {
    wait("the attempt ends", || self.thread.as_ref()?.is_finished().then_some(()));
    self.thread.take().unwrap().join().unwrap()
  }
}

impl Drop for Attempted {
  /// A failed test leaves no attempt behind.
  fn drop(&mut self) {
    if self.thread.is_some() {
      self.link.disconnect();
    }
  }
}

/// What the service relies on (design 4.4), the same for both engines.
fn link_contract(build: impl Fn(&Gateway) -> Arc<dyn Link>) {
  let gateway = Gateway::start(Setup::tls_only());
  let link = build(&gateway);
  assert!(link.statistics().is_none(), "no attempt runs");
  assert_eq!((link.configuration(), link.transport()), (None, None));
  assert_eq!((link.unsupported(), link.refused_pin()), (None, None));
  let attempt = Attempted::start(Arc::clone(&link));
  attempt.until("it is up", |seen| seen.len() == 2);
  let seen = attempt.seen();
  let [Seen::Transport(Transport::Tls), Seen::Up(info)] = &seen[..] else {
    panic!("not the transport and then the tunnel: {seen:?}");
  };
  let configuration = link.configuration().unwrap();
  let address = configuration.ipv4.as_ref().map(|ipv4| ipv4.address.clone());
  assert!(address.is_some());
  assert_eq!(info.ipv4, address);
  assert_eq!(configuration.gateway_ip.as_deref(), Some("127.0.0.1"));
  assert_eq!(link.transport(), Some(Transport::Tls));
  let statistics = link.statistics().unwrap();
  assert_eq!((statistics.rx_packets, statistics.tx_packets), (0, 0));

  link.pause();
  attempt.until("it reconnected", |seen| seen.contains(&Seen::Reconnected));
  wait("the second tunnel", || {
    let records = gateway.records();
    let tunnels = records
      .connections
      .iter()
      .filter(|connection| connection.tunnel.is_some());
    (tunnels.count() == 2).then_some(())
  });
  assert_eq!(
    link.configuration(),
    Some(configuration),
    "the settings of the setup stay"
  );
  assert_eq!(logouts(&gateway), 0, "a pause keeps the session");
  let ups = attempt.seen().iter().filter(|seen| matches!(seen, Seen::Up(_))).count();
  assert_eq!(ups, 1, "a reconnect is no second connect");

  link.disconnect();
  assert_eq!(attempt.ended(), ConnectEnd::Cancelled);
  assert!(link.statistics().is_none());
  assert_eq!(logouts(&gateway), 1);

  let taken = gateway.records().connections.len();
  let cancelled = build(&gateway);
  cancelled.disconnect();
  assert_eq!(cancelled.connect(Box::new(|_| ())), ConnectEnd::Cancelled);
  assert_eq!(
    gateway.records().connections.len(),
    taken,
    "nobody asked for it any more"
  );

  let refused = Gateway::start(Setup::tls_only().fault(refused_session()));
  let end = Attempted::start(build(&refused)).ended();
  assert_eq!(end, ConnectEnd::Exited(-libc::EPERM));
  assert!(end.session_ended());
}

fn refused_session() -> Fault {
  Fault::Answer {
    request: RequestKind::Getconfig,
    connections: Conns::All,
    opening_only: false,
    times: None,
    answer: Answer::Status(403),
  }
}

#[cfg(unix)]
#[test]
fn link_contract_openconnect() {
  link_contract(|gateway| openconnect_link(&pinned(gateway)));
}

#[test]
fn link_contract_native() {
  link_contract(|gateway| native_link(gateway, &pinned(gateway)));
}

/// What a spec says, written once for both engines.
#[derive(Default)]
struct Told {
  user_agent: Option<&'static str>,
  os: Option<(&'static str, ClientOs)>,
  os_version: Option<&'static str>,
  client_version: Option<&'static str>,
  host_id: Option<&'static str>,
  peer_cert_pin: Option<&'static str>,
  ignore_tls_errors: bool,
  /// The certificate's URI, the key's, and the PIN beside them.
  token: Option<(&'static str, &'static str, &'static str)>,
  /// `None` for the one of the system.
  script: Option<&'static str>,
  hip: bool,
  /// `None` and an empty one for the one of the system.
  wrapper: Option<&'static str>,
  /// `None` for what a spec starts with.
  reconnect_timeout: Option<u32>,
  mtu: u32,
  dpd: u32,
  disable_ipv6: bool,
  no_dtls: bool,
  ip_family: Option<(u8, IpFamily)>,
  /// As the caller gives them, and as the script gets them.
  dns_domains: (&'static [&'static str], Option<&'static str>),
  rekey: RekeyPolicy,
  /// These two have no meaning for the native engine.
  local_hostname: Option<&'static str>,
  no_xmlpost: bool,
}

impl Told {
  fn spec(&self) -> TunnelSpec {
    let own = |text: Option<&str>| text.map(str::to_string);
    let on_token = |uri: &str| Credential::Pkcs11(uri.to_string());
    let mut spec = spec();
    spec.user_agent = own(self.user_agent);
    spec.os = own(self.os.map(|(os, _)| os));
    spec.os_version = own(self.os_version);
    spec.client_version = own(self.client_version);
    spec.host_id = own(self.host_id);
    spec.peer_cert_pin = own(self.peer_cert_pin);
    spec.vetted.ignore_tls_errors = self.ignore_tls_errors;
    spec.vetted.certificate = self.token.map(|(cert, ..)| on_token(cert));
    spec.vetted.sslkey = self.token.map(|(_, key, _)| on_token(key));
    spec.key_password = self.token.map(|(.., pin)| Secret::new(pin));
    spec.vetted.vpnc_script = own(self.script);
    spec.hip = self.hip;
    spec.vetted.csd_wrapper = own(self.wrapper);
    spec.reconnect_timeout = self.reconnect_timeout.unwrap_or(spec.reconnect_timeout);
    spec.mtu = self.mtu;
    spec.dpd_interval = self.dpd;
    spec.disable_ipv6 = self.disable_ipv6;
    spec.no_dtls = self.no_dtls;
    spec.gateway_ip_family = self.ip_family.map_or(0, |(family, _)| family);
    spec.dns_domains = self.dns_domains.0.iter().map(|domain| domain.to_string()).collect();
    spec.rekey = self.rekey;
    spec.local_hostname = own(self.local_hostname);
    spec.no_xmlpost = self.no_xmlpost;
    spec
  }

  #[cfg(unix)]
  fn for_openconnect(&self) -> VpnBuilder {
    let own = |text: Option<&str>| text.map(str::to_string);
    Vpn::builder("gw.example.com", "authcookie=x&user=alice")
      .user_agent(own(self.user_agent))
      .os(own(self.os.map(|(os, _)| os)))
      .os_version(own(self.os_version))
      .client_version(own(self.client_version))
      .host_id(own(self.host_id))
      .peer_cert_pin(own(self.peer_cert_pin))
      .ignore_tls_errors(self.ignore_tls_errors)
      .certificate(own(self.token.map(|(cert, ..)| cert)))
      .sslkey(own(self.token.map(|(_, key, _)| key)))
      .key_password(own(self.token.map(|(.., pin)| pin)))
      .script(own(self.script))
      .hip(self.hip)
      .csd_uid(4242)
      .csd_wrapper(own(self.wrapper))
      .reconnect_timeout(self.reconnect_timeout.unwrap_or(300))
      .mtu(self.mtu)
      .dpd_interval(self.dpd)
      .disable_ipv6(self.disable_ipv6)
      .no_dtls(self.no_dtls)
      .gateway_ip_family(self.ip_family.map_or(0, |(family, _)| family))
      .dns_domains(own(self.dns_domains.1))
      .local_hostname(own(self.local_hostname))
      .no_xmlpost(self.no_xmlpost)
  }

  /// The programs as the openconnect crate finds them, or its error.
  #[cfg(unix)]
  fn programs(&self) -> Result<(&'static str, Option<&'static str>), &'static str> {
    let script = self.script.or_else(openconnect::find_vpnc_script);
    let given = self.wrapper.filter(|wrapper| !wrapper.is_empty());
    let wrapper = given.or_else(openconnect::find_csd_wrapper);
    match (script, self.hip.then_some(wrapper)) {
      (None, _) => Err("Failed to find vpnc-script"),
      (_, Some(None)) => Err("Failed to find csd wrapper"),
      (Some(script), wrapper) => Ok((script, wrapper.flatten())),
    }
  }

  /// Windows has neither program.
  #[cfg(windows)]
  fn programs(&self) -> Result<(&'static str, Option<&'static str>), &'static str> {
    Ok(("", self.hip.then_some("")))
  }

  fn check_native(&self, mapped: Spec, (script, wrapper): (&str, Option<&str>)) {
    assert_eq!(mapped.server, "gw.example.com");
    assert_eq!(mapped.cookie, "authcookie=x&user=alice");
    assert_eq!(mapped.user_agent, self.user_agent.unwrap_or_default());
    assert_eq!(mapped.client_os, self.os.map_or(ClientOs::Linux, |(_, os)| os));
    assert_eq!(mapped.os_version.as_deref(), self.os_version);
    assert_eq!(mapped.client_version.as_deref(), self.client_version);
    assert_eq!(mapped.host_id.as_deref(), self.host_id);
    assert_eq!(mapped.peer_cert_pin.as_deref(), self.peer_cert_pin);
    assert_eq!(mapped.ignore_tls_errors, self.ignore_tls_errors);
    let token = mapped.client_cert.as_ref().map(|cert| match cert {
      ClientCert::Pkcs11 {
        uri,
        key_uri: Some(key),
        pin: Some(pin),
        uid: 4242,
      } => (uri.as_str(), key.as_str(), pin.as_str()),
      _ => panic!("not the token's"),
    });
    assert_eq!(token, self.token);
    #[cfg(unix)]
    {
      let hip = mapped.hip.as_ref().map(|hip| (hip.program.as_path(), hip.uid));
      assert_eq!(hip, wrapper.map(|wrapper| (Path::new(wrapper), 4242)));
    }
    #[cfg(windows)]
    assert_eq!(mapped.hip.is_some(), wrapper.is_some());
    assert_eq!(mapped.hip_interval, Duration::ZERO, "the hour of openconnect");
    let timeout = self.reconnect_timeout.unwrap_or(300);
    assert_eq!(mapped.reconnect_timeout, Duration::from_secs(timeout.into()));
    assert_eq!((mapped.mtu, mapped.dpd), (self.mtu, self.dpd));
    assert_eq!((mapped.disable_ipv6, mapped.no_esp), (self.disable_ipv6, self.no_dtls));
    assert_eq!(
      mapped.ip_family,
      self.ip_family.map_or(IpFamily::System, |(_, family)| family)
    );
    assert_eq!(mapped.rekey, self.rekey);
    let Network::Device {
      interface,
      script: mapped_script,
      dns_domains,
    } = mapped.network
    else {
      panic!("no tun device");
    };
    #[cfg(unix)]
    assert_eq!((interface, mapped_script.as_path()), (None, Path::new(script)));
    #[cfg(windows)]
    {
      let ran = mapped_script.run(ScriptReason::PreInit, &Vec::new());
      let expected = (Some("tun0"), "", ScriptStatus::Exited(0));
      assert_eq!((interface.as_deref(), script, ran), expected);
    }
    assert_eq!(dns_domains.as_deref(), self.dns_domains.1);
  }
}

/// Everything an engine is told, the same for both.
#[test]
fn the_spec_reaches_the_chosen_engine() {
  let sh = Some("/bin/sh");
  let native = Native::to(&Gateway::start(Setup::tls_only()), |_, _| ());
  for (name, told) in [
    (
      "bare",
      Told {
        script: sh,
        ..Told::default()
      },
    ),
    (
      "full",
      Told {
        user_agent: Some("PAN GlobalProtect"),
        os: Some(("win", ClientOs::Windows)),
        os_version: Some("Microsoft Windows 10 Pro, 64-bit"),
        client_version: Some("6.3.3-650"),
        host_id: Some("host-1"),
        peer_cert_pin: Some("pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        ignore_tls_errors: false,
        token: Some(("pkcs11:token=card;object=me", "pkcs11:token=card;object=key", "5678")),
        script: sh,
        hip: true,
        wrapper: Some("/bin/true"),
        reconnect_timeout: Some(120),
        mtu: 1300,
        dpd: 30,
        disable_ipv6: true,
        no_dtls: true,
        ip_family: Some((6, IpFamily::V6)),
        dns_domains: (
          &["corp.example.com", "-bad", "lab.example.com"],
          Some("corp.example.com,lab.example.com"),
        ),
        rekey: RekeyPolicy::Interval(Duration::from_secs(600)),
        local_hostname: Some("laptop"),
        no_xmlpost: true,
      },
    ),
    (
      "any certificate, over IPv4",
      Told {
        os: Some(("mac-intel", ClientOs::Mac)),
        ignore_tls_errors: true,
        script: sh,
        ip_family: Some((4, IpFamily::V4)),
        ..Told::default()
      },
    ),
    (
      "the system's script",
      Told {
        os: Some(("linux", ClientOs::Linux)),
        ..Told::default()
      },
    ),
    (
      "the system's wrapper",
      Told {
        script: sh,
        hip: true,
        ..Told::default()
      },
    ),
    (
      "an empty wrapper",
      Told {
        script: sh,
        hip: true,
        wrapper: Some(""),
        ..Told::default()
      },
    ),
    (
      "a wrapper without HIP",
      Told {
        script: sh,
        wrapper: Some("/bin/true"),
        ..Told::default()
      },
    ),
    (
      "both of the system",
      Told {
        hip: true,
        ..Told::default()
      },
    ),
  ] {
    let spec = told.spec();
    #[cfg(unix)]
    assert!(vpn_builder(&spec) == told.for_openconnect(), "{name}");
    match (gpst_spec(&spec), told.programs()) {
      (Ok(mapped), Ok(programs)) => told.check_native(mapped, programs),
      (mapped, programs) => assert_eq!(mapped.err().as_deref(), programs.err(), "{name}"),
    }
    // Both take the whole of it, bounds and all, or say the same.
    #[cfg(unix)]
    let spec = {
      let mut spec = spec;
      spec.vetted.uid = uzers::get_current_uid();
      assert_eq!(Library.build(&spec).err().as_deref(), told.programs().err(), "{name}");
      spec
    };
    assert_eq!(native.build(&spec).err().as_deref(), told.programs().err(), "{name}");
  }
}

/// The last guard against a connection past it: `launch` refuses it before.
#[test]
fn a_proxy_reaches_the_native_engine_and_is_an_error_for_openconnect() {
  let login = options("socks5://proxy.example.com:1080", Some("alice"), Some("hunter2"));
  let without = spec();
  let through = TunnelSpec {
    proxy: Some(chosen(&login)),
    ..spec()
  };
  let mapped = gpst_spec(&through).unwrap();
  let proxy = mapped.proxy.unwrap();
  assert_eq!(proxy.to_string(), "socks5://proxy.example.com:1080");
  let given = proxy.login().map(|login| (login.username(), login.password()));
  assert_eq!(given, Some(("alice", "hunter2")));
  assert_eq!(mapped.advice, TO_USE_OPENCONNECT_WITHOUT_PROXY);
  #[cfg(unix)]
  {
    let refused = Library.build(&through).err();
    assert_eq!(refused.as_deref(), Some("openconnect cannot use a proxy"));
    assert!(Library.build(&without).is_ok());
  }

  let mapped = gpst_spec(&without).unwrap();
  assert_eq!((mapped.proxy, mapped.advice), (None, TO_USE_OPENCONNECT));
}

#[test]
fn a_spec_that_no_engine_can_take_is_refused() {
  let family = TunnelSpec {
    gateway_ip_family: 5,
    ..spec()
  };
  let agent = TunnelSpec {
    user_agent: Some("agent\0".into()),
    ..spec()
  };
  let native = Native::to(&Gateway::start(Setup::tls_only()), |_, _| ());
  for (spec, said) in [(family, "IP family is 5"), (agent, "user agent")] {
    let refused = [
      #[cfg(unix)]
      Library.build(&spec),
      native.build(&spec),
    ];
    for refused in refused.map(Result::err) {
      assert!(refused.as_ref().is_some_and(|text| text.contains(said)), "{refused:?}");
    }
  }
  let os = TunnelSpec {
    os: Some("beos".into()),
    ..spec()
  };
  assert!(gpst_spec(&os).is_err());
}

/// The PIN of a URI goes first, else the key password.
#[test]
fn the_client_certificate_reaches_the_native_engine_with_its_user() {
  let on_token = |uri: &str| Some(Credential::Pkcs11(uri.into()));
  let identity = |certificate, sslkey, password: Option<&str>| {
    let mut spec = spec();
    spec.vetted.certificate = certificate;
    spec.vetted.sslkey = sslkey;
    spec.key_password = password.map(Secret::new);
    gpst_spec(&spec).map(|spec| spec.client_cert)
  };
  let uri = "pkcs11:token=card;object=me";
  let with_pin = "pkcs11:token=card;object=me?pin-value=1234";
  for (cert, key, password, expected) in [
    (uri, None, None, None),
    (uri, None, Some("5678"), Some("5678")),
    (uri, None, Some(""), None),
    (with_pin, None, Some("5678"), None),
    (uri, Some(with_pin), Some("5678"), None),
    (uri, Some(uri), Some("5678"), Some("5678")),
  ] {
    let given = identity(on_token(cert), key.and_then(on_token), password).unwrap();
    let Some(ClientCert::Pkcs11 {
      uri: given_uri,
      key_uri,
      pin,
      uid,
    }) = given
    else {
      panic!("not on a token");
    };
    assert_eq!((given_uri.as_str(), key_uri.as_deref(), uid), (cert, key, 4242));
    assert_eq!(pin.as_deref(), expected);
  }

  let file = |bytes: &[u8]| Some(Credential::File(Arc::new(guard::sealed(bytes).unwrap())));
  // No request holds more on Windows, where no file is read for one.
  let large = vec![b'x'; if cfg!(unix) { 200_000 } else { SecretBytes::MAX_LEN }];
  let Some(ClientCert::File { cert, key, password }) = identity(file(&large), file(b"the key"), Some("5678")).unwrap()
  else {
    panic!("not in files");
  };
  assert_eq!(cert, large, "all of it");
  assert_eq!(key.as_deref(), Some(&b"the key"[..]));
  assert_eq!(password.as_deref(), Some("5678"));

  assert!(identity(None, file(b"the key"), None).unwrap().is_none());
  for mixed in [
    identity(on_token(with_pin), file(b"the key"), Some("5678")),
    identity(file(b"the certificate"), on_token(with_pin), Some("5678")),
  ] {
    let refused = mixed.err().unwrap();
    assert!(refused.contains("not both on a token"), "{refused}");
    assert!(!refused.contains("1234") && !refused.contains("5678"), "{refused}");
  }
}

/// The settings in `text` as a file with `mode`, of another owner than root if
/// `owner_differs`.
#[cfg(unix)]
fn settings_in(text: Option<&str>, mode: u32, owner_differs: bool) -> EngineSettings {
  let Some(text) = text else {
    return read_engine_settings(&fake::no_settings());
  };
  let (_root, mut anchor) = fake::settings_file(text, mode);
  anchor.owner += u32::from(owner_differs);
  read_engine_settings(&anchor)
}

/// The tunnel options of a request with this engine and this rekey policy.
fn asking(engine: Option<TunnelEngine>, rekey: Option<TunnelRekey>) -> TunnelOptions {
  TunnelOptions {
    engine,
    rekey,
    ..fake::request().tunnel
  }
}

/// The engine that an attempt with `settings` starts, and its rekey policy.
fn started(settings: EngineSettings) -> (Engine, RekeyPolicy) {
  started_with(settings, &asking(None, None))
}

fn started_with(settings: EngineSettings, options: &TunnelOptions) -> (Engine, RekeyPolicy) {
  let (openconnect, native) = (Arc::<FakeOpenconnect>::default(), Arc::<FakeOpenconnect>::default());
  let engines = Engines {
    openconnect: Arc::clone(&openconnect) as _,
    native: Arc::clone(&native) as _,
  };
  let host = Arc::new(FakeHost::new());
  *locked(&host.settings) = settings;
  let tunnel = VpnTunnel::with(Arc::new(engines), host);
  let spec = spec().with_options(options);
  let run = tunnel.launch(1, spec, mpsc::unbounded_channel().0).unwrap();
  if let Some(link) = &run.slot().link {
    link.disconnect();
  }
  let chosen = [(Engine::Openconnect, openconnect), (Engine::Native, native)]
    .into_iter()
    .filter(|(_, built)| built.built() == 1);
  let [(engine, built)] = chosen.collect::<Vec<_>>().try_into().ok().unwrap();
  assert_eq!(built.spec(0).engine, engine);
  (engine, built.spec(0).rekey)
}

#[cfg(unix)]
#[test]
fn the_engine_follows_the_file() {
  let every_hour = RekeyPolicy::Interval(Duration::from_secs(3600));
  let default = (Engine::default(), RekeyPolicy::default());
  for (text, expected) in [
    (None, default),
    (Some(""), default),
    (Some("# engine = openconnect\n"), default),
    (Some("engine = native\n"), (Engine::Native, RekeyPolicy::default())),
    (
      Some("engine = openconnect\n"),
      (Engine::Openconnect, RekeyPolicy::default()),
    ),
    (Some("engine = openconect\n"), default),
    (Some("motor = openconnect\n"), default),
    (
      Some("engine = openconnect\ngateways = gw.example.com other.example.com\n"),
      (Engine::Openconnect, RekeyPolicy::default()),
    ),
    (
      Some("engine = native\ngateways = GW.Example.COM\nrekey = 3600\n"),
      (Engine::Native, every_hour),
    ),
    (Some("engine = openconnect\ngateways = other.example.com\n"), default),
    (Some("engine = openconnect\ngateways =\n"), default),
    (
      Some("engine = native\nrekey = soon\n"),
      (Engine::Native, RekeyPolicy::default()),
    ),
    (
      Some("engine = native\nrekey = off\nunknown = 1\n"),
      (Engine::Native, RekeyPolicy::Off),
    ),
    (
      Some("engine = native\nnative = off\n"),
      (Engine::Openconnect, RekeyPolicy::default()),
    ),
  ] {
    assert_eq!(started(settings_in(text, 0o644, false)), expected, "{text:?}");
  }
}

#[cfg(unix)]
#[test]
fn the_request_goes_before_the_file_but_not_before_the_kill_switch() {
  let native = Some("engine = native\nrekey = lifetime\n");
  let elsewhere = Some("engine = openconnect\ngateways = other.example.com\nrekey = lifetime\n");
  let off = Some("engine = native\nrekey = lifetime\nnative = off\n");
  let (openconnect_engine, native_engine) = (Some(TunnelEngine::Openconnect), Some(TunnelEngine::Native));
  let seconds = |seconds| Some(TunnelRekey::Seconds(seconds));
  let every = |seconds| RekeyPolicy::Interval(Duration::from_secs(seconds));
  for (text, engine, rekey, expected) in [
    (None, None, None, (Engine::Native, RekeyPolicy::default())),
    (
      None,
      openconnect_engine,
      None,
      (Engine::Openconnect, RekeyPolicy::default()),
    ),
    (None, native_engine, None, (Engine::Native, RekeyPolicy::default())),
    (
      None,
      native_engine,
      Some(TunnelRekey::Off),
      (Engine::Native, RekeyPolicy::Off),
    ),
    (native, None, None, (Engine::Native, RekeyPolicy::Lifetime)),
    (native, native_engine, None, (Engine::Native, RekeyPolicy::Lifetime)),
    (native, None, seconds(3600), (Engine::Native, every(3600))),
    (
      native,
      None,
      Some(TunnelRekey::Gateway),
      (Engine::Native, RekeyPolicy::Gateway),
    ),
    (
      native,
      openconnect_engine,
      None,
      (Engine::Openconnect, RekeyPolicy::Lifetime),
    ),
    (elsewhere, None, None, (Engine::Native, RekeyPolicy::Lifetime)),
    (
      elsewhere,
      openconnect_engine,
      Some(TunnelRekey::Lifetime),
      (Engine::Openconnect, RekeyPolicy::Lifetime),
    ),
    (
      off,
      native_engine,
      Some(TunnelRekey::Off),
      (Engine::Openconnect, RekeyPolicy::Off),
    ),
    // The bounds of the file, and what is outside them does not go on to it.
    (native, None, seconds(60), (Engine::Native, every(60))),
    (native, None, seconds(86_400), (Engine::Native, every(86_400))),
    (native, None, seconds(0), (Engine::Native, RekeyPolicy::Gateway)),
    (native, None, seconds(59), (Engine::Native, RekeyPolicy::Gateway)),
    (native, None, seconds(86_401), (Engine::Native, RekeyPolicy::Gateway)),
    (native, None, seconds(u32::MAX), (Engine::Native, RekeyPolicy::Gateway)),
  ] {
    let started = started_with(settings_in(text, 0o644, false), &asking(engine, rekey));
    assert_eq!(started, expected, "{text:?} {engine:?} {rekey:?}");
  }
}

/// Such a client cannot ask for an engine, so it runs on the default like any
/// other.
#[cfg(unix)]
#[test]
fn a_request_of_a_1_7_client_leaves_the_engine_to_the_file() {
  let written = include_str!("../../testdata/v6_1_7_0.snapshot");
  let mut sections = written.split("\n## ");
  let request = sections.find_map(|section| section.strip_prefix("ConnectAuthRequest\n"));
  let request: gp_protocol::ConnectAuthRequest = serde_json::from_str(request.unwrap()).unwrap();
  for (text, expected) in [
    (None, (Engine::default(), RekeyPolicy::default())),
    (
      Some("engine = openconnect\n"),
      (Engine::Openconnect, RekeyPolicy::default()),
    ),
    (
      Some("engine = native\nrekey = lifetime\n"),
      (Engine::Native, RekeyPolicy::Lifetime),
    ),
    (
      Some("engine = native\nnative = off\n"),
      (Engine::Openconnect, RekeyPolicy::default()),
    ),
  ] {
    let started = started_with(settings_in(text, 0o644, false), &request.tunnel);
    assert_eq!(started, expected, "{text:?}");
  }
}

/// The value of the request is the key of its line in the log.
#[test]
fn a_rekey_interval_out_of_range_is_warned_about() {
  keep_log();
  for (seconds, warned) in [(86_390, false), (990_010, true), (17, true)] {
    let options = asking(Some(TunnelEngine::Native), Some(TunnelRekey::Seconds(seconds)));
    started_with(EngineSettings::default(), &options);
    let expected = warned.then(|| {
      format!(
        "WARN The request asks for new tunnel keys every {seconds} seconds, which is not from 60 to 86400; using the \
         gateway policy"
      )
    });
    let lines = logged(&format!("new tunnel keys every {seconds} seconds"));
    assert_eq!(lines, Vec::from_iter(expected));
  }
}

#[test]
fn the_default_engine_is_the_one_released() {
  assert_eq!(started(EngineSettings::default()).0, Engine::Native);
}

#[cfg(unix)]
#[test]
fn a_tunnel_conf_not_owned_by_root_or_writable_by_others_is_ignored() {
  for text in ["engine = openconnect\n", "native = off\n"] {
    assert_eq!(
      started(settings_in(Some(text), 0o644, false)).0,
      Engine::Openconnect,
      "{text}"
    );
    for (mode, owner_differs) in [(0o664, false), (0o646, false), (0o644, true)] {
      let settings = settings_in(Some(text), mode, owner_differs);
      assert_eq!(settings, EngineSettings::default(), "{text}");
      assert_eq!(started(settings).0, Engine::default(), "{text}");
    }
  }
}

#[cfg(unix)]
#[test]
fn the_log_names_the_engine_and_where_it_comes_from() {
  keep_log();
  let native = Some(TunnelEngine::Native);
  for (attempt, text, options, expected) in [
    (
      990_001,
      None,
      asking(None, None),
      "native (from the default), rekey on-loss (from the default)",
    ),
    (
      990_002,
      Some("engine = native\nrekey = lifetime\n"),
      asking(None, None),
      "native (from tunnel.conf), rekey lifetime (from tunnel.conf)",
    ),
    (
      990_003,
      Some("rekey = lifetime\n"),
      asking(native, None),
      "native (from the request), rekey lifetime (from tunnel.conf)",
    ),
    (
      990_004,
      Some("engine = native\n"),
      asking(None, Some(TunnelRekey::Seconds(3600))),
      "native (from tunnel.conf), rekey 3600 (from the request)",
    ),
    (
      990_005,
      Some("native = off\n"),
      asking(native, Some(TunnelRekey::Off)),
      "openconnect (from native = off in tunnel.conf)",
    ),
    (
      990_006,
      Some("engine = native\n"),
      asking(Some(TunnelEngine::Openconnect), None),
      "openconnect (from the request)",
    ),
  ] {
    let engine = Arc::new(FakeOpenconnect::default());
    let host = FakeHost::new();
    *locked(&host.settings) = settings_in(text, 0o644, false);
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(host));
    let spec = spec().with_options(&options);
    let run = tunnel.launch(attempt, spec, mpsc::unbounded_channel().0).unwrap();
    if let Some(link) = &run.slot().link {
      link.disconnect();
    }
    let name = expected.split_once(' ').unwrap().0;
    assert_eq!(
      logged(&format!("Attempt {attempt}: t"))[..2],
      [
        format!("INFO Attempt {attempt}: tunnel engine {expected}"),
        format!("INFO Attempt {attempt}: the {name} tunnel started for gw.example.com"),
      ]
    );
  }
}

#[test]
fn a_reconnect_keeps_the_engine_of_its_attempt() {
  runtime().block_on(async {
    let native = Arc::new(FakeOpenconnect::default());
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    let first = native.link(0).await;
    first.act(Act::Up(session_from_openconnect("tun0")));
    rig.reaches("connected").await;
    choose(&rig.host, Engine::Openconnect);
    first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
    let second = native.link(1).await;
    second.act(Act::Up(session_from_openconnect("tun0")));
    rig.reaches("connected").await;
    assert_eq!(rig.openconnect.built(), 0);
    rig.end().await;

    // The next attempt asks the file again.
    rig.begin(fake::input(false));
    let _ = rig.openconnect.link(0).await;
    assert_eq!(native.built(), 2);
    rig.end().await;
  });
}

/// The name of every state of attempt 1 that has an engine, with that engine
/// and the one it advises.
#[cfg(unix)]
fn engines_shown(rig: &Rig) -> Vec<(String, [Option<TunnelEngine>; 2])> {
  let states = rig.machine.history().into_iter();
  states
    .filter(|state| state.attempt == 1)
    .filter_map(|state| {
      let kind = fake::kind(&state.state);
      match state.state {
        VpnState::Connected { info } | VpnState::Reconnecting { info, .. } => {
          Some((kind, [info.engine, info.advised_engine]))
        }
        _ => None,
      }
    })
    .collect()
}

#[cfg(unix)]
#[test]
fn every_state_of_a_connection_names_its_engine_and_the_one_to_change_to() {
  runtime().block_on(async {
    for way in ways("gw1.example.com") {
      let native = Arc::new(FakeOpenconnect::default());
      let rig = rig_with(Arc::clone(&native) as _);
      *locked(&rig.host.settings) = settings_in(way.file.as_deref(), 0o644, false);
      let mut input = fake::input(false);
      let Request::SignIn(sign_in) = &mut input.request else {
        unreachable!();
      };
      sign_in.tunnel.engine = way.asked.map(tunnel_engine);
      rig.begin(input);
      let engine = match way.engine {
        Engine::Openconnect => &rig.openconnect,
        Engine::Native => &native,
      };
      let first = engine.link(0).await;
      first.act(Act::Up(session_from_openconnect("tun0")));
      rig.reaches("connected").await;
      // An in-place reconnect, another transport, then a rebuild, all with
      // another engine in the file.
      choose(&rig.host, Engine::Native);
      rig.resumer.resume().await;
      rig.reaches("reconnecting").await;
      first.act(Act::Reconnected);
      rig.reaches("connected").await;
      first.act(Act::Transport(Transport::Esp));
      until("the transport was not shown", || {
        rig.info().transport == TunnelTransport::Esp
      })
      .await;
      choose(&rig.host, Engine::Openconnect);
      first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      let second = engine.link(1).await;
      rig.reaches("reconnecting").await;
      second.act(Act::Up(session_from_openconnect("tun0")));
      rig.reaches("connected").await;
      rig.end().await;

      let shown = engines_shown(&rig);
      let expected = [Some(way.engine), way.advised].map(|engine| engine.map(tunnel_engine));
      assert!(
        shown.iter().all(|(_, engines)| *engines == expected),
        "{:?} {:?}: {shown:?}",
        way.file,
        way.asked
      );
      let kinds: Vec<&str> = shown.iter().map(|(kind, _)| kind.as_str()).collect();
      assert_eq!(
        kinds,
        [
          "connected",
          "reconnecting",
          "connected",
          "connected",
          "reconnecting",
          "connected"
        ]
      );
    }
  });
}

#[cfg(unix)]
#[test]
fn an_attempt_on_openconnect_gets_its_advice_in_the_log() {
  keep_log();
  for (attempt, way) in (990_100..).zip(ways("gw.example.com")) {
    let engine = Arc::new(FakeOpenconnect::default());
    let host = FakeHost::new();
    *locked(&host.settings) = settings_in(way.file.as_deref(), 0o644, false);
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(host));
    let spec = spec().with_options(&asking(way.asked.map(tunnel_engine), None));
    let run = tunnel.launch(attempt, spec, mpsc::unbounded_channel().0).unwrap();
    let lines = logged(&format!("Attempt {attempt}: "));
    run.request_stop();
    assert_eq!(engine.spec(0).engine, way.engine, "{:?} {:?}", way.file, way.asked);
    let warnings: Vec<_> = lines.iter().filter_map(|line| line.strip_prefix("WARN ")).collect();
    let expected: Vec<_> = way
      .in_gpservice
      .iter()
      .map(|line| format!("Attempt {attempt}: {line}"))
      .collect();
    assert_eq!(warnings, expected, "{:?} {:?}", way.file, way.asked);
  }
}

/// The sign-in refuses it before; here the file changed since.
#[cfg(unix)]
#[test]
fn a_tunnel_through_a_proxy_starts_on_the_native_engine_alone() {
  keep_log();
  let proxy = options("http://proxy.example.com:3128", Some("alice"), Some("hunter2"));
  for (attempt, way) in (990_300..).zip(ways("gw.example.com")) {
    let engine = Arc::new(FakeOpenconnect::default());
    let host = FakeHost::new();
    *locked(&host.settings) = settings_in(way.file.as_deref(), 0o644, false);
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(host));
    let mut spec = spec().with_options(&asking(way.asked.map(tunnel_engine), None));
    spec.proxy = Some(chosen(&proxy));
    let run = tunnel.launch(attempt, spec, mpsc::unbounded_channel().0);
    let lines = logged(&format!("Attempt {attempt}: "));
    match way.proxy_refused {
      Some([refusal, _]) => {
        let failure = run.err().unwrap();
        assert_eq!(
          (failure.kind, failure.detail.as_str()),
          (FailureKind::TunnelFailed, refusal.as_str())
        );
        assert_eq!(engine.built(), 0, "{:?} {:?}", way.file, way.asked);
        assert!(lines[0].starts_with(&format!("INFO Attempt {attempt}: tunnel engine openconnect")));
        assert_eq!(lines[1..], [format!("WARN Attempt {attempt}: {refusal}")]);
      }
      None => {
        run.unwrap().request_stop();
        let spec = engine.spec(0);
        assert_eq!((way.engine, spec.engine), (Engine::Native, Engine::Native));
        assert!(spec.proxy.is_some());
      }
    }
  }
}

/// The sign-in got no certificate through the proxy, so there is no pin.
#[test]
fn a_certificate_refused_through_a_proxy_without_a_pin_is_explained() {
  let gateway = Gateway::start(Setup::tls_only());
  let proxy = Proxy::start(ProxySetup::new(ProxyKind::Http), &gateway);
  let through = Some(chosen(&options(&proxy.url(), None, None)));
  let gateway_pin = Some(pin(&gateway.certificates().valid.cert));
  let other_pin = Some("pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string());
  for (proxy, peer_cert_pin, explained) in [
    (through.clone(), None, Some(true)),
    (through.clone(), other_pin, Some(false)),
    (through, gateway_pin, None),
    (None, None, Some(false)),
  ] {
    let native = Native::to(&gateway, |_, hooks| hooks.roots = Some(Vec::new()));
    let tunnel = VpnTunnel::with(native, Arc::new(FakeHost::new()));
    let spec = TunnelSpec {
      proxy,
      peer_cert_pin,
      ..spec()
    };
    let (events, mut received) = mpsc::unbounded_channel();
    let run = tunnel.launch(1, spec, events).unwrap();
    let failure = wait("the tunnel is up or refused", || match received.try_recv().ok()? {
      TunnelEvent::Up(_) => Some(None),
      TunnelEvent::Ended(TunnelEnd::Failed(failure)) => Some(Some(failure)),
      _ => None,
    });
    run.request_stop();
    let untrusted = FailureKind::ServerCertificate {
      reason: CertificateReason::Untrusted,
    };
    match (failure, explained) {
      (Some(failure), Some(explained)) => {
        assert_eq!(failure.kind, untrusted, "{}", failure.detail);
        assert_eq!(failure.detail.contains(WITHOUT_A_PIN), explained, "{}", failure.detail);
      }
      (failure, explained) => assert_eq!((failure, explained), (None, None)),
    }
  }
}

/// Not for a reconnect, nor for the next gateway of automatic mode.
#[cfg(unix)]
#[test]
fn the_log_has_the_advice_once_in_an_attempt() {
  keep_log();
  runtime().block_on(async {
    let engine = Arc::new(FakeOpenconnect::default());
    let host = Arc::new(FakeHost::new());
    choose(&host, Engine::Openconnect);
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::clone(&host) as _);
    let (events, _received) = mpsc::unbounded_channel();
    let advice = |attempt: u64| {
      let lines = logged(&format!("Attempt {attempt}: "));
      let count = |what: &str| lines.iter().filter(|line| line.contains(what)).count();
      (count("tunnel engine openconnect"), count("will be removed soon"))
    };
    let ended = async |run: Arc<Run>| {
      run.request_stop();
      until("the tunnel thread still runs", || *run.ended.borrow()).await;
    };

    // One gateway, with an in-place reconnect and a rebuild.
    let run = tunnel.launch(990_201, spec(), events.clone()).unwrap();
    let first = engine.link(0).await;
    first.act(Act::Up(session_from_openconnect("tun0")));
    first.act(Act::Reconnected);
    first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
    let second = engine.link(1).await;
    second.act(Act::Up(session_from_openconnect("tun0")));
    until("the second tunnel is not up", || run.up.load(Ordering::SeqCst)).await;
    assert_eq!(advice(990_201), (1, 1));
    ended(run).await;

    // The next gateway of the same attempt, then the next attempt.
    let run = tunnel.launch(990_201, spec(), events.clone()).unwrap();
    assert_eq!(advice(990_201), (2, 1));
    ended(run).await;
    let run = tunnel.launch(990_202, spec(), events.clone()).unwrap();
    assert_eq!(advice(990_202), (1, 1));
    ended(run).await;

    // A first gateway on the native engine does not use up the advice.
    choose(&host, Engine::Native);
    let run = tunnel.launch(990_203, spec(), events.clone()).unwrap();
    ended(run).await;
    assert_eq!(advice(990_203), (0, 0));
    choose(&host, Engine::Openconnect);
    let run = tunnel.launch(990_203, spec(), events).unwrap();
    assert_eq!(advice(990_203), (1, 1));
    ended(run).await;
  });
}

#[test]
fn a_reconnect_the_engine_cannot_serve_ends_at_once() {
  runtime().block_on(async {
    let native = Arc::new(FakeOpenconnect::default());
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    let first = native.link(0).await;
    first.act(Act::Up(session_from_openconnect("tun0")));
    rig.reaches("connected").await;
    first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
    let second = native.link(1).await;
    cannot_serve(&second);
    let reason = rig.disconnected().await;
    assert!(
      matches!(reason, DisconnectReason::Dropped { retries: 1, .. }),
      "{reason:?}"
    );
    let failure = failure_of(reason);
    assert_eq!(failure.kind, FailureKind::TunnelFailed);
    assert_eq!(failure.unsupported.as_deref(), Some("no cipher suite in common"));
    assert!(
      failure.detail.contains("no cipher suite in common"),
      "{}",
      failure.detail
    );
    assert_eq!((native.built(), rig.openconnect.built()), (2, 0));
  });
}

/// From the engine itself: the fakes of the tests around this one say what
/// they are told to.
#[test]
fn the_native_engine_names_what_it_cannot_serve() {
  // One suite, for a certificate of another kind.
  let nothing_in_common = |acceptor: &mut SslAcceptorBuilder| {
    acceptor.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    acceptor.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256").unwrap();
  };
  // The card signs with SHA-256 only.
  let no_scheme = |acceptor: &mut SslAcceptorBuilder| {
    acceptor.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    acceptor.set_sigalgs_list("ECDSA+SHA384").unwrap();
    demand(acceptor);
  };
  type Change = fn(&mut SslAcceptorBuilder);
  for (change, on_a_card, reason) in [
    (nothing_in_common as Change, false, Some("handshake failure")),
    (nothing_in_common, true, Some("HandshakeFailure")),
    (
      no_scheme,
      true,
      Some("client key: no signature scheme the gateway accepts"),
    ),
    // The control: the gateway wants a certificate, and there is none.
    (demand, false, None),
  ] {
    runtime().block_on(async {
      let gateway = gateway_with(Setup::tls_only(), change);
      let card = Card::refusing_after(usize::MAX, TokenErrorKind::PinIncorrect);
      let resolver = on_a_card.then(|| card.resolver());
      let native = Native::to(&gateway, move |_, hooks| hooks.client_cert = resolver.clone());
      let rig = native_rig(Arc::clone(&native) as _);
      rig.begin(fake::input(false));
      let ended = rig.disconnected().await;
      assert!(matches!(ended, DisconnectReason::Failed { .. }), "{ended:?}");
      let failure = failure_of(ended);
      assert_eq!(failure.kind, FailureKind::TunnelFailed);
      match reason {
        Some(reason) => {
          let told = failure.unsupported.expect(reason);
          assert!(told.contains(reason), "{told}");
          let line = format!("The native tunnel engine cannot serve this gateway: {told}. {TO_USE_OPENCONNECT}");
          assert_eq!(failure.detail, line);
        }
        None => {
          assert_eq!(failure.unsupported, None);
          assert!(!failure.detail.contains(TO_USE_OPENCONNECT), "{}", failure.detail);
        }
      }
      assert_eq!((native.built(), rig.openconnect.built()), (1, 0));
      assert_eq!(locked(&rig.sessions).logged_out, [1], "the service ends the session");
    });
  }
}

/// openconnect ends with the same code for other reasons, which can pass.
#[test]
fn the_code_alone_ends_no_reconnect() {
  runtime().block_on(async {
    let rig = rig_with(Arc::new(FakeOpenconnect::default()));
    choose(&rig.host, Engine::Openconnect);
    rig.begin(fake::input(false));
    let first = rig.openconnect.link(0).await;
    first.act(Act::Up(session_from_openconnect("tun0")));
    rig.reaches("connected").await;
    first.act(Act::End(ConnectEnd::Exited(-libc::EOPNOTSUPP)));
    let _ = rig.openconnect.link(1).await;
    rig.end().await;
  });
}

#[test]
fn a_refused_pin_ends_the_reconnects_of_any_link() {
  runtime().block_on(async {
    let native = Arc::new(FakeOpenconnect::default());
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    let first = native.link(0).await;
    first.act(Act::Up(session_from_openconnect("tun0")));
    rig.reaches("connected").await;
    first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
    let second = native.link(1).await;
    *locked(&second.refused_pin) = Some(TokenErrorKind::PinLocked);
    second.act(Act::End(ConnectEnd::Exited(-EKEYREJECTED)));
    let reason = rig.disconnected().await;
    assert!(
      matches!(reason, DisconnectReason::Dropped { retries: 1, .. }),
      "{reason:?}"
    );
    assert_eq!(failure_of(reason).kind, FailureKind::PinLocked);
    assert_eq!(native.built(), 2);
  });
}

/// By an extension that was under way when the tunnel went down.
#[test]
fn a_pin_refused_beside_the_link_ends_its_reconnects_too() {
  runtime().block_on(async {
    let native = Arc::new(FakeOpenconnect::default());
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    let link = native.link(0).await;
    link.act(Act::Up(session_from_openconnect("tun0")));
    rig.reaches("connected").await;
    rig.host.hold.store(true, Ordering::SeqCst);
    link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
    rig.reaches("reconnecting").await;
    let refused = TokenError::new(TokenErrorKind::PinIncorrect, "C_Login failed");
    native.spec(0).refused_pin.note(&refused.into());
    rig.host.hold.store(false, Ordering::SeqCst);
    let reason = rig.disconnected().await;
    assert!(
      matches!(reason, DisconnectReason::Dropped { retries: 0, .. }),
      "{reason:?}"
    );
    assert_eq!(failure_of(reason).kind, FailureKind::PinIncorrect);
    assert_eq!(native.built(), 1);
  });
}

/// The state's failure for the card's, and what the card was asked.
#[test]
fn a_refused_pin_reaches_the_card_once_in_an_attempt() {
  for (refusal, kind) in [
    (TokenErrorKind::PinIncorrect, FailureKind::PinIncorrect),
    (TokenErrorKind::PinLocked, FailureKind::PinLocked),
    (TokenErrorKind::PinRejected, FailureKind::PinRejected),
  ] {
    runtime().block_on(async {
      let gateway = demanding(Setup::tls_only());
      let card = Card::refusing_after(0, refusal);
      let resolver = card.resolver();
      let native = Native::to(&gateway, move |_, hooks| {
        hooks.client_cert = Some(Arc::clone(&resolver));
      });
      let rig = native_rig(Arc::clone(&native) as _);
      rig.begin(fake::input(false));
      let reason = rig.disconnected().await;
      assert!(matches!(reason, DisconnectReason::Failed { .. }), "{reason:?}");
      let failure = failure_of(reason);
      assert_eq!(failure.kind, kind);
      assert!(!failure.detail.is_empty());
      assert_eq!((card.asked(), native.built()), (1, 1));
      assert_eq!(locked(&rig.sessions).logged_out, [1], "the service ends the session");
    });
  }
}

/// The session was up, so the service would build the tunnel again for ten
/// minutes, each time with the PIN that the card refuses.
#[test]
fn a_pin_refused_while_the_tunnel_is_up_is_not_given_again() {
  runtime().block_on(async {
    let gateway = demanding(Setup::tls_only());
    let card = Card::refusing_after(1, TokenErrorKind::PinIncorrect);
    let resolver = card.resolver();
    let native = Native::to(&gateway, move |_, hooks| {
      hooks.client_cert = Some(Arc::clone(&resolver));
    });
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    assert_eq!(card.asked(), 1);
    // The gateway asks for the certificate again on the new connection.
    rig.resumer.resume().await;
    let reason = rig.disconnected().await;
    assert!(
      matches!(reason, DisconnectReason::Dropped { retries: 0, .. }),
      "{reason:?}"
    );
    assert_eq!(failure_of(reason).kind, FailureKind::PinIncorrect);
    assert_eq!((card.asked(), native.built()), (2, 1), "one refusal, and no rebuild");
    until("the tunnel thread still runs", || !rig.machine.busy()).await;
    assert_eq!(card.asked(), 2, "the logout asks for no signature either");
  });
}

/// A session extension gives the card the PIN too, while the tunnel is up.
#[test]
fn a_pin_refused_beside_the_tunnel_is_not_given_by_its_reconnect() {
  runtime().block_on(async {
    let gateway = demanding(Setup::tls_only());
    let card = Card::refusing_after(usize::MAX, TokenErrorKind::PinIncorrect);
    let resolver = card.resolver();
    let native = Native::to(&gateway, move |_, hooks| {
      hooks.client_cert = Some(Arc::clone(&resolver));
    });
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    let refused = TokenError::new(TokenErrorKind::PinIncorrect, "C_Login failed");
    locked(&native.refused_pin).note(&refused.into());
    rig.resumer.resume().await;
    let reason = rig.disconnected().await;
    assert!(
      matches!(reason, DisconnectReason::Dropped { retries: 0, .. }),
      "{reason:?}"
    );
    assert_eq!(failure_of(reason).kind, FailureKind::PinIncorrect);
    assert_eq!((card.asked(), native.built()), (1, 1), "the reconnect asked the card");
  });
}

/// A control for the three before: a card that takes the PIN goes on.
#[test]
fn a_card_that_takes_the_pin_signs_every_connection() {
  runtime().block_on(async {
    let gateway = demanding(Setup::tls_only());
    let card = Card::refusing_after(usize::MAX, TokenErrorKind::PinIncorrect);
    let resolver = card.resolver();
    let native = Native::to(&gateway, move |_, hooks| {
      hooks.client_cert = Some(Arc::clone(&resolver));
    });
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    rig.resumer.resume().await;
    until("no second signature", || card.asked() == 2).await;
    rig.end().await;
    assert_eq!(native.built(), 1);
  });
}

#[test]
fn a_removed_smart_card_ends_the_native_reconnects_at_once() {
  runtime().block_on(async {
    let gateway = demanding(Setup::tls_only());
    let card = Card::refusing_after(1, TokenErrorKind::TokenRemoved);
    let (resolver, asked) = (card.resolver(), Arc::clone(&card.asked));
    let native = Native::to(&gateway, move |_, hooks| {
      let asked = Arc::clone(&asked);
      hooks.client_cert = Some(Arc::clone(&resolver));
      hooks.token_present = Some(Arc::new(move || asked.load(Ordering::SeqCst) < 2));
    });
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    rig.host.token.store(false, Ordering::SeqCst);
    let start = Instant::now();
    rig.resumer.resume().await;
    assert_eq!(rig.disconnected().await, DisconnectReason::SmartCardRemoved);
    assert!(start.elapsed() < Duration::from_secs(5), "not the reconnect timeout");
    assert_eq!(native.built(), 1);
  });
}

/// A new SoftHSM token with PIN 1234 that holds a client certificate and its
/// key; its URI.
fn softhsm_token() -> String {
  let [module, config] = ["GP_PKCS11_MODULE", "SOFTHSM2_CONF"].map(|name| env::var(name).unwrap_or_default());
  assert!(
    Path::new(&module).ends_with("libsofthsm2.so") && !config.is_empty(),
    "GP_PKCS11_MODULE must name libsofthsm2.so, and SOFTHSM2_CONF its config: another module could lock a card"
  );
  let client = issue("client", (-1, 1), None, false);
  let scalar = client.key.ec_key().unwrap().private_key().to_vec();
  let mut serial = [0; 4];
  openssl::rand::rand_bytes(&mut serial).unwrap();
  let label = format!("gpservice-{:08x}", u32::from_be_bytes(serial));

  let pkcs11 = Pkcs11::new(module).unwrap();
  pkcs11
    .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
    .unwrap();
  let is_free = |slot: &Slot| !pkcs11.get_token_info(*slot).unwrap().token_initialized();
  let free = pkcs11.get_all_slots().unwrap().into_iter().find(is_free).unwrap();
  let (so_pin, pin) = (AuthPin::from("so-pin"), AuthPin::from("1234"));
  pkcs11.init_token(free, &so_pin, &label).unwrap();
  let is_ours = |slot: &Slot| pkcs11.get_token_info(*slot).unwrap().label() == label;
  let ours = pkcs11
    .get_slots_with_token()
    .unwrap()
    .into_iter()
    .find(is_ours)
    .unwrap();
  let session = pkcs11.open_rw_session(ours).unwrap();
  session.login(UserType::So, Some(&so_pin)).unwrap();
  session.init_pin(&pin).unwrap();
  session.logout().unwrap();
  session.login(UserType::User, Some(&pin)).unwrap();
  let name = client.cert.subject_name().to_der().unwrap();
  let certificate = [
    Attribute::Class(ObjectClass::CERTIFICATE),
    Attribute::CertificateType(CertificateType::X_509),
    Attribute::Subject(name),
    Attribute::Value(client.cert.to_der().unwrap()),
  ];
  let key = [
    Attribute::Class(ObjectClass::PRIVATE_KEY),
    Attribute::KeyType(KeyType::EC),
    Attribute::Private(true),
    Attribute::Sign(true),
    // The DER of prime256v1's OID.
    Attribute::EcParams(vec![6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]),
    Attribute::Value(scalar),
  ];
  for object in [&certificate[..], &key] {
    let named = [
      Attribute::Token(true),
      Attribute::Id(vec![1]),
      Attribute::Label("client".into()),
    ];
    session.create_object(&[&named[..], object].concat()).unwrap();
  }
  drop(session);
  // gpapi initializes the module for itself.
  pkcs11.finalize().unwrap();
  format!("pkcs11:token={label};object=client")
}

/// The way of a smart card's user from the request to the token, with the
/// PIN beside the URI.
#[test]
#[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
fn a_token_signs_for_the_native_engine_and_gets_a_wrong_pin_once() {
  let uri = softhsm_token();
  let gateway = demanding(Setup::tls_only());
  let native = Native::with_identity(&gateway, |_, _| ());
  let host = Arc::new(FakeHost::new());
  choose(&host, Engine::Native);
  let engines = Engines {
    openconnect: Arc::new(FakeOpenconnect::default()),
    native: Arc::clone(&native) as _,
  };
  let tunnel = VpnTunnel::with(Arc::new(engines), host);
  runtime().block_on(async {
    let mut handshakes = 0;
    for (attempt, pin) in [(1, "4321"), (2, "1234")] {
      let mut spec = spec();
      spec.vetted.certificate = Some(Credential::Pkcs11(uri.clone()));
      spec.key_password = Some(Secret::new(pin));
      let (events, mut seen) = mpsc::unbounded_channel();
      let run = tunnel.launch(attempt, spec, events).unwrap();
      let event = tokio::time::timeout(LONG, seen.recv())
        .await
        .expect("the engine answers");
      match event {
        Some(TunnelEvent::Up(_)) => {
          assert_eq!(pin, "1234", "the token took a wrong PIN");
          handshakes = gateway.records().count(RequestKind::Getconfig);
          TunnelRun::stop(&*run).await;
        }
        Some(TunnelEvent::Ended(TunnelEnd::Failed(failure))) => {
          assert_eq!(failure.kind, FailureKind::PinIncorrect, "{}", failure.detail);
          assert_eq!(pin, "4321", "the token refused its PIN");
          assert!(!failure.detail.contains(pin));
        }
        _ => panic!("neither up nor failed"),
      }
    }
    assert_eq!((native.built(), handshakes), (2, 1));
  });
}

fn connected(rig: &Rig) -> ConnectedInfo {
  rig.info()
}

#[test]
fn an_nlb_gateway_connects_on_the_native_engine() {
  runtime().block_on(async {
    let gateway = Gateway::start(Setup::default().nlb(Nlb::default()));
    let native = Native::to(&gateway, |_, _| ());
    let rig = native_rig(native);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    let ipv4 = connected(&rig).tunnel.ipv4.unwrap();
    assert_eq!(ipv4.address, nlb::VIP);
    rig.end().await;
    assert_eq!(rig.openconnect.built(), 0);
  });
}

/// Gives a tunnel a vpnc-script and a HIP wrapper in `directory`, which start
/// with these lines for `/bin/sh`.
#[cfg(unix)]
pub(crate) fn with_programs(spec: &mut Spec, directory: &Path, [for_script, for_wrapper]: [&str; 2]) {
  let program = |name: &str, body: &str| {
    let path = directory.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
  };
  let Network::Injected { script, .. } = &mut spec.network else {
    unreachable!();
  };
  *script = Some(program("vpnc-script", for_script));
  let report = format!("{for_wrapper}\necho '<hip-report></hip-report>'");
  spec.hip = Some(HipWrapper {
    program: program("hipreport", &report),
    uid: uzers::get_current_uid(),
  });
}

/// The engine runs no program on Windows, and gets a report that says nothing.
#[cfg(windows)]
pub(crate) fn with_programs(spec: &mut Spec, _directory: &Path, _lines: [&str; 2]) {
  spec.hip = Some(Arc::new(|_: &[String]| Ok(b"<hip-report></hip-report>".to_vec())));
}

/// The service's own path, on a runtime with threads as its main one: the
/// attempt runs on a worker, the engine with its programs on the thread that
/// `launch` starts.
#[test]
fn the_service_runs_the_native_engine_on_a_thread_of_its_own() {
  let service = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  service.block_on(async {
    let gateway = Gateway::start(Setup::default().fault(Fault::HipReportNeeded));
    let directory = tempfile::tempdir().unwrap();
    let reasons = directory.path().join("reasons");
    let note = format!("echo \"$reason $INTERNAL_IP4_ADDRESS\" >>'{}'", reasons.display());
    let programs = directory.path().to_path_buf();
    let native = Native::to(&gateway, move |spec, _| {
      with_programs(spec, &programs, [&note, ""]);
    });
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    until("no HIP report", || gateway.records().count(RequestKind::HipReport) == 1).await;
    until("not over ESP", || connected(&rig).transport == TunnelTransport::Esp).await;
    let info = connected(&rig);
    assert_eq!(info.tunnel.gateway_ip, "127.0.0.1");
    #[cfg(unix)]
    assert_eq!(rig.host.noted("capture 127.0.0.1"), 1, "{:?}", rig.host.log());

    rig.resumer.resume().await;
    until("not connected again", || {
      let back = matches!(rig.state(), VpnState::Connected { .. });
      back && rig.reconnects().len() == 1 && connected(&rig).transport == TunnelTransport::Esp
    })
    .await;

    rig.end().await;
    assert_eq!((native.built(), logouts(&gateway)), (1, 1));
    assert_eq!(locked(&rig.sessions).logged_out, [0; 0], "the engine did");
    if cfg!(unix) {
      let address = info.tunnel.ipv4.unwrap().address;
      let reasons = fs::read_to_string(reasons).unwrap();
      let expected = ["pre-init", "connect", "disconnect"].map(|reason| format!("{reason} {address}"));
      assert_eq!(reasons.lines().collect::<Vec<_>>(), expected);
    }
    // The last one that knows the tunnel can be a task of the runtime.
    tokio::spawn(async move { drop(rig) }).await.unwrap();
  });
}

#[test]
fn the_native_engine_logs_out_only_after_its_main_loop() {
  runtime().block_on(async {
    let silent = Gateway::start(Setup::tls_only().fault(Fault::silent_at(RequestKind::Getconfig)));
    let rig = native_rig(Native::to(&silent, |_, _| ()));
    rig.begin(fake::input(false));
    until("no setup", || silent.records().count(RequestKind::Getconfig) == 1).await;
    rig.end().await;
    assert_eq!(logouts(&silent), 0);
    assert_eq!(locked(&rig.sessions).logged_out, [1], "the service ends the session");

    let gateway = Gateway::start(Setup::tls_only());
    let rig = native_rig(Native::to(&gateway, |_, _| ()));
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    assert_eq!(logouts(&gateway), 0);
    let start = Instant::now();
    rig.end().await;
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(logouts(&gateway), 1);
    assert_eq!(locked(&rig.sessions).logged_out, [0; 0], "the engine did");
  });
}

/// What the state shows for the end of `link`'s attempt at `gateway`.
fn shown_for(link: Arc<dyn Link>) -> Failure {
  let end = Attempted::start(Arc::clone(&link)).ended();
  ended_failure(end, &*link, "gw.example.com")
}

#[test]
fn a_failure_of_either_engine_maps_to_the_same_failure() {
  let closed = Fault::ClosedAtAccept {
    connections: Conns::All,
  };
  for (setup, pinned_key, kind) in [
    (
      Setup::tls_only().certificate(CertKind::SelfSigned),
      false,
      FailureKind::ServerCertificate {
        reason: CertificateReason::Untrusted,
      },
    ),
    (
      Setup::tls_only().fault(refused_session()),
      true,
      FailureKind::TunnelFailed,
    ),
    (Setup::tls_only().fault(closed), true, FailureKind::TunnelFailed),
    (
      Setup::tls_only().fault(Fault::NoListener),
      true,
      FailureKind::TunnelFailed,
    ),
  ] {
    let gateway = Gateway::start(setup.clone());
    let mut spec = pinned(&gateway);
    if !pinned_key {
      spec.peer_cert_pin = None;
    }
    let links = [
      #[cfg(unix)]
      openconnect_link(&spec),
      native_link(&gateway, &spec),
    ];
    for failure in links.map(shown_for) {
      assert_eq!(failure.kind, kind, "{setup:?}: {failure:?}");
      assert_eq!(failure.unsupported, None, "{setup:?}");
      assert!(!failure.detail.is_empty(), "{setup:?}");
      assert_eq!(failure.server.as_deref(), Some("gw.example.com"));
    }
  }
}

#[test]
fn only_an_end_for_something_unsupported_has_a_reason() {
  let shown = |unsupported: Option<&str>, refused_pin, end| {
    let link = FakeLink::default();
    *locked(&link.unsupported) = unsupported.map(str::to_string);
    *locked(&link.refused_pin) = refused_pin;
    ended_failure(end, &link, "gw.example.com")
  };
  let reason = Some("no cipher suite in common");
  let not_served = ConnectEnd::Exited(-libc::EOPNOTSUPP);
  let failure = shown(reason, None, not_served);
  assert_eq!(failure.kind, FailureKind::TunnelFailed);
  assert_eq!(failure.unsupported.as_deref(), reason);
  for (unsupported, refused_pin, end) in [
    (None, None, not_served),
    (None, None, ConnectEnd::Exited(-libc::EIO)),
    (reason, Some(TokenErrorKind::PinLocked), not_served),
    (reason, None, ConnectEnd::PeerCertRejected),
    (reason, None, ConnectEnd::Cancelled),
  ] {
    let failure = shown(unsupported, refused_pin, end);
    assert_eq!(failure.unsupported, None, "{unsupported:?} {refused_pin:?} {end:?}");
  }

  // As the detail beside it: no secret, one line, a bounded length.
  let hostile = format!("authcookie=0451-SECRET&user=jdoe\r\nX: \0{}", "é".repeat(600));
  let reason = shown(Some(&hostile), None, not_served).unsupported.unwrap();
  assert!(!reason.contains("0451") && !reason.contains("jdoe"), "{reason}");
  assert!(!reason.contains(char::is_control), "{reason:?}");
  assert_eq!(reason.chars().count(), 512);
}

#[test]
fn callbacks_may_call_back_into_the_native_link() {
  let gateway = Gateway::start(Setup::tls_only());
  let spec = pinned(&gateway);
  for ends_in in ["connected", "transport", "reconnected"] {
    let link = native_link(&gateway, &spec);
    let reached = Arc::<Mutex<Vec<&str>>>::default();
    let ask = |at: &'static str| {
      let (link, reached) = (Arc::downgrade(&link), Arc::clone(&reached));
      move || {
        let link = link.upgrade().unwrap();
        assert!(link.statistics().is_some(), "{at}");
        // The first transport comes before the tunnel is set up.
        assert!(at == "transport" || link.configuration().is_some(), "{at}");
        let _ = (link.transport(), link.last_error_line(), link.peer_cert_rejection());
        locked(&reached).push(at);
        if at == ends_in {
          link.disconnect();
        } else if at == "connected" {
          link.pause();
        }
      }
    };
    link.set_on_reconnected(Box::new(ask("reconnected")));
    let transport = ask("transport");
    link.set_on_transport_changed(Box::new(move |_| transport()));
    let (running, connected) = (Arc::clone(&link), ask("connected"));
    let thread = thread::spawn(move || running.connect(Box::new(move |_| connected())));
    wait(&format!("the end in {ends_in}"), || thread.is_finished().then_some(()));
    assert_eq!(thread.join().unwrap(), ConnectEnd::Cancelled, "{ends_in}");
    assert!(locked(&reached).contains(&ends_in));
  }
}

#[test]
fn statistics_of_the_native_engine_answer_at_once() {
  let gateway = Gateway::start(Setup::tls_only());
  let attempt = Attempted::start(native_link(&gateway, &pinned(&gateway)));
  attempt.until("it is up", |seen| seen.iter().any(|seen| matches!(seen, Seen::Up(_))));
  let quickest = (0..20)
    .map(|_| {
      let asked = Instant::now();
      let sampled = attempt.link.statistics().unwrap().sampled_at;
      assert!(sampled >= asked, "an old sample");
      asked.elapsed()
    })
    .min();
  assert!(quickest.unwrap() < Duration::from_millis(10), "{quickest:?}");
  attempt.link.disconnect();
  assert_eq!(attempt.ended(), ConnectEnd::Cancelled);
}

/// A test gets the native engine only with a pair of sockets for its tun
/// device.
#[test]
fn no_test_opens_dev_net_tun() {
  assert!(builder().build(&spec()).is_err());
}
