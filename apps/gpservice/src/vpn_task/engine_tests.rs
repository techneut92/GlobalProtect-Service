//! The two engines behind the tunnel: the real native one against gp-testgw
//! on loopback, with one end of a socketpair for its tun device, and the
//! choice between them with fakes.

use std::env;
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::object::{Attribute, CertificateType, KeyType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use gp_protocol::{ConnectedInfo, DisconnectReason, VpnState};
use gp_testgw::certs::{HOST, pin};
use gp_testgw::{Answer, CertKind, Certificates, Conns, Fault, Gateway, Nlb, Parts, RequestKind, Setup, nlb};
use gpapi::testing::issue;
use gpapi::utils::pkcs11::TokenError;
use gpst::{ClientCert, ClientOs, HipWrapper, IpFamily, Network, Spec, TestHooks};
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{OtherError, SignatureAlgorithm, SignatureScheme};

use super::openconnect_fake::*;
use super::tests::{Rig, rig_with, runtime, spec};
use super::*;
use crate::attempt::fake;
use crate::guard;

/// A cookie as gpapi builds it, no secret of anyone.
const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=&portal=portal.example.com&\
                      user=jdoe&domain=EXAMPLE&preferred-ip=&preferred-ipv6=&computer=host";
/// What the engine logs for a gateway it cannot serve.
const CANNOT_SERVE: &str = "The native tunnel engine cannot serve this gateway: no cipher suite in common. To connect, \
                            choose the openconnect engine (engine = openconnect in /etc/gpservice/tunnel.conf)";
/// Longer than anything here takes, on a busy machine too.
const LONG: Duration = Duration::from_secs(30);

/// Builds native tunnels to `gateway`, whatever gateway their spec names,
/// with `change`, and counts them.
pub(crate) struct Native {
  builder: native::Builder,
  pub(crate) built: Arc<AtomicUsize>,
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
    // The other ends of the socketpairs, which the tunnels need open.
    let devices = Mutex::new(Vec::new());
    let inject = move |spec: &mut Spec| {
      count.fetch_add(1, Ordering::SeqCst);
      let (tun, device) = UnixDatagram::pair().unwrap();
      locked(&devices).push(device);
      spec.server = format!("{HOST}:{port}");
      spec.network = Network::Injected {
        fd: tun.into(),
        script: None,
      };
      let mut hooks = TestHooks {
        roots: Some(roots.clone()),
        resolve: Some(Arc::new(|_, port| Ok(vec![([127, 0, 0, 1], port).into()]))),
        ..TestHooks::default()
      };
      change(spec, &mut hooks);
      hooks
    };
    Arc::new(Native {
      builder: native::Builder::injected(Box::new(inject)),
      built,
    })
  }

  fn built(&self) -> usize {
    self.built.load(Ordering::SeqCst)
  }
}

impl Openconnect for Native {
  fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String> {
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
  let certificates = Arc::new(Certificates::issue());
  let issued = Arc::clone(&certificates);
  let acceptor = move |_| {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_private_key(&issued.valid.key).unwrap();
    acceptor.set_certificate(&issued.valid.cert).unwrap();
    let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
    acceptor.set_verify_callback(mode, |_, _| true);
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
  *locked(&link.unsupported) = Some("no cipher suite in common".to_string());
  *locked(&link.error_line) = Some(CANNOT_SERVE.to_string());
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

#[test]
fn link_contract_openconnect() {
  link_contract(|gateway| openconnect_link(&pinned(gateway)));
}

#[test]
fn link_contract_native() {
  link_contract(|gateway| native_link(gateway, &pinned(gateway)));
}

/// Everything an engine is told, once for each.
#[test]
fn the_spec_reaches_the_chosen_engine() {
  let mut full = spec();
  full.user_agent = Some("PAN GlobalProtect".into());
  full.os = Some("win".into());
  full.os_version = Some("Microsoft Windows 10 Pro, 64-bit".into());
  full.client_version = Some("6.3.3-650".into());
  full.reconnect_timeout = 120;
  full.mtu = 1300;
  full.disable_ipv6 = true;
  full.no_dtls = true;
  full.dpd_interval = 30;
  full.dns_domains = vec!["corp.example.com".into(), "-bad".into(), "lab.example.com".into()];
  full.gateway_ip_family = 6;
  full.peer_cert_pin = Some("pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
  full.host_id = Some("host-1".into());
  full.hip = true;
  full.vetted.csd_wrapper = Some("/bin/true".into());
  full.rekey = RekeyPolicy::Interval(Duration::from_secs(600));
  let mapped = native::gpst_spec(&full).unwrap();
  assert_eq!(mapped.server, "gw.example.com");
  assert_eq!(mapped.cookie, "authcookie=x&user=alice");
  assert_eq!(mapped.user_agent, "PAN GlobalProtect");
  assert_eq!(mapped.client_os, ClientOs::Windows);
  assert_eq!(mapped.os_version, full.os_version);
  assert_eq!(mapped.client_version, full.client_version);
  assert_eq!(mapped.host_id, full.host_id);
  assert_eq!(mapped.peer_cert_pin, full.peer_cert_pin);
  assert!(mapped.client_cert.is_none() && !mapped.ignore_tls_errors);
  let hip = mapped.hip.unwrap();
  assert_eq!((hip.program.as_path(), hip.uid), (Path::new("/bin/true"), 4242));
  assert_eq!(mapped.hip_interval, Duration::ZERO, "the hour of openconnect");
  assert_eq!(mapped.reconnect_timeout, Duration::from_secs(120));
  assert_eq!((mapped.mtu, mapped.dpd), (1300, 30));
  assert!(mapped.disable_ipv6 && mapped.no_esp);
  assert_eq!(mapped.ip_family, IpFamily::V6);
  assert_eq!(mapped.rekey, RekeyPolicy::Interval(Duration::from_secs(600)));
  let Network::Device {
    interface,
    script,
    dns_domains,
  } = mapped.network
  else {
    panic!("no tun device");
  };
  assert_eq!((interface, script.as_path()), (None, Path::new("/bin/sh")));
  assert_eq!(dns_domains.as_deref(), Some("corp.example.com,lab.example.com"));

  full.vetted.ignore_tls_errors = true;
  assert!(native::gpst_spec(&full).unwrap().ignore_tls_errors);

  let bare = native::gpst_spec(&TunnelSpec { hip: false, ..spec() }).unwrap();
  assert_eq!((bare.user_agent.as_str(), bare.client_os), ("", ClientOs::Linux));
  assert!(bare.os_version.is_none() && bare.client_version.is_none() && bare.hip.is_none());
  assert_eq!(bare.reconnect_timeout, Duration::from_secs(300));
  assert_eq!((bare.mtu, bare.dpd, bare.ip_family), (0, 0, IpFamily::System));
  assert_eq!(bare.rekey, RekeyPolicy::Openconnect);

  let os = |os: &str| {
    native::gpst_spec(&TunnelSpec {
      os: Some(os.into()),
      ..spec()
    })
  };
  assert_eq!(os("mac-intel").unwrap().client_os, ClientOs::Mac);
  assert_eq!(os("linux").unwrap().client_os, ClientOs::Linux);
  assert!(os("beos").is_err());
  let family = native::gpst_spec(&TunnelSpec {
    gateway_ip_family: 5,
    ..spec()
  });
  assert!(family.is_err());

  // The engine itself takes the whole of it, bounds and all.
  let native = Native::to(&Gateway::start(Setup::tls_only()), |_, _| ());
  full.vetted.uid = uzers::get_current_uid();
  assert_eq!(native.build(&full).err(), None);
  full.user_agent = Some("agent\0".into());
  let refused = native.build(&full).err().unwrap();
  assert!(refused.contains("user agent"), "{refused}");
}

/// As openconnect takes them: the PIN of a URI first, else the key password.
#[test]
fn the_client_certificate_reaches_the_native_engine_with_its_user() {
  let on_token = |uri: &str| Some(Credential::Pkcs11(uri.into()));
  let identity = |certificate, sslkey, password: Option<&str>| {
    let mut spec = spec();
    spec.vetted.certificate = certificate;
    spec.vetted.sslkey = sslkey;
    spec.key_password = password.map(Secret::new);
    native::gpst_spec(&spec).map(|spec| spec.client_cert)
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
  let large = vec![b'x'; 200_000];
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

/// The settings in `text` as a file of `owner` with `mode`.
fn settings_in(text: Option<&str>, mode: u32, owner_differs: bool) -> EngineSettings {
  let root = tempfile::tempdir().unwrap();
  let dir = root.path().join("etc/gpservice");
  fs::create_dir_all(&dir).unwrap();
  for dir in [root.path(), &root.path().join("etc"), &dir] {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
  }
  if let Some(text) = text {
    let file = dir.join("tunnel.conf");
    fs::write(&file, text).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
  }
  read_engine_settings(&Anchor {
    root: root.path().into(),
    owner: uzers::get_current_uid() + u32::from(owner_differs),
  })
}

/// The engine that an attempt with `settings` starts, and its rekey policy.
fn started(settings: EngineSettings) -> (Engine, RekeyPolicy) {
  let (openconnect, native) = (Arc::<FakeOpenconnect>::default(), Arc::<FakeOpenconnect>::default());
  let engines = Engines {
    openconnect: Arc::clone(&openconnect) as _,
    native: Arc::clone(&native) as _,
  };
  let host = Arc::new(FakeHost::new());
  *locked(&host.settings) = settings;
  let tunnel = VpnTunnel::with(Arc::new(engines), host);
  let run = tunnel.launch(1, spec(), mpsc::unbounded_channel().0).unwrap();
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

#[test]
fn the_engine_follows_the_file() {
  let every_hour = RekeyPolicy::Interval(Duration::from_secs(3600));
  let default = (Engine::default(), RekeyPolicy::Openconnect);
  for (text, expected) in [
    (None, default),
    (Some(""), default),
    (Some("# engine = native\n"), default),
    (Some("engine = native\n"), (Engine::Native, RekeyPolicy::Openconnect)),
    (
      Some("engine = openconnect\n"),
      (Engine::Openconnect, RekeyPolicy::Openconnect),
    ),
    (Some("engine = nativ\n"), default),
    (Some("motor = native\n"), default),
    (
      Some("engine = native\ngateways = gw.example.com other.example.com\n"),
      (Engine::Native, RekeyPolicy::Openconnect),
    ),
    (
      Some("engine = native\ngateways = GW.Example.COM\nrekey = 3600\n"),
      (Engine::Native, every_hour),
    ),
    (Some("engine = native\ngateways = other.example.com\n"), default),
    (Some("engine = native\ngateways =\n"), default),
    (
      Some("engine = native\nrekey = soon\n"),
      (Engine::Native, RekeyPolicy::Openconnect),
    ),
    (
      Some("engine = native\nrekey = off\nunknown = 1\n"),
      (Engine::Native, RekeyPolicy::Off),
    ),
    (
      Some("engine = native\nnative = off\n"),
      (Engine::Openconnect, RekeyPolicy::Openconnect),
    ),
  ] {
    assert_eq!(started(settings_in(text, 0o644, false)), expected, "{text:?}");
  }
}

#[test]
fn the_default_engine_is_the_one_released() {
  assert_eq!(started(EngineSettings::default()).0, Engine::Openconnect);
}

#[test]
fn a_tunnel_conf_not_owned_by_root_or_writable_by_others_is_ignored() {
  let native = Some("engine = native\n");
  assert_eq!(started(settings_in(native, 0o644, false)).0, Engine::Native);
  for (mode, owner_differs) in [(0o664, false), (0o646, false), (0o644, true)] {
    let settings = settings_in(native, mode, owner_differs);
    assert_eq!(settings, EngineSettings::default());
    assert_eq!(started(settings).0, Engine::default());
  }
}

#[test]
fn the_log_names_the_engine_and_where_it_comes_from() {
  keep_log();
  for (attempt, text, expected) in [
    (990_001, None, "openconnect (from the default)"),
    (
      990_002,
      Some("engine = native\nrekey = lifetime\n"),
      "native (from tunnel.conf), rekey lifetime (from tunnel.conf)",
    ),
  ] {
    let engine = Arc::new(FakeOpenconnect::default());
    let host = FakeHost::new();
    *locked(&host.settings) = settings_in(text, 0o644, false);
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(host));
    let run = tunnel.launch(attempt, spec(), mpsc::unbounded_channel().0).unwrap();
    if let Some(link) = &run.slot().link {
      link.disconnect();
    }
    let name = if attempt == 990_001 { "openconnect" } else { "native" };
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
    assert!(
      failure.detail.contains("no cipher suite in common"),
      "{}",
      failure.detail
    );
    assert_eq!((native.built(), rig.openconnect.built()), (2, 0));
  });
}

/// openconnect ends with the same code for other reasons, which can pass.
#[test]
fn the_code_alone_ends_no_reconnect() {
  runtime().block_on(async {
    let rig = rig_with(Arc::new(FakeOpenconnect::default()));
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
    second.act(Act::End(ConnectEnd::Exited(-libc::EKEYREJECTED)));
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

/// A control for the two before: a card that takes the PIN goes on.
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

/// A script of the test, with `body` for `/bin/sh`.
fn script(directory: &Path, name: &str, body: &str) -> PathBuf {
  let path = directory.join(name);
  fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
  fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
  path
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
    let vpnc_script = script(directory.path(), "vpnc-script", &note);
    let hipreport = script(directory.path(), "hipreport", "echo '<hip-report></hip-report>'");
    let native = Native::to(&gateway, move |spec, _| {
      let Network::Injected { script, .. } = &mut spec.network else {
        unreachable!();
      };
      *script = Some(vpnc_script.clone());
      spec.hip = Some(HipWrapper {
        program: hipreport.clone(),
        uid: uzers::get_current_uid(),
      });
    });
    let rig = native_rig(Arc::clone(&native) as _);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    until("no HIP report", || gateway.records().count(RequestKind::HipReport) == 1).await;
    until("not over ESP", || connected(&rig).transport == TunnelTransport::Esp).await;
    let info = connected(&rig);
    assert_eq!(info.tunnel.gateway_ip, "127.0.0.1");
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
    let address = info.tunnel.ipv4.unwrap().address;
    let reasons = fs::read_to_string(reasons).unwrap();
    let expected = ["pre-init", "connect", "disconnect"].map(|reason| format!("{reason} {address}"));
    assert_eq!(reasons.lines().collect::<Vec<_>>(), expected);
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
    let shown = [openconnect_link(&spec), native_link(&gateway, &spec)].map(shown_for);
    for failure in &shown {
      assert_eq!(failure.kind, kind, "{setup:?}: {shown:?}");
      assert!(!failure.detail.is_empty(), "{setup:?}");
    }
    assert_eq!(shown[0].server, shown[1].server);
  }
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

/// A test gets the native engine only with a socketpair for its tun device.
#[test]
fn no_test_opens_dev_net_tun() {
  assert!(native::Builder::default().build(&spec()).is_err());
}
