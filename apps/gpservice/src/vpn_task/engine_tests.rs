//! The engine behind the tunnel: the real one against gp-testgw on loopback,
//! with one end of a pair of sockets for its tun device, and with fakes what an
//! attempt gets for its request and its `tunnel.conf`, which is only there on
//! Unix.

use std::env;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;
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
use gpapi::utils::cng::{Code, FakeCard, PinCache};
use gpapi::utils::pkcs11::TokenError;
use gpst::{ClientCert, IpFamily, Network, Spec, TestHooks};
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{OtherError, SignatureAlgorithm, SignatureScheme};
use tunnel_types::cannot_serve as cannot_serve_line;

use super::fake_engine::*;
use super::tests::{Rig, rig_with, runtime, spec};
use super::*;
use crate::attempt::{Request, fake};
use crate::client_identity::RefusedPin;
use crate::guard;
use crate::proxy::fake::{chosen, options};
#[cfg(unix)]
use {
  crate::attempt::fake::Step,
  crate::compat_v5,
  crate::dbus::INTERFACE_V6,
  crate::dbus::tests::{PrivateBus, invoke, service_on},
  gp_protocol::{ConnectAuthRequest, ServiceState, v5},
  gpst::HipWrapper,
  std::os::unix::fs::PermissionsExt,
};
#[cfg(windows)]
use {
  crate::network::fake::FakeNetwork,
  gpst::{ScriptReason, ScriptStatus},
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

impl LinkBuilder for Native {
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

/// Runs the ignored test `name` in a process of its own, for the log that all
/// tests of a process share.
pub(crate) fn run_alone(name: &str) {
  let mut alone = Command::new(env::current_exe().unwrap());
  let output = alone.args(["--ignored", "--exact", name]).output().unwrap();
  let output = String::from_utf8_lossy(&output.stdout);
  assert!(output.contains("1 passed; 0 failed"), "{output}");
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

/// Ends as an attempt that the engine cannot serve.
pub(crate) fn cannot_serve(link: &FakeLink) {
  cannot_serve_for(link, "no cipher suite in common");
}

pub(crate) fn cannot_serve_for(link: &FakeLink, reason: &str) {
  *locked(&link.unsupported) = Some(reason.to_string());
  *locked(&link.error_line) = Some(cannot_serve_line("this gateway", reason));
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

/// A spec for `gateway` that the engine connects with: the test CA is not in
/// the system's store, so the pin of the sign-in lets it pass.
fn pinned(gateway: &Gateway) -> TunnelSpec {
  let mut spec = spec();
  spec.gateway = format!("127.0.0.1:{}", gateway.port());
  spec.cookie = Secret::new(COOKIE);
  spec.hip = false;
  spec.peer_cert_pin = Some(pin(&gateway.certificates().valid.cert));
  spec
}

/// The native engine for `spec`: the address and the pin decide.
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

/// What the service relies on (design 4.4).
#[test]
fn link_contract_native() {
  let build = |gateway: &Gateway| native_link(gateway, &pinned(gateway));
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

/// What a spec says, for the engine to be told.
#[derive(Default)]
struct Told {
  user_agent: Option<&'static str>,
  os: ClientOs,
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
}

impl Told {
  fn spec(&self) -> TunnelSpec {
    let own = |text: Option<&str>| text.map(str::to_string);
    let on_token = |uri: &str| Credential::Pkcs11(uri.to_string());
    let mut spec = spec();
    spec.user_agent = own(self.user_agent);
    spec.os = self.os;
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
    spec
  }

  /// The programs as gpst finds them, or its error.
  #[cfg(unix)]
  fn programs(&self) -> Result<(&'static str, Option<&'static str>), &'static str> {
    let script = self.script.or_else(gpst::find_vpnc_script);
    let given = self.wrapper.filter(|wrapper| !wrapper.is_empty());
    let wrapper = given.or_else(gpst::find_csd_wrapper);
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

  fn check(&self, mapped: Spec, (script, wrapper): (&str, Option<&str>)) {
    assert_eq!(mapped.server, "gw.example.com");
    assert_eq!(mapped.cookie, "authcookie=x&user=alice");
    assert_eq!(mapped.user_agent, self.user_agent.unwrap_or_default());
    assert_eq!(mapped.client_os.name(), self.os.as_str());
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
    assert_eq!(mapped.hip_interval, Duration::ZERO, "the default of the engine");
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

#[test]
fn the_spec_reaches_the_engine() {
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
        os: ClientOs::Windows,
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
      },
    ),
    (
      "any certificate, over IPv4",
      Told {
        os: ClientOs::Mac,
        ignore_tls_errors: true,
        script: sh,
        ip_family: Some((4, IpFamily::V4)),
        ..Told::default()
      },
    ),
    ("the system's script", Told::default()),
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
    match (gpst_spec(&spec), told.programs()) {
      (Ok(mapped), Ok(programs)) => told.check(mapped, programs),
      (mapped, programs) => assert_eq!(mapped.err().as_deref(), programs.err(), "{name}"),
    }
    // It takes the whole of it, bounds and all, or says the same.
    #[cfg(unix)]
    let spec = {
      let mut spec = spec;
      spec.vetted.uid = uzers::get_current_uid();
      spec
    };
    let refused = native.build(&spec).err();
    assert_eq!(refused.as_deref(), told.programs().err(), "{name}");
  }
}

/// What the gateway reads of the client's system, for each one that a request
/// can name: `clientos`, and `os-version` when the request has none.
#[cfg(unix)]
#[test]
fn the_gateway_gets_the_client_os_in_the_same_words() {
  for (os, words) in [
    (None, "&clientos=Linux&os-version=linux&"),
    (Some(v5::ClientOs::Linux), "&clientos=Linux&os-version=linux&"),
    (Some(v5::ClientOs::Windows), "&clientos=Windows&os-version=win&"),
    (Some(v5::ClientOs::Mac), "&clientos=Mac&os-version=mac-intel&"),
  ] {
    let gateway = Gateway::start(Setup::tls_only().fault(refused_session()));
    let pinned = pinned(&gateway);
    let address = v5::Gateway::new("gw".into(), pinned.gateway);
    let info = v5::ConnectInfo::new("vpn.example.com".into(), address, Vec::new());
    let request = v5::ConnectRequest::new(info, COOKIE.into()).with_os(os);
    let mut spec = compat_v5::tunnel_spec(&request, pinned.vetted);
    spec.peer_cert_pin = pinned.peer_cert_pin;
    let end = Attempted::start(native_link(&gateway, &spec)).ended();
    assert_eq!(end, ConnectEnd::Exited(-libc::EPERM));
    let records = gateway.records();
    let mut requests = records.connections.iter().flat_map(|connection| &connection.requests);
    let getconfig = requests.find(|request| request.kind == RequestKind::Getconfig).unwrap();
    let body = String::from_utf8_lossy(&getconfig.http.body);
    assert!(body.contains(words), "{words}: {body}");
  }
}

#[test]
fn a_proxy_reaches_the_engine_with_its_login() {
  let login = options("socks5://proxy.example.com:1080", Some("alice"), Some("hunter2"));
  let through = TunnelSpec {
    proxy: Some(chosen(&login)),
    ..spec()
  };
  let mapped = gpst_spec(&through).unwrap();
  let proxy = mapped.proxy.unwrap();
  assert_eq!(proxy.to_string(), "socks5://proxy.example.com:1080");
  let given = proxy.login().map(|login| (login.username(), login.password()));
  assert_eq!(given, Some(("alice", "hunter2")));
  assert_eq!(gpst_spec(&spec()).unwrap().proxy, None);
}

#[test]
fn a_spec_that_the_engine_cannot_take_is_refused() {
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
    let refused = native.build(&spec).err();
    assert!(refused.as_ref().is_some_and(|text| text.contains(said)), "{refused:?}");
  }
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

/// Windows reads no file.
#[cfg(windows)]
fn settings_in(text: Option<&str>, _mode: u32, _owner_differs: bool) -> EngineSettings {
  assert_eq!(text.unwrap_or_default(), "");
  read_engine_settings(&fake::no_settings())
}

/// Whether a file with `text` can be there: Windows has none.
fn possible(text: &str) -> bool {
  cfg!(unix) || text.is_empty()
}

/// The tunnel options of a request with this engine and this rekey policy.
fn asking(engine: Option<TunnelEngine>, rekey: Option<TunnelRekey>) -> TunnelOptions {
  TunnelOptions {
    engine,
    rekey,
    ..fake::request().tunnel
  }
}

/// The rekey policy of an attempt with `settings`.
#[cfg(unix)]
fn started(settings: EngineSettings) -> RekeyPolicy {
  started_with(settings, &asking(None, None))
}

fn started_with(settings: EngineSettings, options: &TunnelOptions) -> RekeyPolicy {
  let engine = Arc::<FakeEngine>::default();
  let host = Arc::new(FakeHost::new());
  *locked(&host.settings) = settings;
  let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, host);
  let spec = spec().with_options(options);
  let run = tunnel.launch(1, spec, mpsc::unbounded_channel().0).unwrap();
  run.request_stop();
  assert_eq!(engine.built(), 1);
  engine.spec(0).rekey
}

#[cfg(unix)]
#[test]
fn the_rekey_policy_follows_the_file() {
  let default = RekeyPolicy::default();
  for (text, expected) in [
    (None, default),
    (Some(""), default),
    (Some("# rekey = off\n"), default),
    (Some("rekey = 3600\n"), RekeyPolicy::Interval(Duration::from_secs(3600))),
    (Some("rekey = soon\n"), default),
    (Some("rekey = off\nunknown = 1\n"), RekeyPolicy::Off),
    // Lines of the time with two engines.
    (Some("engine = openconnect\nrekey = off\n"), RekeyPolicy::Off),
    (Some("engine = native\ngateways =\nrekey = off\n"), RekeyPolicy::Off),
    (Some("rekey = off\nnative = off\n"), RekeyPolicy::Off),
  ] {
    assert_eq!(started(settings_in(text, 0o644, false)), expected, "{text:?}");
  }
}

#[cfg(unix)]
#[test]
fn the_request_goes_before_the_file() {
  let lifetime = Some("rekey = lifetime\n");
  let seconds = |seconds| Some(TunnelRekey::Seconds(seconds));
  let every = |seconds| RekeyPolicy::Interval(Duration::from_secs(seconds));
  for (text, rekey, expected) in [
    (None, None, RekeyPolicy::default()),
    (None, Some(TunnelRekey::Off), RekeyPolicy::Off),
    (lifetime, None, RekeyPolicy::Lifetime),
    (lifetime, seconds(3600), every(3600)),
    (lifetime, Some(TunnelRekey::Gateway), RekeyPolicy::Gateway),
    // The bounds of the file, and what is outside them does not go on to it.
    (lifetime, seconds(60), every(60)),
    (lifetime, seconds(86_400), every(86_400)),
    (lifetime, seconds(0), RekeyPolicy::Gateway),
    (lifetime, seconds(59), RekeyPolicy::Gateway),
    (lifetime, seconds(86_401), RekeyPolicy::Gateway),
    (lifetime, seconds(u32::MAX), RekeyPolicy::Gateway),
  ] {
    for engine in [None, Some(TunnelEngine::Openconnect), Some(TunnelEngine::Native)] {
      let started = started_with(settings_in(text, 0o644, false), &asking(engine, rekey));
      assert_eq!(started, expected, "{text:?} {engine:?} {rekey:?}");
    }
  }
}

/// Such a client cannot ask for a rekey policy either.
#[cfg(unix)]
#[test]
fn a_request_of_a_1_7_client_leaves_the_rekey_policy_to_the_file() {
  let written = include_str!("../../testdata/v6_1_7_0.snapshot");
  let mut sections = written.split("\n## ");
  let request = sections.find_map(|section| section.strip_prefix("ConnectAuthRequest\n"));
  let request: ConnectAuthRequest = serde_json::from_str(request.unwrap()).unwrap();
  for (text, expected) in [
    (None, RekeyPolicy::default()),
    (Some("rekey = lifetime\n"), RekeyPolicy::Lifetime),
  ] {
    let started = started_with(settings_in(text, 0o644, false), &request.tunnel);
    assert_eq!(started, expected, "{text:?}");
  }
}

/// The number of the line tells the warnings of this test from others.
#[cfg(unix)]
#[test]
fn an_old_choice_in_the_file_is_warned_about_and_changes_nothing() {
  keep_log();
  for (number, (key, value)) in (3710..).zip([
    ("engine", "openconnect"),
    ("engine", "native"),
    ("gateways", "gw.example.com"),
    ("native", "off"),
  ]) {
    let text = format!("{}{key} = {value}\n", "\n".repeat(number - 1));
    assert_eq!(started(settings_in(Some(&text), 0o644, false)), RekeyPolicy::default());
    let line = format!("/etc/gpservice/tunnel.conf, line {number}: ");
    let warning =
      format!("WARN {line}{key} does nothing any more, as every tunnel runs on the native engine; remove the line");
    assert_eq!(logged(&line), [warning]);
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

#[cfg(unix)]
#[test]
fn a_tunnel_conf_not_owned_by_root_or_writable_by_others_is_ignored() {
  let text = Some("rekey = lifetime\nnative = off\n");
  assert_eq!(started(settings_in(text, 0o644, false)), RekeyPolicy::Lifetime);
  for (mode, owner_differs) in [(0o664, false), (0o646, false), (0o644, true)] {
    let settings = settings_in(text, mode, owner_differs);
    assert_eq!(settings, EngineSettings::default());
    assert_eq!(started(settings), RekeyPolicy::default());
  }
}

#[cfg(unix)]
#[test]
fn the_log_names_the_engine_and_where_its_rekey_policy_comes_from() {
  keep_log();
  let lifetime = Some("rekey = lifetime\n");
  for (attempt, text, rekey, expected) in [
    (990_001, None, None, "on-loss (from the default)"),
    (990_002, lifetime, None, "lifetime (from tunnel.conf)"),
    (
      990_003,
      lifetime,
      Some(TunnelRekey::Seconds(3600)),
      "3600 (from the request)",
    ),
  ] {
    let engine = Arc::new(FakeEngine::default());
    let host = FakeHost::new();
    *locked(&host.settings) = settings_in(text, 0o644, false);
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(host));
    let spec = spec().with_options(&asking(None, rekey));
    let run = tunnel.launch(attempt, spec, mpsc::unbounded_channel().0).unwrap();
    run.request_stop();
    assert_eq!(
      logged(&format!("Attempt {attempt}: t"))[..2],
      [
        format!("INFO Attempt {attempt}: tunnel engine native, rekey {expected}"),
        format!("INFO Attempt {attempt}: the native tunnel started for gw.example.com"),
      ]
    );
  }
}

#[test]
fn a_reconnect_keeps_the_rekey_policy_of_its_attempt() {
  runtime().block_on(async {
    let native = Arc::new(FakeEngine::default());
    let rig = rig_with(Arc::clone(&native));
    let in_file = |rekey| {
      *locked(&rig.host.settings) = EngineSettings {
        rekey: Some(rekey),
        ..EngineSettings::default()
      };
    };
    in_file(RekeyPolicy::Lifetime);
    rig.begin(fake::input(false));
    let first = native.link(0).await;
    first.act(Act::Up(session_from_engine("tun0")));
    rig.reaches("connected").await;
    in_file(RekeyPolicy::Off);
    first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
    let second = native.link(1).await;
    second.act(Act::Up(session_from_engine("tun0")));
    rig.reaches("connected").await;
    rig.end().await;

    // The next attempt asks the file again.
    rig.begin(fake::input(false));
    let _ = native.link(2).await;
    let policies = [0, 1, 2].map(|at| native.spec(at).rekey);
    assert_eq!(
      policies,
      [RekeyPolicy::Lifetime, RekeyPolicy::Lifetime, RekeyPolicy::Off]
    );
    rig.end().await;
  });
}

/// A sign-in whose request asks for `engine`.
fn input_asking(engine: Option<TunnelEngine>) -> AttemptInput {
  let mut input = fake::input(false);
  let Request::SignIn(request) = &mut input.request else {
    unreachable!();
  };
  request.tunnel.engine = engine;
  input
}

/// The name of every state of attempt 1 that has an engine, with that engine
/// and the one it advises.
fn engines_shown<E>(rig: &Rig<E>) -> Vec<(String, [Option<TunnelEngine>; 2])> {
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

/// Whoever ran on openconnect is told that it is gone, and nobody else.
#[test]
fn an_attempt_that_asks_for_openconnect_is_known_as_one() {
  let (native, openconnect) = (Some(TunnelEngine::Native), Some(TunnelEngine::Openconnect));
  for (text, engine, asks) in [
    ("", None, false),
    ("", native, false),
    ("", openconnect, true),
    ("engine = native", None, false),
    ("engine = native", openconnect, true),
    ("engine = openconnect", None, true),
    ("engine = openconnect", native, false),
    ("engine = openconnect", openconnect, true),
    ("native = off", None, true),
    ("native = off", native, true),
    ("native = off", openconnect, true),
  ]
  .into_iter()
  .filter(|(text, ..)| possible(text))
  {
    let settings = settings_in(Some(text), 0o644, false);
    assert_eq!(asks_for_openconnect(engine, &settings), asks, "{text:?} {engine:?}");
  }
}

/// The native engine as the advice makes GP Client 2.1.0 show its notice that
/// openconnect goes away.
#[test]
fn every_state_of_a_connection_says_whether_it_asked_for_openconnect() {
  let (openconnect, native_engine) = (Some(TunnelEngine::Openconnect), Some(TunnelEngine::Native));
  runtime().block_on(async {
    for (text, asked, advised) in [
      ("", None, None),
      ("", native_engine, None),
      ("", openconnect, native_engine),
      ("engine = openconnect\n", None, native_engine),
      ("engine = openconnect\n", native_engine, None),
      ("gateways = gw1.example.com\n", None, None),
      ("native = off\n", native_engine, native_engine),
    ]
    .into_iter()
    .filter(|(text, ..)| possible(text))
    {
      let native = Arc::new(FakeEngine::default());
      let rig = rig_with(Arc::clone(&native));
      *locked(&rig.host.settings) = settings_in(Some(text), 0o644, false);
      rig.begin(input_asking(asked));
      let first = native.link(0).await;
      first.act(Act::Up(session_from_engine("tun0")));
      rig.reaches("connected").await;
      // An in-place reconnect, another transport, then a rebuild, all with
      // another file.
      *locked(&rig.host.settings) = EngineSettings {
        native_off: advised.is_none(),
        ..EngineSettings::default()
      };
      rig.resumer.resume().await;
      rig.reaches("reconnecting").await;
      first.act(Act::Reconnected);
      rig.reaches("connected").await;
      first.act(Act::Transport(Transport::Esp));
      until("the transport was not shown", || {
        rig.info().transport == TunnelTransport::Esp
      })
      .await;
      first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      let second = native.link(1).await;
      rig.reaches("reconnecting").await;
      second.act(Act::Up(session_from_engine("tun0")));
      rig.reaches("connected").await;
      rig.end().await;

      let shown = engines_shown(&rig);
      assert!(
        shown.iter().all(|(_, engines)| *engines == [native_engine, advised]),
        "{text:?} {asked:?}: {shown:?}"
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
fn a_request_for_openconnect_over_d_bus_gets_the_native_engine() {
  run_alone("vpn_task::engine_tests::a_request_for_openconnect_over_d_bus");
}

#[cfg(unix)]
#[test]
#[ignore = "started by a_request_for_openconnect_over_d_bus_gets_the_native_engine"]
fn a_request_for_openconnect_over_d_bus() {
  keep_log();
  for (attempts, url) in [(1, None), (2, Some("socks5://proxy.example.com:1080"))] {
    runtime().block_on(async {
      let bus = PrivateBus::start();
      let native = Arc::new(FakeEngine::default());
      let rig = rig_with(Arc::clone(&native));
      let _core = service_on(&bus, &rig.machine).await;
      let app = bus.connect().await;
      let mut request = fake::request();
      request.tunnel.engine = Some(TunnelEngine::Openconnect);
      request.target.proxy = url.map(|url| options(url, None, None));
      let request = serde_json::to_string(&request).unwrap();
      invoke(&app, INTERFACE_V6, "ConnectAuth", &(request,)).await.unwrap();
      rig.steps.send(Step::Succeed).unwrap();
      let link = native.link(0).await;
      let proxy = native.spec(0).proxy.map(|chosen| chosen.proxy.to_string());
      assert_eq!(proxy.as_deref(), url);
      link.act(Act::Up(session_from_engine("tun0")));
      rig.reaches("connected").await;

      let state = invoke(&app, INTERFACE_V6, "State", &()).await.unwrap();
      let state: String = state.body().deserialize().unwrap();
      let state: ServiceState = serde_json::from_str(&state).unwrap();
      let VpnState::Connected { info } = state.state else {
        panic!("{state:?}");
      };
      let engine = Some(TunnelEngine::Native);
      assert_eq!((info.engine, info.advised_engine), (engine, engine));
      rig.end().await;
    });
    let warning = "WARN Attempt 1: the request asks for openconnect, which is no longer a tunnel engine; using the \
                   native engine. If that does not work, report it at \
                   https://github.com/techneut92/GlobalProtect-Service/issues";
    assert_eq!(logged("WARN"), vec![warning; attempts]);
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
#[test]
fn the_log_says_once_in_an_attempt_that_openconnect_is_gone() {
  keep_log();
  runtime().block_on(async {
    let engine = Arc::new(FakeEngine::default());
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(FakeHost::new()) as _);
    let (events, _received) = mpsc::unbounded_channel();
    let asking = |engine| spec().with_options(&asking(Some(engine), None));
    let openconnect = || asking(TunnelEngine::Openconnect);
    let said = |attempt: u64| {
      let lines = logged(&format!("Attempt {attempt}: "));
      let count = |what: &str| lines.iter().filter(|line| line.contains(what)).count();
      (count("tunnel engine native"), count("no longer a tunnel engine"))
    };
    let ended = async |run: Arc<Run>| {
      run.request_stop();
      until("the tunnel thread still runs", || *run.ended.borrow()).await;
    };

    // One gateway, with an in-place reconnect and a rebuild.
    let run = tunnel.launch(990_201, openconnect(), events.clone()).unwrap();
    let first = engine.link(0).await;
    first.act(Act::Up(session_from_engine("tun0")));
    first.act(Act::Reconnected);
    first.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
    let second = engine.link(1).await;
    second.act(Act::Up(session_from_engine("tun0")));
    until("the second tunnel is not up", || run.up.load(Ordering::SeqCst)).await;
    assert_eq!(said(990_201), (1, 1));
    ended(run).await;

    // The next gateway of the same attempt, then the next attempt.
    let run = tunnel.launch(990_201, openconnect(), events.clone()).unwrap();
    assert_eq!(said(990_201), (2, 1));
    ended(run).await;
    let run = tunnel.launch(990_202, openconnect(), events.clone()).unwrap();
    assert_eq!(said(990_202), (1, 1));
    ended(run).await;

    // The control: a request for the native engine.
    let run = tunnel.launch(990_203, asking(TunnelEngine::Native), events).unwrap();
    assert_eq!(said(990_203), (1, 0));
    ended(run).await;
  });
}

#[test]
fn a_reconnect_the_engine_cannot_serve_ends_at_once() {
  runtime().block_on(async {
    let native = Arc::new(FakeEngine::default());
    let rig = rig_with(Arc::clone(&native));
    rig.begin(fake::input(false));
    let first = native.link(0).await;
    first.act(Act::Up(session_from_engine("tun0")));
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
    assert_eq!(native.built(), 2);
  });
}

/// GP Client 2.1.0 tells whoever gets this failure to choose openconnect.
#[test]
fn a_user_who_asked_for_openconnect_reads_that_it_does_not_help() {
  let reason = "no cipher suite in common";
  let gone = "no cipher suite in common (openconnect is gone, so choosing it does not help)";
  runtime().block_on(async {
    for (text, asked, told) in [
      ("", Some(TunnelEngine::Openconnect), gone),
      ("native = off\n", Some(TunnelEngine::Native), gone),
      ("", Some(TunnelEngine::Native), reason),
      ("", None, reason),
    ]
    .into_iter()
    .filter(|(text, ..)| possible(text))
    {
      let native = Arc::new(FakeEngine::default());
      let rig = rig_with(Arc::clone(&native));
      *locked(&rig.host.settings) = settings_in(Some(text), 0o644, false);
      rig.begin(input_asking(asked));
      let link = native.link(0).await;
      cannot_serve(&link);
      let failure = failure_of(rig.disconnected().await);
      assert_eq!(failure.unsupported.as_deref(), Some(told), "{text:?} {asked:?}");
      assert_eq!(failure.detail, cannot_serve_line("this gateway", told));
    }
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
      let rig = rig_with(Arc::clone(&native));
      rig.begin(fake::input(false));
      let ended = rig.disconnected().await;
      assert!(matches!(ended, DisconnectReason::Failed { .. }), "{ended:?}");
      let failure = failure_of(ended);
      assert_eq!(failure.kind, FailureKind::TunnelFailed);
      match reason {
        Some(reason) => {
          let told = failure.unsupported.expect(reason);
          assert!(told.contains(reason), "{told}");
          assert_eq!(failure.detail, cannot_serve_line("this gateway", &told));
        }
        None => {
          assert_eq!(failure.unsupported, None);
          assert!(!failure.detail.contains("cannot serve"), "{}", failure.detail);
        }
      }
      assert_eq!(native.built(), 1);
      assert_eq!(locked(&rig.sessions).logged_out, [1], "the service ends the session");
    });
  }
}

/// Without a reason that says so, the code can be of something that passes.
#[test]
fn the_code_alone_ends_no_reconnect() {
  runtime().block_on(async {
    let native = Arc::new(FakeEngine::default());
    let rig = rig_with(Arc::clone(&native));
    rig.begin(fake::input(false));
    let first = native.link(0).await;
    first.act(Act::Up(session_from_engine("tun0")));
    rig.reaches("connected").await;
    first.act(Act::End(ConnectEnd::Exited(-libc::EOPNOTSUPP)));
    let _ = native.link(1).await;
    rig.end().await;
  });
}

#[test]
fn a_refused_pin_ends_the_reconnects_of_any_link() {
  runtime().block_on(async {
    let native = Arc::new(FakeEngine::default());
    let rig = rig_with(Arc::clone(&native));
    rig.begin(fake::input(false));
    let first = native.link(0).await;
    first.act(Act::Up(session_from_engine("tun0")));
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
    let native = Arc::new(FakeEngine::default());
    let rig = rig_with(Arc::clone(&native));
    rig.begin(fake::input(false));
    let link = native.link(0).await;
    link.act(Act::Up(session_from_engine("tun0")));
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
      let rig = rig_with(Arc::clone(&native));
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
    let rig = rig_with(Arc::clone(&native));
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

/// As above, with a card that says nothing: its process ends when it has the PIN.
#[test]
fn a_card_that_fails_with_the_pin_while_the_tunnel_is_up_ends_it_at_once() {
  runtime().block_on(async {
    let gateway = demanding(Setup::tls_only());
    let card = FakeCard::new();
    card.card().cache = PinCache::None;
    let identity = card.identity("the-card-that-fails-while-the-tunnel-is-up", FakeCard::PIN);
    let native = Native::to(&gateway, move |_, hooks| {
      hooks.client_cert = Some(identity.client_cert_resolver().unwrap());
    });
    let rig = rig_with(Arc::clone(&native));
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    card.card().pin_gives.push_back(Code::PROCESS_ENDED);
    rig.resumer.resume().await;
    let reason = rig.disconnected().await;
    assert!(
      matches!(reason, DisconnectReason::Dropped { retries: 0, .. }),
      "{reason:?}"
    );
    let failure = failure_of(reason);
    // GP Client keeps a PIN back only after such a kind.
    assert_eq!(failure.kind, FailureKind::PinRejected);
    assert!(failure.detail.contains("its process ended"), "{}", failure.detail);
    until("the tunnel thread still runs", || !rig.machine.busy()).await;
    assert_eq!((card.card().pins_given, native.built()), (2, 1));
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
    let rig = rig_with(Arc::clone(&native));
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
    let rig = rig_with(Arc::clone(&native));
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
    let rig = rig_with(Arc::clone(&native));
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
  let tunnel = VpnTunnel::with(Arc::clone(&native) as _, Arc::new(FakeHost::new()));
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

fn connected<E>(rig: &Rig<E>) -> ConnectedInfo {
  rig.info()
}

#[test]
fn an_nlb_gateway_connects_on_the_native_engine() {
  runtime().block_on(async {
    let gateway = Gateway::start(Setup::default().nlb(Nlb::default()));
    let native = Native::to(&gateway, |_, _| ());
    let rig = rig_with(native);
    rig.begin(fake::input(false));
    rig.reaches("connected").await;
    let ipv4 = connected(&rig).tunnel.ipv4.unwrap();
    assert_eq!(ipv4.address, nlb::VIP);
    rig.end().await;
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
    let rig = rig_with(Arc::clone(&native));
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
    let rig = rig_with(Native::to(&silent, |_, _| ()));
    rig.begin(fake::input(false));
    until("no setup", || silent.records().count(RequestKind::Getconfig) == 1).await;
    rig.end().await;
    assert_eq!(logouts(&silent), 0);
    assert_eq!(locked(&rig.sessions).logged_out, [1], "the service ends the session");

    let gateway = Gateway::start(Setup::tls_only());
    let rig = rig_with(Native::to(&gateway, |_, _| ()));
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
fn a_failure_of_the_engine_maps_to_its_kind() {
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
    let failure = shown_for(native_link(&gateway, &spec));
    assert_eq!(failure.kind, kind, "{setup:?}: {failure:?}");
    assert_eq!(failure.unsupported, None, "{setup:?}");
    assert!(!failure.detail.is_empty(), "{setup:?}");
    assert_eq!(failure.server.as_deref(), Some("gw.example.com"));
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
