//! What a tunnel is made from, and its checks.

#[cfg(windows)]
use std::os::windows::io::OwnedSocket as TunEnd;
use std::{fmt, net::Ipv6Addr, sync::Arc, time::Duration};
#[cfg(unix)]
use std::{os::fd::OwnedFd as TunEnd, path::PathBuf};

#[cfg(windows)]
use gpapi::utils::cng::CardIdentity;
use gpapi::utils::{
  pkcs11::{GivenUp, client_cert_resolver, token_present},
  redact::redact_pkcs11_pin,
};
use gpst_core::{ClientOs, Cookie, CoreConfig, HipConfig, IpFamily, Limits, VerifyPolicy};
use tunnel_types::{Proxy, RekeyPolicy};
use zeroize::Zeroizing;

#[cfg(windows)]
use crate::script::Setup;
use crate::{hip::Wrapper, identity::Source};
#[cfg(unix)]
use crate::{hip::shown, programs::check_executable};

/// The version of the client when none is set.
const CLIENT_VERSION: &str = "6.3.0-33";
/// The smallest MTU a user can set.
const MTU_MIN: u32 = 576;
/// The shortest interval of dead peer detection a user can set.
const DPD_MIN: u32 = 2;
/// The room for an interface's name, with the zero that ends it.
#[cfg(unix)]
const NAME_SIZE: usize = libc::IFNAMSIZ;
#[cfg(windows)]
const NAME_SIZE: usize = 128;

/// The value of `os-version` when none is set: a short name of the system.
fn platform(client_os: ClientOs) -> &'static str {
  match client_os {
    ClientOs::Linux => "linux",
    ClientOs::Windows => "win",
    ClientOs::Mac => "mac-intel",
  }
}

/// The settings of a [`Tunnel`](crate::Tunnel).
pub struct Spec {
  /// A host name or address, with a port when it is not 443, and with or
  /// without `https://` before and a path behind it.
  pub server: String,
  /// The cookie of the gateway's login.
  pub cookie: String,
  pub user_agent: String,
  pub client_os: ClientOs,
  /// The name of the client's system when None.
  pub os_version: Option<String>,
  pub client_version: Option<String>,
  pub host_id: Option<String>,
  pub client_cert: Option<ClientCert>,
  pub ignore_tls_errors: bool,
  /// `pin-sha256:` and the base64 of the hash of the public key that the
  /// sign-in verified.
  pub peer_cert_pin: Option<String>,
  pub hip: Option<HipWrapper>,
  /// Zero for an hour.
  pub hip_interval: Duration,
  pub reconnect_timeout: Duration,
  /// Zero for the MTU of the path.
  pub mtu: u32,
  pub disable_ipv6: bool,
  pub no_esp: bool,
  /// The interval of dead peer detection in seconds, or zero for the default.
  pub dpd: u32,
  /// The address family tried first.
  pub ip_family: IpFamily,
  pub rekey: RekeyPolicy,
  /// The proxy that every connection to the gateway goes through. The tunnel
  /// runs over TLS then, whatever `no_esp` says.
  pub proxy: Option<Proxy>,
  pub network: Network,
}

pub enum ClientCert {
  /// On a token. The URI may carry the PIN; `pin` goes before it.
  Pkcs11 {
    uri: String,
    key_uri: Option<String>,
    pin: Option<String>,
    /// Whose login the token gets, see gpapi's `client_cert_resolver`.
    uid: u32,
  },
  /// On a smart card, as Windows lists it.
  #[cfg(windows)]
  Card(CardIdentity),
  /// The bytes of a PEM or PKCS#12 file, and of one with the key.
  File {
    cert: Vec<u8>,
    key: Option<Vec<u8>>,
    password: Option<String>,
  },
}

/// The program that writes the HIP report, and the user it runs as.
#[cfg(unix)]
pub struct HipWrapper {
  pub program: PathBuf,
  pub uid: u32,
}

/// What writes the HIP report: code of this process, which gets the arguments
/// that the program has elsewhere. It runs on a thread that may block, and
/// nothing stops it. Its error goes to the log, so it repeats nothing of the
/// report. It must not panic: a release build ends the process there.
#[cfg(windows)]
pub type HipWrapper = Arc<dyn Fn(&[String]) -> Result<Vec<u8>, String> + Send + Sync>;

/// What sets up the network: a vpnc-script.
#[cfg(unix)]
pub type Script = PathBuf;
/// What sets up the network: code of this process.
#[cfg(windows)]
pub type Script = Arc<dyn Setup>;

/// Where the tunnel's packets go.
pub enum Network {
  /// A tun device, which the vpnc-script sets up, or on Windows a `Setup`.
  Device {
    /// Its name. Linux gives it one without this, and Windows does not.
    interface: Option<String>,
    script: Script,
    /// `GP_DNS_DOMAINS` for the script.
    dns_domains: Option<String>,
  },
  /// A program gets the packets on a socket, whose number is in `VPNFD`.
  Script { program: String },
  /// One end of a `SOCK_DGRAM` socketpair stands for the device, or on Windows
  /// of a pair of UDP sockets.
  #[cfg(feature = "testing")]
  Injected { fd: TunEnd, script: Option<Script> },
}

impl Spec {
  /// The defaults, for `server` and the `cookie` of its login.
  pub fn new(server: impl Into<String>, cookie: impl Into<String>, network: Network) -> Spec {
    Spec {
      server: server.into(),
      cookie: cookie.into(),
      user_agent: "PAN GlobalProtect".into(),
      client_os: ClientOs::Linux,
      os_version: None,
      client_version: None,
      host_id: None,
      client_cert: None,
      ignore_tls_errors: false,
      peer_cert_pin: None,
      hip: None,
      hip_interval: Duration::ZERO,
      reconnect_timeout: Duration::from_secs(300),
      mtu: 0,
      disable_ipv6: false,
      no_esp: false,
      dpd: 0,
      ip_family: IpFamily::System,
      rekey: RekeyPolicy::default(),
      proxy: None,
      network,
    }
  }
}

/// A setting that no attempt can run with. It names the setting, never a
/// value that can be a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError(String);

impl SpecError {
  pub(crate) fn new(text: impl Into<String>) -> SpecError {
    SpecError(text.into())
  }
}

impl fmt::Display for SpecError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for SpecError {}

/// Where packets go, checked.
pub enum Target {
  Device {
    interface: Option<String>,
    script: Script,
  },
  Program(String),
  #[cfg_attr(not(feature = "testing"), allow(dead_code))]
  Injected {
    fd: TunEnd,
    script: Option<Script>,
  },
}

/// A checked [`Spec`].
pub struct Checked {
  pub core: CoreConfig,
  pub identity: Option<Source>,
  pub hip: Option<Wrapper>,
  pub target: Target,
  /// The settings as the log shows them.
  pub settings: Vec<String>,
}

impl Checked {
  /// `given_up` is when nobody waits for the PKCS#11 token of the tunnel any more.
  pub fn new(spec: Spec, given_up: GivenUp) -> Result<Checked, SpecError> {
    let settings = Settings::of(&spec);
    let Spec {
      server,
      cookie,
      user_agent,
      client_os,
      os_version,
      client_version,
      host_id,
      client_cert,
      ignore_tls_errors,
      peer_cert_pin,
      hip,
      hip_interval,
      reconnect_timeout,
      mtu,
      disable_ipv6,
      no_esp,
      dpd,
      ip_family,
      rekey,
      proxy,
      network,
    } = spec;
    let has_nul = cookie.contains('\0');
    let cookie = Cookie::new(cookie);
    if has_nul {
      return Err(contains_nul("auth cookie"));
    }
    if user_agent.contains(|c: char| c.is_control() && c != '\t') {
      return Err(SpecError::new("The user agent contains a control character"));
    }
    for (setting, value) in [
      ("OS version", &os_version),
      ("client version", &client_version),
      ("host ID", &host_id),
    ] {
      without_nul(setting, value.as_deref())?;
    }
    if let Some(pin) = &peer_cert_pin {
      check_pin(pin)?;
    }
    let (host, port) = host_port(&server)?;
    #[cfg(unix)]
    let hip = hip.map(|hip| {
      check_executable(&hip.program)?;
      Wrapper::new(&hip.program, hip.uid)
    });
    #[cfg(unix)]
    let hip = hip.transpose()?;
    #[cfg(windows)]
    let hip = hip.map(Wrapper);
    let (target, dns_domains) = target(network)?;
    let interval = if hip_interval.is_zero() {
      Limits::DEFAULT.hip_interval
    } else {
      hip_interval
    };
    Ok(Checked {
      settings: settings.lines(hip.as_ref()),
      core: CoreConfig {
        port,
        user_agent,
        client_os,
        os_version: os_version.unwrap_or_else(|| platform(client_os).to_owned()),
        app_version: client_version.unwrap_or_else(|| CLIENT_VERSION.to_owned()),
        host_id,
        ipv6: !disable_ipv6,
        proxy,
        esp: !no_esp,
        mtu: (mtu > 0).then_some(mtu.max(MTU_MIN)),
        dpd: (dpd > 0).then_some(dpd.max(DPD_MIN)),
        reconnect_timeout,
        ip_family,
        hip: hip.as_ref().map(|_| HipConfig { interval }),
        dns_domains,
        pid: std::process::id(),
        rekey,
        verify: VerifyPolicy::Main {
          ignore_errors: ignore_tls_errors,
          pin: peer_cert_pin,
        },
        ..CoreConfig::new(host, cookie)
      },
      identity: client_cert.map(|cert| source(cert, given_up)).transpose()?,
      hip,
      target,
    })
  }
}

fn source(cert: ClientCert, given_up: GivenUp) -> Result<Source, SpecError> {
  Ok(match cert {
    ClientCert::Pkcs11 { uri, key_uri, pin, uid } => {
      let uri = Zeroizing::new(uri);
      let key_uri = key_uri.map(Zeroizing::new);
      let pin = pin.map(Zeroizing::new);
      without_nul("client certificate", Some(&uri))?;
      without_nul("client key", key_uri.as_ref().map(|uri| uri.as_str()))?;
      let present = {
        let (uri, given_up) = (uri.clone(), given_up.clone());
        Arc::new(move || token_present(&uri, &given_up))
      };
      let open = Arc::new(move || {
        let key_uri = key_uri.as_ref().map(|uri| uri.as_str());
        let pin = pin.as_ref().map(|pin| pin.as_str());
        client_cert_resolver(&uri, key_uri, pin, uid, &given_up)
      });
      Source::Token { open, present }
    }
    #[cfg(windows)]
    ClientCert::Card(card) => {
      let present = {
        let card = card.clone();
        Arc::new(move || card.present())
      };
      let open = Arc::new(move || Ok(card.client_cert_resolver()?));
      Source::Token { open, present }
    }
    ClientCert::File { cert, key, password } => Source::File {
      cert: Zeroizing::new(cert),
      key: key.map(Zeroizing::new),
      password: password.map(Zeroizing::new),
    },
  })
}

fn target(network: Network) -> Result<(Target, Option<String>), SpecError> {
  match network {
    Network::Device {
      interface,
      script,
      dns_domains,
    } => {
      if let Some(interface) = &interface {
        without_nul("interface", Some(interface))?;
        if interface.len() >= NAME_SIZE {
          return Err(SpecError::new(format!(
            "The interface name is longer than {} bytes",
            NAME_SIZE - 1
          )));
        }
      }
      without_nul("DNS domains", dns_domains.as_deref())?;
      #[cfg(unix)]
      check_executable(&script)?;
      Ok((Target::Device { interface, script }, dns_domains))
    }
    Network::Script { program } => {
      without_nul("tunnel program", Some(&program))?;
      Ok((Target::Program(program), None))
    }
    #[cfg(feature = "testing")]
    Network::Injected { fd, script } => Ok((Target::Injected { fd, script }, None)),
  }
}

fn contains_nul(setting: &str) -> SpecError {
  SpecError::new(format!("The {setting} contains a NUL character"))
}

fn without_nul(setting: &str, value: Option<&str>) -> Result<(), SpecError> {
  match value {
    Some(value) if value.contains('\0') => Err(contains_nul(setting)),
    _ => Ok(()),
  }
}

/// A whole SHA-256, not a part of one.
fn check_pin(pin: &str) -> Result<(), SpecError> {
  let hash = pin.strip_prefix("pin-sha256:").unwrap_or_default().as_bytes();
  let base64 = |c: &u8| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/';
  match hash.split_last() {
    Some((b'=', digits)) if digits.len() == 43 && digits.iter().all(base64) => Ok(()),
    _ => Err(SpecError::new(
      "The server certificate pin is not pin-sha256: with the base64 of a SHA-256 hash",
    )),
  }
}

/// The host, an IPv6 address in brackets, and the port of a gateway address.
/// `tunnel_types::host_port` is another one on purpose: it finds a host in any
/// address, for a probe or a line of `tunnel.conf`. This one refuses an address
/// that the engine must not connect to or name in a request.
fn host_port(server: &str) -> Result<(String, u16), SpecError> {
  // Without the address: it could have a password in it.
  let malformed = || SpecError::new("The gateway's address is malformed");
  let rest = match server.split_once("://") {
    Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => rest,
    Some(_) => return Err(SpecError::new("Only https:// is permitted for the server")),
    None => server,
  };
  let authority = rest.split('/').next().unwrap_or(rest);
  if authority.contains(|c: char| c.is_control() || c.is_whitespace() || "@?#\\\"<>".contains(c)) {
    return Err(malformed());
  }
  if authority.parse::<Ipv6Addr>().is_ok() {
    return Ok((format!("[{authority}]"), 443));
  }
  let (host, port) = match authority.rsplit_once(':') {
    // The colon belongs to an address in brackets.
    Some((_, end)) if end.ends_with(']') => (authority, None),
    Some((host, port)) => (host, Some(port)),
    None => (authority, None),
  };
  let port = port.map_or(Some(443), |port| {
    let digits = !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
    port.parse().ok().filter(|port| digits && *port > 0)
  });
  let bracketed = host.strip_prefix('[').and_then(|host| host.strip_suffix(']'));
  let valid = match bracketed {
    Some(address) => address.split('%').next().unwrap_or(address).parse::<Ipv6Addr>().is_ok(),
    None => !host.is_empty() && !host.contains([':', '[', ']']),
  };
  match port {
    Some(port) if valid => Ok((host.to_owned(), port)),
    _ => Err(malformed()),
  }
}

/// The settings under the keys that they have in the log.
struct Settings(Vec<(&'static str, String)>);

impl Settings {
  fn of(spec: &Spec) -> Settings {
    let or_not_set = |value: &Option<String>| value.clone().unwrap_or_else(|| "(not set)".to_owned());
    let flag = |value: bool| i32::from(value).to_string();
    #[cfg(unix)]
    let script = match &spec.network {
      Network::Device { script, .. } => shown(script),
      Network::Script { program } => program.clone(),
      #[cfg(feature = "testing")]
      Network::Injected { script, .. } => script.as_deref().map(shown).unwrap_or_default(),
    };
    let (script_tun, dns_domains) = match &spec.network {
      Network::Device { dns_domains, .. } => (false, dns_domains.clone()),
      Network::Script { .. } => (true, None),
      #[cfg(feature = "testing")]
      Network::Injected { .. } => (false, None),
    };
    let family = match spec.ip_family {
      IpFamily::System => 0,
      IpFamily::V4 => 4,
      IpFamily::V6 => 6,
    };
    let mut settings = vec![
      ("ENGINE", "native".to_owned()),
      ("USER_AGENT", spec.user_agent.clone()),
      ("OS", spec.client_os.name().to_owned()),
      ("CLIENT_VERSION", or_not_set(&spec.client_version)),
      ("HOST_ID", or_not_set(&spec.host_id)),
      #[cfg(unix)]
      ("VPNC_SCRIPT", script),
      ("SCRIPT_TUN", flag(script_tun)),
      #[cfg(windows)]
      ("HIP_REPORT", flag(spec.hip.is_some())),
      #[cfg(unix)]
      ("CSD_USER", spec.hip.as_ref().map_or(0, |hip| hip.uid).to_string()),
      #[cfg(unix)]
      ("CSD_GROUP", "0".to_owned()),
      #[cfg(unix)]
      (
        "CSD_WRAPPER",
        spec.hip.as_ref().map_or("(not set)".into(), |hip| shown(&hip.program)),
      ),
      ("RECONNECT_TIMEOUT", spec.reconnect_timeout.as_secs().to_string()),
      ("MTU", spec.mtu.to_string()),
      ("DISABLE_IPV6", flag(spec.disable_ipv6)),
      ("GATEWAY_IP_FAMILY", family.to_string()),
      ("NO_DTLS", flag(spec.no_esp)),
      ("DPD_INTERVAL", spec.dpd.to_string()),
      ("IGNORE_TLS_ERRORS", flag(spec.ignore_tls_errors)),
      ("SERVER_CERT_PIN", or_not_set(&spec.peer_cert_pin)),
      ("REKEY", spec.rekey.to_string()),
    ];
    if let Some(proxy) = &spec.proxy {
      settings.push(("PROXY", proxy.summary()));
    }
    if let Some(domains) = dns_domains {
      settings.push(("DNS_DOMAINS", domains));
    }
    match &spec.client_cert {
      Some(ClientCert::Pkcs11 { uri, .. }) => settings.push(("CLIENT_CERT", redact_pkcs11_pin(uri))),
      #[cfg(windows)]
      Some(ClientCert::Card(_)) => settings.push(("CLIENT_CERT", "on a smart card".to_owned())),
      Some(ClientCert::File { .. }) => settings.push(("CLIENT_CERT", "from a file".to_owned())),
      None => {}
    }
    Settings(settings)
  }

  fn lines(self, hip: Option<&Wrapper>) -> Vec<String> {
    let lines = self.0.into_iter().map(|(key, value)| match (key, hip) {
      #[cfg(unix)]
      ("CSD_GROUP", Some(hip)) => format!("{key}: {}", hip.gid),
      _ => format!("{key}: {value}"),
    });
    lines.collect()
  }
}

#[cfg(test)]
mod tests {
  use gpapi::testing::TestCard;
  use tunnel_types::ProxyLogin;

  use super::*;

  #[cfg(unix)]
  fn script(path: &str) -> Script {
    path.into()
  }

  #[cfg(windows)]
  fn script(_path: &str) -> Script {
    crate::script::tests::setup(|_, _| unreachable!("no attempt runs"))
  }

  fn device(path: &str) -> Network {
    Network::Device {
      interface: None,
      script: script(path),
      dns_domains: None,
    }
  }

  fn spec() -> Spec {
    Spec::new("gw.example.com", "authcookie=secret", device("/bin/sh"))
  }

  fn proxy() -> Proxy {
    let login = ProxyLogin::new("jdoe", "secret".to_owned());
    let proxy = Proxy::parse("http://proxy.example.com:3128").unwrap();
    proxy.with_login(login).unwrap()
  }

  fn check(change: impl FnOnce(&mut Spec)) -> Result<Checked, String> {
    let mut spec = spec();
    change(&mut spec);
    Checked::new(spec, GivenUp::default()).map_err(|error| error.to_string())
  }

  fn refused(change: impl FnOnce(&mut Spec)) -> String {
    check(change).err().expect("the setting was taken")
  }

  #[test]
  fn a_tunnel_that_was_stopped_waits_for_no_smart_card() {
    let card = TestCard::insert();
    let spec = Spec {
      client_cert: Some(ClientCert::Pkcs11 {
        uri: card.uri(),
        key_uri: None,
        pin: Some(TestCard::PIN.to_owned()),
        uid: 1000,
      }),
      ..spec()
    };
    let tunnel = crate::Tunnel::new(spec).unwrap();
    let Some(Source::Token { open, present }) = tunnel.identity.as_deref() else {
      panic!("no token");
    };
    open().unwrap();
    assert!(present() && card.waited().is_zero());
    card.pull();
    assert!(!present() && open().is_err());
    assert_eq!(card.waited(), Duration::from_secs(6));
    tunnel.disconnect();
    assert!(!present() && open().is_err());
    assert_eq!(card.waited(), Duration::from_secs(6));
  }

  #[test]
  fn the_defaults_reach_the_core() {
    let checked = check(|_| ()).unwrap();
    let core = checked.core;
    assert_eq!((core.host.as_str(), core.port), ("gw.example.com", 443));
    assert_eq!(
      (core.os_version.as_str(), core.app_version.as_str()),
      ("linux", "6.3.0-33")
    );
    assert_eq!((core.mtu, core.dpd), (None, None));
    assert_eq!(core.reconnect_timeout, Duration::from_secs(300));
    assert!(core.ipv6 && core.esp && core.hip.is_none());
    assert_eq!(core.pid, std::process::id());
    assert!(checked.identity.is_none());
    assert_eq!(core.limits, Limits::DEFAULT);
  }

  #[test]
  fn each_setting_reaches_the_core() {
    let checked = check(|spec| {
      spec.client_os = ClientOs::Mac;
      spec.host_id = Some("id".into());
      spec.client_version = Some("6.2".into());
      spec.mtu = 100;
      spec.dpd = 1;
      spec.disable_ipv6 = true;
      spec.no_esp = true;
      spec.ip_family = IpFamily::V6;
      spec.ignore_tls_errors = true;
      spec.peer_cert_pin = Some(format!("pin-sha256:{}=", "A".repeat(43)));
      spec.reconnect_timeout = Duration::from_secs(7);
      #[cfg(unix)]
      let hip = HipWrapper {
        program: "/bin/sh".into(),
        uid: 0,
      };
      #[cfg(windows)]
      let hip: HipWrapper = Arc::new(|_| unreachable!("no attempt runs"));
      spec.hip = Some(hip);
      spec.rekey = RekeyPolicy::Off;
      spec.proxy = Some(proxy());
      spec.network = Network::Device {
        interface: Some("tun-15-letters!".into()),
        script: script("/bin/sh"),
        dns_domains: Some("a.example,b.example".into()),
      };
    });
    let checked = checked.unwrap();
    let core = &checked.core;
    assert_eq!(
      (core.os_version.as_str(), core.app_version.as_str()),
      ("mac-intel", "6.2")
    );
    assert_eq!(core.host_id.as_deref(), Some("id"));
    assert_eq!((core.mtu, core.dpd), (Some(576), Some(2)));
    assert!(!core.ipv6 && !core.esp);
    assert_eq!(core.proxy, Some(proxy()));
    assert_eq!((core.ip_family, core.rekey), (IpFamily::V6, RekeyPolicy::Off));
    assert_eq!(core.reconnect_timeout, Duration::from_secs(7));
    assert_eq!(core.dns_domains.as_deref(), Some("a.example,b.example"));
    assert_eq!(core.hip.unwrap().interval, Duration::from_secs(3600));
    let VerifyPolicy::Main {
      ignore_errors: true,
      pin: Some(_),
    } = &core.verify
    else {
      panic!("{:?}", core.verify);
    };
    assert!(matches!(checked.target, Target::Device { interface: Some(_), .. }));
    let short = check(|spec| spec.hip_interval = Duration::from_secs(9)).unwrap();
    assert!(short.core.hip.is_none(), "no wrapper, no check");
  }

  #[test]
  fn an_address_is_split_into_host_and_port() {
    for (server, host, port) in [
      ("gw.example.com", "gw.example.com", 443),
      ("gw.example.com:4443", "gw.example.com", 4443),
      ("https://gw.example.com:8443/ssl-vpn/", "gw.example.com", 8443),
      ("HTTPS://gw.example.com/", "gw.example.com", 443),
      ("192.0.2.1:65535", "192.0.2.1", 65535),
      ("[2001:db8::1]:10443", "[2001:db8::1]", 10443),
      ("https://[2001:db8::1]/", "[2001:db8::1]", 443),
      ("[fe80::1%eth0]", "[fe80::1%eth0]", 443),
      ("2001:db8::1", "[2001:db8::1]", 443),
    ] {
      assert_eq!(host_port(server), Ok((host.to_owned(), port)), "{server}");
    }
    for server in [
      "",
      ":443",
      "https://",
      "http://gw.example.com",
      "socks5://gw.example.com",
      "gw.example.com:0",
      "gw.example.com:65536",
      "gw.example.com:+443",
      "gw.example.com:",
      "gw.example.com:not-a-port",
      "user:secret@gw.example.com",
      "gw.example.com\r\nX-Header: 1",
      "gw example.com",
      "[2001:db8::1",
      "[gw.example.com]",
      "a:b:c",
    ] {
      let error = host_port(server).unwrap_err().to_string();
      assert!(!error.contains("secret") && !error.contains("example"), "{error}");
    }
  }

  #[test]
  fn a_setting_nothing_can_run_with_is_refused_by_its_name() {
    let nul = "The auth cookie contains a NUL character";
    assert_eq!(refused(|spec| spec.cookie = "authcookie=sec\0ret".into()), nul);
    assert_eq!(
      refused(|spec| spec.host_id = Some("\0".into())),
      "The host ID contains a NUL character"
    );
    assert_eq!(
      refused(|spec| spec.user_agent = "PAN\r\nX-Header: 1".into()),
      "The user agent contains a control character"
    );
    #[cfg(unix)]
    {
      assert_eq!(
        refused(|spec| spec.network = device("/etc/passwd")),
        "/etc/passwd is not executable"
      );
      let directory = std::env::temp_dir();
      let directory = refused(|spec| spec.network = device(directory.to_str().unwrap()));
      assert!(directory.contains("not executable"), "{directory}");
      // A command line is no file, so it can only fail when it runs.
      assert!(check(|spec| spec.network = device("/usr/share/vpnc-script --flag")).is_ok());
    }
    let long = refused(|spec| {
      spec.network = Network::Device {
        interface: Some("x".repeat(NAME_SIZE)),
        script: script("/bin/sh"),
        dns_domains: None,
      }
    });
    let most = if cfg!(windows) { 127 } else { 15 };
    assert_eq!(long, format!("The interface name is longer than {most} bytes"));
    for pin in [
      "pin-sha256:AAAA",
      "sha256:x",
      "",
      &format!("pin-sha256:{}", "A".repeat(44)),
    ] {
      assert!(refused(|spec| spec.peer_cert_pin = Some(pin.into())).contains("base64"));
    }
  }

  #[test]
  fn the_log_shows_the_settings_and_no_secret() {
    let checked = check(|spec| {
      spec.client_cert = Some(ClientCert::Pkcs11 {
        uri: "pkcs11:id=%01?pin-value=123456".into(),
        key_uri: Some("pkcs11:id=%02?pin-value=123456".into()),
        pin: Some("123456".into()),
        uid: 0,
      });
      spec.proxy = Some(proxy());
    });
    let lines = checked.unwrap().settings;
    for line in [
      "ENGINE: native",
      "USER_AGENT: PAN GlobalProtect",
      "HOST_ID: (not set)",
      "SCRIPT_TUN: 0",
      "REKEY: on-loss",
      "CLIENT_CERT: pkcs11:id=%01?pin-value=[**********]",
      "PROXY: http://proxy.example.com:3128, with a password",
    ] {
      assert!(lines.iter().any(|have| have == line), "{line} is not in {lines:#?}");
    }
    let all = lines.join("\n");
    for secret in ["123456", "secret", "jdoe"] {
      assert!(!all.contains(secret), "{all}");
    }
    let lines = check(|_| ()).unwrap().settings;
    assert!(!lines.iter().any(|line| line.starts_with("PROXY")), "{lines:#?}");
    for (key, there) in [
      ("VPNC_SCRIPT", cfg!(unix)),
      ("CSD_WRAPPER", cfg!(unix)),
      ("HIP_REPORT", cfg!(windows)),
    ] {
      assert_eq!(lines.iter().any(|line| line.starts_with(key)), there, "{key}");
    }
  }
}
