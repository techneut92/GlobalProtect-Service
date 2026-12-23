//! The native engine for a connect: which engine it gets, and what its
//! arguments are for gpst (design 4.11).

use std::{fs, time::Duration};

use anyhow::{Context, bail};
use clap::ValueEnum;
use gpapi::{
  clap::args::Os,
  utils::{pkcs11::is_pkcs11_uri, winsign::is_winsign_uri},
};
use gpst::{ClientCert, ClientOs, HipWrapper, Network, RekeyPolicy, Spec};
use log::warn;
use openconnect::{csd_wrapper, vpnc_script};
use tunnel_types::{
  Engine,
  settings_file::{self, Advice, Choice, Requested, Source},
};

use super::{ConnectArgs, ConnectHandler, get_uid};

/// The words for gpclient of what `settings_file::TO_USE_OPENCONNECT` says of
/// the app.
const TO_USE_OPENCONNECT: &str = "To connect, use --engine openconnect, or leave out --engine and set engine = \
                                  openconnect in /etc/gpservice/tunnel.conf, with this gateway in its gateways line \
                                  if there is one";

/// `--engine`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum EngineArg {
  Openconnect,
  Native,
}

impl From<EngineArg> for Engine {
  fn from(engine: EngineArg) -> Self {
    match engine {
      EngineArg::Openconnect => Engine::Openconnect,
      EngineArg::Native => Engine::Native,
    }
  }
}

impl ConnectHandler<'_> {
  /// Fails while `tunnel.conf` names a proxy: nothing here connects through
  /// one yet, and neither a request nor the tunnel may go past it.
  pub(super) fn needs_no_proxy(&self) -> anyhow::Result<()> {
    let warnings = settings_file::refuse_proxy(&self.files.settings).map_err(anyhow::Error::msg)?;
    for warning in warnings {
      warn!("{warning}");
    }
    Ok(())
  }

  /// The engine for `gateway`: of `--engine`, else of `tunnel.conf`, else the
  /// default, with the file's `native = off` above all.
  pub(super) fn choose_engine(&self, gateway: &str) -> Choice {
    let (settings, warnings) = settings_file::read(&self.files.settings);
    for warning in warnings {
      warn!("{warning}");
    }
    let requested = Requested {
      engine: self.args.engine.map(Engine::from),
      rekey: None,
    };
    let mut choice = settings.choose(gateway, requested);
    if choice.engine_from == Source::Request {
      choice.engine_from = Source::CommandLine;
    }
    choice
  }

  /// The advice for `choice`, once: a connect whose cached cookie gives no
  /// tunnel makes a second one.
  pub(super) fn new_advice(&self, choice: &Choice) -> Option<Advice> {
    let advice = choice.advice()?;
    (!self.advised.replace(true)).then_some(advice)
  }

  pub(super) fn native_tunnel(
    &self,
    gateway: &str,
    cookie: &str,
    peer_cert_pin: Option<String>,
    client_version: &str,
    rekey: RekeyPolicy,
  ) -> anyhow::Result<gpst::Tunnel> {
    for warning in self.argument_warnings() {
      warn!("{warning}");
    }
    let spec = self.native_spec(gateway, cookie, peer_cert_pin, client_version, rekey)?;
    Ok(gpst::Tunnel::new(spec)?)
  }

  /// Names every argument, so that a new one is not forgotten here.
  fn native_spec(
    &self,
    gateway: &str,
    cookie: &str,
    peer_cert_pin: Option<String>,
    client_version: &str,
    rekey: RekeyPolicy,
  ) -> anyhow::Result<Spec> {
    let ConnectArgs {
      // These are for the sign-in. The local hostname reaches the tunnel in
      // the cookie.
      server: _,
      gateway: _,
      user: _,
      passwd_on_stdin: _,
      cookie_on_stdin: _,
      cookie_cache: _,
      cookie_file: _,
      no_cookie_cache: _,
      as_gateway: _,
      browser: _,
      local_hostname: _,
      // These two gave `client_version` and `rekey`.
      client_version: _,
      engine: _,
      // See `argument_warnings`.
      no_xmlpost: _,
      script,
      interface,
      script_tun,
      hip: _,
      csd_wrapper: _,
      hip_user: _,
      csd_user: _,
      certificate,
      sslkey,
      key_password: _,
      reconnect_timeout,
      mtu,
      disable_ipv6,
      user_agent: _,
      os,
      os_version: _,
      no_dtls,
      dpd_interval,
    } = self.args;

    let script = vpnc_script(script.as_deref())?;
    let network = if *script_tun {
      Network::Script {
        program: script.to_owned(),
      }
    } else {
      Network::Device {
        interface: interface.clone(),
        script: script.into(),
        dns_domains: None,
      }
    };
    Ok(Spec {
      user_agent: self.user_agent().into_owned(),
      client_os: match os {
        Os::Linux => ClientOs::Linux,
        Os::Windows => ClientOs::Windows,
        Os::Mac => ClientOs::Mac,
      },
      os_version: Some(self.args.os_version().to_owned()),
      client_version: Some(client_version.to_owned()),
      host_id: Some(self.build_gp_params().host_id().to_owned()),
      client_cert: self.client_cert(certificate.as_deref(), sslkey.as_deref())?,
      ignore_tls_errors: self.shared_args.ignore_tls_errors,
      peer_cert_pin,
      hip: self.hip_wrapper()?,
      reconnect_timeout: Duration::from_secs((*reconnect_timeout).into()),
      mtu: mtu.unwrap_or(0),
      disable_ipv6: *disable_ipv6,
      no_esp: *no_dtls,
      dpd: dpd_interval.unwrap_or(0),
      rekey,
      advice: TO_USE_OPENCONNECT,
      ..Spec::new(gateway, cookie, network)
    })
  }

  fn hip_wrapper(&self) -> anyhow::Result<Option<HipWrapper>> {
    let (true, wrapper) = self.determine_hip_script() else {
      return Ok(None);
    };
    Ok(Some(HipWrapper {
      program: csd_wrapper(wrapper.as_deref())?.into(),
      uid: get_uid(&self.determine_hip_user())?,
    }))
  }

  /// The certificate of the sign-in. A card gets the PIN that it took there,
  /// so `--key-password` goes before one in the URI.
  fn client_cert(&self, certificate: Option<&str>, key: Option<&str>) -> anyhow::Result<Option<ClientCert>> {
    let Some(certificate) = certificate.filter(|certificate| !is_winsign_uri(certificate)) else {
      return Ok(None);
    };
    let on_card = is_pkcs11_uri(certificate);
    if key.is_some_and(|key| is_pkcs11_uri(key) != on_card) {
      bail!("The client certificate and its key are not both on a smart card or both in files");
    }
    let password = self.latest_key_password.borrow().clone();
    if on_card {
      return Ok(Some(ClientCert::Pkcs11 {
        uri: certificate.to_owned(),
        key_uri: key.map(str::to_owned),
        pin: password,
        uid: uzers::get_effective_uid(),
      }));
    }
    let read = |what, path| fs::read(path).with_context(|| format!("Failed to read the client {what} in {path}"));
    Ok(Some(ClientCert::File {
      cert: read("certificate", certificate)?,
      key: key.map(|key| read("key", key)).transpose()?,
      password,
    }))
  }

  /// About the arguments that do not reach the tunnel as they are.
  fn argument_warnings(&self) -> Vec<&'static str> {
    let args = self.args;
    let certificate = args.certificate.as_deref();
    let (hip, _) = self.determine_hip_script();
    let warnings = [
      (
        args.script_tun && args.interface.is_some(),
        "'--interface' has no effect: with '--script-tun' there is no tunnel interface",
      ),
      (
        args.no_xmlpost,
        "'--no-xmlpost' has no effect: GlobalProtect has no XML POST",
      ),
      (
        matches!(args.mtu, Some(1..=575)),
        "'--mtu' is raised to 576, the lowest value there is",
      ),
      (
        certificate.is_some_and(is_winsign_uri),
        "The tunnel goes without the client certificate: a 'winsign:' one serves the sign-in only",
      ),
      (
        certificate.is_none() && (args.sslkey.is_some() || args.key_password.is_some()),
        "'--sslkey' and '--key-password' have no effect without '--certificate'",
      ),
      (
        !hip && self.determine_hip_user().is_some(),
        "'--hip-user' has no effect without '--hip'",
      ),
    ];
    warnings
      .into_iter()
      .filter_map(|(applies, warning)| applies.then_some(warning))
      .collect()
  }
}

#[cfg(test)]
mod tests {
  use std::os::unix::fs::PermissionsExt;

  use gpapi::clap::InfoLevelVerbosity;
  use gpst::IpFamily;

  use super::*;
  use crate::{
    cli::SharedArgs,
    connect::{Files, tests::connect_args},
  };

  /// What `with` gives for a handler of `args`.
  fn handle<T>(args: &[&str], with: impl FnOnce(&ConnectHandler) -> T) -> T {
    let args = connect_args(&[&["portal.example.com"], args].concat()).unwrap();
    let verbose = InfoLevelVerbosity::new(0, 0);
    let shared_args = SharedArgs {
      fix_openssl: false,
      ignore_tls_errors: true,
      verbose: &verbose,
    };
    let files = Files::default();
    let handler = ConnectHandler::new(&args, &shared_args, &files);
    handler.latest_key_password.replace(args.key_password.clone());
    with(&handler)
  }

  fn spec(args: &[&str]) -> anyhow::Result<Spec> {
    handle(args, |handler| {
      let pin = Some("pin-sha256:x".to_owned());
      handler.native_spec("vpn.example.com:4443", "authcookie=x", pin, "6.3.0", RekeyPolicy::Off)
    })
  }

  #[test]
  fn every_argument_reaches_the_engine() {
    let spec = spec(&[
      "--script=/opt/script",
      "--interface=tun7",
      "--hip=/opt/hip",
      "--hip-user=root",
      "--mtu=1300",
      "--force-dpd=7",
      "--no-dtls",
      "--disable-ipv6",
      "--reconnect-timeout=42",
      "--os=Windows",
      "--os-version=Windows 11",
      "--user-agent=Agent",
    ])
    .unwrap();
    assert_eq!(
      (spec.server.as_str(), spec.cookie.as_str()),
      ("vpn.example.com:4443", "authcookie=x")
    );
    assert_eq!(spec.user_agent, "Agent");
    assert_eq!(spec.client_os, ClientOs::Windows);
    assert_eq!(spec.os_version.as_deref(), Some("Windows 11"));
    assert_eq!(spec.client_version.as_deref(), Some("6.3.0"));
    let host_id = handle(&[], |handler| handler.build_gp_params().host_id().to_owned());
    assert_eq!(spec.host_id, Some(host_id));
    assert!(spec.client_cert.is_none());
    assert!(spec.ignore_tls_errors);
    assert_eq!(spec.peer_cert_pin.as_deref(), Some("pin-sha256:x"));
    let hip = spec.hip.unwrap();
    assert_eq!((hip.program.to_str(), hip.uid), (Some("/opt/hip"), 0));
    assert_eq!(spec.hip_interval, Duration::ZERO);
    assert_eq!(spec.reconnect_timeout, Duration::from_secs(42));
    assert_eq!((spec.mtu, spec.dpd), (1300, 7));
    assert!(spec.disable_ipv6 && spec.no_esp);
    assert_eq!(spec.ip_family, IpFamily::System);
    assert_eq!(spec.rekey, RekeyPolicy::Off);
    assert_eq!(spec.advice, TO_USE_OPENCONNECT);
    let Network::Device {
      interface,
      script,
      dns_domains,
    } = spec.network
    else {
      panic!("no tunnel interface");
    };
    assert_eq!(
      (interface.as_deref(), script.to_str()),
      (Some("tun7"), Some("/opt/script"))
    );
    assert_eq!(dns_domains, None);
  }

  #[test]
  fn without_arguments_the_engine_gets_the_defaults() {
    let spec = spec(&["--script=/opt/script"]).unwrap();
    let agent = handle(&[], |handler| handler.user_agent().into_owned());
    assert_eq!(spec.user_agent, agent);
    assert_eq!(spec.client_os, ClientOs::Linux);
    assert_eq!(
      spec.os_version,
      handle(&[], |handler| Some(handler.args.os_version().to_owned()))
    );
    assert!(spec.hip.is_none());
    assert_eq!(spec.reconnect_timeout, Duration::from_secs(300));
    assert_eq!((spec.mtu, spec.dpd), (0, 0));
    assert!(!spec.disable_ipv6 && !spec.no_esp);
    assert!(matches!(spec.network, Network::Device { interface: None, .. }));
  }

  #[test]
  fn older_names_of_the_hip_options_and_a_program_for_the_tunnel_reach_the_engine() {
    let program = "PROGRAM=1 exec ./program --here";
    let spec = spec(&[
      "--script-tun",
      "--script",
      program,
      "--csd-wrapper=/opt/csd",
      "--csd-user=root",
    ])
    .unwrap();
    let hip = spec.hip.unwrap();
    assert_eq!((hip.program.to_str(), hip.uid), (Some("/opt/csd"), 0));
    assert!(matches!(spec.network, Network::Script { program: given } if given == program));
  }

  /// The scripts that neither engine is given are the installed ones, if any.
  #[test]
  fn both_engines_refuse_the_same_arguments_with_the_same_words() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("not-executable");
    fs::write(&file, "").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let file = file.to_str().unwrap();
    let not_executable = format!("{file} is not executable");
    for (args, expected) in [
      (&["--script=/opt/script"][..], Some(None)),
      (&["--script", file], Some(Some(not_executable.as_str()))),
      (&["--script-tun", "--script", file], Some(Some(&not_executable))),
      (&["--script=/opt/script", "--hip", file], Some(Some(&not_executable))),
      (&["--script=/opt/script", "--hip"], None),
      (&[], None),
    ] {
      let native = spec(args).err().map(|err| err.to_string());
      let openconnect = handle(args, |handler| {
        let tunnel = handler.openconnect_tunnel("vpn.example.com", "authcookie=x", None, "6.3.0");
        tunnel.err().map(|err| err.to_string())
      });
      assert_eq!(native, openconnect, "{args:?}");
      if let Some(expected) = expected {
        assert_eq!(native.as_deref(), expected, "{args:?}");
      }
    }
  }

  fn cert(args: &[&str]) -> anyhow::Result<Option<ClientCert>> {
    Ok(spec(&[&["--script=/opt/script"], args].concat())?.client_cert)
  }

  #[test]
  fn a_certificate_in_a_file_reaches_the_engine_as_its_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    fs::write(path("cert"), "CERTIFICATE").unwrap();
    fs::write(path("key"), "KEY").unwrap();
    let Some(ClientCert::File {
      cert: bytes,
      key,
      password,
    }) = cert(&["-c", &path("cert"), "-k", &path("key"), "-p", "S3cr3t"]).unwrap()
    else {
      panic!("no file");
    };
    assert_eq!(
      (bytes.as_slice(), key.as_deref()),
      (&b"CERTIFICATE"[..], Some(&b"KEY"[..]))
    );
    assert_eq!(password.as_deref(), Some("S3cr3t"));

    let error = format!(
      "{:#}",
      cert(&["-c", &path("cert"), "-k", &path("gone"), "-p", "S3cr3t"])
        .err()
        .unwrap()
    );
    assert!(error.contains("client key") && error.contains(&path("gone")), "{error}");
    assert!(!error.contains("S3cr3t") && !error.contains("CERTIFICATE"), "{error}");
  }

  #[test]
  fn a_card_gets_the_pin_that_the_sign_in_gave_it() {
    let uri = "pkcs11:token=PIV;id=%01?pin-value=1111";
    for (args, given) in [(&[][..], None), (&["-p", "2222"], Some("2222"))] {
      let Some(ClientCert::Pkcs11 {
        uri: cert,
        key_uri,
        pin,
        uid,
      }) = cert(&[&["-c", uri, "-k", "pkcs11:id=%02"], args].concat()).unwrap()
      else {
        panic!("no card");
      };
      assert_eq!((cert.as_str(), key_uri.as_deref()), (uri, Some("pkcs11:id=%02")));
      assert_eq!(pin.as_deref(), given);
      assert_eq!(uid, uzers::get_effective_uid());
    }
    for args in [["-c", uri, "-k", "/opt/key"], ["-c", "/opt/cert", "-k", uri]] {
      let error = format!("{:#}", cert(&args).err().unwrap());
      assert!(error.contains("not both on a smart card"), "{error}");
      assert!(!error.contains("1111"), "{error}");
    }
  }

  #[test]
  fn an_argument_that_does_not_reach_the_tunnel_as_it_is_gets_a_warning() {
    let warnings = |args: &[&str]| handle(args, |handler| handler.argument_warnings());
    for (args, about) in [
      (&["--script-tun", "--script=x", "--interface=tun7"][..], "'--interface'"),
      (&["--no-xmlpost"], "'--no-xmlpost'"),
      (&["--mtu=575"], "'--mtu'"),
      (&["-c", "winsign:0123"], "'winsign:'"),
      (&["-k", "/opt/key"], "'--sslkey'"),
      (&["-p", "S3cr3t"], "'--key-password'"),
      (&["--hip-user=root"], "'--hip-user'"),
    ] {
      let lines = warnings(args);
      assert!(
        matches!(lines[..], [line] if line.contains(about)),
        "{args:?}: {lines:?}"
      );
    }
    assert!(cert(&["-c", "winsign:0123", "-k", "/opt/key"]).unwrap().is_none());
    let used = [
      "--interface=tun7",
      "--hip",
      "--hip-user=root",
      "--local-hostname=host",
      "-c",
      "/opt/cert",
    ];
    let used = [&used[..], &["-k", "/opt/key", "-p", "S3cr3t", "--mtu=576", "--no-dtls"]].concat();
    assert_eq!(warnings(&used), <[&str; 0]>::default());
  }
}
