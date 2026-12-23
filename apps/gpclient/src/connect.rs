use std::{
  borrow::Cow,
  cell::{Cell, RefCell},
  fs,
  path::{Path, PathBuf},
  sync::{Arc, Mutex},
};

use anyhow::{Context, bail};
use clap::Args;
use common::constants::GP_USER_AGENT;
use gpapi::{
  auth::SamlAuthResult,
  clap::{ToVerboseArg, args::Os},
  cookie_store,
  credential::{AuthCookieCredential, Credential, PasswordCredential},
  error::{NonTunnelGateway, PortalError, ProtocolError, ProxyError, TokenError},
  gateway::{
    GatewayAuthentication, GatewayLogin, GatewayLoginContext, GatewaySelection, SessionExtensionAuth, gateway_login,
    gateway_logout,
  },
  gp_params::{ClientOs, GpParams},
  portal::{
    PortalConfig, PortalConfigResult, Prelogin, PreloginBrowserMode, StandardPrelogin, prelogin, retrieve_config,
  },
  process::{
    auth_launcher::SamlAuthLauncher,
    users::{get_non_root_user, get_user_by_name},
  },
  utils::{host_utils, pkcs11::is_pkcs11_uri, request::RequestIdentityError, shutdown_signal},
};
use inquire::{Password, PasswordDisplayMode, Select, Text};
use log::{info, warn};
use openconnect::{ConnectEnd, Vpn};
use tokio::{runtime::Handle, task::JoinHandle};
#[cfg(target_os = "linux")]
use tunnel_types::{
  Engine,
  settings_file::{Anchor, AttemptProxy},
};

use crate::{
  GP_CLIENT_LOCK_FILE,
  cli::SharedArgs,
  session::{SessionContextInput, build_session_context, session_info_from_vpn, spawn_session_runtime_with_info},
  tunnel::Tunnel,
};

#[cfg(all(test, target_os = "linux"))]
mod engine_tests;
#[cfg(target_os = "linux")]
mod native;
#[cfg(target_os = "linux")]
mod proxy;

/// The exit code after a signal with no tunnel to stop, as a shell tells it.
const INTERRUPTED: i32 = 130;

/// What a signal does, once.
type OnSignal = Box<dyn FnOnce() + Send>;

struct GatewayLoginSession {
  authentication: GatewayAuthentication,
  extension_auth: SessionExtensionAuth,
}

#[derive(Args)]
pub(crate) struct ConnectArgs {
  #[arg(help = "The portal server to connect to")]
  server: String,

  #[arg(short, long, help = "The gateway to connect to, it will prompt if not specified")]
  gateway: Option<String>,

  #[arg(short, long, help = "The username to use, it will prompt if not specified")]
  user: Option<String>,

  #[arg(long, help = "Read the password from standard input")]
  passwd_on_stdin: bool,

  #[arg(long, help = "Read the cookie from standard input")]
  cookie_on_stdin: bool,

  #[arg(
    long,
    value_name = "PATH",
    help = "Read and write the portal cookie cache, optionally specify the cache file path. Defaults to $HOME/.config/gpclient/cookie.json",
    default_missing_value = "",
    num_args = 0..=1,
    require_equals = true
  )]
  cookie_cache: Option<String>,

  #[arg(
    long,
    value_name = "PATH",
    conflicts_with = "cookie_cache",
    help = "Read and write the portal cookie cache at this path"
  )]
  cookie_file: Option<String>,

  #[arg(
    long,
    hide = true,
    help = "Deprecated: the portal cookie cache is off unless `--cookie-cache` is given"
  )]
  no_cookie_cache: bool,

  #[arg(long, short, help = "The VPNC script to use", required_if_eq("script_tun", "true"))]
  script: Option<String>,

  #[arg(long, short, help = "The IFNAME for tunnel interface")]
  interface: Option<String>,

  #[arg(long, short = 'S', help = "Pass traffic to '--script' program, not tun")]
  script_tun: bool,

  #[cfg(target_os = "linux")]
  #[arg(
    long,
    value_enum,
    help = "The tunnel engine to use. If not specified, /etc/gpservice/tunnel.conf decides, or else it is native. Deprecated: openconnect, which will be removed soon"
  )]
  engine: Option<native::EngineArg>,

  #[arg(
    long,
    value_name = "URL",
    help = "Sign in and tunnel through this proxy, on Linux with the native tunnel engine: http://host:port or socks5://host:port, without a user name or password. If not specified, /etc/gpservice/tunnel.conf decides"
  )]
  proxy: Option<String>,

  #[cfg(target_os = "linux")]
  #[arg(
    long,
    value_name = "PATH",
    requires = "proxy",
    help = "A file with the sign-in for --proxy, as the lines `username = ...` and `password = ...`. You or root must own it, and nobody else may have access to it (mode 600)"
  )]
  proxy_credentials: Option<PathBuf>,

  #[arg(long, help = "Connect the server as a gateway, instead of a portal")]
  as_gateway: bool,

  #[arg(
    long,
    help = "Use HIP (Host Integrity Protection) extension, optionally specify the HIP script path",
    default_missing_value = "",
    num_args=0..=1
  )]
  hip: Option<String>,

  #[arg(long, help = "The user used to run the HIP script")]
  hip_user: Option<String>,

  #[arg(
    short,
    long,
    help = "Use SSL client certificate file in pkcs#8 (.pem) or pkcs#12 (.p12, .pfx) format"
  )]
  certificate: Option<String>,

  #[arg(short = 'k', long, help = "Use SSL private key file in pkcs#8 (.pem) format")]
  sslkey: Option<String>,

  #[arg(short = 'p', long, help = "The key passphrase of the private key")]
  key_password: Option<String>,

  #[arg(long, help = "Deprecated: Use the '--hip-user' option instead")]
  csd_user: Option<String>,

  #[arg(long, help = "Deprecated: Use the '--hip' option instead")]
  csd_wrapper: Option<String>,

  #[arg(long, default_value = "300", help = "Reconnection retry timeout in seconds")]
  reconnect_timeout: u32,

  #[arg(short, long, help = "Request MTU from server (legacy servers only)")]
  mtu: Option<u32>,

  #[arg(long, help = "Do not ask for IPv6 connectivity")]
  disable_ipv6: bool,

  #[arg(
    long,
    help = "The user agent to use, if not specified, it will be generated based on the OS and client version"
  )]
  user_agent: Option<String>,

  #[arg(long, value_enum, default_value_t = ConnectArgs::default_os())]
  os: Os,

  #[arg(long, help = "If not specified, it will be computed based on the --os option")]
  os_version: Option<String>,

  #[arg(long, help = "The GP client version to emulate, e.g., '6.2.4-49'")]
  client_version: Option<String>,

  #[arg(long, help = "Disable DTLS and ESP")]
  no_dtls: bool,

  #[arg(
    long = "local-hostname",
    help = "Same as the '--local-hostname' option in the openconnect command"
  )]
  local_hostname: Option<String>,

  #[arg(
    long = "force-dpd",
    help = "Same as the '--force-dpd' option in the openconnect command"
  )]
  dpd_interval: Option<u32>,

  #[arg(
    long = "no-xmlpost",
    help = "Same as the '--no-xmlpost' option in the openconnect command"
  )]
  no_xmlpost: bool,

  #[arg(
    long,
    help = "Use external browser authentication. With no value, auto-select Chrome, Firefox, then system default.\nUse `default` for the system default browser, `remote` for headless servers,\nor the path to the browser executable.",
    default_missing_value = "auto",
    num_args=0..=1
  )]
  browser: Option<String>,
}

impl ConnectArgs {
  fn default_os() -> Os {
    #[cfg(target_os = "macos")]
    return Os::Mac;
    #[cfg(target_os = "windows")]
    return Os::Windows;
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    return Os::Linux;
  }

  fn os_version(&self) -> &str {
    if let Some(os_version) = self.os_version.as_deref() {
      return os_version;
    }

    match self.os {
      Os::Linux => host_utils::get_linux_os_string(),
      Os::Windows => host_utils::get_windows_os_string(),
      Os::Mac => host_utils::get_macos_os_string(),
    }
  }

  /// The portal cookie cache, which is off unless asked for and never mixes
  /// with a cookie read from standard input.
  fn cookie_cache_path(&self) -> Option<PathBuf> {
    if self.no_cookie_cache || self.cookie_on_stdin {
      return None;
    }
    let custom = match (self.cookie_cache.as_deref(), self.cookie_file.as_deref()) {
      (Some(""), None) => None,
      (Some(path), None) | (None, Some(path)) => Some(path),
      _ => return None,
    };
    Some(cookie_store::cookie_path(custom))
  }
}

/// The files of the machine that a connect uses.
pub(crate) struct Files {
  /// Holds the PID while the tunnel is up.
  pub(crate) lock: PathBuf,
  /// Where `tunnel.conf` is.
  #[cfg(target_os = "linux")]
  pub(crate) settings: Anchor,
}

impl Default for Files {
  fn default() -> Self {
    Self {
      lock: PathBuf::from(GP_CLIENT_LOCK_FILE),
      #[cfg(target_os = "linux")]
      settings: Anchor::system(),
    }
  }
}

pub(crate) struct ConnectHandler<'a> {
  args: &'a ConnectArgs,
  shared_args: &'a SharedArgs<'a>,
  files: &'a Files,
  latest_key_password: RefCell<Option<String>>,
  password_from_stdin: RefCell<Option<String>>,
  cookie_from_stdin: RefCell<Option<String>>,
  /// What the next SIGINT or SIGTERM does.
  on_signal: Arc<Mutex<Option<OnSignal>>>,
  /// A task waits for these signals.
  listens: Cell<bool>,
  /// The advice to change to another engine is in the log.
  #[cfg(target_os = "linux")]
  advised: Cell<bool>,
  /// What every request and the tunnel go through.
  #[cfg(target_os = "linux")]
  proxy: RefCell<Option<AttemptProxy>>,
}

impl<'a> ConnectHandler<'a> {
  pub(crate) fn new(args: &'a ConnectArgs, shared_args: &'a SharedArgs, files: &'a Files) -> Self {
    Self {
      args,
      shared_args,
      files,
      latest_key_password: Default::default(),
      password_from_stdin: Default::default(),
      cookie_from_stdin: Default::default(),
      on_signal: Default::default(),
      listens: Default::default(),
      #[cfg(target_os = "linux")]
      advised: Default::default(),
      #[cfg(target_os = "linux")]
      proxy: Default::default(),
    }
  }

  fn user_agent(&self) -> Cow<'_, str> {
    if let Some(user_agent) = self.args.user_agent.as_deref() {
      Cow::Borrowed(user_agent)
    } else {
      let client_version = self
        .args
        .client_version
        .as_deref()
        .unwrap_or_else(|| ClientOs::from(&self.args.os).default_client_version());
      Cow::Owned(format!(
        "{}/{} ({})",
        GP_USER_AGENT,
        client_version,
        self.args.os_version()
      ))
    }
  }

  fn build_gp_params(&self) -> GpParams {
    self.gp_params_with(self.args.certificate.clone(), self.args.sslkey.clone())
  }

  fn gp_params_with(&self, certificate: Option<String>, sslkey: Option<String>) -> GpParams {
    let mut builder = GpParams::builder();
    builder
      .user_agent(&self.user_agent())
      .client_os(ClientOs::from(&self.args.os))
      .os_version(self.args.os_version().to_owned())
      .ignore_tls_errors(self.shared_args.ignore_tls_errors)
      .certificate(certificate)
      .sslkey(sslkey)
      .key_password(self.latest_key_password.borrow().clone())
      // gpauth finishes every SAML sign-in in the system browser.
      .prelogin_browser_mode(PreloginBrowserMode::External);

    if let Some(local_hostname) = self.args.local_hostname.as_deref() {
      builder.computer(local_hostname);
    }
    #[cfg(target_os = "linux")]
    builder.proxy(self.proxy());

    builder.build()
  }

  pub(crate) async fn handle(&self) -> anyhow::Result<()> {
    // Warn if deprecated options are used and will be removed in the future
    if self.args.csd_user.is_some() {
      warn!(
        "The '--csd-user' option is deprecated and will be removed in future releases, please use the '--hip-user' option instead"
      );
    }

    if self.args.csd_wrapper.is_some() {
      warn!(
        "The '--csd-wrapper' option is deprecated and will be removed in future releases, please use the '--hip' option instead"
      );
    }

    if self.args.no_cookie_cache {
      warn!(
        "The '--no-cookie-cache' option is deprecated: the portal cookie cache is off unless '--cookie-cache' is given"
      );
    }

    #[cfg(target_os = "linux")]
    self.settle_proxy()?;
    #[cfg(not(target_os = "linux"))]
    if self.args.proxy.is_some() {
      bail!("--proxy needs the native tunnel engine, which this system does not have. Connect without it");
    }

    self.latest_key_password.replace(self.args.key_password.clone());

    loop {
      let Err(err) = self.handle_impl().await else {
        return Ok(());
      };

      let Some(root_cause) = err.root_cause().downcast_ref::<RequestIdentityError>() else {
        return Err(err);
      };

      match root_cause {
        RequestIdentityError::NoKey => {
          eprintln!("ERROR: No private key found in the certificate file");
          eprintln!("ERROR: Please provide the private key file using the `-k` option");
          return Ok(());
        }
        RequestIdentityError::NoPassphrase(cert_type) | RequestIdentityError::DecryptError(cert_type) => {
          // Decrypt the private key error, ask for the key password
          let message = format!("Enter the {} passphrase:", cert_type);
          let password = Password::new(&message)
            .without_confirmation()
            .with_display_mode(PasswordDisplayMode::Masked)
            .prompt()?;

          self.latest_key_password.replace(Some(password));
        }
      }
    }
  }

  pub(crate) async fn handle_impl(&self) -> anyhow::Result<()> {
    let server = self.args.server.as_str();
    let as_gateway = self.args.as_gateway;

    if as_gateway {
      info!("Treating the server as a gateway");
      return self
        .connect_gateway_with_prelogin(server, server, self.args.client_version.as_deref(), false, None)
        .await;
    }

    if let Some(result) = self.try_cached_cookie(server).await {
      return result;
    }

    let Err(err) = self.connect_portal_with_prelogin(server).await else {
      return Ok(());
    };

    warn!("Failed to connect portal with prelogin: {}", err);
    if may_fall_back(&err) && err.root_cause().downcast_ref::<PortalError>().is_some() {
      info!("Trying the gateway authentication workflow...");
      self
        .connect_gateway_with_prelogin(server, server, self.args.client_version.as_deref(), false, None)
        .await?;

      eprintln!("\nNOTE: the server may be a gateway, not a portal.");
      eprintln!("NOTE: try to use the `--as-gateway` option if you were authenticated twice.");

      Ok(())
    } else {
      Err(err)
    }
  }

  /// Try to connect straight to the last-used gateway with the cached portal
  /// cookie, skipping prelogin and SAML. `None` falls back to the normal flow:
  /// no usable cache, a rejected cookie (the cache is cleared), a gateway that
  /// offers no tunnel, or a tunnel that never came up and can do so after
  /// another sign-in. A request that got no answer keeps the cache.
  async fn try_cached_cookie(&self, server: &str) -> Option<anyhow::Result<()>> {
    let path = self.args.cookie_cache_path()?;
    let mut gp_params = self.build_gp_params();
    gp_params.set_is_gateway(true);
    let stored = cookie_store::load(&path, server, gp_params.host_id(), self.args.user.as_deref())?;
    if !stored.auth_cookie.can_authenticate_gateway() {
      cookie_store::clear(&path);
      return None;
    }
    info!(
      "Using cached portal cookie (saved_at={}, gateway={})",
      stored.saved_at, stored.last_gateway
    );

    let cred: Credential = (&stored.auth_cookie).into();
    let login_session = match self.login_gateway(&stored.last_gateway, &cred, &gp_params, None).await {
      Ok(s) => s,
      Err(err) if is_network_error(&err) => {
        warn!("Cached gateway authentication request failed: {}", err);
        return Some(Err(err));
      }
      Err(err) if err.is::<NonTunnelGateway>() => {
        info!("Cached non-tunnel login requires fresh portal discovery");
        return None;
      }
      Err(err) if !may_fall_back(&err) => return Some(Err(err)),
      Err(err) => {
        warn!("Cached gateway authentication failed: {}", err);
        cookie_store::clear(&path);
        return None;
      }
    };

    let result = self
      .connect_gateway(
        server,
        &stored.last_gateway,
        login_session,
        self.args.client_version.as_deref(),
        false,
      )
      .await;

    match result {
      Err(err) if err.is::<TunnelFailed>() && may_fall_back(&err) => {
        warn!("Cached gateway connection failed: {}", err);
        None
      }
      result => Some(result),
    }
  }

  /// The cached portal cookie as the credential of a fresh portal config,
  /// which finds the gateways again without signing in.
  fn cached_portal_credential(&self, portal: &str, host_id: &str) -> Option<Credential> {
    let path = self.args.cookie_cache_path()?;
    let stored = cookie_store::load(&path, portal, host_id, self.args.user.as_deref())?;
    if !stored.auth_cookie.can_authenticate_gateway() {
      cookie_store::clear(&path);
      return None;
    }
    info!("Using cached credential for fresh portal discovery");
    Some((&stored.auth_cookie).into())
  }

  fn clear_cookie_cache(&self) {
    if let Some(path) = self.args.cookie_cache_path() {
      cookie_store::clear(&path);
    }
  }

  /// Saved only once a gateway accepted the cookies and offered a tunnel.
  fn save_cookie_cache(&self, portal: &str, gateway: &str, auth_cookie: &AuthCookieCredential, host_id: &str) {
    let Some(path) = self.args.cookie_cache_path() else {
      return;
    };
    if !auth_cookie.can_authenticate_gateway() {
      return;
    }

    let stored = cookie_store::StoredCookie::new(
      portal.to_string(),
      auth_cookie.username().to_string(),
      host_id.to_string(),
      gateway.to_string(),
      auth_cookie.clone(),
    );
    match cookie_store::save(&path, &stored) {
      Ok(()) => info!("Saved portal cookie cache to {}", path.display()),
      Err(e) => warn!("Failed to save cookie cache to {}: {}", path.display(), e),
    }
  }

  async fn discover_with_cached_credential(
    &self,
    portal: &str,
    gp_params: &GpParams,
  ) -> anyhow::Result<Option<PortalConfig>> {
    let Some(cred) = self.cached_portal_credential(portal, gp_params.host_id()) else {
      return Ok(None);
    };
    match self.retrieve_portal_config(portal, &cred, gp_params).await {
      Ok(config) => Ok(Some(config)),
      Err(err) if is_network_error(&err) => {
        warn!("Cached portal authentication request failed: {}", err);
        Err(err)
      }
      Err(err) => {
        warn!("Cached portal authentication failed: {}", err);
        self.clear_cookie_cache();
        Ok(None)
      }
    }
  }

  async fn connect_portal_with_prelogin(&self, portal: &str) -> anyhow::Result<()> {
    let gp_params = self.build_gp_params();

    let prelogin = prelogin(portal, &gp_params).await?;

    let mut portal_config = match self.discover_with_cached_credential(portal, &gp_params).await? {
      Some(config) => config,
      None => {
        let cred = self.obtain_credential(&prelogin, portal).await?;
        self.retrieve_portal_config(portal, &cred, &gp_params).await?
      }
    };

    let selection = if self.args.gateway.is_some() {
      GatewaySelection::Manual
    } else {
      portal_config.sort_gateways(prelogin.region());
      GatewaySelection::Auto
    };
    let selected_gateway = match &self.args.gateway {
      Some(gateway) => portal_config
        .find_gateway(gateway)
        .ok_or_else(|| anyhow::anyhow!("Cannot find gateway specified: {}", gateway))?,
      None => {
        let gateways = portal_config.gateways();

        if gateways.len() > 1 {
          let gateway = Select::new("Which gateway do you want to connect to?", gateways)
            .with_vim_mode(true)
            .prompt()?;
          info!("Connecting to the selected gateway: {}", gateway);
          gateway
        } else {
          info!("Connecting to the only available gateway: {}", gateways[0]);
          gateways[0]
        }
      }
    };

    let gateway = selected_gateway.server();
    let context = portal_config.gateway_login_context(selected_gateway, selection);
    // Use the client version from the command line argument if specified, otherwise
    // use the version from the portal config if available
    let client_version = self.args.client_version.as_deref().or_else(|| portal_config.version());
    let allow_extend_session = portal_config.allow_extend_session().unwrap_or(false);

    if !portal_config.auth_cookie().can_authenticate_gateway() {
      info!("The portal issued no cookie for the gateway");
      return self
        .connect_gateway_with_prelogin(portal, gateway, client_version, allow_extend_session, Some(&context))
        .await;
    }

    let cred = portal_config.gateway_credential();
    let login_session = match self.login_gateway(gateway, &cred, &gp_params, Some(&context)).await {
      Ok(login_session) => login_session,
      Err(err) if !may_fall_back(&err) => return Err(err),
      Err(err) => {
        info!("Gateway login failed: {}", err);
        return self
          .connect_gateway_with_prelogin(portal, gateway, client_version, allow_extend_session, Some(&context))
          .await;
      }
    };
    self.save_cookie_cache(portal, gateway, portal_config.auth_cookie(), gp_params.host_id());

    self
      .connect_gateway(portal, gateway, login_session, client_version, allow_extend_session)
      .await
  }

  async fn connect_gateway_with_prelogin(
    &self,
    portal: &str,
    gateway: &str,
    client_version: Option<&str>,
    allow_extend_session: bool,
    context: Option<&GatewayLoginContext>,
  ) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    self.proxy_allowed(Some(gateway))?;
    info!("Performing the gateway authentication...");

    let mut gp_params = self.build_gp_params();
    gp_params.set_is_gateway(true);

    let prelogin = prelogin(gateway, &gp_params).await?;
    let cred = self.obtain_credential(&prelogin, gateway).await?;

    let login_session = self.login_gateway(gateway, &cred, &gp_params, context).await?;

    self
      .connect_gateway(portal, gateway, login_session, client_version, allow_extend_session)
      .await
  }

  /// Portal getconfig that answers interactive MFA / token challenges, the
  /// same way [`Self::login_gateway`] does for the gateway. In portal mode the
  /// RSA/OTP challenge is normally issued by the portal itself; the later
  /// gateway login reuses the portal cookie without re-challenging.
  async fn retrieve_portal_config(
    &self,
    portal: &str,
    cred: &Credential,
    gp_params: &GpParams,
  ) -> anyhow::Result<PortalConfig> {
    let mut gp_params = gp_params.clone();

    loop {
      match retrieve_config(portal, cred, &gp_params).await? {
        PortalConfigResult::Config(config) => return Ok(*config),
        PortalConfigResult::Mfa(message, input_str) => {
          let otp = Text::new(&message).prompt()?;
          gp_params.set_input_str(&input_str);
          gp_params.set_otp(&otp);

          info!("Retrying portal config with MFA...");
        }
      }
    }
  }

  /// A gateway login that answers MFA challenges. A session without a tunnel
  /// is logged out and ends in [`NonTunnelGateway`].
  async fn login_gateway(
    &self,
    gateway: &str,
    cred: &Credential,
    gp_params: &GpParams,
    context: Option<&GatewayLoginContext>,
  ) -> anyhow::Result<GatewayLoginSession> {
    #[cfg(target_os = "linux")]
    self.proxy_allowed(Some(gateway))?;
    let mut gp_params = gp_params.clone();

    loop {
      match gateway_login(gateway, cred, &gp_params, context).await? {
        GatewayLogin::Authenticated(authentication) => {
          if let Err(err) = authentication.require_tunnel() {
            self.logout_gateway(gateway, authentication.cookie(), &gp_params).await;
            return Err(err.into());
          }
          return Ok(GatewayLoginSession {
            authentication,
            extension_auth: SessionExtensionAuth::new(cred.clone(), gp_params),
          });
        }
        GatewayLogin::Mfa(message, input_str) => {
          let otp = Text::new(&message).prompt()?;
          gp_params.set_input_str(&input_str);
          gp_params.set_otp(&otp);

          info!("Retrying gateway login with MFA...");
        }
      }
    }
  }

  async fn logout_gateway(&self, gateway: &str, cookie: &str, gp_params: &GpParams) {
    if let Err(err) = gateway_logout(gateway, cookie, gp_params).await {
      warn!("Failed to log out of gateway {}: {}", gateway, err);
    }
  }

  /// Has the next SIGINT or SIGTERM do `act`, in the place of what the call
  /// before this one gave. Tells whether a signal has done that already. The
  /// first call takes away for good that they end the process by themselves.
  fn on_signal(&self, act: impl FnOnce() + Send + 'static) -> bool {
    let done = self.on_signal.lock().unwrap().replace(Box::new(act)).is_none();
    if self.listens.replace(true) {
      return done;
    }
    let on_signal = Arc::clone(&self.on_signal);
    tokio::spawn(async move {
      loop {
        shutdown_signal().await;
        // Locked until it is done, so that a call meanwhile finds it done.
        let mut next = on_signal.lock().unwrap();
        if let Some(act) = next.take() {
          act();
        }
      }
    });
    false
  }

  /// Runs the tunnel of a session until it ends. A tunnel that never came up is
  /// an error, unless the user stopped it, and its session is logged out.
  async fn connect_gateway(
    &self,
    portal: &str,
    gateway: &str,
    login_session: GatewayLoginSession,
    client_version: Option<&str>,
    allow_extend_session: bool,
  ) -> anyhow::Result<()> {
    let GatewayLoginSession {
      authentication,
      extension_auth,
    } = login_session;
    let cookie = authentication.cookie();
    let client_os = ClientOs::from(&self.args.os);
    let client_version = client_version
      .unwrap_or_else(|| client_os.default_client_version())
      .to_owned();
    let pin = authentication.peer_cert_pin();
    #[cfg(target_os = "linux")]
    let hint = self.certificate_hint(pin.as_deref());
    #[cfg(not(target_os = "linux"))]
    let hint = None;
    let tunnel = match self.tunnel(gateway, cookie, pin, &client_version) {
      Ok(tunnel) => tunnel,
      Err(err) => {
        self.logout_gateway(gateway, cookie, &self.build_gp_params()).await;
        return Err(err);
      }
    };
    let session_ctx = build_session_context(SessionContextInput {
      portal: portal.to_string(),
      gateway: gateway.to_string(),
      cookie: cookie.to_string(),
      user_agent: self.user_agent().into_owned(),
      os: client_os,
      os_version: self.args.os_version().to_owned(),
      client_version,
      certificate: self.args.certificate.clone(),
      sslkey: self.args.sslkey.clone(),
      key_password: self.latest_key_password.borrow().clone(),
      disable_ipv6: self.args.disable_ipv6,
      extension_auth: Some(extension_auth),
    });

    let tunnel = Arc::new(tunnel);
    let tunnel_on_signal = Arc::clone(&tunnel);
    let tunnel_on_connect = Arc::clone(&tunnel);
    let runtime_handle = Handle::current();
    let session_ctx = Arc::new(Mutex::new(Some(session_ctx)));
    let session_task: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let session_task_on_connect = Arc::clone(&session_task);
    let session_ctx_on_connect = Arc::clone(&session_ctx);

    self.on_signal(move || {
      info!("Received the interrupt signal, disconnecting...");
      tunnel_on_signal.disconnect();
    });

    let lock_file = self.files.lock.clone();
    let end = tunnel.connect(move |vpn_session_info| {
      write_pid_file(&lock_file);

      let Some(session_ctx) = session_ctx_on_connect.lock().unwrap().take() else {
        return;
      };
      let session_info = session_info_from_vpn(vpn_session_info, allow_extend_session);
      info!("VPN session info: {}", session_info.log_summary());

      let task = spawn_session_runtime_with_info(&runtime_handle, session_ctx, session_info, tunnel_on_connect);
      session_task_on_connect.lock().unwrap().replace(task);
    });

    if let Some(task) = session_task.lock().unwrap().take() {
      task.abort();
    }

    remove_pid_file(&self.files.lock);

    // Taken once the tunnel is up.
    if session_ctx.lock().unwrap().is_none() {
      return Ok(());
    }
    // There is no tunnel to stop any more, and a sign-in can follow. A stop can
    // have come too late for the engine, while it cleaned up.
    if self.on_signal(|| std::process::exit(INTERRUPTED)) {
      return Ok(());
    }

    let pin_in_doubt = self.pin_in_doubt(&tunnel);
    let error = if end == ConnectEnd::PeerCertRejected {
      tunnel_cert_refused(gateway, hint)
    } else if let Some(line) = tunnel.cannot_serve() {
      CannotServe(line).into()
    } else {
      let reason = tunnel.last_error_line();
      let reason = reason.unwrap_or_else(|| format!("The tunnel ended before it was up: {end:?}"));
      let sign_in_can_help = !pin_in_doubt && !end.local_setup_failed();
      TunnelFailed {
        reason,
        sign_in_can_help,
      }
      .into()
    };
    if !tunnel.logged_out() && !end.session_ended() {
      let params = if pin_in_doubt {
        self.gp_params_with(None, None)
      } else {
        self.build_gp_params()
      };
      self.logout_gateway(gateway, cookie, &params).await;
    }
    Err(error)
  }

  /// Whether the smart card refused the PIN to `tunnel`, or can have where the
  /// engine does not tell. It gets no other try then: a card locks after a few
  /// wrong ones.
  fn pin_in_doubt(&self, tunnel: &Tunnel) -> bool {
    let ConnectArgs {
      certificate, sslkey, ..
    } = self.args;
    let on_a_card = [certificate, sslkey]
      .into_iter()
      .flatten()
      .any(|uri| is_pkcs11_uri(uri));
    on_a_card && (matches!(tunnel, Tunnel::Openconnect(_)) || tunnel.refused_pin().is_some())
  }

  fn tunnel(
    &self,
    gateway: &str,
    cookie: &str,
    peer_cert_pin: Option<String>,
    client_version: &str,
  ) -> anyhow::Result<Tunnel> {
    #[cfg(target_os = "linux")]
    {
      let choice = self.choose_engine(gateway);
      info!("Tunnel engine {choice}");
      self.proxy_fits(&choice)?;
      if let Some(advice) = self.new_advice(&choice) {
        warn!("{advice}");
      }
      if choice.engine == Engine::Native {
        let tunnel = self.native_tunnel(gateway, cookie, peer_cert_pin, client_version, choice.rekey)?;
        return Ok(Tunnel::Native(tunnel.into()));
      }
    }
    let vpn = self.openconnect_tunnel(gateway, cookie, peer_cert_pin, client_version)?;
    Ok(Tunnel::Openconnect(vpn.into()))
  }

  fn openconnect_tunnel(
    &self,
    gateway: &str,
    cookie: &str,
    peer_cert_pin: Option<String>,
    client_version: &str,
  ) -> anyhow::Result<Vpn> {
    let (hip, csd_wrapper) = self.determine_hip_script();
    let csd_uid = get_uid(&self.determine_hip_user())?;
    let vpn = Vpn::builder(gateway, cookie)
      .script(self.args.script.clone())
      .interface(self.args.interface.clone())
      .script_tun(self.args.script_tun)
      .user_agent(self.user_agent().into_owned())
      .os(ClientOs::from(&self.args.os).to_openconnect_os().to_owned())
      .os_version(self.args.os_version().to_owned())
      .client_version(client_version.to_owned())
      // openconnect can't use our custom `winsign:` scheme (it'd try to open it as
      // a file). Drop it so the tunnel attempts cookie-only mTLS — works if the
      // gateway doesn't require the client cert for the tunnel itself.
      .certificate(
        self
          .args
          .certificate
          .clone()
          .filter(|c| !gpapi::utils::winsign::is_winsign_uri(c)),
      )
      .sslkey(self.args.sslkey.clone())
      .key_password(self.latest_key_password.borrow().clone())
      .hip(hip)
      .csd_uid(csd_uid)
      .csd_wrapper(csd_wrapper)
      .reconnect_timeout(self.args.reconnect_timeout)
      .mtu(self.args.mtu.unwrap_or(0))
      .disable_ipv6(self.args.disable_ipv6)
      .no_dtls(self.args.no_dtls)
      .local_hostname(self.args.local_hostname.clone())
      .dpd_interval(self.args.dpd_interval.unwrap_or(0))
      .no_xmlpost(self.args.no_xmlpost)
      .ignore_tls_errors(self.shared_args.ignore_tls_errors)
      .host_id(self.build_gp_params().host_id().to_owned())
      .peer_cert_pin(peer_cert_pin)
      .build()?;
    Ok(vpn)
  }

  async fn obtain_credential(&self, prelogin: &Prelogin, server: &str) -> anyhow::Result<Credential> {
    if self.args.cookie_on_stdin {
      return self.read_cookie_from_stdin();
    }

    let is_gateway = prelogin.is_gateway();

    match prelogin {
      Prelogin::Saml(prelogin) => {
        if !prelogin.support_default_browser() {
          bail!("The server does not support authentication in the system browser, which gpauth signs in with");
        }
        let os_version = self.args.os_version();
        let verbose = self.shared_args.verbose.to_verbose_arg();
        let user_agent = self.user_agent();
        let auth_launcher = SamlAuthLauncher::new(&self.args.server)
          .gateway(is_gateway)
          .saml_request(prelogin.saml_request())
          .user_agent(&user_agent)
          .os(self.args.os.as_str())
          .os_version(Some(os_version))
          .fix_openssl(self.shared_args.fix_openssl)
          .ignore_tls_errors(self.shared_args.ignore_tls_errors)
          .browser(self.args.browser.as_deref())
          .verbose(verbose);

        let cred = auth_launcher.launch().await?;
        Ok(cred)
      }

      Prelogin::Standard(prelogin) => {
        let prefix = if is_gateway { "Gateway" } else { "Portal" };
        println!("{} ({}: {})", prelogin.auth_message(), prefix, server);

        let user = self.args.user.as_ref().map_or_else(
          || Text::new(&format!("{}:", prelogin.label_username())).prompt(),
          |user| Ok(user.to_owned()),
        )?;

        let password = self.obtain_password(prelogin)?;
        let password_cred = PasswordCredential::new(&user, &password);

        Ok(password_cred.into())
      }
    }
  }

  fn read_cookie_from_stdin(&self) -> anyhow::Result<Credential> {
    // If the cookie has been read from stdin, use it directly
    if let Some(cookie) = self.cookie_from_stdin.borrow().as_ref() {
      info!("Reusing the cookie read from standard input");
      return Credential::try_from(serde_json::from_str::<SamlAuthResult>(cookie)?);
    }

    info!("Reading cookie from standard input");

    let mut cookie = String::new();
    std::io::stdin().read_line(&mut cookie)?;

    // Considering that the gateway connection may fail even though the cookie read
    // from stdin is correct. It may retry the gateway connection, so we need to
    // save the cookie read from stdin to avoid reading stdin again.
    self.cookie_from_stdin.replace(Some(cookie.trim_end().to_owned()));

    let auth_result = serde_json::from_str::<SamlAuthResult>(cookie.trim_end()).context("Failed to parse auth data")?;
    Credential::try_from(auth_result)
  }

  fn obtain_password(&self, prelogin: &StandardPrelogin) -> anyhow::Result<String> {
    let password = if self.args.passwd_on_stdin {
      // If the password has been read from stdin, use it directly
      if let Some(password) = self.password_from_stdin.borrow().as_ref() {
        info!("Reusing the password read from standard input");
        return Ok(password.clone());
      }

      info!("Reading password from standard input");
      let mut input = String::new();
      std::io::stdin().read_line(&mut input)?;
      let password = input.trim_end().to_owned();
      // Considering that the gateway connection may fail even though the password read
      // from stdin is correct. It may retry the gateway connection, so we need to
      // save the password read from stdin to avoid reading stdin again.
      self.password_from_stdin.replace(Some(password.clone()));

      password
    } else {
      Password::new(&format!("{}:", prelogin.label_password()))
        .without_confirmation()
        .with_display_mode(PasswordDisplayMode::Masked)
        .prompt()?
    };

    Ok(password)
  }

  fn determine_hip_script(&self) -> (bool, Option<String>) {
    if let Some(hip) = &self.args.hip {
      return if hip.is_empty() {
        (true, None)
      } else {
        (true, Some(hip.clone()))
      };
    }

    (self.args.csd_wrapper.is_some(), self.args.csd_wrapper.clone())
  }

  fn determine_hip_user(&self) -> Option<String> {
    if let Some(hip_user) = &self.args.hip_user {
      return Some(hip_user.clone());
    }

    self.args.csd_user.clone()
  }
}

fn write_pid_file(path: &Path) {
  let pid = std::process::id();

  if let Err(err) = fs::write(path, pid.to_string()) {
    warn!("Failed to write PID file: {}", err);
  } else {
    info!("Wrote PID {} to {}", pid, path.display());
  }
}

/// Only that of this process: the file can belong to another one.
fn remove_pid_file(path: &Path) {
  let pid = std::process::id().to_string();
  if !fs::read_to_string(path).is_ok_and(|content| content == pid) {
    return;
  }
  info!("Removing PID file");
  if let Err(err) = fs::remove_file(path) {
    warn!("Failed to remove PID file: {}", err);
  }
}

fn get_uid(user: &Option<String>) -> anyhow::Result<u32> {
  if let Some(user) = user {
    get_user_by_name(user).map(|user| user.uid())
  } else {
    get_non_root_user().map_or_else(|_| Ok(0), |user| Ok(user.uid()))
  }
}

/// The tunnel refused the gateway's TLS certificate. Logging in again, or as
/// a gateway, would end the same way.
#[derive(Debug)]
struct TunnelCertRefused {
  gateway: String,
  hint: Option<&'static str>,
}

impl std::fmt::Display for TunnelCertRefused {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "the TLS certificate of {} failed verification", self.gateway)?;
    self.hint.map_or(Ok(()), |hint| write!(f, ". {hint}"))
  }
}

impl std::error::Error for TunnelCertRefused {}

/// The native engine cannot serve the gateway, and this is its line about it.
/// Another sign-in would end the same way.
#[derive(Debug)]
struct CannotServe(String);

impl std::fmt::Display for CannotServe {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for CannotServe {}

/// The tunnel never came up. The reason is the last error line of its engine.
#[derive(Debug)]
struct TunnelFailed {
  reason: String,
  /// Not when the smart card refused the PIN, or can have, nor when this
  /// machine is what failed.
  sign_in_can_help: bool,
}

impl std::fmt::Display for TunnelFailed {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.reason)
  }
}

impl std::error::Error for TunnelFailed {}

fn tunnel_cert_refused(gateway: &str, hint: Option<&'static str>) -> anyhow::Error {
  let gateway = gateway.to_string();
  anyhow::Error::new(TunnelCertRefused { gateway, hint }).context(PortalError::TlsError)
}

/// Whether a failed sign-in, or a tunnel that never came up, may fall back to
/// another way in. Not after a smart-card error: the fallback would use the
/// card again with the same PIN, and a card locks after a few wrong ones. Not
/// after a proxy that refused its login, with which an account does the same,
/// or that cannot be reached. Not after a protocol error or a failure of this
/// machine, on a gateway without a tunnel or on one that the engine cannot
/// serve or connect to through the proxy either: another sign-in ends the same
/// way.
fn may_fall_back(err: &anyhow::Error) -> bool {
  #[cfg(target_os = "linux")]
  if err.is::<proxy::ProxyRefused>() {
    return false;
  }
  TokenError::from_error(err).is_none()
    && !ProxyError::from_error(err).is_some_and(ProxyError::is_for_every_server)
    && !err.is::<ProtocolError>()
    && !err.is::<NonTunnelGateway>()
    && !err.is::<CannotServe>()
    && !err
      .downcast_ref::<TunnelFailed>()
      .is_some_and(|failed| !failed.sign_in_can_help)
}

/// A request that got no answer of the server, which says nothing about the
/// cookie it sent.
fn is_network_error(err: &anyhow::Error) -> bool {
  matches!(err.downcast_ref::<PortalError>(), Some(PortalError::NetworkError(_)))
    || ProxyError::from_error(err).is_some()
}

#[cfg(test)]
mod tests {
  use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
  };

  use gpapi::{
    clap::InfoLevelVerbosity,
    error::{CertificateReason, ProxyErrorKind, ServerTlsErrorKind, TokenErrorKind},
  };

  use super::*;

  #[test]
  fn a_smart_card_error_ends_the_connect_instead_of_falling_back() {
    let pin_incorrect = || TokenError::new(TokenErrorKind::PinIncorrect, "C_Login returned PinIncorrect");
    for err in [
      anyhow::Error::new(pin_incorrect()),
      anyhow::Error::new(PortalError::TlsError).context(pin_incorrect()),
      anyhow::Error::new(pin_incorrect()).context("gateway login failed"),
    ] {
      assert!(!may_fall_back(&err), "{err:?}");
    }
    assert!(may_fall_back(&anyhow::anyhow!("the gateway rejected the cookie")));
    assert!(may_fall_back(&anyhow::Error::new(PortalError::TlsError)));
  }

  #[derive(clap::Parser)]
  struct TestCli {
    #[command(flatten)]
    args: ConnectArgs,
  }

  pub(super) fn connect_args(args: &[&str]) -> Result<ConnectArgs, clap::Error> {
    use clap::Parser;
    TestCli::try_parse_from([&["gpclient"], args].concat()).map(|cli| cli.args)
  }

  #[cfg(not(target_os = "linux"))]
  #[test]
  fn there_is_no_engine_to_choose_on_other_systems() {
    assert!(connect_args(&["vpn.example.com"]).is_ok());
    assert!(connect_args(&["--engine", "openconnect", "vpn.example.com"]).is_err());
  }

  #[cfg(not(target_os = "linux"))]
  #[tokio::test]
  async fn a_proxy_is_an_error_on_other_systems() {
    let args = connect_args(&["--proxy", "http://127.0.0.1:9", "vpn.example.com"]).unwrap();
    let verbose = InfoLevelVerbosity::new(0, 0);
    let shared_args = SharedArgs {
      fix_openssl: false,
      ignore_tls_errors: false,
      verbose: &verbose,
    };
    let files = Files::default();
    let error = ConnectHandler::new(&args, &shared_args, &files).handle().await;
    assert!(error.unwrap_err().to_string().starts_with("--proxy needs "));
  }

  #[test]
  fn only_the_pid_file_of_this_process_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("gpclient.lock");
    write_pid_file(&path);
    assert!(path.exists());
    remove_pid_file(&path);
    assert!(!path.exists());

    let another = format!("{}0", std::process::id());
    fs::write(&path, &another).unwrap();
    remove_pid_file(&path);
    assert_eq!(fs::read_to_string(&path).unwrap(), another);
  }

  #[test]
  fn the_cookie_cache_is_off_unless_asked_for() {
    let path = |args: &[&str]| connect_args(args).unwrap().cookie_cache_path();

    assert_eq!(path(&["vpn.example.com"]), None);
    assert_eq!(
      path(&["--cookie-cache", "vpn.example.com"]),
      Some(cookie_store::cookie_path(None))
    );
    assert_eq!(
      path(&["--cookie-cache=/tmp/gp/cookie.json", "vpn.example.com"]),
      Some(PathBuf::from("/tmp/gp/cookie.json"))
    );
    assert_eq!(
      path(&["--cookie-file", "/tmp/gp/cookie.json", "vpn.example.com"]),
      Some(PathBuf::from("/tmp/gp/cookie.json"))
    );
    assert_eq!(path(&["--cookie-cache", "--cookie-on-stdin", "vpn.example.com"]), None);
    assert_eq!(path(&["--cookie-cache", "--no-cookie-cache", "vpn.example.com"]), None);
    assert!(connect_args(&["--cookie-cache=/a", "--cookie-file", "/b", "vpn.example.com"]).is_err());
  }

  #[test]
  fn a_protocol_error_or_a_gateway_without_a_tunnel_ends_the_connect() {
    assert!(!may_fall_back(&ProtocolError::InvalidGatewayLogin.into()));
    assert!(!may_fall_back(
      &anyhow::Error::new(ProtocolError::UnsupportedSamlBinding("ARTIFACT".into())).context("prelogin")
    ));
    assert!(!may_fall_back(
      &NonTunnelGateway {
        connection_type: "internal".into()
      }
      .into()
    ));
  }

  #[tokio::test]
  async fn only_a_request_without_an_answer_is_a_network_error() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
      .unwrap()
      .local_addr()
      .unwrap();
    let refused = reqwest::get(format!("http://{closed}/")).await.unwrap_err();
    assert!(is_network_error(
      &anyhow::Error::new(PortalError::NetworkError(refused)).context("cached login")
    ));

    let refused_by_the_proxy = ProxyError {
      proxy: "proxy.example.com:3128".to_string(),
      kind: ProxyErrorKind::LoginRefused,
    };
    assert!(is_network_error(&refused_by_the_proxy.into()));

    assert!(!is_network_error(&anyhow::anyhow!(
      "Gateway login error: Invalid cookie"
    )));
    assert!(!is_network_error(&anyhow::Error::new(PortalError::TlsError)));
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn no_test_uses_the_proxy_of_this_machine() {
    let tests = ["connect::tests::only_a_request_without_an_answer_is_a_network_error"];
    assert_eq!(gpapi::testing::connections_to_a_proxy_of_the_machine(&tests), 0);
  }

  #[test]
  fn refused_tunnel_certificate_suggests_ignoring_tls_errors_without_another_login() {
    let err = tunnel_cert_refused("vpn.example.com", None);
    assert_eq!(
      ServerTlsErrorKind::from_error(&err),
      Some(ServerTlsErrorKind::ServerCertificate(CertificateReason::Invalid))
    );
    assert!(err.root_cause().downcast_ref::<PortalError>().is_none());
    assert!(err.is::<TunnelCertRefused>());
  }

  /// A gateway login answer for a session of `mode`, with no user when
  /// `user` is empty.
  pub(super) fn jnlp(mode: &str, user: &str) -> String {
    let mut args = vec![""; 19];
    args[1] = "AUTHCOOKIE";
    args[3] = "vpn.example.com";
    args[4] = user;
    args[12] = mode;
    let args: String = args.iter().map(|arg| format!("<argument>{arg}</argument>")).collect();
    format!("<jnlp><application-desc>{args}</application-desc></jnlp>")
  }

  pub(super) fn answer(status: &str, body: &str) -> String {
    format!(
      "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
      body.len()
    )
  }

  /// A plain HTTP gateway that answers its connections in turn with
  /// `answers` and reports each request line.
  pub(super) fn serve(answers: Vec<String>) -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
      for answer in answers {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 4096];
        let line = loop {
          let n = stream.read(&mut buf).unwrap();
          request.extend_from_slice(&buf[..n]);
          let text = String::from_utf8_lossy(&request);
          let Some(end) = text.find("\r\n\r\n") else {
            assert!(n > 0, "request ended early");
            continue;
          };
          let length = text[..end]
            .lines()
            .find_map(|line| {
              line
                .to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(str::to_owned)
            })
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
          if n == 0 || request.len() >= end + 4 + length {
            break text.lines().next().unwrap_or_default().to_string();
          }
        };
        tx.send(line).unwrap();
        stream.write_all(answer.as_bytes()).unwrap();
      }
    });
    (address, rx)
  }

  /// What a connect with `--cookie-cache` makes of a cache whose gateway is
  /// at `gateway`, and whether the cache is still there afterwards.
  async fn cached_connect(gateway: &str) -> (Option<anyhow::Result<()>>, bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let args = connect_args(&[&format!("--cookie-cache={}", path.display()), "vpn.example.com"]).unwrap();
    let verbose = InfoLevelVerbosity::new(0, 0);
    let shared_args = SharedArgs {
      fix_openssl: false,
      ignore_tls_errors: false,
      verbose: &verbose,
    };
    let files = Files::default();
    let handler = ConnectHandler::new(&args, &shared_args, &files);
    let stored = cookie_store::StoredCookie::new(
      "vpn.example.com".to_string(),
      "alice".to_string(),
      handler.build_gp_params().host_id().to_string(),
      gateway.to_string(),
      AuthCookieCredential::new("alice", "user-auth", "prelogon-auth"),
    );
    cookie_store::save(&path, &stored).unwrap();

    let result = handler.try_cached_cookie("vpn.example.com").await;
    (result, path.exists())
  }

  #[tokio::test]
  async fn a_cached_cookie_the_gateway_cannot_be_reached_with_is_kept() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let (result, kept) = cached_connect(&format!("http://{closed}")).await;

    let err = result.unwrap().unwrap_err();
    assert!(is_network_error(&err), "{err:?}");
    assert!(kept);
  }

  #[tokio::test]
  async fn a_cached_cookie_the_gateway_refuses_is_cleared_for_a_fresh_sign_in() {
    let (gateway, requests) = serve(vec![answer("512 Custom", "Invalid Credential")]);
    let (result, kept) = cached_connect(&gateway).await;

    assert!(result.is_none());
    assert!(!kept);
    assert_eq!(requests.recv().unwrap(), "POST /ssl-vpn/login.esp HTTP/1.1");
  }

  #[tokio::test]
  async fn a_cached_login_to_a_gateway_without_a_tunnel_is_logged_out_and_falls_back() {
    let (gateway, requests) = serve(vec![answer("200 OK", &jnlp("internal", "alice")), answer("200 OK", "")]);
    let (result, kept) = cached_connect(&gateway).await;

    assert!(result.is_none());
    assert!(kept);
    assert_eq!(requests.recv().unwrap(), "POST /ssl-vpn/login.esp HTTP/1.1");
    assert_eq!(requests.recv().unwrap(), "POST /ssl-vpn/logout.esp HTTP/1.1");
  }

  #[tokio::test]
  async fn an_invalid_cached_login_answer_ends_the_connect_and_keeps_the_cache() {
    let (gateway, requests) = serve(vec![answer("200 OK", &jnlp("tunnel", "")), answer("200 OK", "")]);
    let (result, kept) = cached_connect(&gateway).await;

    let err = result.unwrap().unwrap_err();
    assert_eq!(err.downcast_ref(), Some(&ProtocolError::InvalidGatewayLogin));
    assert!(kept);
    assert_eq!(requests.recv().unwrap(), "POST /ssl-vpn/login.esp HTTP/1.1");
    assert_eq!(requests.recv().unwrap(), "POST /ssl-vpn/logout.esp HTTP/1.1");
  }
}
