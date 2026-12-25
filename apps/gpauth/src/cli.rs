use std::{path::PathBuf, sync::LazyLock};

use auth::{BrowserAuthenticator, auth_prelogin};
use clap::Parser;
use common::constants::GP_USER_AGENT;
use gpapi::{
  auth::{SamlAuthData, SamlAuthResult},
  clap::{Args, InfoLevelVerbosity, args::Os, handle_error},
  gp_params::{ClientOs, GpParams},
  logger,
  portal::PreloginBrowserMode,
  utils::{normalize_server, openssl},
};
use log::info;
use serde_json::json;
use tempfile::NamedTempFile;
use tunnel_types::{Proxy, proxy_credentials};

static VERSION: LazyLock<String> =
  LazyLock::new(|| format!("{} ({})", common::constants::VERSION, compile_time::date_str!()));

#[derive(Parser)]
#[command(
  version = VERSION.as_str(),
  author,
  about = "The authentication component for the GlobalProtect VPN client, supports the SSO authentication method.",
  help_template = "\
{before-help}{name} {version}
{author}

{about}

{usage-heading} {usage}

{all-args}{after-help}

See 'gpauth -h' for more information.
"
)]
struct Cli {
  #[arg(help = "The portal server to authenticate")]
  server: String,

  #[arg(long, help = "Treating the server as a gateway")]
  gateway: bool,

  #[arg(long, help = "The SAML authentication request")]
  saml_request: Option<String>,

  #[arg(long, default_value = GP_USER_AGENT, help = "The user agent to use")]
  user_agent: String,

  #[arg(long, default_value = "Linux")]
  os: Os,

  #[arg(long)]
  os_version: Option<String>,

  #[arg(long, help = "Get around the OpenSSL `unsafe legacy renegotiation` error")]
  fix_openssl: bool,

  #[arg(long, help = "Ignore TLS errors")]
  ignore_tls_errors: bool,

  #[arg(
    long,
    help = "Use external browser authentication. With no value, auto-select Chrome, Firefox, then system default. Use `default` for the system default browser, or the path to the browser executable",
    default_missing_value = "auto",
    num_args=0..=1
  )]
  browser: Option<String>,

  #[arg(
    long,
    value_name = "URL",
    help = "Ask the server for the SAML authentication request through this proxy: http://host:port or socks5://host:port, without a user name or password. It applies to that request alone: the browser follows its own proxy settings"
  )]
  proxy: Option<String>,

  #[arg(
    long,
    value_name = "PATH",
    requires = "proxy",
    help = "A file with the sign-in for --proxy, as the lines `username = ...` and `password = ...`. You or root must own it, and nobody else may have access to it (mode 600)"
  )]
  proxy_credentials: Option<PathBuf>,

  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

impl Args for Cli {
  fn fix_openssl(&self) -> bool {
    self.fix_openssl
  }

  fn ignore_tls_errors(&self) -> bool {
    self.ignore_tls_errors
  }
}

impl Cli {
  fn prepare_env(&self) -> anyhow::Result<Option<NamedTempFile>> {
    if self.fix_openssl {
      info!("Fixing OpenSSL environment");
      let file = openssl::fix_openssl_env()?;

      return Ok(Some(file));
    }

    Ok(None)
  }

  async fn run(&self) -> anyhow::Result<()> {
    if self.ignore_tls_errors {
      info!("TLS errors will be ignored");
    }

    let openssl_conf = self.prepare_env()?;

    let server = normalize_server(&self.server)?;
    let gp_params = self.build_gp_params(self.proxy()?);

    let auth_request = match self.saml_request.as_deref() {
      Some(auth_request) => auth_request.to_string(),
      None => auth_prelogin(&server, &gp_params).await?,
    };

    // Browser-only: the embedded webview SSO lives in the GUI (gp-client, its
    // own project), so gpauth never needs webkit. Defaults to the system browser.
    let browser = self.browser.as_deref().unwrap_or("default");
    let authenticator = BrowserAuthenticator::new(&auth_request, browser);
    let auth_result = authenticator.authenticate().await;
    print_auth_result(auth_result);

    // Keep the temp OpenSSL config alive until auth completes.
    drop(openssl_conf);
    Ok(())
  }

  /// Its credentials are read only for a request of gpauth's own: gpclient
  /// starts it as the user, who may not be able to read them.
  fn proxy(&self) -> anyhow::Result<Option<Proxy>> {
    let Some(url) = self.proxy.as_deref() else {
      return Ok(None);
    };
    let credentials = self
      .proxy_credentials
      .as_deref()
      .filter(|_| self.saml_request.is_none());
    proxy_credentials::from_options(url, credentials, uzers::get_effective_uid())
      .map(Some)
      .map_err(anyhow::Error::msg)
  }

  fn build_gp_params(&self, proxy: Option<Proxy>) -> GpParams {
    GpParams::builder()
      .user_agent(&self.user_agent)
      .client_os(ClientOs::from(&self.os))
      .os_version(self.os_version.clone())
      .ignore_tls_errors(self.ignore_tls_errors)
      .is_gateway(self.gateway)
      .prelogin_browser_mode(PreloginBrowserMode::External)
      .proxy(proxy)
      .build()
  }
}

fn init_logger(cli: &Cli) {
  logger::redacting_builder()
    .filter_level(cli.verbose.log_level_filter())
    .init();
}

pub async fn run() {
  let cli = Cli::parse();

  init_logger(&cli);
  info!("gpauth started: {}", *VERSION);

  if let Err(err) = cli.run().await {
    handle_error(err, &cli);
    std::process::exit(1);
  }
}

pub fn print_auth_result(auth_result: anyhow::Result<SamlAuthData>) {
  let auth_result = match auth_result {
    Ok(auth_data) => SamlAuthResult::Success(auth_data),
    Err(err) => SamlAuthResult::Failure(format!("{}", err)),
  };

  println!("{}", json!(auth_result));
}

#[cfg(test)]
mod tests {
  use std::{
    fs::Permissions,
    io::{Read, Write},
    net::{Shutdown, TcpListener},
    os::unix::fs::PermissionsExt,
    sync::mpsc,
    thread,
  };

  use gpapi::{
    error::{ProxyError, ProxyErrorKind},
    process::auth_launcher::SamlAuthLauncher,
    testing::{ProxyDoes, TestProxy},
  };
  use tunnel_types::ProxyKind;

  use super::*;

  fn parse(launcher: &SamlAuthLauncher) -> Cli {
    let args = launcher.args();
    Cli::try_parse_from(std::iter::once("gpauth").chain(args.iter().copied()))
      .unwrap_or_else(|err| panic!("gpauth refuses {args:?}: {err}"))
  }

  #[test]
  fn gpauth_takes_every_argument_gpclient_starts_it_with() {
    let launcher = SamlAuthLauncher::new("vpn.example.com")
      .gateway(true)
      .saml_request("<html>SAML</html>")
      .user_agent("PAN GlobalProtect")
      .os("Windows")
      .os_version(Some("Microsoft Windows 11 Pro , 64-bit"))
      .fix_openssl(true)
      .ignore_tls_errors(true)
      .browser(Some("default"))
      .verbose(Some("-vv"));
    let cli = parse(&launcher);
    assert_eq!(cli.server, "vpn.example.com");
    assert!(cli.gateway && cli.fix_openssl && cli.ignore_tls_errors);
    assert_eq!(cli.saml_request.as_deref(), Some("<html>SAML</html>"));
    assert_eq!(cli.user_agent, "PAN GlobalProtect");
    assert_eq!(cli.os.as_str(), "Windows");
    assert_eq!(cli.os_version.as_deref(), Some("Microsoft Windows 11 Pro , 64-bit"));
    assert_eq!(cli.browser.as_deref(), Some("default"));

    let plain = SamlAuthLauncher::new("vpn.example.com");
    assert_eq!(plain.args(), ["vpn.example.com"]);
    let cli = parse(&plain);
    assert!(!cli.gateway && cli.browser.is_none());
    assert!(cli.proxy().unwrap().is_none());
  }

  fn cli(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(["gpauth", "portal.gp-proxy.test"].iter().chain(args))
  }

  /// A file of this user with `text` and `mode`.
  fn credentials(text: &str, mode: u32) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(text.as_bytes()).unwrap();
    file.as_file().set_permissions(Permissions::from_mode(mode)).unwrap();
    file
  }

  #[tokio::test]
  async fn the_prelogin_goes_through_the_proxy_with_the_login_of_the_file() {
    let (requests, seen) = mpsc::channel();
    let portal = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = portal.local_addr().unwrap();
    thread::spawn(move || {
      for stream in portal.incoming() {
        let mut stream = stream.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
          let mut byte = [0];
          stream.read_exact(&mut byte).unwrap();
          head.extend(byte);
        }
        requests.send(stream.peer_addr().unwrap()).unwrap();
        // It reads no body, which a close would answer with a reset.
        let body = "<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>\
                    <saml-request>aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20v</saml-request></prelogin-response>";
        let length = body.len();
        write!(
          stream,
          "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
        )
        .unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let _ = std::io::copy(&mut stream, &mut std::io::sink());
      }
    });
    let file = credentials("username = zoë\npassword = a = b # c%41\n", 0o600);
    let path = file.path().to_str().unwrap();
    // The name exists for the proxy alone.
    let server = format!("http://portal.gp-proxy.test:{}", address.port());
    for (kind, scheme) in [(ProxyKind::Http, "http"), (ProxyKind::Socks5, "socks5")] {
      let proxy = TestProxy::start(kind, Some("zoë:a = b # c%41"), address, ProxyDoes::Connects);
      let url = format!("{scheme}://{}", proxy.setting(None).address());
      let cli = cli(&["--proxy", &url, "--proxy-credentials", path]).unwrap();
      let gp_params = cli.build_gp_params(cli.proxy().unwrap());
      let request = auth_prelogin(&server, &gp_params).await.unwrap();
      assert_eq!(request, "https://idp.example.com/");
      assert!(proxy.opened(seen.recv().unwrap()));

      let cli = self::cli(&["--proxy", &url]).unwrap();
      let refused = auth_prelogin(&server, &cli.build_gp_params(cli.proxy().unwrap())).await;
      let refused = refused.unwrap_err();
      assert_eq!(
        ProxyError::from_error(&refused).map(|failed| failed.kind),
        Some(ProxyErrorKind::LoginRequired),
        "{refused:#}"
      );
      assert!(seen.try_recv().is_err());
    }
  }

  #[test]
  fn a_proxy_that_cannot_be_used_is_an_error_that_does_not_repeat_it() {
    let open = credentials("username = alice\npassword = hunter2-pw\n", 0o644);
    let open = open.path().to_str().unwrap();
    let url = "http://proxy.example.com:3128";
    for (args, why) in [
      (
        &["--proxy", "http://alice:hunter2-pw@proxy.example.com:3128"][..],
        "Cannot use --proxy: ",
      ),
      (
        &["--proxy", "https://hunter2-pw.example.com:3128"],
        "Cannot use --proxy: ",
      ),
      // Wrong whoever makes the request.
      (
        &["--proxy", "hunter2-pw", "--saml-request", "SAML"],
        "Cannot use --proxy: ",
      ),
      (&["--proxy", url, "--proxy-credentials", open], open),
      (
        &["--proxy", url, "--proxy-credentials", "/nonexistent/file"],
        "/nonexistent/file",
      ),
    ] {
      let error = format!("{:?}", cli(args).unwrap().proxy().unwrap_err());
      assert!(error.contains(why), "{args:?}: {error}");
      assert!(
        !error.contains("hunter2-pw") && !error.contains("alice"),
        "{args:?}: {error}"
      );
    }
    assert!(
      cli(&["--proxy-credentials", open]).is_err(),
      "they are for --proxy alone"
    );

    // gpclient made the request, as root, so gpauth needs no login for it.
    let args = [
      "--saml-request",
      "SAML",
      "--proxy",
      url,
      "--proxy-credentials",
      "/nonexistent/file",
    ];
    let proxy = cli(&args).unwrap().proxy().unwrap().unwrap();
    assert!(proxy.login().is_none());
  }

  #[test]
  fn the_help_says_that_the_browser_does_not_use_the_proxy() {
    let help = <Cli as clap::CommandFactory>::command().render_long_help().to_string();
    assert!(help.contains("the browser follows its own proxy settings"), "{help}");
  }
}
