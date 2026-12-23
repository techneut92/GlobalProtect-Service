//! `gpclient connect` on both engines, against gp-testgw on loopback. Most
//! tests run it as a process of its own, which is this test program again with
//! files of the test in the place of the machine's. A program takes the place
//! of the tunnel interface, so none of them needs any rights.

use std::{
  env,
  ffi::OsString,
  fs::{self, File},
  io::Write,
  os::{
    fd::FromRawFd,
    unix::{fs::PermissionsExt, net::UnixDatagram, process::parent_id},
  },
  path::{Path, PathBuf},
  process::{Child, Command, ExitStatus, Stdio},
  sync::Arc,
  thread,
  time::{Duration, Instant},
};

use gp_testgw::{Certificates, Device, Gateway, Parts, RequestKind, Setup, scenario::DeviceKnobs};
use gpapi::{
  clap::InfoLevelVerbosity,
  credential::{AuthCookieCredential, Credential, PasswordCredential},
  error::TokenErrorKind,
  portal::prelogin,
  testing::{Issued, TestCard, issue},
};
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion};
use tempfile::TempDir;
use tunnel_types::testing::ways;

use super::*;
use crate::cli;

/// Longer than anything here takes, on a machine that is busy too.
const LONG: Duration = Duration::from_secs(60);

/// Secrets in the arguments of a client.
const KEY_PASSWORD: &str = "S3cr3t-passphrase";
const PIN: &str = "97531864";

/// Waits until `found` gives something, or panics with what `explain` gives.
fn wait<T>(what: &str, explain: impl Fn() -> String, mut found: impl FnMut() -> Option<T>) -> T {
  let deadline = Instant::now() + LONG;
  loop {
    if let Some(value) = found() {
      return value;
    }
    assert!(Instant::now() < deadline, "waited too long for {what}: {}", explain());
    thread::sleep(Duration::from_millis(5));
  }
}

/// Not a test: the client of the others, which start it with its arguments
/// after `--`. Its lock file and its `tunnel.conf` are in `GPCLIENT_TEST_ROOT`.
#[test]
#[ignore = "the client of other tests, which start it"]
fn the_client() {
  let Some(root) = env::var_os("GPCLIENT_TEST_ROOT").map(PathBuf::from) else {
    return;
  };
  let args = env::args_os().skip_while(|arg| arg != "--").skip(1);
  let args = [OsString::from("gpclient")].into_iter().chain(args);
  let files = files_in(&root);
  let runtime = tokio::runtime::Runtime::new().unwrap();
  runtime.block_on(cli::run_with(args, &files));
}

fn files_in(root: &Path) -> Files {
  Files {
    lock: root.join("gpclient.lock"),
    settings: Anchor {
      root: root.to_owned(),
      owner: uzers::get_effective_uid(),
    },
  }
}

/// Makes `text` the `tunnel.conf` below `root`.
fn write_settings(root: &Path, text: &str) {
  let directory = root.join("etc/gpservice");
  fs::create_dir_all(&directory).unwrap();
  let file = directory.join("tunnel.conf");
  fs::write(&file, text).unwrap();
  for (path, mode) in [(root.join("etc"), 0o755), (directory, 0o755), (file, 0o644)] {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
  }
}

/// Not a test: the program that `--script-tun` starts. It pings through the
/// tunnel, and keeps its PID and the count of its answers in files. At
/// `GPCLIENT_TEST_ANSWERS` answers it ends, which ends the tunnel too.
#[test]
#[ignore = "the program of other tests, which start it"]
fn the_program() {
  let Some(directory) = env::var_os("GPCLIENT_TEST_PROGRAM").map(PathBuf::from) else {
    return;
  };
  let enough = env::var("GPCLIENT_TEST_ANSWERS").map_or(usize::MAX, |count| count.parse().unwrap());
  fs::write(directory.join("program"), std::process::id().to_string()).unwrap();
  let fd = env::var("VPNFD").unwrap().parse().unwrap();
  // SAFETY: the engine gave it for this program alone.
  let tun = unsafe { UnixDatagram::from_raw_fd(fd) };
  let knobs = DeviceKnobs {
    interval: Duration::from_millis(5),
    ..DeviceKnobs::default()
  };
  let device = Device::start(tun, Instant::now(), &knobs).unwrap();
  let (parent, end) = (parent_id(), Instant::now() + LONG);
  let mut answers = 0;
  while answers < enough && parent_id() == parent && Instant::now() < end {
    thread::sleep(Duration::from_millis(5));
    answers = device.log().answers.len();
    fs::write(directory.join("answers"), answers.to_string()).unwrap();
  }
}

/// The command that starts [`the_program`] with `directory`.
fn program(directory: &Path, answers: Option<usize>) -> String {
  let me = env::current_exe().unwrap();
  let answers = answers.map_or(String::new(), |answers| format!("GPCLIENT_TEST_ANSWERS={answers} "));
  format!(
    "{answers}GPCLIENT_TEST_PROGRAM='{0}' exec '{1}' --ignored --exact connect::engine_tests::the_program \
     > '{0}/program-output' 2>&1",
    directory.display(),
    me.display()
  )
}

/// `gpclient connect`, as a process.
struct Client {
  root: TempDir,
  child: Child,
}

struct Ended {
  status: ExitStatus,
  output: String,
}

impl Client {
  /// Connects to the gateway at `url` with a password, `args` and the text of
  /// a `tunnel.conf`. `ca` is trusted in the place of the system's store.
  fn start(url: &str, args: &[&str], settings: Option<&str>, ca: Option<&Issued>) -> Client {
    let root = tempfile::tempdir().unwrap();
    if let Some(settings) = settings {
      write_settings(root.path(), settings);
    }
    let output = File::create(root.path().join("output")).unwrap();
    let program = program(root.path(), None);
    let mut all = vec!["connect", url, "--as-gateway", "--user", "jdoe", "--passwd-on-stdin"];
    all.extend(["--script-tun", "--script", &program]);
    all.extend(args);
    let mut command = Command::new(env::current_exe().unwrap());
    if let Some(ca) = ca {
      let file = root.path().join("ca.pem");
      fs::write(&file, ca.cert.to_pem().unwrap()).unwrap();
      command.env("SSL_CERT_FILE", file).env_remove("SSL_CERT_DIR");
    } else {
      all.insert(0, "--ignore-tls-errors");
    }
    let mut child = command
      .args([
        "--ignored",
        "--exact",
        "--nocapture",
        "connect::engine_tests::the_client",
        "--",
      ])
      .args(all)
      .env("GPCLIENT_TEST_ROOT", root.path())
      .stdin(Stdio::piped())
      .stdout(output.try_clone().unwrap())
      .stderr(output)
      .spawn()
      .unwrap();
    child.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    Client { root, child }
  }

  fn read(&self, name: &str) -> String {
    fs::read_to_string(self.root.path().join(name)).unwrap_or_default()
  }

  fn wait<T>(&self, what: &str, found: impl FnMut() -> Option<T>) -> T {
    wait(what, || self.read("output"), found)
  }

  /// Waits for some answers through the tunnel.
  fn up(&self) {
    self.wait("answers through the tunnel", || {
      (self.read("answers").parse().unwrap_or(0) >= 5).then_some(())
    });
  }

  fn program(&self) -> libc::pid_t {
    self.read("program").parse().unwrap()
  }

  fn ended(mut self) -> Ended {
    let deadline = Instant::now() + LONG;
    let status = loop {
      if let Some(status) = self.child.try_wait().unwrap() {
        break status;
      }
      assert!(
        Instant::now() < deadline,
        "the client did not end: {}",
        self.read("output")
      );
      thread::sleep(Duration::from_millis(5));
    };
    let output = self.read("output");
    assert!(!self.root.path().join("gpclient.lock").exists(), "{output}");
    for secret in ["secret", "0123456789abcdef", KEY_PASSWORD, PIN] {
      assert!(!output.contains(secret), "{output}");
    }
    Ended { status, output }
  }
}

impl Drop for Client {
  /// A failed test leaves no client behind.
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

/// Sends `signal` to a process that this test, or its client, has started and
/// that runs.
fn signal(pid: libc::pid_t, signal: libc::c_int) {
  // SAFETY: kill only takes numbers.
  assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}

fn acceptor(issued: &Issued) -> SslAcceptorBuilder {
  let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
  acceptor.set_private_key(&issued.key).unwrap();
  acceptor.set_certificate(&issued.cert).unwrap();
  acceptor
}

/// A gateway that signs in, and whose connection `n` has the TLS side
/// `make(n)`. The first two connections are those of the sign-in.
fn gateway(make: impl Fn(usize) -> SslAcceptorBuilder + Send + Sync + 'static) -> Gateway {
  let parts = Parts {
    acceptor: Some(Arc::new(move |conn| make(conn).build())),
    ..Parts::default()
  };
  Gateway::with_parts(Setup::tls_only().sign_in(), parts)
}

#[test]
fn either_engine_carries_the_tunnel_until_a_signal_and_logs_out() {
  let cases: [(&[&str], Option<&str>, &str, libc::c_int); 6] = [
    (
      &[],
      None,
      "native (from the default), rekey gateway (from the default)",
      libc::SIGINT,
    ),
    (
      &[],
      Some("engine = openconnect\ngateways = 127.0.0.1"),
      "openconnect (from tunnel.conf)",
      libc::SIGINT,
    ),
    (
      &["--engine", "openconnect"],
      Some("engine = native"),
      "openconnect (from the command line)",
      libc::SIGTERM,
    ),
    (
      &["--engine", "native"],
      None,
      "native (from the command line), rekey gateway (from the default)",
      libc::SIGINT,
    ),
    (
      &[],
      Some("engine = native\ngateways = 127.0.0.1\nrekey = lifetime"),
      "native (from tunnel.conf), rekey lifetime (from tunnel.conf)",
      libc::SIGTERM,
    ),
    (
      &["--engine", "native"],
      Some("native = off"),
      "openconnect (from native = off in tunnel.conf)",
      libc::SIGINT,
    ),
  ];
  thread::scope(|scope| {
    for (args, settings, choice, end) in cases {
      scope.spawn(move || {
        let gateway = Gateway::start(Setup::default().sign_in());
        let client = Client::start(&gateway.url(), args, settings, None);
        client.up();
        assert_eq!(client.read("gpclient.lock"), client.child.id().to_string());
        assert_eq!(gateway.records().count(RequestKind::Logout), 0);
        let program = client.program();
        signal(client.child.id().try_into().unwrap(), end);
        let ended = client.ended();
        assert!(ended.status.success(), "{choice}: {}", ended.output);

        let chosen: Vec<_> = ended
          .output
          .lines()
          .filter_map(|line| line.split_once("Tunnel engine "))
          .map(|(_, choice)| choice)
          .collect();
        assert_eq!(chosen, [choice], "{}", ended.output);
        let native = ended.output.contains("ENGINE: native");
        assert_eq!(native, choice.starts_with("native"), "{}", ended.output);
        let advice = ended.output.matches("openconnect will be removed soon").count();
        assert_eq!(advice, usize::from(!native), "{}", ended.output);
        wait("the end of the program", String::new, || {
          (!Path::new(&format!("/proc/{program}")).exists()).then_some(())
        });
        let records = gateway.records();
        assert_eq!(records.count(RequestKind::Logout), 1, "{choice}");
        assert_eq!(records.configs.len(), 1);
        assert_eq!(records.violations, <[String; 0]>::default());
        assert!(records.data().count() >= 5);
      });
    }
  });
}

/// A gateway that signs in, with one suite for the tunnel, for a certificate of
/// another key. So it refuses the tunnel's hello, whichever engine sends it.
fn gateway_without_a_common_suite() -> Gateway {
  let certificates = Certificates::issue();
  gateway(move |conn| {
    let mut acceptor = acceptor(&certificates.valid);
    if conn == 2 {
      acceptor.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
      acceptor.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256").unwrap();
    }
    acceptor
  })
}

#[test]
fn a_gateway_the_engine_cannot_serve_is_an_error_with_its_line() {
  let start = |engine| {
    let gateway = gateway_without_a_common_suite();
    let client = Client::start(&gateway.url(), &["--engine", engine], None, None);
    (client.ended(), gateway.records())
  };

  let (ended, records) = start("native");
  assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
  let line = ended
    .output
    .lines()
    .find_map(|line| line.strip_prefix("Error: The native tunnel engine cannot serve this gateway: "))
    .unwrap_or_else(|| panic!("no such line in {}", ended.output));
  let (reason, advice) = line.split_once(". ").unwrap();
  assert!(!reason.is_empty());
  assert_eq!(
    advice,
    "To connect, use --engine openconnect, or leave out --engine and set engine = openconnect in \
     /etc/gpservice/tunnel.conf, with this gateway in its gateways line if there is one"
  );
  assert!(!ended.output.contains("in the app"), "{}", ended.output);
  // The prelogin, the login and the logout: no other sign-in, and no other
  // engine.
  assert_eq!(
    records.requests_per_connection(),
    [
      vec![RequestKind::Other],
      vec![RequestKind::Other],
      vec![],
      vec![RequestKind::Logout]
    ]
  );

  // openconnect's failure of the same handshake stays the success it was.
  let (ended, records) = start("openconnect");
  assert!(ended.status.success(), "{}", ended.output);
  assert!(!ended.output.contains("Error:"), "{}", ended.output);
  assert_eq!(records.count(RequestKind::Getconfig), 0);
}

/// Neither a request nor the tunnel goes past the proxy of `tunnel.conf`,
/// which cannot be used yet.
#[test]
fn a_machine_with_a_proxy_gets_no_connection() {
  let gateway = gateway_without_a_common_suite();
  for (settings, why) in [
    (
      "engine = native\nproxy = http://proxy.example.com:3128\n",
      "this version cannot connect through one yet",
    ),
    (
      "engine = native\nproxy = proxy.example.com:3128\n",
      "it does not start with http:// or socks5://",
    ),
  ] {
    let ended = Client::start(&gateway.url(), &[], Some(settings), None).ended();
    assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
    let line = format!("Error: Cannot use the proxy in /etc/gpservice/tunnel.conf: {why}\n");
    assert!(ended.output.contains(&line), "{}", ended.output);
    assert!(!ended.output.contains("proxy.example.com"), "{}", ended.output);
    assert_eq!(gateway.records().requests_per_connection().len(), 0);
  }

  // The same file without the line gets as far as the engine.
  let ended = Client::start(&gateway.url(), &[], Some("engine = native\n"), None).ended();
  assert!(ended.output.contains("cannot serve this gateway"), "{}", ended.output);
  assert!(gateway.records().requests_per_connection().len() >= 3);
}

#[test]
fn a_refused_certificate_is_an_error_and_another_end_is_none_on_both_engines() {
  let ca = Arc::new(issue("Test CA", (-1, 30), None, true));
  let own = Arc::new(issue("localhost", (-1, 30), Some(&ca), false));
  let unknown = Arc::new(issue("localhost", (-1, 30), None, false));
  thread::scope(|scope| {
    for (engine, refused) in [
      ("openconnect", true),
      ("native", true),
      ("openconnect", false),
      ("native", false),
    ] {
      let (ca, own, unknown) = (&ca, Arc::clone(&own), Arc::clone(&unknown));
      scope.spawn(move || {
        let gateway = gateway(move |conn| acceptor(if refused && conn >= 2 { &unknown } else { &own }));
        let url = format!("https://localhost:{}", gateway.port());
        // Without a certificate these two have no effect.
        let key = format!("pkcs11:id=%01?pin-value={PIN}");
        let args = ["--engine", engine, "--key-password", KEY_PASSWORD, "--sslkey", &key];
        let client = Client::start(&url, &args, None, Some(ca));
        if refused {
          let ended = client.ended();
          assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
          let line = format!("the TLS certificate of {url} failed verification");
          assert!(ended.output.contains(&line), "{}", ended.output);
          assert!(ended.output.contains(" --ignore-tls-errors ...\n"), "{}", ended.output);
          assert_eq!(gateway.records().configs.len(), 0);
          return;
        }
        client.up();
        signal(client.program(), libc::SIGKILL);
        let ended = client.ended();
        assert!(ended.status.success(), "{engine}: {}", ended.output);
        assert!(!ended.output.contains("Error:"), "{engine}: {}", ended.output);
      });
    }
  });
}

/// The files of a connect in this process.
fn own_files() -> (TempDir, Files) {
  let root = tempfile::tempdir().unwrap();
  let files = files_in(root.path());
  (root, files)
}

/// A sign-in with the cached cookie that gets no tunnel is followed by a fresh
/// one, but that would not help here.
#[tokio::test(flavor = "multi_thread")]
async fn no_fresh_sign_in_follows_a_cached_one_to_a_gateway_the_engine_cannot_serve() {
  for served in [false, true] {
    let gateway = gateway_without_a_common_suite();
    let (root, files) = own_files();
    let (url, cache, script) = (
      gateway.url(),
      root.path().join("cookie.json"),
      root.path().join("script"),
    );
    // The connect that the engine can serve fails for its script.
    File::create(&script).unwrap();
    let script = if served { script.to_str().unwrap() } else { "true" };
    let cache_option = format!("--cookie-cache={}", cache.display());
    let args = [
      &cache_option,
      "--engine",
      "native",
      "-S",
      "-s",
      script,
      "vpn.example.com",
    ];
    let args = tests::connect_args(&args).unwrap();
    let verbose = InfoLevelVerbosity::new(0, 0);
    let shared_args = SharedArgs {
      fix_openssl: false,
      ignore_tls_errors: true,
      verbose: &verbose,
    };
    let handler = ConnectHandler::new(&args, &shared_args, &files);
    let params = handler.build_gp_params();
    let stored = cookie_store::StoredCookie::new(
      "vpn.example.com".to_owned(),
      "jdoe".to_owned(),
      params.host_id().to_owned(),
      url.clone(),
      AuthCookieCredential::new("jdoe", "user-auth", "prelogon-auth"),
    );
    cookie_store::save(&cache, &stored).unwrap();

    prelogin(&url, &params).await.unwrap();
    let result = handler.try_cached_cookie("vpn.example.com").await;
    if served {
      assert!(result.is_none(), "{result:?}");
    } else {
      let error = result.unwrap().unwrap_err();
      assert!(error.is::<CannotServe>(), "{error:?}");
    }
    assert!(cache.exists());
    assert_eq!(gateway.records().connections.len(), if served { 3 } else { 4 });
  }
}

/// A card locks after a few wrong PINs.
#[tokio::test(flavor = "multi_thread")]
async fn a_pin_the_card_refuses_to_the_tunnel_is_given_once() {
  for refused in [true, false] {
    let certificates = Certificates::issue();
    let gateway = gateway(move |_| {
      let mut acceptor = acceptor(&certificates.valid);
      let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
      acceptor.set_verify_callback(mode, |_, _| true);
      acceptor
    });
    let (root, files) = own_files();
    let card = TestCard::insert();
    let (url, program) = (gateway.url(), program(root.path(), Some(5)));
    // Before the PIN of the URI, as in the sign-in.
    let uri = format!("{}?pin-value=0000", card.uri());
    let args = [
      url.as_str(),
      "--as-gateway",
      "--engine",
      "native",
      "--certificate",
      &uri,
    ];
    let args = [&args[..], &["--key-password", TestCard::PIN, "-S", "-s", &program]].concat();
    let args = tests::connect_args(&args).unwrap();
    let verbose = InfoLevelVerbosity::new(0, 0);
    let shared_args = SharedArgs {
      fix_openssl: false,
      ignore_tls_errors: true,
      verbose: &verbose,
    };
    let handler = ConnectHandler::new(&args, &shared_args, &files);
    handler.latest_key_password.replace(args.key_password.clone());

    let params = handler.build_gp_params();
    prelogin(&url, &params).await.unwrap();
    let credential = Credential::from(PasswordCredential::new("jdoe", "secret"));
    let session = handler.login_gateway(&url, &credential, &params, None).await.unwrap();
    let before = card.pins_given();
    if refused {
      card.change_pin();
    }
    handler.connect_gateway(&url, &url, session, None, false).await.unwrap();
    let records = gateway.records();
    if refused {
      assert_eq!(card.pins_given(), before + 1);
      assert_eq!(records.connections.len(), 2, "the tunnel connected without the card");
    } else {
      assert_eq!(card.pins_given(), before, "the card was still logged in with this PIN");
      assert!(records.data().count() >= 5);
    }
    assert!(!files.lock.exists());
  }
}

/// The login that extends a session gives the card the PIN again, beside the
/// tunnel.
#[tokio::test]
async fn an_extension_and_the_tunnel_share_a_refused_pin() {
  use crate::session::extend;
  use gpapi::gateway::SessionContext;

  let closed = std::net::TcpListener::bind("127.0.0.1:0")
    .unwrap()
    .local_addr()
    .unwrap();
  let url = format!("https://{closed}");
  let tunnel = || {
    let network = gpst::Network::Script {
      program: "true".to_owned(),
    };
    let spec = gpst::Spec::new(&url, "authcookie=x&user=jdoe", network);
    Tunnel::Native(gpst::Tunnel::new(spec).unwrap().into())
  };
  let context = |card: &TestCard| {
    let params = GpParams::builder()
      .certificate(card.uri())
      .key_password(TestCard::PIN.to_owned())
      .ignore_tls_errors(true)
      .build();
    let auth = SessionExtensionAuth::new(PasswordCredential::new("jdoe", "secret").into(), params);
    let args = gpapi::session::SessionRequestArgs::new("authcookie=x&user=jdoe".to_owned());
    SessionContext::new(url.clone(), url.clone(), args).with_extension_auth(auth)
  };
  let kind = |error: &anyhow::Error| TokenError::from_error(error).map(|error| error.kind);
  let incorrect = Some(TokenErrorKind::PinIncorrect);

  // Another failure says nothing of the PIN.
  let (card, link) = (TestCard::insert(), tunnel());
  let failed = extend(&context(&card), &link).await.unwrap_err();
  assert_eq!((kind(&failed), link.refused_pin()), (None, None), "{failed:?}");
  assert_eq!(card.pins_given(), 1);

  card.change_pin();
  for _ in 0..2 {
    let failed = extend(&context(&card), &link).await.unwrap_err();
    assert_eq!(
      (kind(&failed), link.refused_pin()),
      (incorrect, incorrect),
      "{failed:?}"
    );
    assert_eq!(card.pins_given(), 2);
  }

  // What the tunnel met first.
  let (card, link) = (TestCard::insert(), tunnel());
  link.note_refused_pin(&TokenError::new(TokenErrorKind::PinIncorrect, "C_Login failed").into());
  let failed = extend(&context(&card), &link).await.unwrap_err();
  assert_eq!(kind(&failed), incorrect);
  assert_eq!(card.pins_given(), 0);
}

#[test]
fn the_engine_follows_the_option_then_the_file_then_the_default() {
  use Engine::{Native, Openconnect};
  use tunnel_types::settings_file::Source;

  for (option, settings, engine, from) in [
    (None, None, Native, Source::Default),
    (None, Some("rekey = off"), Native, Source::Default),
    (None, Some("engine = openconnect"), Openconnect, Source::File),
    (
      None,
      Some("engine = openconnect\ngateways = vpn.example.com"),
      Openconnect,
      Source::File,
    ),
    (
      None,
      Some("engine = openconnect\ngateways = other.example.com"),
      Native,
      Source::NotListed,
    ),
    (None, Some("engine = quantum"), Native, Source::Default),
    (Some("native"), None, Native, Source::CommandLine),
    (
      Some("native"),
      Some("engine = openconnect"),
      Native,
      Source::CommandLine,
    ),
    (
      Some("openconnect"),
      Some("engine = native"),
      Openconnect,
      Source::CommandLine,
    ),
    (Some("native"), Some("native = off"), Openconnect, Source::NativeOff),
    (
      None,
      Some("native = off\nengine = native"),
      Openconnect,
      Source::NativeOff,
    ),
  ] {
    let choice = with_engine(option, settings, |handler| {
      handler.choose_engine("https://vpn.example.com:4443")
    });
    assert_eq!(
      (choice.engine, choice.engine_from),
      (engine, from),
      "{option:?} {settings:?}"
    );
  }
  assert!(tests::connect_args(&["--engine", "quantum", "portal.example.com"]).is_err());
}

/// What `with` gives for a handler with `option` as its `--engine`, on a
/// machine with `settings` as its `tunnel.conf`.
fn with_engine<T>(option: Option<&str>, settings: Option<&str>, with: impl FnOnce(&ConnectHandler) -> T) -> T {
  let (root, files) = own_files();
  if let Some(settings) = settings {
    write_settings(root.path(), settings);
  }
  let option = option.map_or(vec![], |engine| vec!["--engine", engine]);
  let args = tests::connect_args(&[&option[..], &["portal.example.com"]].concat()).unwrap();
  let verbose = InfoLevelVerbosity::new(0, 0);
  let shared_args = SharedArgs {
    fix_openssl: false,
    ignore_tls_errors: false,
    verbose: &verbose,
  };
  with(&ConnectHandler::new(&args, &shared_args, &files))
}

/// Not again for the second tunnel of the same connect.
#[test]
fn a_connect_on_openconnect_gets_its_advice_once() {
  for way in ways("vpn.example.com") {
    let option = way.asked.map(|engine| engine.to_string());
    let (engine, warnings) = with_engine(option.as_deref(), way.file.as_deref(), |handler| {
      let choice = handler.choose_engine("https://vpn.example.com:4443");
      let advice = [(); 2].into_iter().filter_map(|()| handler.new_advice(&choice));
      (
        choice.engine,
        advice.map(|advice| advice.to_string()).collect::<Vec<_>>(),
      )
    });
    assert_eq!(engine, way.engine, "{:?} {option:?}", way.file);
    assert_eq!(warnings, way.in_gpclient, "{:?} {option:?}", way.file);
  }
}
