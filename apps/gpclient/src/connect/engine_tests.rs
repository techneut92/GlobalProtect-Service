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
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  thread,
  time::{Duration, Instant},
};

use gp_testgw::{
  Answer, Certificates, Conns, Device, Fault, Gateway, Parts, RequestKind, Setup, scenario::DeviceKnobs,
};
use gpapi::{
  clap::InfoLevelVerbosity,
  credential::{AuthCookieCredential, Credential, PasswordCredential},
  error::TokenErrorKind,
  portal::prelogin,
  testing::{Issued, TestCard, issue},
};
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion};
use tempfile::TempDir;
use tunnel_types::{settings_file::Anchor, testing::ways};

use super::*;
use crate::cli;

mod through_a_proxy;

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
    let ca = ca.map(|ca| ca.cert.to_pem().unwrap());
    Client::start_in(root, url, args, ca.as_deref())
  }

  /// The same with the files of the machine in `root`, and `ca` in PEM.
  fn start_in(root: TempDir, url: &str, args: &[&str], ca: Option<&[u8]>) -> Client {
    Client::start_at(root, &[&[url, "--as-gateway"], args].concat(), ca)
  }

  /// The same with the server among `args`.
  fn start_at(root: TempDir, args: &[&str], ca: Option<&[u8]>) -> Client {
    let output = File::create(root.path().join("output")).unwrap();
    let program = program(root.path(), None);
    let mut all = vec!["connect", "--user", "jdoe", "--passwd-on-stdin"];
    all.extend(["--script-tun", "--script", &program]);
    all.extend(args);
    let mut command = Command::new(env::current_exe().unwrap());
    if let Some(ca) = ca {
      let file = root.path().join("ca.pem");
      fs::write(&file, ca).unwrap();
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
    assert!(!self.root.path().join("gpclient.lock").is_file(), "{output}");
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
      "native (from the default), rekey on-loss (from the default)",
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
      "native (from the command line), rekey on-loss (from the default)",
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
        assert!(!ended.output.to_lowercase().contains("proxy"), "{}", ended.output);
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

  // openconnect does not tell this from another failure of the handshake.
  let (ended, records) = start("openconnect");
  assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
  assert!(ended.output.contains("\nError: "), "{}", ended.output);
  assert!(!ended.output.contains("cannot serve"), "{}", ended.output);
  let counts = [RequestKind::Other, RequestKind::Getconfig, RequestKind::Logout].map(|kind| records.count(kind));
  assert_eq!(counts, [2, 0, 1]);
}

/// The answer of a gateway to the first `times` requests of a kind, or to all.
fn answering(request: RequestKind, times: Option<u32>, answer: Answer) -> Fault {
  Fault::Answer {
    request,
    connections: Conns::All,
    opening_only: false,
    times,
    answer,
  }
}

const NO_ADDRESS: &str = "The gateway has no address left";

/// The session ends with the connect, unless the gateway ended it before.
#[test]
fn a_tunnel_that_never_came_up_is_an_error_and_its_session_is_logged_out_on_both_engines() {
  thread::scope(|scope| {
    for engine in ["native", "openconnect"] {
      for (text, logouts) in [(NO_ADDRESS, 1), ("Invalid authentication cookie", 0)] {
        scope.spawn(move || {
          let refusal = answering(RequestKind::Getconfig, None, Answer::Error(text.to_owned()));
          let gateway = Gateway::start(Setup::tls_only().sign_in().fault(refusal));
          let ended = Client::start(&gateway.url(), &["--engine", engine], None, None).ended();
          assert_eq!(ended.status.code(), Some(1), "{engine}: {}", ended.output);
          let error = format!("\nError: {text}\n");
          assert!(ended.output.contains(&error), "{engine}: {}", ended.output);
          let records = gateway.records();
          assert_eq!(records.count(RequestKind::Logout), logouts, "{engine}: {text}");
          assert_eq!(records.count(RequestKind::Other), 2, "{engine}: no other sign-in");
        });
      }
    }
  });
}

#[test]
fn a_stop_before_the_tunnel_is_up_is_no_error_on_both_engines() {
  thread::scope(|scope| {
    for engine in ["native", "openconnect"] {
      scope.spawn(move || {
        let gateway = Gateway::start(
          Setup::tls_only()
            .sign_in()
            .fault(Fault::silent_at(RequestKind::Getconfig)),
        );
        let client = Client::start(&gateway.url(), &["--engine", engine], None, None);
        client.wait("the getconfig", || {
          (gateway.records().count(RequestKind::Getconfig) > 0).then_some(())
        });
        signal(client.child.id().try_into().unwrap(), libc::SIGINT);
        let ended = client.ended();
        assert!(ended.status.success(), "{engine}: {}", ended.output);
        assert!(!ended.output.contains("Error:"), "{engine}: {}", ended.output);
      });
    }
  });
}

/// Saves a sign-in at `gateway`, which `portal` led to, as the cookie cache
/// below `root`. Gives the option that names it.
async fn cached(root: &TempDir, portal: &str, gateway: &Gateway) -> String {
  let cache = root.path().join("cache/cookie.json");
  let params = GpParams::builder().ignore_tls_errors(true).build();
  let stored = cookie_store::StoredCookie::new(
    portal.to_owned(),
    "jdoe".to_owned(),
    params.host_id().to_owned(),
    gateway.url(),
    AuthCookieCredential::new("jdoe", "user-auth", "prelogon-auth"),
  );
  cookie_store::save(&cache, &stored).unwrap();
  // The gateway's answer to a prelogin comes first.
  prelogin(&gateway.url(), &params).await.unwrap();
  format!("--cookie-cache={}", cache.display())
}

/// The cached cookie signs in at a gateway that gives no tunnel for it. Its
/// session is logged out once, and the portal is asked. A signal then ends the
/// sign-in there, or the tunnel that comes of it.
#[test]
fn another_sign_in_follows_a_cached_one_without_a_tunnel_on_both_engines() {
  use tests::{answer, serve};

  let run = |engine: &str, portal_answers: bool| {
    let refusal = answering(RequestKind::Getconfig, Some(1), Answer::Error(NO_ADDRESS.to_owned()));
    let gateway = Gateway::start(Setup::default().sign_in().fault(refusal));
    let url = gateway.url();
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (portal, _requests) = if portal_answers {
      let host = url.strip_prefix("https://").unwrap();
      let config = format!(
        "<policy><portal-userauthcookie>PORTAL-COOKIE</portal-userauthcookie><gateways><external><list>\
         <entry name=\"{host}\"><description>GW</description></entry></list></external></gateways></policy>"
      );
      let prelogin = "<prelogin-response><status>Success</status><region>NL</region></prelogin-response>";
      let (portal, requests) = serve(vec![answer("200 OK", prelogin), answer("200 OK", &config)]);
      (portal, Some(requests))
    } else {
      (format!("http://{}", silent.local_addr().unwrap()), None)
    };

    let root = tempfile::tempdir().unwrap();
    let cache = root.path().join("cache/cookie.json");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let option = runtime.block_on(cached(&root, &portal, &gateway));
    let client = Client::start_at(root, &[&portal, &option, "--engine", engine], None);
    // Held open, without an answer.
    let _asked = if portal_answers {
      client.up();
      None
    } else {
      silent.set_nonblocking(true).unwrap();
      Some(client.wait("the request to the portal", || silent.accept().ok()))
    };
    assert_eq!(gateway.records().count(RequestKind::Logout), 1, "{engine}");
    assert!(cache.exists());

    signal(client.child.id().try_into().unwrap(), libc::SIGINT);
    let ended = client.ended();
    let failed = format!("Cached gateway connection failed: {NO_ADDRESS}");
    assert!(ended.output.contains(&failed), "{engine}: {}", ended.output);
    let records = gateway.records();
    // The test's prelogin and the login with the cookie of the cache come
    // before the others.
    let (code, others, logouts, tunnels) = if portal_answers {
      (0, 3, 2, 1)
    } else {
      (INTERRUPTED, 2, 1, 0)
    };
    assert_eq!(ended.status.code(), Some(code), "{engine}: {}", ended.output);
    assert_eq!(records.count(RequestKind::Other), others, "{engine}");
    assert_eq!(records.count(RequestKind::Logout), logouts, "{engine}");
    assert_eq!(records.configs.len(), tunnels, "{engine}");
  };
  thread::scope(|scope| {
    for engine in ["native", "openconnect"] {
      for portal_answers in [true, false] {
        scope.spawn(move || run(engine, portal_answers));
      }
    }
  });
}

/// The lock is a directory, which no user can remove as a file.
#[test]
fn a_lock_that_cannot_be_removed_changes_no_end_on_both_engines() {
  thread::scope(|scope| {
    for engine in ["native", "openconnect"] {
      scope.spawn(move || {
        let gateway = Gateway::start(Setup::tls_only().sign_in());
        let portal = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        portal.set_nonblocking(true).unwrap();
        let url = format!("http://{}", portal.local_addr().unwrap());
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("gpclient.lock")).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let option = runtime.block_on(cached(&root, &url, &gateway));
        let client = Client::start_at(root, &[&url, &option, "--engine", engine], None);
        client.up();
        signal(client.child.id().try_into().unwrap(), libc::SIGINT);
        let ended = client.ended();
        assert!(ended.status.success(), "{engine}: {}", ended.output);
        assert!(!ended.output.contains("Error:"), "{engine}: {}", ended.output);
        assert!(portal.accept().is_err(), "{engine}: another sign-in");
        let records = gateway.records();
        assert_eq!((records.configs.len(), records.count(RequestKind::Logout)), (1, 1));
      });
    }
  });
}

/// Leaves a process no descriptor beyond the lowest one that is free.
fn take_descriptors(pid: libc::pid_t) {
  let open = fs::read_dir(format!("/proc/{pid}/fd")).unwrap();
  let open: Vec<libc::rlim_t> = open
    .map(|entry| entry.unwrap().file_name().into_string().unwrap().parse().unwrap())
    .collect();
  let mut limit = libc::rlimit {
    rlim_cur: 0,
    rlim_max: 0,
  };
  // SAFETY: both only read or write `limit`.
  unsafe {
    assert_eq!(libc::prlimit(pid, libc::RLIMIT_NOFILE, std::ptr::null(), &mut limit), 0);
    limit.rlim_cur = (0..).find(|fd| !open.contains(fd)).unwrap();
    assert_eq!(libc::prlimit(pid, libc::RLIMIT_NOFILE, &limit, std::ptr::null_mut()), 0);
  }
}

/// openconnect ends without a logout when it cannot start the program in the
/// place of the tunnel interface. That needs two descriptors, and the end of
/// the wrapper leaves room for one.
#[test]
fn a_session_that_openconnect_leaves_open_is_logged_out() {
  let gateway = Gateway::start(Setup::tls_only().sign_in().fault(Fault::HipReportNeeded));
  let root = tempfile::tempdir().unwrap();
  let (wrapper, runs, goes_on) = (
    root.path().join("hipreport"),
    root.path().join("runs"),
    root.path().join("goes-on"),
  );
  let script = format!(
    "#!/bin/sh\n: >'{}'\nwhile ! [ -e '{}' ] && kill -0 $PPID; do sleep 0.01; done\n\
     echo '<hip-report></hip-report>'\n",
    runs.display(),
    goes_on.display()
  );
  fs::write(&wrapper, script).unwrap();
  fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
  let args = ["--engine", "openconnect", "--hip", wrapper.to_str().unwrap()];
  let client = Client::start_in(root, &gateway.url(), &args, None);
  client.wait("the wrapper", || runs.exists().then_some(()));
  take_descriptors(client.child.id().try_into().unwrap());
  File::create(&goes_on).unwrap();
  let ended = client.ended();
  assert_eq!(ended.status.code(), Some(1), "{}", ended.output);
  assert!(
    ended.output.contains("\nError: socketpair failed: "),
    "{}",
    ended.output
  );
  let records = gateway.records();
  assert_eq!(records.count(RequestKind::HipReport), 1, "{}", ended.output);
  assert_eq!(records.count(RequestKind::Logout), 1, "{}", ended.output);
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
        // Only the tunnel's connection has the certificate that is refused.
        let gateway = gateway(move |conn| acceptor(if refused && conn == 2 { &unknown } else { &own }));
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
          let records = gateway.records();
          assert_eq!(records.configs.len(), 0);
          assert_eq!(records.count(RequestKind::Logout), 1, "{engine}: {}", ended.output);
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

/// A connect in this process on a machine with `settings` as its
/// `tunnel.conf`, whose password is known.
async fn connect<T>(args: &[&str], settings: Option<&str>, with: impl AsyncFnOnce(&ConnectHandler, &Path) -> T) -> T {
  let (root, files) = own_files();
  if let Some(settings) = settings {
    write_settings(root.path(), settings);
  }
  let args = [&["--user", "jdoe", "--passwd-on-stdin"], args].concat();
  let args = tests::connect_args(&args).unwrap();
  let verbose = InfoLevelVerbosity::new(0, 0);
  let shared_args = SharedArgs {
    fix_openssl: false,
    ignore_tls_errors: true,
    verbose: &verbose,
  };
  let handler = ConnectHandler::new(&args, &shared_args, &files);
  handler.password_from_stdin.replace(Some("secret".to_owned()));
  with(&handler, root.path()).await
}

/// The files of a connect in this process.
fn own_files() -> (TempDir, Files) {
  let root = tempfile::tempdir().unwrap();
  let files = files_in(root.path());
  (root, files)
}

/// What a connect in this process makes of a cached sign-in at `gateway`, with
/// `program` in the place of the tunnel interface. None: a fresh sign-in.
async fn connect_with_the_cache(gateway: &Gateway, engine: &str, program: &str) -> Option<anyhow::Result<()>> {
  let (root, files) = own_files();
  let server = "vpn.example.com";
  let option = cached(&root, server, gateway).await;
  let args = [&option, "--engine", engine, "-S", "-s", program, server];
  let args = tests::connect_args(&args).unwrap();
  let verbose = InfoLevelVerbosity::new(0, 0);
  let shared_args = SharedArgs {
    fix_openssl: false,
    ignore_tls_errors: true,
    verbose: &verbose,
  };
  let handler = ConnectHandler::new(&args, &shared_args, &files);
  let result = handler.try_cached_cookie(server).await;
  assert!(args.cookie_cache_path().unwrap().exists());
  result
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_sign_in_follows_a_cached_one_only_where_it_can_help() {
  let refusal = answering(RequestKind::Getconfig, None, Answer::Error(NO_ADDRESS.to_owned()));
  let refuses = Gateway::start(Setup::tls_only().sign_in().fault(refusal));
  let serves = || Gateway::start(Setup::tls_only().sign_in());
  // Too long for the arguments of a program.
  let too_long = "x".repeat(1 << 20);
  let directory = tempfile::tempdir().unwrap();
  let no_program = directory.path().join("no-program");
  File::create(&no_program).unwrap();
  let no_program = no_program.to_str().unwrap();
  let cannot_serve = "The native tunnel engine cannot serve this gateway: ";
  for (gateway, engine, program, error) in [
    (refuses, "native", "true", None),
    (gateway_without_a_common_suite(), "native", "true", Some(cannot_serve)),
    (serves(), "native", &too_long, Some("Failed to open the tun device: ")),
    (serves(), "native", no_program, Some(" is not executable")),
    (serves(), "openconnect", no_program, Some(" is not executable")),
  ] {
    let result = connect_with_the_cache(&gateway, engine, program).await;
    let found = result.map(|result| result.unwrap_err().to_string());
    assert_eq!(found.is_some(), error.is_some(), "{engine}, {error:?}: {found:?}");
    let found = found.unwrap_or_default();
    assert!(found.contains(error.unwrap_or_default()), "{engine}: {found}");
    // The test's prelogin and the login with the cookie of the cache.
    let records = gateway.records();
    assert_eq!(records.count(RequestKind::Other), 2, "{engine}, {error:?}");
    assert_eq!(records.count(RequestKind::Logout), 1, "{engine}, {error:?}");
  }
}

/// Sends SIGINT to this process at the line with which the engine gives a
/// tunnel up, and holds the engine there until gpclient has taken the signal.
struct StopAtTheFailure(AtomicBool);

impl log::Log for StopAtTheFailure {
  fn enabled(&self, _: &log::Metadata) -> bool {
    true
  }

  fn log(&self, record: &log::Record) {
    let line = record.args().to_string();
    println!("{line}");
    if line.starts_with("Received the interrupt signal") {
      self.0.store(true, Ordering::SeqCst);
    }
    if line.starts_with("Connecting the tunnel failed: ") {
      signal(std::process::id().try_into().unwrap(), libc::SIGINT);
      wait("the signal", String::new, || {
        self.0.load(Ordering::SeqCst).then_some(())
      });
    }
  }

  fn flush(&self) {}
}

/// The signal and the log are those of the whole process, so this needs one of
/// its own.
#[test]
fn a_stop_while_a_failed_tunnel_is_cleaned_up_is_no_error() {
  let test = "connect::engine_tests::a_stop_behind_the_failure_of_the_tunnel";
  let mut alone = Command::new(env::current_exe().unwrap());
  let alone = alone.args(["--ignored", "--exact", "--nocapture", test]);
  let output = alone.env("GPCLIENT_TEST_ALONE", "1").output().unwrap();
  let text = [output.stdout, output.stderr].concat();
  let text = String::from_utf8_lossy(&text);
  assert!(text.contains("1 passed; 0 failed"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "started by a_stop_while_a_failed_tunnel_is_cleaned_up_is_no_error"]
async fn a_stop_behind_the_failure_of_the_tunnel() {
  static STOP: StopAtTheFailure = StopAtTheFailure(AtomicBool::new(false));
  if env::var_os("GPCLIENT_TEST_ALONE").is_none() {
    return;
  }
  log::set_logger(&STOP).unwrap();
  log::set_max_level(log::LevelFilter::Info);

  let refusal = answering(RequestKind::Getconfig, None, Answer::Error(NO_ADDRESS.to_owned()));
  let gateway = Gateway::start(Setup::tls_only().sign_in().fault(refusal));
  let result = connect_with_the_cache(&gateway, "native", "true").await;
  assert!(STOP.0.load(Ordering::SeqCst));
  assert!(matches!(result, Some(Ok(()))), "{result:?}");
  let records = gateway.records();
  let requests = [RequestKind::Other, RequestKind::Getconfig, RequestKind::Logout].map(|kind| records.count(kind));
  assert_eq!(requests, [2, 1, 0], "as after a stop before the failure");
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
    let ended = handler.connect_gateway(&url, &url, session, None, false).await;
    let records = gateway.records();
    if refused {
      let error = ended.unwrap_err();
      assert!(error.is::<TunnelFailed>() && !may_fall_back(&error), "{error:?}");
      // Not for the logout either, which this gateway takes from no one
      // without a certificate.
      assert_eq!(card.pins_given(), before + 1);
      let requests = [RequestKind::Other, RequestKind::Getconfig, RequestKind::Logout].map(|kind| records.count(kind));
      assert_eq!(requests, [2, 0, 0], "the tunnel connected without the card");
    } else {
      ended.unwrap();
      assert_eq!(card.pins_given(), before, "the card was still logged in with this PIN");
      assert!(records.data().count() >= 5);
    }
    assert!(!files.lock.exists());
  }
}

/// openconnect does not tell whether the card refused the PIN.
#[test]
fn a_failed_tunnel_on_openconnect_leaves_a_smart_card_alone() {
  let on_card = "pkcs11:token=card;id=%01";
  for (engine, certificate, key, in_doubt) in [
    ("openconnect", on_card, None, true),
    ("openconnect", "client.pem", Some(on_card), true),
    ("openconnect", "client.pem", Some("key.pem"), false),
    ("native", on_card, None, false),
  ] {
    let mut args = vec!["vpn.example.com", "--certificate", certificate, "-S", "-s", "true"];
    args.extend(key.into_iter().flat_map(|key| ["--sslkey", key]));
    let args = tests::connect_args(&args).unwrap();
    let verbose = InfoLevelVerbosity::new(0, 0);
    let shared_args = SharedArgs {
      fix_openssl: false,
      ignore_tls_errors: true,
      verbose: &verbose,
    };
    let (_root, files) = own_files();
    let handler = ConnectHandler::new(&args, &shared_args, &files);
    let (url, cookie) = ("https://vpn.example.com", "authcookie=x&user=jdoe");
    let tunnel = if engine == "native" {
      let network = gpst::Network::Script {
        program: "true".to_owned(),
      };
      let spec = gpst::Spec::new(url, cookie, network);
      Tunnel::Native(gpst::Tunnel::new(spec).unwrap().into())
    } else {
      Tunnel::Openconnect(
        Vpn::builder(url, cookie)
          .script("true".to_owned())
          .build()
          .unwrap()
          .into(),
      )
    };
    let pin_in_doubt = handler.pin_in_doubt(&tunnel);
    assert_eq!(pin_in_doubt, in_doubt, "{engine} {certificate} {key:?}");
    let reason = NO_ADDRESS.to_owned();
    let sign_in_can_help = !pin_in_doubt;
    let error = TunnelFailed {
      reason,
      sign_in_can_help,
    }
    .into();
    assert_eq!(may_fall_back(&error), !in_doubt);
  }
}

/// Once the gateway gave the tunnel its settings.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_the_engine_logs_out_is_not_logged_out_again() {
  let gateway = Gateway::start(Setup::tls_only().sign_in());
  let url = gateway.url();
  // Too long for the arguments of a program.
  let program = "x".repeat(1 << 20);
  let args = [&url, "--engine", "native", "-S", "-s", &program];
  connect(&args, None, async |handler, _| {
    let params = handler.build_gp_params();
    prelogin(&url, &params).await.unwrap();
    let credential = PasswordCredential::new("jdoe", "secret").into();
    let session = handler.login_gateway(&url, &credential, &params, None).await.unwrap();
    let connected = handler.connect_gateway(&url, &url, session, None, false).await;
    let error = connected.unwrap_err();
    assert!(error.is::<TunnelFailed>(), "{error:?}");
    assert!(
      error.to_string().starts_with("Failed to open the tun device: "),
      "{error}"
    );
  })
  .await;
  let records = gateway.records();
  assert_eq!((records.configs.len(), records.count(RequestKind::Logout)), (1, 1));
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
