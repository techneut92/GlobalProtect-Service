//! `gpclient connect` with a real tunnel interface, on both engines, against
//! gp-testgw.
//!
//! That test makes an interface, an address and a route, so it runs in a
//! network namespace of its own and nowhere else: [`refusal`] sees to it. It
//! needs root there. CI starts it so (`.github/workflows/build.yaml`).
#![cfg(target_os = "linux")]

use std::{
  env,
  fs::{self, File},
  io::Write,
  os::unix::{fs::PermissionsExt, process::CommandExt},
  path::{Path, PathBuf},
  process::{Child, Command, Stdio},
  thread,
  time::{Duration, Instant},
};

use gp_testgw::{Gateway, RequestKind, Setup};
use tempfile::TempDir;

const VARIABLE: &str = "GPCLIENT_CONTAINER_TEST";
const TEST: &str = "connect_over_a_tunnel_interface";
const INTERFACE: &str = "gptest0";
const LOCK_FILE: &str = "/var/run/gpclient.lock";
const LONG: Duration = Duration::from_secs(60);

/// In the place of the vpnc-script. The packaged one also changes the DNS
/// servers, which no network namespace keeps to itself. The disconnect takes
/// as long as there is a file `hold` beside it.
const SCRIPT: &str = r#"#!/bin/sh
set -e
if [ "$reason" = connect ]; then
  ip link set dev "$TUNDEV" up mtu "$INTERNAL_IP4_MTU"
  ip addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
  ip route add 10.99.0.0/16 dev "$TUNDEV"
fi
if [ "$reason" = disconnect ]; then
  : > "${0%/*}/disconnecting"
  while [ -e "${0%/*}/hold" ]; do sleep 0.1; done
fi
echo "$reason" >> "${0%/*}/log"
"#;

/// The names in `/proc/self/net/dev`.
fn interfaces(text: &str) -> impl Iterator<Item = &str> {
  let names = text.lines().filter_map(|line| line.split_once(':'));
  names.map(|(name, _)| name.trim())
}

/// Why the test must not run here. `asked` is the value of [`VARIABLE`],
/// `own` and `first` are the network namespaces of this process and of the
/// first one of the machine, and `routes` and `devices` are
/// `/proc/self/net/route` and `/proc/self/net/dev`.
fn refusal(
  asked: Option<&str>,
  own: Option<&Path>,
  first: Option<&Path>,
  routes: Option<&str>,
  devices: Option<&str>,
) -> Option<&'static str> {
  if asked != Some(TEST) {
    return Some("nobody asked for it by its name");
  }
  match (own, first) {
    (Some(own), Some(first)) if own != first => (),
    (Some(_), Some(_)) => return Some("this is the network of the machine"),
    _ => return Some("it is not known whose network this is"),
  }
  let (Some(routes), Some(devices)) = (routes, devices) else {
    return Some("it is not known what this network has");
  };
  // A network that never had a route does not even have the header.
  if routes.lines().nth(1).is_some() {
    return Some("this network has routes");
  }
  if !interfaces(devices).eq(["lo"]) {
    return Some("this network has more than a loopback interface");
  }
  None
}

#[test]
fn the_test_runs_only_when_asked_and_in_a_network_of_its_own() {
  let (own, first) = (Path::new("net:[4026532000]"), Path::new("net:[4026531840]"));
  let (own, first) = (Some(own), Some(first));
  let header = "Iface\tDestination\tGateway\n";
  let used = Some("Iface\tDestination\tGateway\neth0\t00000000\t0100000A\n");
  let devices = "Inter-|   Receive  |  Transmit\n face |bytes    |bytes\n";
  let lo = format!("{devices}    lo:       0       0\n");
  let more = format!("{lo}  eth0:    1500       0\n");
  let (none, lo, more) = (Some(devices), Some(lo.as_str()), Some(more.as_str()));
  // A new network has no text at all, and once it had a route the header.
  for routes in ["", header] {
    assert_eq!(refusal(Some(TEST), own, first, Some(routes), lo), None, "{routes:?}");
  }
  let header = Some(header);
  for (asked, own, first, routes, devices) in [
    (None, own, first, header, lo),
    (Some("1"), own, first, header, lo),
    (Some(TEST), first, first, header, lo),
    (Some(TEST), None, first, header, lo),
    (Some(TEST), own, None, header, lo),
    (Some(TEST), own, first, used, lo),
    (Some(TEST), own, first, None, lo),
    (Some(TEST), own, first, header, more),
    (Some(TEST), own, first, Some(""), more),
    (Some(TEST), own, first, header, none),
    (Some(TEST), own, first, header, Some("")),
    (Some(TEST), own, first, header, None),
  ] {
    let refused = refusal(asked, own, first, routes, devices);
    assert!(refused.is_some(), "{asked:?} {own:?} {first:?} {routes:?} {devices:?}");
  }
  // The kernel's own text reads as the one above.
  let devices = fs::read_to_string("/proc/self/net/dev").unwrap();
  assert!(interfaces(&devices).any(|name| name == "lo"), "{devices}");
}

fn write_program(path: &Path, text: &str) {
  fs::write(path, text).unwrap();
  fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// With a program in the place of `ip`, so that nothing changes, and one in the
/// place of `sleep`, which ends the wait of the disconnect.
#[test]
fn the_script_sets_the_interface_up_at_the_connect_alone() {
  let directory = tempfile::tempdir().unwrap();
  let path = |name: &str| directory.path().join(name);
  write_program(&path("script"), SCRIPT);
  write_program(&path("ip"), "#!/bin/sh\necho \"$*\" >> \"${0%/*}/calls\"\n");
  write_program(&path("sleep"), "#!/bin/sh\n/bin/rm \"${0%/*}/hold\"\n");
  fs::write(path("hold"), "").unwrap();
  for reason in ["pre-init", "connect", "disconnect"] {
    assert!(path("hold").exists() && !path("disconnecting").exists(), "{reason}");
    let status = Command::new(path("script"))
      .env_clear()
      .env("PATH", directory.path())
      .envs([
        ("reason", reason),
        ("TUNDEV", INTERFACE),
        ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
        ("INTERNAL_IP4_MTU", "1400"),
      ])
      .status()
      .unwrap();
    assert!(status.success(), "{reason}");
  }
  assert!(!path("hold").exists() && path("disconnecting").exists());
  assert_eq!(
    fs::read_to_string(path("calls")).unwrap(),
    "link set dev gptest0 up mtu 1400\naddr add 10.0.0.2/32 dev gptest0\nroute add 10.99.0.0/16 dev gptest0\n"
  );
  assert_eq!(
    fs::read_to_string(path("log")).unwrap(),
    "pre-init\nconnect\ndisconnect\n"
  );
}

/// What `program` prints. It must succeed.
fn run(program: &str, args: &[&str]) -> String {
  let output = Command::new(program).args(args).env("LC_ALL", "C").output().unwrap();
  let text = String::from_utf8_lossy(&output.stdout).into_owned();
  assert!(
    output.status.success(),
    "{program} {args:?}: {text}{}",
    String::from_utf8_lossy(&output.stderr)
  );
  text
}

fn has_interface() -> bool {
  let devices = fs::read_to_string("/proc/self/net/dev").unwrap();
  interfaces(&devices).any(|name| name == INTERFACE)
}

fn routes() -> String {
  fs::read_to_string("/proc/self/net/route").unwrap()
}

struct Client {
  directory: TempDir,
  child: Child,
}

impl Client {
  fn start(gateway: &Gateway, engine: &str) -> Client {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("script");
    write_program(&script, SCRIPT);
    fs::write(directory.path().join("hold"), "").unwrap();
    let output = File::create(directory.path().join("output")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_gpclient"))
      .args(["--ignore-tls-errors", "connect", &gateway.url(), "--as-gateway"])
      .args(["--user", "jdoe", "--passwd-on-stdin"])
      .args(["--engine", engine, "--interface", INTERFACE, "--script"])
      .arg(script)
      .process_group(0)
      .stdin(Stdio::piped())
      .stdout(output.try_clone().unwrap())
      .stderr(output)
      .spawn()
      .unwrap();
    child.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    Client { directory, child }
  }

  fn read(&self, name: &str) -> String {
    fs::read_to_string(self.directory.path().join(name)).unwrap_or_default()
  }

  /// What a Ctrl-C in a terminal does: an interrupt for the whole group.
  fn interrupt(&self) {
    let group = libc::pid_t::try_from(self.child.id()).unwrap();
    // SAFETY: the group of the client that this test has started and not
    // waited for.
    assert_eq!(unsafe { libc::kill(-group, libc::SIGINT) }, 0);
  }

  fn wait<T>(&mut self, what: &str, mut found: impl FnMut(&mut Self) -> Option<T>) -> T {
    let deadline = Instant::now() + LONG;
    loop {
      if let Some(value) = found(self) {
        return value;
      }
      assert!(
        Instant::now() < deadline,
        "waited too long for {what}: {}",
        self.read("output")
      );
      thread::sleep(Duration::from_millis(20));
    }
  }
}

impl Drop for Client {
  /// A failed test leaves no client behind.
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

#[test]
#[ignore = "makes a tunnel interface: needs root and a network namespace of its own, as CI gives it"]
fn connect_over_a_tunnel_interface() {
  let namespace = |process: &str| fs::read_link(PathBuf::from(format!("/proc/{process}/ns/net"))).ok();
  let refused = refusal(
    env::var(VARIABLE).ok().as_deref(),
    namespace("self").as_deref(),
    namespace("1").as_deref(),
    fs::read_to_string("/proc/self/net/route").ok().as_deref(),
    fs::read_to_string("/proc/self/net/dev").ok().as_deref(),
  );
  if let Some(why) = refused {
    panic!("This test does not run here: {why}");
  }

  run("ip", &["link", "set", "dev", "lo", "up"]);
  let without_a_tunnel = routes();
  for engine in ["openconnect", "native"] {
    let gateway = Gateway::start(Setup::default().sign_in());
    assert!(!has_interface());
    let mut client = Client::start(&gateway, engine);
    client.wait("the connect script", |client| {
      let ended = client.child.try_wait().unwrap();
      assert_eq!(ended, None, "{engine}: {}", client.read("output"));
      client.read("log").contains("connect\n").then_some(())
    });
    let address = run("ip", &["-oneline", "-4", "address", "show", "dev", INTERFACE]);
    assert!(address.contains(" 10.0.0.2/32 "), "{engine}: {address}");

    // To a host behind the gateway, which answers.
    let ping = run("ping", &["-n", "-c", "5", "-i", "0.2", "-W", "10", "10.99.0.9"]);
    assert!(ping.contains(" 5 received"), "{engine}: {ping}");
    let records = gateway.records();
    assert!(records.data().filter(|packet| packet.echo.is_some()).count() >= 5);
    assert_eq!(records.count(RequestKind::Logout), 0);
    let output = client.read("output");
    assert!(
      output.contains(&format!("Tunnel engine {engine} (from the command line)")),
      "{output}"
    );

    client.interrupt();
    client.wait("the disconnect script", |client| {
      client.directory.path().join("disconnecting").exists().then_some(())
    });
    // Another one stops neither the script nor what comes after it.
    client.interrupt();
    fs::remove_file(client.directory.path().join("hold")).unwrap();
    let status = client.wait("the end", |client| client.child.try_wait().unwrap());
    let output = client.read("output");
    assert!(status.success(), "{engine}: {output}");
    assert_eq!(
      client.read("log"),
      "pre-init\nconnect\ndisconnect\n",
      "{engine}: {output}"
    );
    assert_eq!(gateway.records().count(RequestKind::Logout), 1, "{engine}: {output}");
    assert!(!has_interface(), "{engine} left the interface");
    assert_eq!(routes(), without_a_tunnel, "{engine} left a route");
    assert!(!Path::new(LOCK_FILE).exists(), "{engine} left its lock file");
  }
}
