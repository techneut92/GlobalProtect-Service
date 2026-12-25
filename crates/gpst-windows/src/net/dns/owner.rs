//! Tests that change the DNS of this machine. The owner of the machine is present,
//! and says so:
//!
//! ```text
//! $env:GPST_CHANGE_DNS = 'yes'
//! cargo test --locked -p gpst-windows owner::<name of one> -- --ignored --nocapture
//! ```
//!
//! Without that each ends before its first change, also when somebody runs all
//! ignored tests. What they change goes at the end and when a test fails. After a
//! kill `deletes_what_is_left` takes the rules back, and so does a restart of the
//! machine; the adapter of a test goes with the process. The names that they ask
//! for are below a domain that nobody can have.

use std::{
  net::{IpAddr, ToSocketAddrs as _, UdpSocket},
  sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError,
    atomic::{AtomicUsize, Ordering},
  },
  thread,
};

use gpst_core::core::{
  ScriptReason::{Connect, Disconnect},
  ScriptStatus::Exited,
};
use tempfile::TempDir;

use super::*;
use crate::{
  folder::Folder,
  machine::{Machine, Reach, System as _, TestNetwork},
  net::{
    IpHelper,
    live::{device::Device, simple},
  },
  plan::Plan,
  route::Route,
  wintun,
};

const DOMAIN: &str = "gp-client-test.example";
/// An address of this machine that other programs do not listen on.
const SERVER: &str = "127.0.0.53";
const ANSWER: [u8; 4] = [198, 18, 53, 1];

/// Takes the names back when it goes.
struct Owner {
  _alone: MutexGuard<'static, ()>,
  leaves: bool,
}

/// One test at a time, and only when the owner said so.
fn alone() -> MutexGuard<'static, ()> {
  static ALONE: Mutex<()> = Mutex::new(());
  let present = std::env::var("GPST_CHANGE_DNS").is_ok_and(|value| value == "yes");
  assert!(present, "only with the owner of the machine: see the top of this file");
  ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn owner() -> Owner {
  let alone = alone();
  assert!(!rule_keys().any(|key| is_there(&key)), "a rule of ours is in use");
  Owner {
    _alone: alone,
    leaves: false,
  }
}

impl Drop for Owner {
  fn drop(&mut self) {
    if !self.leaves {
      take_back();
    }
  }
}

/// It goes on after an error, as it also runs when a test has failed.
fn take_back() -> bool {
  let mut good = true;
  for key in rule_keys() {
    match delete_rule(&key) {
      Ok(true) => eprintln!("deleted a rule"),
      Ok(false) => {}
      Err(error) => {
        good = false;
        eprintln!("NOT DELETED, the rule {key}: {error}");
      }
    }
  }
  if let Err(error) = refresh() {
    good = false;
    eprintln!("The DNS client was not told: {error}");
  }
  good
}

fn is_there(key: &str) -> bool {
  found(LOCAL_MACHINE.open(rule_path(key).unwrap())).unwrap().is_some()
}

fn rule(names: &[&str]) -> Rule {
  Rule {
    key: rule_keys().next().unwrap(),
    names: names.iter().map(|name| name.to_string()).collect(),
    servers: SERVER.to_owned(),
  }
}

/// A DNS server that gives each name the same address, and keeps what it is asked.
struct Server {
  address: std::net::SocketAddr,
  asked: Arc<Mutex<Vec<String>>>,
}

impl Server {
  fn start(port: u16) -> Server {
    let socket = UdpSocket::bind((SERVER, port)).unwrap();
    let address = socket.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let all = Arc::clone(&asked);
    thread::spawn(move || {
      let mut packet = [0; 1500];
      loop {
        // Windows gives an error here when somebody did not wait for an answer.
        let Ok((length, from)) = socket.recv_from(&mut packet) else {
          continue;
        };
        if let Some((name, reply)) = answer(&packet[..length]) {
          all.lock().unwrap().push(name);
          let _ = socket.send_to(&reply, from);
        }
      }
    });
    Server { address, asked }
  }

  /// The one at the port that Windows asks, for all tests of this process.
  fn at_53() -> &'static Server {
    static SERVER: OnceLock<Server> = OnceLock::new();
    SERVER.get_or_init(|| Server::start(53))
  }

  /// Whether Windows asks this server for `name`.
  fn gets(&self, name: &str) -> bool {
    self.asked.lock().unwrap().clear();
    resolve(name);
    let asked = self.asked.lock().unwrap();
    asked.iter().any(|asked| asked.eq_ignore_ascii_case(name))
  }
}

/// The name of a query, and the reply to it.
fn answer(query: &[u8]) -> Option<(String, Vec<u8>)> {
  let mut labels = Vec::new();
  let mut at = 12;
  loop {
    let length = usize::from(*query.get(at)?);
    at += 1;
    if length == 0 {
      break;
    }
    labels.push(String::from_utf8_lossy(query.get(at..at + length)?).into_owned());
    at += length;
  }
  let is_v4 = query.get(at..at + 2)? == [0, 1];
  let mut reply = query.get(..at + 4)?.to_vec();
  reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(is_v4), 0, 0, 0, 0]);
  if is_v4 {
    reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
    reply.extend(ANSWER);
  }
  Some((labels.join("."), reply))
}

fn resolve(name: &str) -> Vec<IpAddr> {
  let found = (name, 80).to_socket_addrs();
  found
    .map(|found| found.map(|address| address.ip()).collect())
    .unwrap_or_default()
}

/// A name that nobody asked for before, so no answer to it is known.
fn new_name() -> String {
  static NUMBER: AtomicUsize = AtomicUsize::new(0);
  let number = NUMBER.fetch_add(1, Ordering::Relaxed);
  format!("n{}-{number}", std::process::id())
}

fn below(domain: &str) -> String {
  format!("{}.{domain}", new_name())
}

/// A query for a.example.
fn query(kind: u8) -> Vec<u8> {
  [
    &[7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
    b"\x01a\x07example\0",
    &[0, kind, 0, 1],
  ]
  .concat()
}

/// It changes nothing.
#[test]
fn the_server_of_these_tests_answers() {
  let server = Server::start(0);
  let client = UdpSocket::bind("127.0.0.1:0").unwrap();
  client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
  for (kind, answers) in [(1, 1), (28, 0)] {
    client.send_to(&query(kind), server.address).unwrap();
    let mut reply = [0; 100];
    let length = client.recv(&mut reply).unwrap();
    assert_eq!((&reply[..2], reply[7]), (&[7, 7][..], answers));
    assert_eq!(reply[..length].ends_with(&ANSWER), answers == 1);
  }
  assert_eq!(*server.asked.lock().unwrap(), ["a.example", "a.example"]);
}

/// Changes one rule for a domain that nobody uses.
#[test]
#[ignore = "changes the DNS of this machine: only with its owner"]
fn the_names_of_a_rule_go_to_its_server() {
  let _owner = owner();
  let server = Server::at_53();
  let suffix = format!(".{DOMAIN}");
  assert!(!server.gets(&below(DOMAIN)));
  for names in [&[suffix.as_str()][..], &[DOMAIN], &[&suffix, DOMAIN]] {
    let rule = rule(names);
    add_rule(&rule).unwrap();
    // Only below a key that goes with a restart of the machine this is refused.
    let child = format!(r"{}\child", rule_path(&rule.key).unwrap());
    let child = read(LOCAL_MACHINE.options().write().create().open(child));
    assert_eq!(child.unwrap_err().raw_os_error(), Some(1021));

    eprintln!("{names:?}, the DNS client is not told: {}", server.gets(&below(DOMAIN)));
    let started = Instant::now();
    refresh().unwrap();
    eprintln!("{names:?}, told in {} ms", started.elapsed().as_millis());
    let (name_below, itself) = (server.gets(&below(DOMAIN)), server.gets(DOMAIN));
    eprintln!("{names:?}, a name below: {name_below}, the domain itself: {itself}");
    assert!(!server.gets(&below("gp-client-other.example")), "only its domain");
    if names.len() == 2 {
      assert!(name_below && itself);
      assert_eq!(resolve(&below(DOMAIN)), [IpAddr::from(ANSWER)]);
    }
    assert!(delete_rule(&rule.key).unwrap());
    assert!(!delete_rule(&rule.key).unwrap());
    refresh().unwrap();
    assert!(!server.gets(&below(DOMAIN)) && !server.gets(DOMAIN));
  }
}

/// No program finds a name for some seconds. `pktmon` shows whether Windows asks
/// another server too.
#[test]
#[ignore = "changes the DNS of this machine: only with its owner"]
fn the_rule_for_a_dot_gets_every_name() {
  let _owner = owner();
  let server = Server::at_53();
  let rule = rule(&["."]);
  add_rule(&rule).unwrap();
  refresh().unwrap();
  let gets = ["gp-client-other.example", DOMAIN].map(|domain| server.gets(&below(domain)));
  assert!(delete_rule(&rule.key).unwrap());
  refresh().unwrap();
  assert_eq!(gets, [true, true]);
  assert!(!server.gets(&below(DOMAIN)));
}

/// Makes an adapter, and gives it a DNS server for a moment.
#[test]
#[ignore = "changes the DNS of this machine: only with its owner"]
fn an_adapter_completes_short_names() {
  let owner = owner();
  let server = Server::at_53();
  let device = Device::create(TestNetwork::TUNNEL).unwrap();
  let adapter = device.luid();
  IpHelper.add_address(adapter, "198.18.0.2".parse().unwrap()).unwrap();
  let completed = |what: &str| {
    let short = new_name();
    resolve(&short);
    let asked = server.asked.lock().unwrap().contains(&format!("{short}.{DOMAIN}"));
    eprintln!("{what}: a short name is completed: {asked}");
  };

  let rule = rule(&[&format!(".{DOMAIN}")]);
  for v6 in [false, true] {
    set_adapter(adapter, v6, "", DOMAIN).unwrap();
  }
  add_rule(&rule).unwrap();
  refresh().unwrap();
  completed("a search list, no servers, a rule");
  assert!(delete_rule(&rule.key).unwrap());

  set_adapter(adapter, false, SERVER, DOMAIN).unwrap();
  refresh().unwrap();
  completed("a search list and a server");
  let other = server.gets(&below("gp-client-other.example"));
  eprintln!("a server of the adapter gets other names, without a rule: {other}");

  for v6 in [false, true] {
    set_adapter(adapter, v6, "", "").unwrap();
  }
  refresh().unwrap();
  assert!(!server.gets(&below(DOMAIN)));
  drop(owner);
}

/// The name in `packet`, when it goes to a DNS server that Windows filled in.
fn asked_of_windows(packet: &[u8]) -> Option<String> {
  let (header, rest) = packet.split_at_checked(40)?;
  let theirs = header[0] >> 4 == 6 && header[24..32] == [0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff];
  let is_dns = header[6] == 17 && rest.get(2..4)? == [0, 53];
  let (name, _) = answer(rest.get(8..)?)?;
  (theirs && is_dns).then_some(name)
}

/// Makes an adapter with IPv6 and without DNS servers, and sends the network of
/// those that Windows fills in then to it. No setting of the DNS changes.
#[test]
#[ignore = "changes the network of this machine: only with its owner"]
fn an_adapter_without_servers_gets_queries_or_not() {
  let _owner = owner();
  let mut device = wintun::Device::create(TestNetwork::TUNNEL).unwrap();
  let adapter = device.luid();
  // As for a tunnel that takes all of IPv6.
  IpHelper.set_interface(adapter, true, 1400, Some(0)).unwrap();
  IpHelper.add_address(adapter, "fd00::2".parse().unwrap()).unwrap();
  let servers = Route {
    to: "fec0:0:0:ffff::/64".parse().unwrap(),
    via: "::".parse().unwrap(),
    interface: adapter,
  };
  assert!(IpHelper.add_route(&servers, 0).unwrap());

  let client = UdpSocket::bind("[::]:0").unwrap();
  client.send_to(&query(1), "[fec0:0:0:ffff::1]:53").unwrap();
  let name = below(DOMAIN);
  resolve(&name);
  let mut asked = Vec::new();
  let started = Instant::now();
  while started.elapsed() < Duration::from_secs(5) {
    match device.read(1400, asked_of_windows).unwrap() {
      Some(name) => asked.extend(name),
      None => sleep(AGAIN),
    }
  }
  assert!(asked.contains(&"a.example".to_owned()), "what goes there comes here");
  let gets = asked.contains(&name);
  eprintln!("Windows asks the servers that it filled in, through the adapter: {gets}");
}

/// As in a run for tests, with one domain for the DNS servers.
struct OneDomain;

impl Reach for OneDomain {
  fn refused(&self, plan: &Plan) -> Vec<String> {
    let mut without = plan.clone();
    without.servers.clear();
    let mut refused = TestNetwork { cards: Vec::new() }.refused(&without);
    if plan.scope != Some(vec![DOMAIN.to_owned()]) || !plan.search.is_empty() {
      refused.push("names of others".to_owned());
    }
    refused
  }

  fn allows_tunnel(&self, adapter: &str) -> bool {
    adapter == TestNetwork::TUNNEL
  }

  fn allows(&self, _route: &Route) -> bool {
    false
  }

  fn allows_dns(&self) -> bool {
    true
  }
}

fn one_domain(server: &str, domain: &str) -> Vec<(String, Option<String>)> {
  let names = [("INTERNAL_IP4_DNS", server), ("GP_DNS_DOMAINS", domain)];
  let names = names.map(|(name, value)| (name.to_owned(), Some(value.to_owned())));
  simple().into_iter().chain(names).collect()
}

/// It changes nothing.
#[test]
fn only_one_domain_gets_through() {
  let refused = |server: &str, domain: &str| {
    let plan = Plan::read(&one_domain(server, domain)).unwrap();
    assert_eq!(plan.servers.len(), 1);
    !OneDomain.refused(&plan).is_empty()
  };
  assert!(!refused("198.18.0.53", DOMAIN));
  for (server, domain) in [
    ("10.0.0.53", DOMAIN),
    ("198.18.0.53", ""),
    ("198.18.0.53", "other.example"),
    ("198.18.0.53", "gp-client-test.example,other.example"),
  ] {
    assert!(refused(server, domain), "{server}, {domain}");
  }
}

/// Makes an adapter, and a rule for a domain that nobody uses.
#[test]
#[ignore = "changes the DNS of this machine: only with its owner"]
fn the_next_start_deletes_the_rule_of_a_dead_process() {
  let _owner = owner();
  let folder = TempDir::new().unwrap();
  let key = rule_keys().next().unwrap();
  let env = one_domain("198.18.0.53", DOMAIN);
  let start = || Machine::start(&Folder::at(folder.path()).unwrap(), OneDomain).unwrap();

  let machine = start();
  let device = Device::create(TestNetwork::TUNNEL).unwrap();
  assert_eq!(machine.run(Connect, &env), Exited(0));
  assert!(is_there(&key));
  drop(machine);
  drop(device);
  assert!(is_there(&key));
  let machine = start();
  assert!(!is_there(&key));

  let _device = Device::create(TestNetwork::TUNNEL).unwrap();
  assert_eq!(machine.run(Connect, &env), Exited(0));
  let started = Instant::now();
  assert!(machine.revert_dns());
  eprintln!("the names came back in {} ms", started.elapsed().as_millis());
  assert!(!is_there(&key));
  assert!(machine.revert_dns());
  for _ in 0..2 {
    assert_eq!(machine.run(Disconnect, &env), Exited(0));
  }
}

/// Before a restart of the machine. After it the key is gone, or
/// `deletes_what_is_left` deletes it.
#[test]
#[ignore = "changes the DNS of this machine and leaves it so: only with its owner"]
fn leaves_a_rule_for_a_restart() {
  let mut owner = owner();
  let rule = rule(&[&format!(".{DOMAIN}")]);
  add_rule(&rule).unwrap();
  refresh().unwrap();
  eprintln!("left: {}", rule_path(&rule.key).unwrap());
  owner.leaves = true;
}

/// After a test that was killed. It deletes only rules of ours.
#[test]
#[ignore = "changes the DNS of this machine: only with its owner"]
fn deletes_what_is_left() {
  let _alone = alone();
  assert!(take_back());
}
