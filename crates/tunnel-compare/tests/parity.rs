//! The two engines side by side beyond the matrix: the settings, the script's
//! environment and the requests over generated getconfig documents (design
//! §8.6), and what the watch script reports of their logs (§6.5), beside
//! openconnect's runs in `reference/` too. In real time, so ignored by default:
//! `cargo test -p tunnel-compare --test parity -- --ignored`.

use std::{
  ffi::OsString,
  net::{Ipv4Addr, UdpSocket},
  path::Path,
  time::Duration,
};

use gp_testgw::{Answer, At, Conns, Fault, Gateway, RequestKind, Scenario, Setup, rng::Rng, scenario::ClientAction};
use gpst_core::codec::xml;
use tunnel_compare::{
  build_id::build_id,
  compare::{self, Difference, Part},
  observed::Observed,
  reference,
  run::{self, Client, Run, Tools},
  vectors::{blocks, digest, value},
};

const DOCUMENTS: u64 = 150;
/// One document in so many has keys for ESP, which nobody answers, so TLS
/// comes 5 s later.
const WITH_ESP: u64 = 15;

/// The recorded runs of openconnect.
const DOCUMENTS_FILE: &str = "documents.txt";
const EVENTFUL_FILE: &str = "an_eventful_run.txt";

const NO_ADDRESS: &str = "No IP address received. Aborting";

fn tools() -> Tools {
  Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare/parity"),
  )
}

fn secs(seconds: u64) -> Duration {
  Duration::from_secs(seconds)
}

/// Writes documents with what a gateway may send, and with values it should
/// not: every element of the getconfig, in any order, some of them twice. It
/// leaves out the values for which the engine has a rule of its own (design
/// §3.17, rows 7, 14, 17, 19, 21, 27 and 28).
struct Writer(Rng);

/// The elements it writes, and no other.
const ELEMENTS: [&str; 32] = [
  "ip-address",
  "netmask",
  "ip-address-v6",
  "mtu",
  "dns",
  "dns-v6",
  "wins",
  "dns-suffix",
  "access-routes",
  "access-routes-v6",
  "exclude-access-routes",
  "exclude-access-routes-v6",
  "lifetime",
  "user-expires",
  "user_expires",
  "lifetime-notify-prior",
  "lifetime-notify-message",
  "timeout",
  "disconnect-on-idle",
  "gw-address",
  "gw-address-v6",
  "connected-gw-ip",
  "quarantine",
  "default-gateway",
  "in-tunnel-gw-cert-chksum",
  "valid-period",
  "no-direct-access-to-local-network",
  "need-tunnel",
  "portal",
  "an-unknown-element",
  "ssl-tunnel-url",
  "ipsec",
];

const ADDRESSES: [&str; 7] = [
  "10.0.0.2",
  "10.255.255.254",
  "172.16.3.4",
  "100.64.1.1",
  "0.0.0.0",
  "10.0.0.2/24",
  "no-address",
];
const NETMASKS: [&str; 8] = [
  "255.255.255.255",
  "255.255.255.0",
  "255.0.0.0",
  "255.255.240.0",
  "0.0.0.0",
  "255.0.255.0",
  "24",
  "255.255.255.256",
];
const ADDRESSES6: [&str; 7] = [
  "fd00::2",
  "fd00::2/64",
  "fd00:1:2:3::9/128",
  "2001:DB8::1/32",
  "fd00::2/129",
  "fd00::2/",
  "::ffff:10.0.0.1",
];
const ROUTES: [&str; 22] = [
  "10.1.0.0/16",
  "10.1.2.3/8",
  "172.16.0.0/255.240.0.0",
  "192.168.1.0/24",
  "0.0.0.0/0",
  "0.0.0.0/0.0.0.0",
  "10.40.0.0",
  "192.168.1.77/32",
  "10.0.0.0/33",
  "10.0.0.0/-1",
  "10.0.0.0/255.0.255.0",
  "300.1.1.1/8",
  "10.9.0.0/ 16",
  "1.2.3/24",
  "10.0.0.0/08",
  "10.0.0.0/8x",
  "fd00:1::/64",
  "::/0",
  "fd00:1::1/48",
  "fd00:2::",
  "fd00:3::/129",
  "/",
];
const SERVERS: [&str; 8] = [
  "10.0.0.53",
  "10.0.0.54",
  "10.0.0.55",
  "10.0.0.56",
  "fd00::53",
  "0.0.0.0",
  "no-server",
  "10.0.0.53 10.0.0.57",
];
const SUFFIXES: [&str; 8] = [
  "corp.example.com",
  "example.com",
  "EXAMPLE.net",
  "m\u{fc}nchen.example",
  "two words",
  "one,two",
  "*.wild.example",
  "trailing.example.",
];
const NUMBERS: [&str; 9] = [
  "86400",
  "43200",
  "3600",
  "0",
  "-5",
  "abc",
  "12x",
  "4294967297",
  "99999999999999999999",
];

impl Writer {
  fn below(&mut self, count: usize) -> usize {
    (self.0.next_u64() % count as u64) as usize
  }

  fn one_in(&mut self, count: usize) -> bool {
    self.below(count) == 0
  }

  fn pick(&mut self, values: &[&'static str]) -> &'static str {
    values[self.below(values.len())]
  }

  /// One of the first `usual` values, and now and then any of them.
  fn mostly(&mut self, values: &[&'static str], usual: usize) -> &'static str {
    let count = if self.one_in(6) { values.len() } else { usual };
    self.pick(&values[..count])
  }

  /// `value` as text of an element: escaped, in a CDATA section, with space
  /// around it, or with a comment in it.
  fn text(&mut self, value: &str) -> String {
    let escaped = |value: &str| value.replace('&', "&amp;").replace('<', "&lt;");
    match self.below(24) {
      0 => format!("<![CDATA[{value}]]>"),
      1 => format!(" {}", escaped(value)),
      2 => format!("{} ", escaped(value)),
      3 => format!("\n  {}\n", escaped(value)),
      4 => {
        let half = value.char_indices().nth(value.chars().count() / 2);
        let (start, end) = value.split_at(half.map_or(0, |(at, _)| at));
        format!("{}<!-- a comment -->{}", escaped(start), escaped(end))
      }
      5 => value
        .chars()
        .map(|letter| format!("&#{};", u32::from(letter)))
        .collect(),
      _ => escaped(value),
    }
  }

  fn element(&mut self, name: &str, value: &str) -> String {
    format!("<{name}>{}</{name}>", self.text(value))
  }

  fn list(&mut self, name: &str, values: &[&'static str], usual: usize, most: usize) -> String {
    let mut members = String::new();
    for _ in 0..self.below(most + 1) {
      match self.below(20) {
        0 => members.push_str("<member/>"),
        1 => members.push_str("<other>10.77.0.0/16</other>"),
        _ => {
          let value = self.mostly(values, usual);
          let member = self.element("member", value);
          members.push_str(&member);
        }
      }
    }
    format!("<{name}>{members}</{name}>")
  }

  /// A document, and the user's MTU where it has none of its own.
  fn document(&mut self, esp: bool) -> (String, Option<u32>) {
    let mut elements = Vec::new();
    if !self.one_in(25) {
      let value = self.mostly(&ADDRESSES, 4);
      elements.push(self.element("ip-address", value));
    }
    if !self.one_in(8) {
      let value = self.mostly(&NETMASKS, 1);
      elements.push(self.element("netmask", value));
    }
    if self.one_in(3) {
      let value = self.mostly(&ADDRESSES6, 3);
      elements.push(self.element("ip-address-v6", value));
    }
    let user_mtu = self.one_in(5).then_some(1300);
    if user_mtu.is_none() {
      let mtu = self.pick(&["1400", "1300", "1500", "1280", "576", "9000", "1400x"]);
      elements.push(self.element("mtu", mtu));
    } else if self.one_in(2) {
      let mtu = self.pick(&["0", "1400", "abc"]);
      elements.push(self.element("mtu", mtu));
    }
    for (name, one_in, values, usual, most) in [
      ("dns", 1, &SERVERS[..], 4, 5),
      ("dns-v6", 4, &SERVERS, 5, 3),
      ("wins", 3, &SERVERS, 4, 4),
      ("dns-suffix", 1, &SUFFIXES, 2, 5),
      ("access-routes", 2, &ROUTES, 4, 12),
      ("access-routes-v6", 5, &ROUTES, 22, 5),
      ("exclude-access-routes", 3, &ROUTES, 4, 6),
      ("exclude-access-routes-v6", 6, &ROUTES, 22, 4),
      ("access-routes", 6, &ROUTES, 22, 4),
      ("dns", 8, &SERVERS, 4, 3),
    ] {
      if self.one_in(one_in) {
        elements.push(self.list(name, values, usual, most));
      }
    }
    for (name, one_in, values) in [
      ("lifetime", 2, &NUMBERS[..]),
      ("user-expires", 3, &NUMBERS),
      ("user_expires", 6, &NUMBERS),
      ("lifetime-notify-prior", 3, &NUMBERS),
      (
        "lifetime-notify-message",
        3,
        &["Your session ends in an hour.", "two\nlines", "\u{fc}ber & out", ""],
      ),
      ("timeout", 2, &["10800", "7200", "3600x"]),
      ("disconnect-on-idle", 3, &NUMBERS),
      ("gw-address", 2, &["10.99.0.1", "127.0.0.1", "junk"]),
      ("gw-address-v6", 6, &["fd00:99::1", "junk"]),
      ("connected-gw-ip", 3, &["127.0.0.1", "192.0.2.1"]),
      ("quarantine", 3, &["no", "yes"]),
      ("default-gateway", 3, &["10.0.0.1", "junk"]),
      ("in-tunnel-gw-cert-chksum", 6, &["0123"]),
      ("valid-period", 6, &["3600"]),
      ("no-direct-access-to-local-network", 4, &["no", "yes"]),
      ("need-tunnel", 3, &["yes"]),
      ("portal", 3, &["portal.example.com"]),
      ("an-unknown-element", 3, &["y"]),
    ] {
      if self.one_in(one_in) {
        let value = self.pick(values);
        elements.push(self.element(name, value));
      }
    }
    // Without the space that `text` can put around it: the engine refuses that
    // (§3.17, row 17), and openconnect sends it in its request line.
    let url = self.pick(&["/ssl-tunnel-connect.sslvpn", "/another/way.sslvpn"]);
    elements.push(format!("<ssl-tunnel-url>{url}</ssl-tunnel-url>"));
    if esp {
      let key = |name: &str, bits: usize| {
        let value = "5a".repeat(bits / 8);
        format!("<{name}><bits>{bits}</bits><val>{value}</val></{name}>")
      };
      elements.push(format!(
        "<ipsec><udp-port>{{port}}</udp-port><ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>aes-128-cbc</enc-algo>\
         <hmac-algo>sha1</hmac-algo><c2s-spi>0x1a2b3c4d</c2s-spi><s2c-spi>0x5e6f7a8b</s2c-spi>{}{}{}{}</ipsec>",
        key("akey-s2c", 160),
        key("ekey-s2c", 128),
        key("akey-c2s", 160),
        key("ekey-c2s", 128),
      ));
    }
    for element in &elements {
      let name = element.trim_start_matches('<').split('>').next().unwrap();
      assert!(ELEMENTS.contains(&name), "{name} is no element of the list");
    }
    for index in (1..elements.len()).rev() {
      let other = self.below(index + 1);
      elements.swap(index, other);
    }
    let space = self.pick(&["", "\n  "]);
    let body = elements.join(space);
    (
      format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<response status=\"success\">{space}{body}{space}</response>\n"
      ),
      user_mtu,
    )
  }
}

/// The one difference that is meant (§5.3): openconnect's script gets a WINS
/// server only when it is `0.0.0.0`, and the engine's every other one. None for
/// a document without one.
fn wins_servers(document: &str) -> Option<Difference> {
  let root = xml::document(document.as_bytes()).unwrap();
  let lists = root.elements().filter(|element| element.name == "wins");
  let members = lists.flat_map(|list| list.elements().filter(|member| member.name == "member"));
  let mut servers: Vec<String> = members.map(|member| member.content()).take(3).collect();
  servers.retain(|server| !server.is_empty());
  let (zeros, real): (Vec<String>, Vec<String>) = servers.into_iter().partition(|server| server == "0.0.0.0");
  let [theirs, ours] = [zeros, real].map(|servers| {
    let value = (!servers.is_empty()).then(|| OsString::from(servers.join(" ")));
    format!("{value:?}")
  });
  (theirs != ours).then(|| Difference {
    part: Part::Settings,
    what: "INTERNAL_IP4_NBNS".to_owned(),
    theirs,
    ours,
  })
}

/// Runs `client` with a gateway that gives `document` to every getconfig. The
/// probes of its keys go to a socket of the test.
fn configured(document: &str, user_mtu: Option<u32>, client: Client, tools: &Tools) -> Run {
  let probes = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
  let port = probes.local_addr().unwrap().port();
  let scenario = Scenario::new("generated", secs(8), Setup::tls_only());
  let answer = Fault::Answer {
    request: RequestKind::Getconfig,
    connections: Conns::All,
    opening_only: false,
    times: None,
    answer: Answer::Body(document.replace("{port}", &port.to_string())),
  };
  let gateway = Gateway::start(scenario.gateway_for(7).strict().fault(answer));
  run::run_until_answered(gateway, &scenario, client, tools, user_mtu)
}

/// What a client made of a document.
struct Outcome {
  run: Observed,
  /// It ended for want of an address.
  without_an_address: bool,
}

impl Outcome {
  fn of(run: &Run) -> Outcome {
    Outcome {
      // How far each came is a matter of time: the runs stop at an answer.
      run: Observed {
        events: Vec::new(),
        counters: None,
        ..Observed::of(run)
      },
      without_an_address: run.log.iter().any(|line| line.ends_with(NO_ADDRESS)),
    }
  }

  /// The runs of openconnect as `documents.txt` has them, by their seeds.
  fn recorded() -> Vec<Outcome> {
    let recorded = reference::read(&reference::dir().join(DOCUMENTS_FILE)).into_iter();
    let outcomes = recorded.map(|recorded| Outcome {
      without_an_address: value(&recorded.notes, "without-an-address") == Some("true"),
      run: recorded.run,
    });
    outcomes.collect()
  }
}

/// The lines of a recording that name the document of `seed`.
fn document_notes(seed: u64, document: &str, user_mtu: Option<u32>) -> String {
  let user_mtu = user_mtu.map_or_else(|| "none".to_owned(), |mtu| mtu.to_string());
  let digest = digest(document.bytes());
  format!("document {seed}\ndigest {digest:016x}\nuser-mtu {user_mtu}\n")
}

fn document(seed: u64) -> (String, Option<u32>) {
  Writer(Rng::new(seed)).document(seed.is_multiple_of(WITH_ESP))
}

#[test]
#[ignore = "runs openconnect for each of 150 documents; RECORD_REFERENCE=1 writes its runs"]
fn record_the_generated_documents() {
  let tools = tools();
  let runs = (0..DOCUMENTS).map(|seed| {
    let (document, user_mtu) = document(seed);
    let run = Outcome::of(&configured(&document, user_mtu, Client::Openconnect, &tools));
    let without = run.without_an_address;
    let notes = document_notes(seed, &document, user_mtu);
    (format!("{notes}without-an-address {without}\n"), run.run)
  });
  let what = "What the reference engine made of each document that tests/parity.rs generates.";
  record(DOCUMENTS_FILE, what, &runs.collect::<Vec<_>>());
}

fn record(file: &str, what: &str, runs: &[(String, Observed)]) {
  let path = reference::dir().join(file);
  if reference::is_recorded() {
    reference::write(&path, what, runs);
  } else {
    println!("would write {}", path.display());
  }
}

/// A change of the generator gives other documents than those recorded.
#[test]
fn the_recorded_documents_are_the_generated_ones() {
  let recorded = reference::read(&reference::dir().join(DOCUMENTS_FILE));
  assert_eq!(recorded.len() as u64, DOCUMENTS);
  for (seed, recorded) in (0..DOCUMENTS).zip(recorded) {
    let (document, user_mtu) = document(seed);
    let notes = blocks(&document_notes(seed, &document, user_mtu)).remove(0);
    assert_eq!(recorded.notes[..notes.len()], notes, "document {seed}");
  }
}

/// Where the engine's run of `document` is not as `theirs`, but for what is
/// meant.
fn unmeant(document: &str, theirs: &Outcome, ours: &Outcome) -> Vec<String> {
  let mut found = compare::differences(&theirs.run, &ours.run);
  // §3.17, row 46.
  if theirs.without_an_address && ours.without_an_address {
    found.retain(|difference| difference.part != Part::LastErrorLine);
    assert_eq!(ours.run.last_error_line.as_deref(), Some(NO_ADDRESS));
  }
  let mut missing = None;
  if theirs.run.environment.is_some()
    && let Some(meant) = wins_servers(document)
  {
    match found.iter().position(|difference| *difference == meant) {
      Some(at) => drop(found.remove(at)),
      None => missing = Some(format!("expected {meant}")),
    }
  }
  let mut found: Vec<String> = found.iter().map(ToString::to_string).chain(missing).collect();
  let end = |outcome: &Outcome| outcome.run.end.as_ref().map(|end| end.code.clone());
  if end(theirs) != end(ours) {
    found.push(format!("end: openconnect {:?}, engine {:?}", end(theirs), end(ours)));
  }
  found
}

#[test]
#[ignore = "runs both engines for each of 150 documents, a few minutes"]
fn generated_documents_give_openconnects_settings_environment_and_requests() {
  let tools = tools();
  let mut different = Vec::new();
  let (mut up, mut refused, mut without_an_address, mut with_wins_servers) = (0, 0, 0, 0);
  for (seed, recorded) in (0..DOCUMENTS).zip(Outcome::recorded()) {
    let (document, user_mtu) = document(seed);
    let theirs = Outcome::of(&configured(&document, user_mtu, Client::Openconnect, &tools));
    let ours = Outcome::of(&configured(&document, user_mtu, Client::Engine, &tools));
    if recorded.run.environment.is_some() {
      up += 1;
      with_wins_servers += usize::from(wins_servers(&document).is_some());
    } else {
      refused += 1;
      without_an_address += usize::from(recorded.without_an_address);
    }
    let mut found = Vec::new();
    for (beside, theirs) in [("the recorded run", &recorded), ("the run before it", &theirs)] {
      let unmeant = unmeant(&document, theirs, &ours).into_iter();
      found.extend(unmeant.map(|difference| format!("beside {beside}: {difference}")));
    }
    if !found.is_empty() {
      println!("document {seed}, user MTU {user_mtu:?}:\n{document}");
      for difference in &found {
        println!("  {difference}");
      }
      different.push(seed);
    }
  }
  println!("{up} documents gave a tunnel, {refused} did not, {without_an_address} of them for want of an address");
  assert_eq!(up + refused, DOCUMENTS, "documents that are not recorded");
  assert_eq!(different, [0; 0], "the documents that differ");
  assert!(up > 100 && without_an_address > 0, "{up} up, {without_an_address} not");
  assert!(
    with_wins_servers > 20,
    "{with_wins_servers} documents with a WINS server"
  );
}

/// The generator writes what it is meant to: each element, an ESP document
/// and a user's MTU, and none of the values that [`Writer`] leaves out, here by
/// their row of §3.17.
#[test]
fn the_documents_hold_every_element() {
  let documents: Vec<_> = (0..DOCUMENTS).map(document).collect();
  for name in ELEMENTS {
    let start = format!("<{name}>");
    let count = documents
      .iter()
      .filter(|(document, _)| document.contains(&start))
      .count();
    assert!(count >= 5, "{name}: in {count} documents");
  }
  assert!(documents.iter().filter(|(_, mtu)| mtu.is_some()).count() > 10);
  for (document, _) in &documents {
    // Row 14, and row 28 for the other control characters.
    let control = |letter: char| letter.is_control() && letter != '\n';
    assert!(!document.contains(control) && !document.contains("&#0;"), "{document}");
    // Row 21.
    let lower = document.to_lowercase();
    assert!(
      !lower.contains("<!doctype") && !lower.contains("<!entity"),
      "{document}"
    );
    // Row 27: the engine reads what libxml2 reads.
    let root = xml::document(document.as_bytes()).unwrap_or_else(|| panic!("no XML: {document}"));
    for element in root.elements() {
      let text = element.content();
      match element.name.as_str() {
        // Row 7.
        "timeout" => {
          let digits: String = text.trim_start().chars().take_while(char::is_ascii_digit).collect();
          assert!(digits.parse::<u32>().is_ok_and(|seconds| seconds > 60), "{text:?}");
        }
        // Row 17.
        "ssl-tunnel-url" => assert!(!text.contains([' ', '\t', '\r', '\n']), "{text:?}"),
        // Row 19.
        "ipsec" => {
          for key in element.elements().filter(|part| part.name.contains("key-")) {
            let parts: Vec<String> = key.elements().map(|part| part.content()).collect();
            let [bits, value] = &parts[..] else {
              panic!("{parts:?}");
            };
            assert_eq!(bits.parse(), Ok(value.len() * 4), "{}", key.name);
          }
        }
        _ => {}
      }
    }
  }
}

/// A pause at 3 s, a HIP check at 12 s, a rekey at 20 s, the end of ESP about
/// 28 s and a HIP check over TLS at 32 s, for §6.5. They are seconds apart, so
/// their order does not depend on openconnect's timers of whole seconds.
fn an_eventful_run() -> Scenario {
  let from = At::secs(22);
  let loss = Fault::EspLoss {
    from,
    rate: 1.0,
    bad_spi: None,
  };
  let setup = Setup::default()
    .config(|config| config.rekey_every(secs(20)))
    .fault(loss);
  let mut scenario = Scenario::new("an_eventful_run", secs(36), setup);
  scenario.client.hip_interval = Some(12);
  scenario.actions = vec![(secs(3), ClientAction::Pause)];
  scenario.window = Some((from, None));
  scenario
}

fn run_eventful(client: Client) -> Run {
  let tools = tools();
  let run = run::run(&an_eventful_run(), 7, client, &tools);
  run.write_report(&tools.reports, &build_id());
  println!("{} with {}", run.summary(), client.name());
  run
}

#[test]
#[ignore = "runs openconnect for 36 s; RECORD_REFERENCE=1 writes its run"]
fn record_the_eventful_run() {
  let run = run_eventful(Client::Openconnect);
  let notes = format!("numbers {}\n", run.summary());
  let what = "The reference engine in a run with every event of the watch script (tests/parity.rs).";
  record(EVENTFUL_FILE, what, &[(notes, Observed::of(&run))]);
}

/// The watch script sees the same of both engines, in the same order and at
/// about the same time.
#[test]
#[ignore = "runs both engines for 36 s"]
fn the_watch_script_reports_the_same_of_both_engines() {
  let recorded = reference::read(&reference::dir().join(EVENTFUL_FILE)).remove(0).run;
  let [theirs, ours] = [Client::Openconnect, Client::Engine].map(|client| Observed::of(&run_eventful(client)).events);
  let recorded = recorded.events;
  println!("recorded    {recorded:?}\nopenconnect {theirs:?}\nengine      {ours:?}");
  let names = |events: &[(f64, String)]| events.iter().map(|(_, name)| name.clone()).collect::<Vec<_>>();
  for theirs in [&recorded, &theirs] {
    assert_eq!(names(theirs), names(&ours));
    for ((at, name), (ours, _)) in theirs.iter().zip(&ours) {
      // openconnect's timers count whole seconds (§8.6).
      assert!((at - ours).abs() < 1.5, "{name}: {at} s and {ours} s");
    }
  }
  for event in [
    "event resumed after a pause",
    "event HIP check due",
    "event HIP check done",
    "event rekey due",
    "PROBLEM dead peer",
    "PROBLEM Failed to connect, using HTTPS instead",
  ] {
    assert!(recorded.iter().any(|(_, name)| name == event), "no {event}");
  }
}
