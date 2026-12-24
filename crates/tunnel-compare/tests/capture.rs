//! The capture of the golden vectors of design §8.7 from openconnect into
//! `crates/gpst-core/tests/vectors/`: `CAPTURE_VECTORS=1 cargo test -p
//! tunnel-compare --test capture -- --ignored`. Without `CAPTURE_VECTORS=1`
//! the capture runs and writes nothing.

use std::{
  collections::BTreeMap,
  ffi::OsString,
  fmt::Write as _,
  fs,
  net::{Ipv4Addr, UdpSocket},
  os::{fd::AsFd, unix::net::UnixDatagram},
  path::{Path, PathBuf},
  sync::{Arc, Mutex, mpsc},
  thread,
  time::Duration,
};

use gp_testgw::{
  Answer, Certificates, ConfigTemplate, Conns, Fault, Gateway, Nlb, RequestKind, Scenario, Setup, Suite,
  esp::{EspCodec, OpenError, Opened, OpensslEsp, Sa},
  frame,
  nlb::Line,
};
use openconnect::VpnBuilder;
use tunnel_compare::{
  build_id::{build_id, reference_header},
  run::{self, Client, Run, Tools},
  vectors::{
    self, ESP_PACKETS, USER_MTU, corpus, escape, escape_line, frame_packets, hex, mtu_and_routes, stem, suite_name,
  },
};
use tunnel_types::{Configuration, ConnectEnd, InterfaceAddress, LOGOUT_TIMEOUT};

/// What `/bin/sh`, which starts the tun program, sets itself.
const SHELL_VARIABLES: [&str; 3] = ["PWD", "SHLVL", "_"];

fn tools() -> Tools {
  Tools::new(
    Path::new(env!("CARGO_BIN_EXE_tun-recorder")),
    &Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunnel-compare"),
  )
}

fn header(what: &str, build: &str) -> String {
  format!("# {what}\n# Captured by tunnel-compare (tests/capture.rs) with test keys only.\n# build: {build}\n")
}

#[test]
#[ignore = "captures the golden vectors from openconnect; CAPTURE_VECTORS=1 writes them"]
fn capture_vectors() {
  let build = build_id();
  let tools = tools();
  let mut files = capture_esp(&tools, &build);
  files.push(capture_frames(&tools, &build));
  files.extend(capture_requests(&tools, &build));
  files.extend(capture_environments(&tools, &build));
  write_files(&files);
}

/// What the C oracles give for fixed MTUs and routes.
#[test]
#[ignore = "captures the MTUs and the routes from openconnect; CAPTURE_VECTORS=1 writes them"]
fn capture_mtus_and_routes() {
  write_files(&[
    (
      PathBuf::from("mtu.txt"),
      reference_header(
        "The MTU of the tunnel per carrier and address family of the gateway, from the reference engine.",
      ) + &mtu_and_routes::mtu_blocks(),
    ),
    (
      PathBuf::from("routes.txt"),
      reference_header("Split routes as the script gets them from the reference engine, each before the route given.")
        + &mtu_and_routes::route_blocks(),
    ),
  ]);
}

/// The control exchange and the answers to a tunnel GET as openconnect's NLB
/// code has them, over fixed keys, times and random numbers; and a client of
/// a gateway behind a load balancer, over TLS.
#[test]
#[ignore = "captures the NLB vectors from openconnect; CAPTURE_VECTORS=1 writes them"]
fn capture_nlb_vectors() {
  let build = build_id();
  let file = |name: &str, what: &str, blocks: String| {
    let head = "A line `difference` names the points of design §3.18 where the engine does otherwise.";
    let text = header(&format!("{what}\n# {head}"), &build) + &blocks;
    (PathBuf::from(format!("nlb/{name}.txt")), text)
  };
  let mut files = vec![
    file(
      "requests",
      "NLB control requests, or the negative errno openconnect gives instead.",
      vectors::nlb::request_blocks(),
    ),
    file(
      "responses",
      "Datagrams to a client that sent its control request, and what openconnect makes of them: its error and info \
       lines, and with a valid response the client's settings after it, the latest route first. Before the cases: the \
       key they are sealed under, and what the getconfig gave every client.",
      vectors::nlb::response_blocks(),
    ),
    file(
      "answers",
      "What one read of a tunnel GET's answer gave, and what openconnect makes of it, as in responses.txt.",
      vectors::nlb::answer_blocks(),
    ),
  ];
  let client = Variant {
    name: "nlb-client",
    description: "Linux behind a load balancer, both address families, TLS only; the `110 ` line gives it its \
                  addresses; a rekey every 4 s; the run ends with a disconnect",
    setup: Setup::tls_only()
      .config(|config| config.dual_stack().rekey_every(Duration::from_secs(4)))
      .nlb(Nlb::default().line(Some(Line::Both))),
    seconds: 6,
    cookie: run::COOKIE,
    getconfigs: 2,
    prepare: linux,
  };
  files.push((
    PathBuf::from("nlb/client.txt"),
    capture_client(&tools(), &build, client),
  ));
  write_files(&files);
}

fn write_files(files: &[(PathBuf, String)]) {
  if std::env::var_os("CAPTURE_VECTORS").is_some_and(|value| value == "1") {
    for (path, text) in files {
      let path = vectors::dir().join(path);
      fs::create_dir_all(path.parent().unwrap()).unwrap();
      fs::write(&path, text).unwrap();
      println!("wrote {}", path.display());
    }
  } else {
    for (path, _) in files {
      println!("would write {}", path.display());
    }
  }
}

/// The gateway's ESP on OpenSSL, keeping what the client sent.
type Seen = Arc<Mutex<Vec<(Sa, Vec<u8>, Result<Opened, OpenError>)>>>;

struct Recording(Seen);

impl EspCodec for Recording {
  fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
    OpensslEsp.seal(sa, seq, iv, inner, next_header)
  }

  fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError> {
    let opened = OpensslEsp.open(sa, datagram);
    self
      .0
      .lock()
      .unwrap()
      .push((sa.clone(), datagram.to_vec(), opened.clone()));
    opened
  }
}

/// Per suite, the first ESP packets openconnect sends under its first SA:
/// the probes and the device's pings.
fn capture_esp(tools: &Tools, build: &str) -> Vec<(PathBuf, String)> {
  Suite::ALL
    .into_iter()
    .map(|suite| {
      let name = suite_name(suite);
      let scenario = Scenario::new(&format!("esp-{name}"), Duration::from_secs(3), Setup::esp(suite));
      let seen = Seen::default();
      let gateway = Gateway::with_codec(
        scenario.gateway_for(7).strict(),
        Arc::new(Certificates::issue()),
        Box::new(Recording(Arc::clone(&seen))),
      );
      let run = run::run_on(gateway, &scenario, 7, Client::Mainloop, tools, |builder| builder);
      run.write_report(&tools.reports, build);
      let sa = run.records.configs[0].c2s.clone().expect("an SA");
      let seen = seen.lock().unwrap();
      let packets: Vec<_> = seen
        .iter()
        .filter(|(used, _, _)| *used == sa)
        .take(ESP_PACKETS)
        .collect();
      assert_eq!(packets.len(), ESP_PACKETS, "{name}: {}", run.summary());

      let mut text = header(&format!("ESP from openconnect to the gateway, {name}."), build);
      let _ = write!(
        text,
        "\nsuite {name}\nspi {:#010x}\nenc-key {}\n{}\n",
        sa.spi,
        hex(&sa.enc_key),
        format!("mac-key {}", hex(&sa.mac_key)).trim_end()
      );
      for (number, (_, datagram, opened)) in packets.into_iter().enumerate() {
        let opened = opened.as_ref().unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(opened.seq as usize, number + 1, "{name}: sequence numbers from 1 on");
        let _ = write!(
          text,
          "\nseq {}\nnext-header {}\ninner {}\nwire {}\n",
          opened.seq,
          opened.next_header,
          hex(&opened.inner),
          hex(datagram)
        );
      }
      (PathBuf::from(format!("esp/{name}.txt")), text)
    })
    .collect()
}

/// The GPST frames openconnect sends over TLS: data frames, IPv4 and IPv6,
/// and the dead peer detection frame of a quiet tunnel.
fn capture_frames(tools: &Tools, build: &str) -> (PathBuf, String) {
  let setup = Setup::tls_only().capture_tunnel().config(|config| ConfigTemplate {
    ip_address_v6: Some("fd00::2".to_owned()),
    ..config
  });
  let mut scenario = Scenario::new("frames", Duration::from_secs(10), setup);
  scenario.client.dpd = 2;
  let gateway = Gateway::start(scenario.gateway_for(7).strict());
  let vpn = Arc::new(
    tools
      .builder(&gateway, &scenario)
      .script("true".to_owned())
      .build()
      .unwrap(),
  );
  let (tun, device) = UnixDatagram::pair().unwrap();
  let (done, ended) = mpsc::channel();
  let runner = Arc::clone(&vpn);
  thread::spawn(move || done.send(openconnect::testing::run_mainloop(&runner, tun.as_fd())));
  let tunnel = |records: &gp_testgw::Records| records.connections.iter().position(|c| c.tunnel.is_some());
  let conn = gateway
    .wait(Duration::from_secs(10), tunnel)
    .expect("no tunnel over TLS");
  let packets = frame_packets();
  for packet in &packets {
    device.send(packet).unwrap();
    thread::sleep(Duration::from_millis(100));
  }
  let quiet = gateway.wait(Duration::from_secs(10), |records| {
    (records.connections[conn].keepalives > 0).then_some(())
  });
  assert!(quiet.is_some(), "no dead peer detection frame");
  vpn.disconnect();
  assert_eq!(
    ended.recv_timeout(LOGOUT_TIMEOUT + Duration::from_secs(2)),
    Ok(ConnectEnd::Cancelled)
  );
  drop(device);
  let records = gateway.stop();

  let mut stream = records.connections[conn].tunnel_bytes.as_slice();
  let mut text = header(
    "GPST frames from openconnect to the gateway over TLS, in the order sent: the device's packets, \
     then dead peer detection.",
    build,
  );
  let mut data = Vec::new();
  while !stream.is_empty() {
    let (head, rest) = stream.split_at(frame::HEADER);
    let length = usize::from(u16::from_be_bytes([head[6], head[7]]));
    let (packet, rest) = rest.split_at(length);
    if !packet.is_empty() {
      data.push(packet.to_vec());
    }
    let _ = write!(
      text,
      "\nheader {}\n{}\n",
      hex(head),
      format!("packet {}", hex(packet)).trim_end()
    );
    stream = rest;
  }
  assert_eq!(data, packets, "the frames carry the packets as written");
  (PathBuf::from("frames.txt"), text)
}

type Prepare = fn(VpnBuilder) -> VpnBuilder;

/// [`run::COOKIE`] with the keys openconnect copies from the cookie to the
/// end of each getconfig: `serialno`, `clientgpversion` and `host-id`.
const COOKIE_WITH_CLIENT_FIELDS: &str = "authcookie=0123456789abcdef0123456789abcdef&persistent-cookie=\
                                         fedcba9876543210fedcba9876543210&portal=portal.example.com&user=jdoe&\
                                         domain=EXAMPLE&preferred-ip=10.0.0.7&preferred-ipv6=fd00%3A%3A7&\
                                         serialno=PA0123456789&clientgpversion=6.2.8-223&\
                                         host-id=deadbeef-0000-4000-8000-0000000000c0&computer=host";

/// A client whose requests are captured.
struct Variant {
  name: &'static str,
  description: &'static str,
  setup: Setup,
  seconds: u64,
  cookie: &'static str,
  /// The getconfig requests the run must have, the first one included.
  getconfigs: usize,
  prepare: Prepare,
}

fn linux(builder: VpnBuilder) -> VpnBuilder {
  builder
    .os("linux".to_owned())
    .client_version("6.3.0-33".to_owned())
    .local_hostname("host".to_owned())
}

/// The requests of four clients, with the gateway's address as
/// `{gateway}`. The Linux clients rekey over TLS, so their captures hold the
/// getconfig of a rekey too, which filters the cookie.
fn capture_requests(tools: &Tools, build: &str) -> Vec<(PathBuf, String)> {
  let rekeying = || Setup::tls_only().config(|config| config.rekey_every(Duration::from_secs(4)));
  let variants = [
    Variant {
      name: "linux",
      description: "Linux, TLS only, a HIP report on each check, a rekey every 4 s; the run ends with a disconnect",
      setup: rekeying().fault(Fault::HipReportNeeded),
      seconds: 10,
      cookie: run::COOKIE,
      getconfigs: 2,
      prepare: linux,
    },
    Variant {
      name: "linux-cookie-fields",
      description: "Linux with a host id, a cookie that also carries serialno, clientgpversion and host-id, \
                    TLS only, a rekey every 4 s; the run ends with a disconnect",
      setup: rekeying(),
      seconds: 6,
      cookie: COOKIE_WITH_CLIENT_FIELDS,
      getconfigs: 2,
      prepare: |builder| {
        builder
          .os("linux".to_owned())
          .client_version("6.3.0-33".to_owned())
          .host_id("deadbeef-0000-4000-8000-000000000002".to_owned())
          .local_hostname("host".to_owned())
      },
    },
    Variant {
      name: "windows",
      description: "Windows with host id, ESP; the run ends with a disconnect",
      setup: Setup::default(),
      seconds: 4,
      cookie: run::COOKIE,
      getconfigs: 1,
      prepare: |builder| {
        builder
          .os("win".to_owned())
          .os_version("Microsoft Windows 11 Pro , 64-bit".to_owned())
          .client_version("6.3.0-33".to_owned())
          .host_id("deadbeef-0000-4000-8000-000000000001".to_owned())
          .local_hostname("host".to_owned())
      },
    },
    Variant {
      name: "mac",
      description: "macOS, ESP; the run ends with a disconnect",
      setup: Setup::default(),
      seconds: 4,
      cookie: run::COOKIE,
      getconfigs: 1,
      prepare: |builder| {
        builder
          .os("mac-intel".to_owned())
          .os_version("Apple Mac OS X 14.5.0".to_owned())
          .client_version("6.3.0-33".to_owned())
          .local_hostname("host".to_owned())
      },
    },
  ];
  variants
    .into_iter()
    .map(|variant| {
      let path = PathBuf::from(format!("requests/{}.txt", variant.name));
      (path, capture_client(tools, build, variant))
    })
    .collect()
}

/// Every request of one client's run.
fn capture_client(tools: &Tools, build: &str, variant: Variant) -> String {
  let name = variant.name;
  let mut scenario = Scenario::new(
    &format!("requests-{name}"),
    Duration::from_secs(variant.seconds),
    variant.setup,
  );
  scenario.client.cookie = Some(variant.cookie.to_owned());
  let gateway = Gateway::start(scenario.gateway_for(7).strict());
  let address = format!("127.0.0.1:{}", gateway.port());
  let run = run::run_on(gateway, &scenario, 7, Client::Mainloop, tools, variant.prepare);
  run.write_report(&tools.reports, build);
  let mut text = header(
    &format!(
      "Requests from openconnect to the gateway: {}. The gateway's address reads {{gateway}}.",
      variant.description
    ),
    build,
  );
  let _ = write!(text, "\ncookie {}\n", variant.cookie);
  for (conn, connection) in run.records.connections.iter().enumerate() {
    for (index, request) in connection.requests.iter().enumerate() {
      let raw = replace(&request.http.raw, address.as_bytes(), b"{gateway}");
      let _ = write!(
        text,
        "\nconnection {conn} request {index} {:?}\n{}",
        request.kind,
        escape(&raw)
      );
      if !text.ends_with('\n') {
        text.push('\n');
      }
    }
  }
  let kinds = run.records.requests_per_connection().concat();
  for kind in [RequestKind::Getconfig, RequestKind::HipCheck, RequestKind::Logout] {
    assert!(kinds.contains(&kind), "{name}: no {kind:?}: {}", run.summary());
  }
  assert!(
    run.records.count(RequestKind::Getconfig) >= variant.getconfigs,
    "{name}: {}",
    run.summary()
  );
  text
}

fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(bytes.len());
  let mut rest = bytes;
  while !rest.is_empty() {
    if rest.starts_with(from) {
      out.extend_from_slice(to);
      rest = &rest[from.len()..];
    } else {
      out.push(rest[0]);
      rest = &rest[1..];
    }
  }
  out
}

/// The configuration and the tun program's environment openconnect gives
/// for each document of the corpus.
fn capture_environments(tools: &Tools, build: &str) -> Vec<(PathBuf, String)> {
  let own: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
  corpus()
    .into_iter()
    .map(|path| {
      let name = stem(&path);
      let user_mtu = USER_MTU.iter().find(|(doc, _)| *doc == name).map(|(_, mtu)| *mtu);
      let document = fs::read_to_string(&path).unwrap();
      // Long enough for the fallback to TLS where the probes go unanswered.
      let scenario = Scenario::new(&format!("env-{name}"), Duration::from_secs(10), Setup::tls_only());
      let run = environment_run(tools, &scenario, &document, user_mtu);
      run.write_report(&tools.reports, build);
      let configuration = run
        .configuration
        .clone()
        .unwrap_or_else(|| panic!("{name}: {}", run.summary()));
      let environment = run
        .environment
        .clone()
        .unwrap_or_else(|| panic!("{name}: no environment"));

      let mut text = header(
        &format!("The settings and the tun program's environment openconnect gives for getconfig/{name}.xml."),
        build,
      );
      let _ = write!(
        text,
        "\nuser-mtu {}\n",
        user_mtu.map_or_else(|| "none".to_owned(), |mtu| mtu.to_string())
      );
      text.push('\n');
      text.push_str(&configuration_lines(&configuration));
      text.push('\n');
      for (key, value) in environment {
        let unchanged = own.get(&key) == Some(&value) && key != "GP_DNS_DOMAINS";
        if unchanged || SHELL_VARIABLES.iter().any(|shell| key == *shell) {
          continue;
        }
        let key = key.to_string_lossy();
        let value = match key.as_ref() {
          "VPNPID" => "{pid}".to_owned(),
          "VPNFD" => "{fd}".to_owned(),
          _ => escape_line(value.as_encoded_bytes()),
        };
        let _ = writeln!(text, "env {key}={value}");
      }
      (PathBuf::from(format!("env/{name}.txt")), text)
    })
    .collect()
}

/// `document` with `port` in `<udp-port>`.
fn with_udp_port(document: &str, port: u16) -> String {
  match (document.find("<udp-port>"), document.find("</udp-port>")) {
    (Some(start), Some(end)) => format!("{}<udp-port>{port}{}", &document[..start], &document[end..]),
    _ => document.to_owned(),
  }
}

/// A run whose gateway answers the getconfig with `document`. Its
/// `<udp-port>` names a socket of the test, so that the probes to keys the
/// gateway does not know reach nothing else on the host.
fn environment_run(tools: &Tools, scenario: &Scenario, document: &str, user_mtu: Option<u32>) -> Run {
  let probes = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
  let served = with_udp_port(document, probes.local_addr().unwrap().port());
  let gateway = Gateway::start(scenario.gateway_for(7).strict().fault(Fault::Answer {
    request: RequestKind::Getconfig,
    connections: Conns::All,
    opening_only: false,
    times: None,
    answer: Answer::Body(served),
  }));
  let run = run::run_on(
    gateway,
    scenario,
    7,
    Client::Openconnect,
    tools,
    |builder| match user_mtu {
      Some(mtu) => builder.mtu(mtu),
      None => builder,
    },
  );
  drop(probes);
  run
}

fn configuration_lines(configuration: &Configuration) -> String {
  let mut text = String::new();
  let address = |address: &Option<InterfaceAddress>| {
    address
      .as_ref()
      .map_or_else(|| "none".to_owned(), |a| format!("{}/{}", a.address, a.prefix_length))
  };
  let _ = writeln!(text, "interface {}", configuration.interface);
  let _ = writeln!(text, "ipv4 {}", address(&configuration.ipv4));
  let _ = writeln!(text, "ipv6 {}", address(&configuration.ipv6));
  let _ = writeln!(
    text,
    "gateway-ip {}",
    configuration.gateway_ip.as_deref().unwrap_or("none")
  );
  let _ = writeln!(
    text,
    "mtu {}",
    configuration
      .mtu
      .map_or_else(|| "none".to_owned(), |mtu| mtu.to_string())
  );
  for (name, list) in [
    ("dns", &configuration.dns),
    ("search-domain", &configuration.search_domains),
    ("split-dns", &configuration.split_dns),
    ("included-route", &configuration.included_routes),
    ("excluded-route", &configuration.excluded_routes),
  ] {
    for item in list {
      let _ = writeln!(text, "{name} {item}");
    }
  }
  let _ = writeln!(text, "truncated {}", configuration.truncated);
  text
}
