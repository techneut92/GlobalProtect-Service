//! The control request, its response and the `110 ` line of an NLB gateway,
//! against what openconnect's C makes of the same bytes, captured by
//! tunnel-compare (design §3.18, §8.7). A case whose vector names a
//! difference has the engine's own result here.

mod common;

use gpst_core::{
  Bytes, Level, Line, Rng, RngError,
  codec::{
    nlb::{self, Elements, Exchange, Families, RequestError},
    tunnel_get::{AnswerDecoder, Progress},
  },
  esp::keys::Key,
  settings::Settings,
};

/// Random bytes given beforehand.
struct Given(Vec<u8>);

impl Rng for Given {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    assert_eq!(out.len(), self.0.len(), "one call for all of them");
    out.copy_from_slice(&self.0);
    Ok(())
  }
}

fn exchange(hs_key: Vec<u8>, enc_hs_key: &[u8], tunnel_opaque: &[u8]) -> Exchange {
  let elements = Elements {
    hs_key: Some(Key(hs_key)),
    enc_hs_key: Some(Key(enc_hs_key.to_vec())),
    tunnel_opaque: Some(Key(tunnel_opaque.to_vec())),
    ..Elements::default()
  };
  elements.exchange(&mut Vec::new()).expect("complete elements")
}

fn vectors(name: &str) -> String {
  let files = common::files("nlb", "txt");
  let file = files.iter().find(|file| file.file_stem().unwrap() == name).unwrap();
  common::read(file)
}

/// The values of the lines of `block` that start with `name`, in order.
fn values(block: &[&str], name: &str) -> Vec<String> {
  let of = |line: &&str| line.strip_prefix(name)?.strip_prefix(' ').map(str::to_owned);
  block.iter().filter_map(of).collect()
}

fn value(block: &[&str], name: &str) -> Option<String> {
  let mut values = values(block, name);
  assert!(values.len() < 2, "{name} in {block:?}");
  values.pop()
}

#[test]
fn the_request_equals_openconnects() {
  let text = vectors("requests");
  let cases = common::blocks(&text);
  assert_eq!(cases.len(), 9);
  for case in cases {
    let name = common::field(&case, "case");
    let field = |field| common::unescape(&value(&case, field).unwrap());
    let exchange = exchange(
      common::hex(common::field(&case, "hs-key")),
      &field("enc-hs-key"),
      &field("tunnel-opaque"),
    );
    let (ip, ipv6) = (value(&case, "ip"), value(&case, "ipv6"));
    let request = exchange.request(
      (ip.as_deref(), ipv6.as_deref()),
      common::field(&case, "time").parse().unwrap(),
      &mut Given(common::hex(common::field(&case, "random"))),
      2048,
    );
    match (request, value(&case, "request")) {
      (Ok(request), Some(expected)) => {
        assert_eq!(*request, common::hex(&expected), "{name}");
        assert!(request.starts_with(nlb::REQUEST) && request.len() <= 2048, "{name}");
      }
      (Err(error), None) => {
        let errno = match error {
          RequestError::Rng => "-5",
          RequestError::Iv => "-22",
          RequestError::TooLong => "-7",
        };
        assert_eq!(value(&case, "error").as_deref(), Some(errno), "{name}");
      }
      (request, _) => panic!("{name}: {request:?}"),
    }
  }
}

/// What a datagram or an answer did to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reading {
  accepted: bool,
  /// The errors and the information, each with its level.
  lines: Vec<String>,
  ip: Option<String>,
  ipv6: Option<String>,
  dns: Vec<String>,
  wins: Vec<String>,
  /// The latest one first.
  routes: Vec<String>,
  target: Option<String>,
}

impl Reading {
  /// openconnect's.
  fn of(case: &[&str]) -> Reading {
    let lines = case.iter().filter(|line| line.starts_with("log-"));
    Reading {
      accepted: common::field(case, "result") == "accepted",
      lines: lines.map(|line| (*line).to_owned()).collect(),
      ip: value(case, "new-ip"),
      ipv6: value(case, "new-ipv6"),
      dns: values(case, "dns"),
      wins: values(case, "wins"),
      routes: values(case, "route"),
      target: value(case, "esp-target"),
    }
  }

  /// The engine's. `settings` are None when it refused.
  fn new(settings: Option<Settings>, lines: &[Line], target: Option<String>) -> Reading {
    let accepted = settings.is_some();
    let settings = settings.unwrap_or_default();
    let options = |name: &str| {
      let named = settings.options.iter().filter(|(option, _)| option == name);
      named.map(|(_, value)| value.clone()).collect::<Vec<_>>()
    };
    // The options, which gpservice shows, say the same as the settings.
    let mut routes = options("split-include");
    assert_eq!(settings.split_includes, routes);
    routes.dedup();
    let (mut dns, mut wins) = (options("DNS"), options("WINS"));
    dns.reverse();
    wins.reverse();
    assert_eq!(settings.dns, dns);
    let nbns: Vec<String> = settings.nbns.iter().flatten().cloned().collect();
    assert_eq!(nbns, wins);
    assert_eq!(options("ipaddr"), Vec::from_iter(settings.addr.clone()));
    assert_eq!(options("ipaddr6"), Vec::from_iter(settings.addr6.clone()));
    let told = lines.iter().filter_map(|line| match line.level {
      Level::Error => Some(format!("log-error {}", line.text)),
      Level::Info => Some(format!("log-info {}", line.text)),
      _ => None,
    });
    Reading {
      accepted,
      lines: told.collect(),
      ip: settings.addr,
      ipv6: settings.addr6,
      dns,
      wins,
      routes,
      target,
    }
  }

  /// N6: no route to the private gateway of a family without access routes.
  fn without_route(&mut self, gateway: &str) {
    let (routes, lines) = (self.routes.len(), self.lines.len());
    self.routes.retain(|route| !route.starts_with(&format!("{gateway}/")));
    let line = format!("log-info NLB: add an access route for NLB private ip: {gateway}.");
    self.lines.retain(|told| *told != line);
    assert_eq!((self.routes.len() + 1, self.lines.len() + 1), (routes, lines));
  }

  fn refused(lines: &[&str]) -> Reading {
    Reading {
      lines: lines.iter().map(|line| (*line).to_owned()).collect(),
      ..Reading::new(None, &[], None)
    }
  }
}

/// The settings of a client before the message of `case`.
fn before(header: &[&str], case: &[&str]) -> Settings {
  let (addr, addr6) = (value(case, "ip"), value(case, "ipv6"));
  let dns = value(header, "dns").unwrap();
  let mut settings = Settings {
    addr: addr.clone(),
    addr6: addr6.clone(),
    dns: vec![dns.clone()],
    ..Settings::default()
  };
  let mut option = |name: &str, value: String| settings.options.insert(0, (name.to_owned(), value));
  if let Some(addr) = addr {
    option("ipaddr", addr);
  }
  if let Some(addr6) = addr6 {
    option("ipaddr6", addr6);
  }
  option("DNS", dns);
  for route in values(case, "access-route") {
    settings.options.insert(0, ("split-include".to_owned(), route.clone()));
    settings.split_includes.insert(0, route);
  }
  settings
}

fn families(settings: &Settings) -> Families {
  Families {
    ipv4: settings.addr.is_some(),
    ipv6: settings.addr6.is_some(),
  }
}

#[test]
fn the_response_reads_as_openconnect_reads_it() {
  let text = vectors("responses");
  let blocks = common::blocks(&text);
  let (header, cases) = blocks.split_first().unwrap();
  let exchange = exchange(common::hex(common::field(header, "hs-key")), b"enc", b"opaque");
  let mut different = 0;
  for case in cases {
    let name = common::field(case, "case");
    let mut settings = before(header, case);
    let client = families(&settings);
    let datagram = common::hex(common::field(case, "response"));
    let mut lines = Vec::new();
    let result = if nlb::is_response(&datagram) {
      match exchange.response(&datagram, client, &mut lines) {
        Some(assigned) => {
          let target = assigned.target(client).expect("where the probes go").to_string();
          settings.assign(&assigned, &mut lines);
          lines.push(Line::info(format!(
            "NLB tunnel-control established: {}",
            assigned.shown()
          )));
          Reading::new(Some(settings), &lines, Some(target))
        }
        None => Reading::new(None, &lines, None),
      }
    } else {
      Reading::new(None, &[nlb::stray(&datagram)], None)
    };

    let mut expected = Reading::of(case);
    let invalid = "log-error NLB tunnel-control response contains invalid tunnel-info XML";
    let differs = value(case, "difference");
    match name {
      "a-full-tunnel" => expected.without_route("10.107.0.1"),
      "more-families-than-the-client-has" => expected.without_route("fd00:107::1"),
      "an-ipv4-gateway-for-ipv6-alone" => {
        expected.without_route("10.107.0.1");
        expected.target = Some("fd00:107::1".into());
      }
      "a-server-that-is-no-address" => expected.dns.retain(|server| server != "name"),
      "a-vip-of-zeros" => {
        let line = "log-error NLB tunnel-control response is missing the IPv4 VIP or private gateway";
        expected = Reading::refused(&[line]);
      }
      "a-javascript-error" | "a-javascript-error-twice" => expected = Reading::refused(&["log-error No", invalid]),
      "fault-TwoTunnelInfos" => {
        assert_eq!(common::field(case, "result"), "passed-on");
        let line = "log-error NLB tunnel-control response contains duplicate tunnel-info fields";
        expected = Reading::refused(&[line]);
      }
      // What becomes of these is up to ESP, which `core::nlb` tests.
      "an-esp-packet" | "seven-bytes" | "fault-Short" | "fault-Header" => {}
      _ => assert_eq!(differs, None, "{name}"),
    }
    different += u32::from(differs.is_some());
    assert_eq!(result, expected, "{name}");
  }
  assert_eq!((cases.len() > 30, different), (true, 12));
}

/// The answer to a tunnel GET read in one piece: the settings after it, and
/// the first bytes of the tunnel.
fn answered(answer: &[u8], mut settings: Settings) -> (Reading, Option<Bytes>) {
  let mut lines = Vec::new();
  let mut decoder = AnswerDecoder::new();
  let started = match decoder.feed(answer, &mut lines) {
    Progress::Started(started) => started,
    Progress::Pending => {
      decoder.eof(&mut lines);
      return (Reading::refused(&[]), None);
    }
    Progress::Failed(_) => {
      assert!(
        lines
          .pop()
          .unwrap()
          .text
          .starts_with("Got unexpected SSL tunnel response")
      );
      return (Reading::new(None, &lines, None), None);
    }
  };
  if let Some(assigned) = started.assigned {
    lines.push(assigned.line(false));
    settings.assign(&assigned, &mut lines);
  }
  (Reading::new(Some(settings), &lines, None), Some(started.first))
}

#[test]
fn the_110_line_reads_as_openconnect_reads_it() {
  let text = vectors("answers");
  let blocks = common::blocks(&text);
  let (header, cases) = blocks.split_first().unwrap();
  let mut different = 0;
  for case in cases {
    let name = common::field(case, "case");
    let answer = common::unescape(common::field(case, "answer"));
    let settings = before(header, case);
    let (result, first) = answered(&answer, settings);

    let mut expected = Reading::of(case);
    // There is no ESP beside the TLS tunnel.
    expected.target = None;
    let mut frame: &[u8] = b"";
    let differs = value(case, "difference");
    match name {
      "a-full-tunnel" => expected.without_route("10.107.0.1"),
      "both-families-for-ipv4-alone" => expected.without_route("fd00:107::1"),
      "a-frame-behind-ipv4" => frame = b"\x1a+<M\x08\x00\x00\x00",
      "a-frame-behind-both-families" | "text-behind-both-families" => {
        if name.starts_with("a-frame") {
          frame = b"\x1a+<M\x08\x00\x00\x00";
        }
        // As without the bytes behind the line.
        let alone = cases.iter().find(|case| case[0] == "case both-families").unwrap();
        expected = Reading::of(alone);
        expected.target = None;
      }
      // openconnect refuses it only as long as nothing comes in the same read.
      "an-ipv6-vip-that-is-no-address" => {
        let alone = cases
          .iter()
          .find(|case| case[0] == "case ipv4-for-both-families")
          .unwrap();
        expected = Reading::of(alone);
        expected.target = None;
      }
      "start-tunnel-behind-a-line-end" => expected = Reading::refused(&[]),
      "a-vip-of-zeros" => {
        expected.ip = value(case, "ip");
        expected.lines[0] = expected.lines[0].replace("0.0.0.0", "unknown");
      }
      "start-tunnel-alone" => {
        expected.ip = value(case, "ip");
        // `core::nlb` tests the line.
        assert_eq!(
          expected.lines.pop().unwrap(),
          "log-info NLB SSL tunnel response: START_TUNNEL len=12"
        );
      }
      _ => assert_eq!(differs, None, "{name}"),
    }
    different += u32::from(differs.is_some());
    assert_eq!(result, expected, "{name}");
    if result.accepted {
      assert_eq!(first.as_deref(), Some(frame), "{name}");
    }
  }
  assert_eq!((cases.len() > 15, different), (true, 9));
}
