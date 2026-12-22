//! The NLB vectors: control requests, responses to them and answers to a
//! tunnel GET, each with what openconnect's `gpst_nlb.c` makes of it.
//!
//! A case with a `difference` line falls under the points of design §3.18 it
//! names: there the engine does not follow openconnect.

use std::{array, fmt::Write as _};

use gp_testgw::nlb::{
  self, CERT_CHECKSUM, Families, Framing, Line, PRIVATE_GATEWAY, PRIVATE_GATEWAY6, ResponseFault, VIP, VIP6, datagram,
  seal,
};

use super::{escape_line, hex};
use crate::oracle::nlb::{Given, NlbClient, Taken};

const ENC_HS_KEY: &str = " fake & enc-hs-key\nof two lines";
const TUNNEL_OPAQUE: &str = "dGVzdC10dW5uZWwtb3BhcXVl";
const TIME: u32 = 0x6789_0abc;
const IP: &str = "10.0.0.2";
const IPV6: &str = "fd00::2";
/// The VIP candidate, and the getconfig's DNS server.
const GW_ADDRESS: &str = "10.99.0.1";
const DNS: &str = "10.0.0.53";
const ROUTE: &str = "10.1.0.0/16";
const ROUTE6: &str = "fd00:1::/64";

fn hs_key() -> [u8; 32] {
  array::from_fn(|index| 0x40 + index as u8)
}

/// Eight values between 0x01020304 and 0x7f6f5f4f, so of 8 to 10 digits.
fn random() -> [u8; 32] {
  array::from_fn(|index| (index as u8).wrapping_mul(29).wrapping_add(3) & 0x7f)
}

fn iv() -> [u8; 12] {
  array::from_fn(|index| 0xa0 + index as u8)
}

/// The client after a getconfig that gave it these addresses.
fn given<'a>(key: &'a [u8], enc_hs_key: &'a str, ip: Option<&'a str>, ipv6: Option<&'a str>) -> Given<'a> {
  Given {
    elements: Some((key, enc_hs_key, TUNNEL_OPAQUE)),
    vip: Some(GW_ADDRESS),
    ip,
    ipv6,
    dns: Some(DNS),
    routes: &[],
  }
}

fn addresses(ip: Option<&str>, ipv6: Option<&str>) -> String {
  let line = |name: &str, value: Option<&str>| value.map_or_else(String::new, |value| format!("{name} {value}\n"));
  line("ip", ip) + &line("ipv6", ipv6)
}

/// The blocks of `nlb/requests.txt`.
pub fn request_blocks() -> String {
  let mut counting = [0; 32];
  counting[0] = 5;
  counting[4..8].copy_from_slice(&0xffff_ffff_u32.to_le_bytes());
  let mut short = [0; 32];
  short[0] = 10;
  let of_len = |len: usize| {
    let mut client = NlbClient::new(given(&[0; 32], "", Some(IP), None));
    let rest = client.request(TIME, Some(&random())).unwrap().unwrap().len();
    "k".repeat(len - rest)
  };
  let (longest, too_long) = (of_len(2048), of_len(2049));
  let cases = [
    ("ipv4", ENC_HS_KEY, Some(IP), None, random()),
    ("ipv6", ENC_HS_KEY, None, Some(IPV6), random()),
    ("both-families", ENC_HS_KEY, Some(IP), Some(IPV6), random()),
    ("no-address", ENC_HS_KEY, None, None, random()),
    (
      "a-random-value-with-its-top-bit",
      ENC_HS_KEY,
      Some(IP),
      None,
      [0xff; 32],
    ),
    (
      "random-values-of-one-and-ten-digits",
      ENC_HS_KEY,
      Some(IP),
      None,
      counting,
    ),
    ("an-iv-of-nine-characters", ENC_HS_KEY, Some(IP), None, short),
    ("the-longest-request", &longest, Some(IP), None, random()),
    ("a-request-over-the-limit", &too_long, Some(IP), None, random()),
  ];
  cases
    .into_iter()
    .fold(String::new(), |mut text, (name, enc_hs_key, ip, ipv6, random)| {
      let mut client = NlbClient::new(given(&hs_key(), enc_hs_key, ip, ipv6));
      let result = match client.request(TIME, Some(&random)) {
        Ok(Some(request)) => format!("request {}", hex(&request)),
        Ok(None) => unreachable!("the first call sends a request or fails"),
        Err(errno) => format!("error {errno}"),
      };
      let difference = if result == format!("error {}", -libc::E2BIG) {
        "difference N10\n"
      } else {
        ""
      };
      let _ = write!(
        text,
        "\ncase {name}\n{difference}hs-key {}\nenc-hs-key {}\ntunnel-opaque {}\n{}random {}\ntime {TIME}\n{result}\n",
        hex(&hs_key()),
        escape_line(enc_hs_key.as_bytes()),
        escape_line(TUNNEL_OPAQUE.as_bytes()),
        addresses(ip, ipv6),
        hex(&random)
      );
      text
    })
}

/// A client's datagram or tunnel answer, with the point of §3.18 it falls
/// under.
struct Case {
  name: String,
  difference: Option<&'static str>,
  ip: Option<&'static str>,
  ipv6: Option<&'static str>,
  routes: &'static [&'static str],
  input: Vec<u8>,
}

fn case(name: impl Into<String>, input: Vec<u8>) -> Case {
  Case {
    name: name.into(),
    difference: None,
    ip: Some(IP),
    ipv6: None,
    routes: &[ROUTE],
    input,
  }
}

impl Case {
  fn both_families(self) -> Case {
    Case {
      ipv6: Some(IPV6),
      routes: &[ROUTE, ROUTE6],
      ..self
    }
  }

  fn ipv6_alone(self) -> Case {
    Case {
      ip: None,
      ipv6: Some(IPV6),
      routes: &[ROUTE6],
      ..self
    }
  }

  fn full_tunnel(self) -> Case {
    Case { routes: &[], ..self }
  }

  fn difference(self, difference: &'static str) -> Case {
    Case {
      difference: Some(difference),
      ..self
    }
  }
}

fn responses() -> Vec<Case> {
  let sealed = |text: &str| seal(&hs_key(), &iv(), text.as_bytes());
  let of_fields = |fields: &[(u8, &[u8])]| datagram(Framing::ZeroPrefix, fields);
  let of_text = |text: &str| of_fields(&[(4, sealed(text).as_bytes())]);
  let success = |xml: &str| of_text(&format!("<response status=\"success\">{xml}</response>\0"));
  let ipv4 = format!("<ip-address>{VIP}</ip-address><in-tunnel-gw-ip>{PRIVATE_GATEWAY}</in-tunnel-gw-ip>");
  let ipv6 = format!("<ipv6-address>{VIP6}</ipv6-address><in-tunnel-gw-ipv6>{PRIVATE_GATEWAY6}</in-tunnel-gw-ipv6>");
  let field = sealed(&format!("<response status=\"success\">{ipv4}</response>\0"));
  let split = |end: &str| {
    let lines: Vec<&str> = (0..field.len())
      .step_by(64)
      .map(|at| &field[at..(at + 64).min(field.len())])
      .collect();
    lines.join(end)
  };
  // The text of 16 + 12 + n bytes ends in "=" with two bits to spare when n
  // leaves 1 after a division by 3.
  let padded = (0..3)
    .map(|spaces| {
      sealed(&format!(
        "<response status=\"success\">{ipv4}</response>{}\0",
        " ".repeat(spaces)
      ))
    })
    .find(|text| text.ends_with('=') && !text.ends_with("=="))
    .expect("a text with one character of padding");
  let mut spare_bits = padded.into_bytes();
  let last = spare_bits.len() - 2;
  spare_bits[last] += 1;
  let javascript = sealed("var respStatus = \"Error\";\nvar respMsg = \"No\";\nthisForm.inputStr.value = \"\";\n");
  let families = |ipv4, ipv6| Families { ipv4, ipv6 };
  let response = |framing, families| nlb::response(framing, None, &hs_key(), &iv(), families);

  let mut cases = vec![
    case("ipv4", response(Framing::ZeroPrefix, families(true, false))),
    case("the-other-header", response(Framing::Ctpg, families(true, false))),
    case("both-families", response(Framing::ZeroPrefix, families(true, true))).both_families(),
    case("ipv6-alone", success(&ipv6)).ipv6_alone(),
    case("a-full-tunnel", response(Framing::ZeroPrefix, families(true, false)))
      .full_tunnel()
      .difference("N6"),
    case("more-families-than-the-client-has", success(&format!("{ipv4}{ipv6}"))).difference("N6"),
    case("an-ipv4-gateway-for-ipv6-alone", success(&format!("{ipv4}{ipv6}")))
      .ipv6_alone()
      .difference("N6 N14"),
    case(
      "other-fields",
      of_fields(&[(1, b"x"), (4, field.as_bytes()), (255, b"")]),
    ),
    case("base64-in-lines", of_fields(&[(4, split("\r\n").as_bytes())])),
    case("base64-with-spaces", of_fields(&[(4, split(" \t\x0b\x0c").as_bytes())])),
    case(
      "base64-up-to-a-nul",
      of_fields(&[(4, format!("{field}\0!").as_bytes())]),
    ),
    case("base64-with-spare-bits", of_fields(&[(4, &spare_bits)])),
    case(
      "base64-cut-by-one",
      of_fields(&[(4, field[..field.len() - 1].trim_end_matches('=').as_bytes())]),
    ),
    case("an-empty-field", of_fields(&[(4, b"")])),
    case(
      "text-behind-the-nul",
      of_text(&format!("<response status=\"success\">{ipv4}</response>\0<response>")),
    ),
    case(
      "at-any-depth-the-last-valid-value",
      success(&format!(
        "<ip-address>10.0.0.7</ip-address><a><b>{ipv4}</b></a><ip-address> 10.0.0.9</ip-address>"
      )),
    ),
    case(
      "servers",
      success(&format!(
        "{ipv4}<dns><member>10.1.0.1</member><other/><member>10.1.0.2</member><member>10.1.0.3</member>\
         <member>10.1.0.4</member></dns><wins><member>10.1.0.5</member><member>10.1.0.6</member>\
         <member>10.1.0.7</member></wins>"
      )),
    ),
    case(
      "servers-of-both-families",
      success(&format!(
        "{ipv4}<dns-v6><member>fd00::53</member></dns-v6><dns><member>10.1.0.1</member></dns>\
         <wins><member>10.1.0.5</member></wins><wins-v6><member>fd00::54</member></wins-v6>"
      )),
    ),
    case("a-list-without-servers", success(&format!("{ipv4}<dns></dns>"))),
    case(
      "a-server-that-is-no-address",
      success(&format!(
        "{ipv4}<dns><member>name</member><member>10.1.0.1</member></dns>"
      )),
    )
    .difference("N8"),
    case("a-vip-of-zeros", success(&ipv4.replace(VIP, "0.0.0.0"))).difference("N8"),
    case(
      "a-root-of-another-name",
      of_text(&format!("<answer status=\"success\">{ipv4}</answer>\0")),
    ),
    case("no-status", of_text(&format!("<response>{ipv4}</response>\0"))),
    case(
      "an-error",
      of_text("<response status=\"error\"><error>Not now</error></response>\0"),
    ),
    case("no-plaintext-but-a-nul", of_text("\0")),
    case("a-javascript-error", of_fields(&[(4, javascript.as_bytes())])).difference("N7"),
    case(
      "a-javascript-error-twice",
      of_fields(&[(4, javascript.as_bytes()), (4, javascript.as_bytes())]),
    )
    .difference("N7"),
    case(
      "an-esp-packet",
      [&[0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1][..], &[0xee; 40]].concat(),
    )
    .difference("N9"),
    case("seven-bytes", vec![0; 7]).difference("N9"),
  ];
  for fault in ResponseFault::ALL {
    let datagram = nlb::response(Framing::ZeroPrefix, Some(fault), &hs_key(), &iv(), families(true, true));
    let case = case(format!("fault-{fault:?}"), datagram).both_families();
    cases.push(match fault {
      ResponseFault::Short | ResponseFault::Header => case.difference("N9"),
      ResponseFault::TwoTunnelInfos => case.difference("N7"),
      _ => case,
    });
  }
  cases
}

fn answers() -> Vec<Case> {
  let (ipv4, both) = (Line::Ipv4.text(), Line::Both.text());
  let without = ipv4.trim_end_matches("START_TUNNEL");
  let frame = b"\x1a\x2b\x3c\x4d\x08\x00\x00\x00";
  let of = |name: &str, answer: &str| case(name, answer.as_bytes().to_vec());
  vec![
    of("ipv4", &ipv4),
    of("ipv4-with-a-line-end", &format!("{ipv4}\r\n")),
    of("text-behind-start-tunnel", &Line::Long.text()),
    of(
      "start-tunnel-right-behind-the-addresses",
      &format!("{}START_TUNNEL", &ipv4[..34]),
    ),
    of(
      "other-text-before-start-tunnel",
      &format!("{without} and more {}START_TUNNEL", " ".repeat(40)),
    ),
    of("both-families", &both).both_families(),
    of("both-families-with-a-line-end", &format!("{both}\n")).both_families(),
    of("a-full-tunnel", &ipv4).full_tunnel().difference("N6"),
    of("both-families-for-ipv4-alone", &both).difference("N6"),
    of("ipv4-for-both-families", &ipv4).both_families(),
    case("a-frame-behind-ipv4", [ipv4.as_bytes(), frame].concat()).difference("N13"),
    case("a-frame-behind-both-families", [both.as_bytes(), frame].concat())
      .both_families()
      .difference("N13"),
    of("text-behind-both-families", &format!("{both} more"))
      .both_families()
      .difference("N13"),
    of("start-tunnel-behind-a-line-end", &format!("{without}\nSTART_TUNNEL")).difference("N13"),
    of(
      "a-vip-of-zeros",
      &ipv4.replacen(&format!("{VIP:<15}"), &format!("{:<15}", "0.0.0.0"), 1),
    )
    .difference("N8"),
    of("no-start-tunnel", without),
    of("a-vip-that-is-no-address", &ipv4.replacen(VIP, "10.107.0.256", 1)),
    of(
      "an-ipv6-vip-that-is-no-address",
      &both.replacen(VIP6, "fd00:107:::08", 1),
    )
    .both_families()
    .difference("N13"),
    of(
      "spaces-before-the-vip",
      &ipv4.replacen(&format!("{VIP:<15}"), &format!("{VIP:>15}"), 1),
    ),
    of("another-number", &ipv4.replacen("110", "111", 1)),
    of("cut-in-the-gateway", &format!("{}START_TUNNEL", &ipv4[..21])),
    of("start-tunnel-alone", "START_TUNNEL").difference("N4"),
  ]
}

/// The error and info lines a client logged after `before` lines, and with
/// `applied` the settings it has now.
fn outcome(client: &NlbClient, before: usize, applied: bool) -> String {
  let mut text = String::new();
  for (level, line) in client.log().iter().skip(before) {
    if *level <= 1 {
      let level = if *level == 0 { "error" } else { "info" };
      let _ = writeln!(text, "log-{level} {}", escape_line(line.as_bytes()));
    }
  }
  if !applied {
    return text;
  }
  let settings = client.settings();
  let mut value = |name: &str, value: &str| {
    let _ = writeln!(
      text,
      "{}",
      format!("{name} {}", escape_line(value.as_bytes())).trim_end()
    );
  };
  if let Some(ip) = &settings.ip {
    value("new-ip", ip);
  }
  if let Some(ipv6) = &settings.ipv6 {
    value("new-ipv6", ipv6);
  }
  for (name, list) in [
    ("dns", &settings.dns),
    ("wins", &settings.wins),
    ("route", &settings.routes),
  ] {
    for item in list {
      value(name, item);
    }
  }
  if let Some(target) = settings.esp_target {
    value("esp-target", &target.to_string());
  }
  text
}

fn blocks(cases: Vec<Case>, name: &str, run: impl Fn(&mut NlbClient, &[u8]) -> (&'static str, bool)) -> String {
  let mut text = String::new();
  for case in cases {
    let mut client = NlbClient::new(Given {
      routes: case.routes,
      ..given(&hs_key(), ENC_HS_KEY, case.ip, case.ipv6)
    });
    client.prepare().unwrap();
    let request = client.request(TIME, Some(&random()));
    assert!(matches!(request, Ok(Some(_))), "{}", case.name);
    let before = client.log().len();
    let (result, applied) = run(&mut client, &case.input);
    let difference = case
      .difference
      .map_or_else(String::new, |n| format!("difference {n}\n"));
    let input = if name == "answer" {
      escape_line(&case.input)
    } else {
      hex(&case.input)
    };
    let routes: String = case
      .routes
      .iter()
      .map(|route| format!("access-route {route}\n"))
      .collect();
    let _ = write!(
      text,
      "\ncase {}\n{difference}{}{routes}{name} {input}\nresult {result}\n{}",
      case.name,
      addresses(case.ip, case.ipv6),
      outcome(&client, before, applied)
    );
  }
  text
}

/// What the getconfig gave the client of every case, beside the elements,
/// the addresses and the access routes.
fn head() -> String {
  format!("gw-address {GW_ADDRESS}\ndns {DNS}\n")
}

/// The blocks of `nlb/responses.txt`, sealed under the `hs-key` of its first
/// one.
pub fn response_blocks() -> String {
  let head = format!("\nhs-key {}\n{}", hex(&hs_key()), head());
  let blocks = blocks(responses(), "response", |client, response| {
    let before = client.settings();
    match client.response(response) {
      Taken::Accepted => ("accepted", client.settings() != before),
      Taken::Refused(_) => ("refused", false),
      Taken::PassedOn => ("passed-on", false),
    }
  });
  head + &blocks
}

/// The blocks of `nlb/answers.txt`, for a gateway without
/// `in-tunnel-gw-cert-chksum`.
pub fn answer_blocks() -> String {
  assert!(Line::Ipv4.text().contains(CERT_CHECKSUM));
  let blocks = blocks(answers(), "answer", |client, answer| {
    match client.tunnel_answer(answer) {
      Ok(()) => ("accepted", true),
      Err(_) => ("refused", false),
    }
  });
  format!("\n{}{blocks}", head())
}

#[cfg(test)]
mod tests {
  use super::{super::*, *};

  fn cases(text: &str) -> Vec<Block> {
    let mut blocks = super::super::blocks(text);
    blocks.retain(|block| value(block, "case").is_some());
    blocks
  }

  #[test]
  fn every_case_has_its_own_name_and_a_result() {
    for (text, results) in [
      (request_blocks(), &["request", "error"][..]),
      (response_blocks(), &["result"]),
      (answer_blocks(), &["result"]),
    ] {
      let cases = cases(&text);
      let mut names: Vec<&str> = cases.iter().filter_map(|case| value(case, "case")).collect();
      let count = names.len();
      names.sort_unstable();
      names.dedup();
      assert_eq!(names.len(), count);
      for case in &cases {
        let results = results.iter().filter_map(|name| value(case, name)).count();
        assert_eq!(results, 1, "{case:?}");
      }
    }
  }

  /// What a client keeps of its getconfig can be told from the file alone.
  #[test]
  fn the_head_has_what_every_client_was_given() {
    let given = |text: &str, name: &str| {
      let head = super::super::blocks(text).remove(0);
      assert_eq!(value(&head, "case"), None);
      value(&head, name).map(str::to_owned)
    };
    let kept = |text: &str, case: &str, name: &str| {
      let cases = cases(text);
      let case = cases.iter().find(|block| value(block, "case") == Some(case)).unwrap();
      value(case, name).map(str::to_owned)
    };
    let (responses, answers) = (response_blocks(), answer_blocks());
    for (text, name) in [
      (&responses, "hs-key"),
      (&responses, "gw-address"),
      (&responses, "dns"),
      (&answers, "gw-address"),
      (&answers, "dns"),
    ] {
      assert!(given(text, name).is_some(), "{name}");
    }
    for case in ["ipv6-alone", "at-any-depth-the-last-valid-value"] {
      assert_eq!(kept(&responses, case, "dns"), given(&responses, "dns"), "{case}");
    }
    assert_eq!(kept(&answers, "ipv4", "dns"), given(&answers, "dns"));
    for name in ["new-ip", "esp-target"] {
      let address = kept(&answers, "start-tunnel-alone", name);
      assert_eq!(address, given(&answers, "gw-address"), "{name}");
    }
  }

  /// A case that openconnect takes in one way only, but for the points of
  /// §3.18, tells nothing of the check it is named after.
  #[test]
  fn the_responses_and_answers_are_taken_and_refused() {
    let results = |text: &str| {
      let cases = cases(text);
      let of = |result: &str| {
        let named = cases.iter().filter(|case| value(case, "result") == Some(result));
        named
          .filter_map(|case| value(case, "case"))
          .map(str::to_owned)
          .collect::<Vec<_>>()
      };
      [of("accepted"), of("refused"), of("passed-on")]
    };
    let [accepted, refused, passed_on] = results(&response_blocks());
    assert_eq!(passed_on, ["fault-TwoTunnelInfos"]);
    for name in [
      "base64-in-lines",
      "base64-with-spaces",
      "base64-up-to-a-nul",
      "base64-with-spare-bits",
    ] {
      assert!(accepted.iter().any(|case| case == name), "{name}: {accepted:?}");
    }
    for name in [
      "base64-cut-by-one",
      "an-empty-field",
      "no-status",
      "an-error",
      "an-esp-packet",
    ] {
      assert!(refused.iter().any(|case| case == name), "{name}: {refused:?}");
    }
    let [accepted, refused, _] = results(&answer_blocks());
    assert_eq!(accepted.len(), 16, "{accepted:?}");
    assert_eq!(refused.len(), 6, "{refused:?}");
  }
}
