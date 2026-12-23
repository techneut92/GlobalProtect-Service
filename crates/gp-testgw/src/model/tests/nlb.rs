//! The model behind a load balancer. Each check of the client has a client
//! that passes it beside the one that fails it.

use super::*;
use crate::{
  nlb::{
    CONNECTED_GW_IP, DEFAULT_GATEWAY, Expected, Framing, Line, PRIVATE_GATEWAY, PRIVATE_GATEWAY6, PROBE_PAYLOAD,
    ResponseFault, VIP, VIP6, tests::request_of,
  },
  scenario::{Nlb, NlbElement},
};

const FIRST_IP: &str = "10.0.0.2";

/// The texts of configuration `n`, as a client decodes them.
fn texts(n: u32) -> (String, String) {
  (format!(" enc & hs-key\n{n}\n"), format!("opaque\t<{n}> "))
}

/// A control request with the elements of configuration `n` and the client's
/// addresses; what came back.
fn control(model: &mut GatewayModel, n: u32, ip: Option<&str>, ipv6: Option<&str>) -> Vec<Vec<u8>> {
  let (enc_hs_key, tunnel_opaque) = texts(n);
  let request = request_of(
    &Expected {
      enc_hs_key: &enc_hs_key,
      tunnel_opaque: &tunnel_opaque,
      ip,
      ipv6,
    },
    1_700_000_000,
  );
  datagram(model, &request)
}

fn datagram(model: &mut GatewayModel, data: &[u8]) -> Vec<Vec<u8>> {
  model.handle(SECOND, Input::Datagram { from: PEER, data });
  let sent = drain(model).into_iter().filter_map(|output| match output {
    Output::Datagram { to, data } => {
      assert_eq!(to, PEER);
      Some(data)
    }
    _ => None,
  });
  sent.collect()
}

fn getconfig(model: &mut GatewayModel, fields: &str) -> String {
  let request = form(GETCONFIG, &format!("user=u&authcookie=c{fields}"));
  sent(&bytes(model, SECOND, 0, &request)).remove(0)
}

fn form(path: &str, body: &str) -> Vec<u8> {
  format!(
    "POST {path} HTTP/1.1\r\nHost: gw\r\nContent-Length: {}\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

fn behind_nlb(nlb: Nlb) -> GatewayModel {
  configured(Setup::default().nlb(nlb))
}

fn probe(source: &str, destination: &str, payload: &[u8]) -> Echo {
  Echo {
    source: source.parse().unwrap(),
    destination: destination.parse().unwrap(),
    request: true,
    id: 0x4747,
    seq: 1,
    payload: payload.to_vec(),
  }
}

/// The violation that `act` brings, if any.
fn violation(model: &mut GatewayModel, act: impl FnOnce(&mut GatewayModel)) -> Option<String> {
  let before = model.records().violations.len();
  act(model);
  let violations = &model.records().violations;
  assert!(violations.len() <= before + 1, "{violations:?}");
  violations.get(before).cloned()
}

#[test]
fn the_elements_come_from_their_configuration_on() {
  let nlb = Nlb {
    elements: vec![NlbElement::TunnelOpaque],
    from_config: 2,
    ..Nlb::default()
  };
  let mut model = model(Setup::default().nlb(nlb));
  open(&mut model, Duration::ZERO, 0);
  let first = getconfig(&mut model, "");
  assert!(
    !first.contains("<tunnel-opaque>") && !first.contains("<default-gateway>"),
    "{first}"
  );
  let second = getconfig(&mut model, "&preferred-ip=10.0.0.2");
  assert!(
    second.contains("<tunnel-opaque><val>opaque\t&lt;2&gt; </val>"),
    "{second}"
  );
  assert!(
    !second.contains("<hs-key>") && !second.contains("<enc-hs-key>"),
    "{second}"
  );
  assert!(
    model.records().violations.is_empty(),
    "{:?}",
    model.records().violations
  );
}

#[test]
fn each_configuration_has_its_own_hs_key_and_texts() {
  let mut model = model(Setup::default().nlb(Nlb::default()));
  open(&mut model, Duration::ZERO, 0);
  let configs = [
    getconfig(&mut model, ""),
    getconfig(&mut model, "&preferred-ip=10.0.0.2"),
  ];
  let hs_key = |config: &str| element_text(config, "hs-key").unwrap();
  for (config, n) in configs.iter().zip(1..) {
    let hs_key = hs_key(config);
    assert!(hs_key.starts_with("<bits>256</bits><val>"), "{hs_key}");
    assert_eq!(hs_key.len(), "<bits>256</bits><val></val>".len() + 64);
    assert_eq!(element_text(config, "enc-hs-key"), Some(texts(n).0));
  }
  assert_ne!(hs_key(&configs[0]), hs_key(&configs[1]));
}

#[test]
fn the_control_side_answers_from_its_request_on() {
  for (answers_from, answered) in [
    (None, [false; 4]),
    (Some(1), [true; 4]),
    (Some(3), [false, false, true, true]),
  ] {
    let mut model = behind_nlb(Nlb::answers_from(answers_from));
    let mut ip = FIRST_IP;
    for answered in answered {
      assert_eq!(control(&mut model, 1, Some(ip), None).len(), usize::from(answered));
      if answered {
        ip = VIP;
      }
    }
    let records = model.records();
    assert!(records.violations.is_empty(), "{:?}", records.violations);
    let requests = &records.control_requests;
    assert_eq!(
      requests.iter().map(|request| request.answered).collect::<Vec<_>>(),
      answered
    );
    assert!(
      requests
        .iter()
        .all(|request| request.config == 1 && request.time == 1_700_000_000)
    );
    assert_eq!(records.esp.unknown_spi, 0);
  }
}

/// The count of the requests starts again with each configuration.
#[test]
fn a_new_configuration_takes_requests_with_its_own_elements_only() {
  let mut model = behind_nlb(Nlb::answers_from(Some(2)));
  assert!(control(&mut model, 1, Some(FIRST_IP), None).is_empty());
  getconfig(&mut model, "&preferred-ip=10.0.0.2");
  let old = violation(&mut model, |model| {
    assert!(control(model, 1, Some(FIRST_IP), None).is_empty());
  });
  assert_eq!(
    old.as_deref(),
    Some("a control request with a fault: field 1 is not the getconfig's enc-hs-key")
  );
  assert!(control(&mut model, 2, Some(FIRST_IP), None).is_empty());
  assert_eq!(control(&mut model, 2, Some(FIRST_IP), None).len(), 1);
}

/// After it, the gateway knows the client under the addresses it gave.
#[test]
fn a_response_or_a_line_gives_the_client_its_addresses() {
  for (ipv6, framing) in [(false, Framing::ZeroPrefix), (true, Framing::Ctpg)] {
    let mut nlb = Nlb::default();
    nlb.control.framing = framing;
    let setup = Setup::default().nlb(nlb);
    let mut model = configured(if ipv6 {
      setup.config(ConfigTemplate::dual_stack)
    } else {
      setup
    });
    let answer = control(&mut model, 1, Some(FIRST_IP), ipv6.then_some("fd00::2")).remove(0);
    assert_eq!(answer.starts_with(&[0; 4]), framing == Framing::ZeroPrefix);
    let preferred = if ipv6 {
      format!("&preferred-ip={VIP}&preferred-ipv6=fd00%3a107%3a%3a108")
    } else {
      format!("&preferred-ip={VIP}&preferred-ipv6=")
    };
    let config = getconfig(&mut model, &preferred);
    assert_eq!(element_text(&config, "ip-address").as_deref(), Some(VIP));
    assert_eq!(element_text(&config, "ip-address-v6").as_deref(), ipv6.then_some(VIP6));
    assert!(
      model.records().violations.is_empty(),
      "{:?}",
      model.records().violations
    );
  }

  for (line, ipv6) in [(Line::Ipv4, None), (Line::Long, None), (Line::Both, Some(VIP6))] {
    let mut model = behind_nlb(Nlb::default().line(Some(line)));
    open(&mut model, SECOND, 1);
    let get = "GET /ssl-tunnel-connect.sslvpn?user=u&authcookie=c&install=yes&preferred-ip=10.0.0.2 HTTP/1.1\r\n\r\n";
    assert_eq!(sent(&bytes(&mut model, SECOND, 1, get.as_bytes())), [line.text()]);
    assert!(model.records().connections[1].nlb_line);
    let preferred = format!("&preferred-ip={VIP}&preferred-ipv6={}", ipv6.unwrap_or_default());
    let config = getconfig(&mut model, &preferred);
    assert_eq!(element_text(&config, "ip-address").as_deref(), Some(VIP), "{line:?}");
    assert_eq!(element_text(&config, "ip-address-v6").as_deref(), ipv6, "{line:?}");
    assert!(
      model.records().violations.is_empty(),
      "{:?}",
      model.records().violations
    );
  }
}

#[test]
fn a_gateway_can_repeat_the_first_address() {
  let mut model = behind_nlb(Nlb {
    repeats_the_first_address: true,
    ..Nlb::default()
  });
  assert_eq!(control(&mut model, 1, Some(FIRST_IP), None).len(), 1);
  let config = getconfig(&mut model, &format!("&preferred-ip={VIP}"));
  assert_eq!(element_text(&config, "ip-address").as_deref(), Some(FIRST_IP));
  assert_eq!(control(&mut model, 2, Some(FIRST_IP), None).len(), 1);
  assert!(
    model.records().violations.is_empty(),
    "{:?}",
    model.records().violations
  );
}

/// Of a client with IPv4 alone, whose response lacks nothing without IPv6.
#[test]
fn a_response_with_a_fault_leaves_the_client_its_address() {
  for fault in ResponseFault::ALL {
    let mut nlb = Nlb::default();
    nlb.control.fault = Some(fault);
    let mut model = behind_nlb(nlb);
    assert_eq!(control(&mut model, 1, Some(FIRST_IP), None).len(), 1, "{fault:?}");
    let expected = if fault == ResponseFault::NoIpv6 { VIP } else { FIRST_IP };
    let config = getconfig(&mut model, &format!("&preferred-ip={expected}"));
    assert_eq!(
      element_text(&config, "ip-address").as_deref(),
      Some(expected),
      "{fault:?}"
    );
    assert!(
      model.records().violations.is_empty(),
      "{:?}",
      model.records().violations
    );
  }
}

#[test]
fn a_control_request_needs_all_elements() {
  let incomplete = |change: fn(&mut Nlb)| {
    let mut nlb = Nlb::default();
    change(&mut nlb);
    behind_nlb(nlb)
  };
  let changes: [fn(&mut Nlb); 3] = [
    |nlb| nlb.hs_key_bits = 128,
    |nlb| nlb.elements.retain(|element| *element != NlbElement::EncHsKey),
    |nlb| nlb.elements.clear(),
  ];
  for change in changes {
    let refused = violation(&mut incomplete(change), |model| {
      assert!(control(model, 1, Some(FIRST_IP), None).is_empty());
    });
    assert!(refused.unwrap().contains("has not all NLB elements"));
  }
  // Without a load balancer it is an ESP packet with an SPI nobody knows.
  let mut model = configured(Setup::default());
  assert!(control(&mut model, 1, Some(FIRST_IP), None).is_empty());
  assert_eq!(model.records().esp.unknown_spi, 1);
  assert_eq!(model.records().esp.last_unknown_spi, Some(0));
}

#[test]
fn a_probe_goes_from_the_vip_to_the_private_gateway() {
  let mut model = configured(Setup::default().nlb(Nlb::default()).config(ConfigTemplate::dual_stack));
  assert_eq!(control(&mut model, 1, Some(FIRST_IP), Some("fd00::2")).len(), 1);
  let good = probe(VIP, PRIVATE_GATEWAY, &PROBE_PAYLOAD);
  assert!(answered(&mut model, SECOND, &good));
  let good = probe(VIP6, PRIVATE_GATEWAY6, &PROBE_PAYLOAD);
  let opened = esp_labelled(&mut model, SECOND, &good, 2, 41).remove(0).unwrap();
  assert_eq!(Echo::parse(&opened.inner), Some(good.reply()));
  assert_eq!(
    model.records().arrivals.iter().filter(|arrival| arrival.probe).count(),
    2
  );
  assert!(answered(&mut model, SECOND, &echo(3, PEER_HOST)), "a ping is no probe");
  assert!(
    model.records().violations.is_empty(),
    "{:?}",
    model.records().violations
  );

  let bad = [
    probe(FIRST_IP, PRIVATE_GATEWAY, &PROBE_PAYLOAD),
    probe(VIP, PRIVATE_GATEWAY, &PROBE_PAYLOAD[..48]),
    probe(VIP, "10.99.0.1", &PROBE_PAYLOAD),
    probe(VIP, DEFAULT_GATEWAY, &PROBE_PAYLOAD),
    probe(VIP, CONNECTED_GW_IP, &PROBE_PAYLOAD),
    probe(VIP, VIP, &PROBE_PAYLOAD),
    probe(VIP6, "fd00:99::1", &PROBE_PAYLOAD),
  ];
  for (echo, seq) in bad.into_iter().zip(4..) {
    let next_header = if echo.source.is_ipv4() { 4 } else { 41 };
    let refused = violation(&mut model, |model| {
      assert!(esp_labelled(model, SECOND, &echo, seq, next_header).is_empty());
    });
    assert!(refused.unwrap().starts_with("an echo from "), "{echo:?}");
  }
}

#[test]
fn the_addresses_a_request_gives_are_the_clients() {
  for (path, ip, ipv6) in [
    (GETCONFIG, "preferred-ip", "preferred-ipv6"),
    (HIP_CHECK, "client-ip", "client-ipv6"),
    ("/ssl-vpn/hipreport.esp", "client-ip", "client-ipv6"),
  ] {
    let mut model = behind_nlb(Nlb::default());
    let mut send = |fields: String| {
      let request = form(path, &format!("user=u&authcookie=c{fields}"));
      violation(&mut model, |model| {
        bytes(model, SECOND, 0, &request);
      })
    };
    assert_eq!(send(format!("&{ip}={FIRST_IP}")), None);
    assert_eq!(send(format!("&{ip}={FIRST_IP}&{ipv6}=")), None);
    assert!(send(format!("&{ip}={VIP}")).unwrap().contains(ip));
    assert!(send(String::new()).unwrap().contains(ip));
    assert!(
      send(format!("&{ip}={FIRST_IP}&{ipv6}=fd00%3a%3a2"))
        .unwrap()
        .contains(ipv6)
    );
  }
}

/// The violation of a client that asks for `target` in its tunnel GET.
fn refused(setup: Setup, target: &str) -> Option<String> {
  let mut model = configured(setup);
  open(&mut model, SECOND, 1);
  let get = format!("GET {target} HTTP/1.1\r\n\r\n");
  violation(&mut model, |model| {
    bytes(model, SECOND, 1, get.as_bytes());
  })
}

const TUNNEL_PATH: &str = "/ssl-tunnel-connect.sslvpn";

/// The whole query counts, with NLB and without it.
#[test]
fn the_query_of_a_tunnel_get_is_what_the_configuration_implies() {
  let refused = |setup, query: &str| refused(setup, &format!("{TUNNEL_PATH}?{query}"));
  let (plain, with_nlb) = (Setup::tls_only, || Setup::tls_only().nlb(Nlb::default()));
  let dual = || with_nlb().config(ConfigTemplate::dual_stack);
  let no_elements = || {
    Setup::tls_only().nlb(Nlb {
      elements: Vec::new(),
      ..Nlb::default()
    })
  };
  let cookie = "user=u&authcookie=c";
  let ip = "&install=yes&preferred-ip=10.0.0.2";
  assert_eq!(refused(plain(), cookie), None);
  assert_eq!(refused(no_elements(), cookie), None);
  assert_eq!(refused(with_nlb(), &format!("{cookie}{ip}")), None);
  assert_eq!(
    refused(dual(), &format!("{cookie}{ip}&preferred-ipv6=fd00%3a%3a2")),
    None
  );

  for (setup, query) in [
    (plain(), format!("{cookie}{ip}")),
    (plain(), format!("{cookie}&portal=p")),
    (plain(), format!("{cookie}&")),
    (plain(), "user=u".to_owned()),
    (plain(), "authcookie=c&user=u".to_owned()),
    (no_elements(), format!("{cookie}&install=yes")),
    (with_nlb(), cookie.to_owned()),
    (with_nlb(), format!("{cookie}&install=yes&preferred-ip={VIP}")),
    (with_nlb(), format!("{cookie}{ip}&preferred-ipv6=")),
    (dual(), format!("{cookie}{ip}&preferred-ipv6=fd00%3A%3A2")),
    (dual(), format!("{cookie}{ip}")),
  ] {
    assert!(refused(setup, &query).is_some(), "{query} passes");
  }
}

/// Wherever the cookie, or more of it, stands in a request that is wrong.
#[test]
fn no_violation_repeats_the_cookie() {
  let cookie = "user=u&authcookie=c";
  let ip = "&install=yes&preferred-ip=10.0.0.2";
  for query in [
    format!("{cookie}SECRET"),
    format!("{cookie}SECRET{ip}"),
    "user=u&authcookie=SECRET".to_owned(),
    format!("{cookie}&SECRET"),
    format!("{cookie}&SECRET=x"),
    format!("{cookie}&authcookie=SECRET{ip}"),
    format!("{cookie}{ip}&authcookie=SECRET"),
    format!("{cookie}{ip}authcookie=SECRET"),
    format!("{cookie}&install=yes&preferred-ip=SECRET"),
  ] {
    for target in [
      format!("{TUNNEL_PATH}?{query}"),
      format!("{TUNNEL_PATH}&{query}"),
      format!("{TUNNEL_PATH}{query}"),
      format!("{TUNNEL_PATH}%3F{}", query.replace('&', "%26").replace('=', "%3D")),
      format!("/other?{query}"),
      query.clone(),
    ] {
      let violation = refused(Setup::tls_only().nlb(Nlb::default()), &target);
      let violation = violation.unwrap_or_else(|| panic!("{target} passes"));
      assert!(!violation.contains("SECRET"), "{target}: {violation}");
    }
  }
  for (path, name) in [(GETCONFIG, "preferred-ip"), (HIP_CHECK, "client-ip")] {
    let mut model = behind_nlb(Nlb::default());
    let request = form(path, &format!("{cookie}&{name}={FIRST_IP}authcookie=SECRET"));
    let violation = violation(&mut model, |model| {
      bytes(model, SECOND, 0, &request);
    });
    let violation = violation.unwrap();
    assert!(violation.contains(name) && !violation.contains("SECRET"), "{violation}");
  }
}
