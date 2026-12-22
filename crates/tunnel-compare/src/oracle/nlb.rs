//! openconnect's NLB code, `gpst_nlb.c`, as an oracle for the control
//! exchange and the `110 ` line of design §3.18.

use std::{
  ffi::{CStr, CString, c_char, c_int},
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  ptr::{self, NonNull},
};

/// `struct tc_nlb`, a client of the C side.
#[repr(C)]
struct Raw {
  _opaque: [u8; 0],
}

unsafe extern "C" {
  fn tc_nlb_new(
    hs_key: *const u8,
    hs_key_len: c_int,
    enc_hs_key: *const c_char,
    tunnel_opaque: *const c_char,
    vip: *const c_char,
    ip: *const c_char,
    ipv6: *const c_char,
    dns: *const c_char,
  ) -> *mut Raw;
  fn tc_nlb_free(nlb: *mut Raw);
  fn tc_nlb_add_route(nlb: *mut Raw, route: *const c_char);
  fn tc_nlb_prepare(nlb: *mut Raw) -> c_int;
  fn tc_nlb_send_request(nlb: *mut Raw, now: u32, random: *const u8, out: *mut u8, capacity: c_int) -> c_int;
  fn tc_nlb_take_response(nlb: *mut Raw, buf: *const u8, len: c_int) -> c_int;
  fn tc_nlb_take_answer(nlb: *mut Raw, buf: *const c_char, len: c_int) -> c_int;
  fn tc_nlb_state(nlb: *const Raw) -> c_int;
  fn tc_nlb_esp_target(nlb: *const Raw, address: *mut u8) -> c_int;
  fn tc_nlb_ip(nlb: *const Raw, family: c_int) -> *const c_char;
  fn tc_nlb_dns(nlb: *const Raw, index: c_int) -> *const c_char;
  fn tc_nlb_wins(nlb: *const Raw, index: c_int) -> *const c_char;
  fn tc_nlb_route(nlb: *const Raw, index: c_int) -> *const c_char;
  fn tc_nlb_log(nlb: *const Raw) -> *const c_char;
}

/// The entries of `ip_info.dns` and `ip_info.nbns`.
const SERVERS: c_int = 3;
/// A buffer for more than the 2048 bytes a request can have.
const REQUEST_BUFFER: usize = 4096;

/// What a getconfig gave the client.
#[derive(Clone, Copy, Default)]
pub struct Given<'a> {
  /// The `hs-key`, the `enc-hs-key` and the `tunnel-opaque`; `None` for a
  /// gateway without NLB.
  pub elements: Option<(&'a [u8], &'a str, &'a str)>,
  /// The VIP candidate, as `gpst.c` takes it from the addresses.
  pub vip: Option<&'a str>,
  pub ip: Option<&'a str>,
  pub ipv6: Option<&'a str>,
  pub dns: Option<&'a str>,
  /// The access routes; none for a full tunnel.
  pub routes: &'a [&'a str],
}

/// The states of the exchange (`gpst_nlb.c:44-48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
  /// Before the exchange was set up.
  None,
  Pending,
  Waiting,
  Ready,
  Restoring,
  Failed,
}

/// What openconnect makes of a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
  /// A valid response.
  Accepted,
  /// Dropped, with this negative errno.
  Refused(i32),
  /// Left for ESP.
  PassedOn,
}

/// The client's settings that a response or a line changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
  pub ip: Option<String>,
  pub ipv6: Option<String>,
  pub dns: Vec<String>,
  pub wins: Vec<String>,
  /// The access routes, the latest one first.
  pub routes: Vec<String>,
  pub esp_target: Option<IpAddr>,
}

/// A line openconnect logged, with its level: 0 for an error, 1 for info, 2
/// for debug and 3 for trace.
pub type Line = (u8, String);

/// openconnect's NLB state after a getconfig.
pub struct NlbClient {
  raw: NonNull<Raw>,
}

impl Drop for NlbClient {
  fn drop(&mut self) {
    // SAFETY: from tc_nlb_new, and freed once.
    unsafe { tc_nlb_free(self.raw.as_ptr()) }
  }
}

fn text(pointer: *const c_char) -> Option<String> {
  // SAFETY: NULL, or a NUL-terminated string of the client the caller holds.
  let text = (!pointer.is_null()).then(|| unsafe { CStr::from_ptr(pointer) });
  text.map(|text| String::from_utf8_lossy(text.to_bytes()).into_owned())
}

fn length(bytes: &[u8]) -> c_int {
  c_int::try_from(bytes.len()).expect("a length that fits a C int")
}

impl NlbClient {
  pub fn new(given: Given<'_>) -> NlbClient {
    let terminated = |text: &str| CString::new(text).expect("a text without a NUL");
    let pointer = |text: &Option<CString>| text.as_ref().map_or(ptr::null(), |text| text.as_ptr());
    let (hs_key, enc_hs_key, tunnel_opaque) = match given.elements {
      Some((hs_key, enc_hs_key, tunnel_opaque)) => (Some(hs_key), Some(enc_hs_key), Some(tunnel_opaque)),
      None => (None, None, None),
    };
    let texts =
      [enc_hs_key, tunnel_opaque, given.vip, given.ip, given.ipv6, given.dns].map(|text| text.map(terminated));
    let [enc_hs_key, tunnel_opaque, vip, ip, ipv6, dns] = &texts;
    // SAFETY: the texts and the key live through the call, which copies them.
    let raw = unsafe {
      tc_nlb_new(
        hs_key.map_or(ptr::null(), |key| key.as_ptr()),
        hs_key.map_or(0, length),
        pointer(enc_hs_key),
        pointer(tunnel_opaque),
        pointer(vip),
        pointer(ip),
        pointer(ipv6),
        pointer(dns),
      )
    };
    let client = NlbClient {
      raw: NonNull::new(raw).expect("no memory or no socketpair"),
    };
    for route in given.routes {
      let route = terminated(route);
      // SAFETY: client.raw is live, and the call copies the route.
      unsafe { tc_nlb_add_route(client.raw.as_ptr(), route.as_ptr()) }
    }
    client
  }

  /// Sets the exchange up, as after every getconfig; an error is a negative
  /// errno.
  pub fn prepare(&mut self) -> Result<(), i32> {
    // SAFETY: self.raw is live.
    match unsafe { tc_nlb_prepare(self.raw.as_ptr()) } {
      0 => Ok(()),
      error => Err(error),
    }
  }

  /// The control request that a probe call at `now` sends, if it sends one.
  /// Without `random`, openconnect's source of random bytes fails.
  pub fn request(&mut self, now: u32, random: Option<&[u8; 32]>) -> Result<Option<Vec<u8>>, i32> {
    let mut request = vec![0; REQUEST_BUFFER];
    let capacity = length(&request);
    let random = random.map_or(ptr::null(), |random| random.as_ptr());
    // SAFETY: random is NULL or 32 bytes, and request has the capacity given.
    let len = unsafe { tc_nlb_send_request(self.raw.as_ptr(), now, random, request.as_mut_ptr(), capacity) };
    let len = usize::try_from(len).map_err(|_| len)?;
    request.truncate(len);
    Ok((len > 0).then_some(request))
  }

  /// Hands openconnect a datagram from the gateway.
  pub fn response(&mut self, datagram: &[u8]) -> Taken {
    // SAFETY: datagram is as long as it says; openconnect only reads it.
    match unsafe { tc_nlb_take_response(self.raw.as_ptr(), datagram.as_ptr(), length(datagram)) } {
      0 => Taken::PassedOn,
      error if error < 0 => Taken::Refused(error),
      _ => Taken::Accepted,
    }
  }

  /// Hands openconnect what one read gave as the answer to a tunnel GET; an
  /// error is a negative errno.
  pub fn tunnel_answer(&mut self, answer: &[u8]) -> Result<(), i32> {
    let terminated = [answer, b"\0"].concat();
    // SAFETY: a NUL stands behind the length given, as openconnect needs it.
    match unsafe { tc_nlb_take_answer(self.raw.as_ptr(), terminated.as_ptr().cast(), length(answer)) } {
      0 => Ok(()),
      error => Err(error),
    }
  }

  /// The state of the exchange; `None` while NLB is off.
  pub fn state(&self) -> Option<State> {
    // SAFETY: self.raw is live.
    match unsafe { tc_nlb_state(self.raw.as_ptr()) } {
      0 => Some(State::None),
      1 => Some(State::Pending),
      2 => Some(State::Waiting),
      3 => Some(State::Ready),
      4 => Some(State::Restoring),
      5 => Some(State::Failed),
      _ => None,
    }
  }

  pub fn settings(&self) -> Settings {
    let raw = self.raw.as_ptr();
    let mut target = [0; 16];
    // SAFETY: self.raw is live, and target has the 16 bytes of esp_magic.
    let family = unsafe { tc_nlb_esp_target(raw, target.as_mut_ptr()) };
    let [a, b, c, d, ..] = target;
    let list = |entry: unsafe extern "C" fn(*const Raw, c_int) -> *const c_char, limit: c_int| -> Vec<String> {
      // SAFETY: self.raw is live, and the index is below the list's limit.
      (0..limit)
        .map_while(|index| text(unsafe { entry(raw, index) }))
        .collect()
    };
    Settings {
      // SAFETY: self.raw is live.
      ip: text(unsafe { tc_nlb_ip(raw, 4) }),
      // SAFETY: as above.
      ipv6: text(unsafe { tc_nlb_ip(raw, 6) }),
      dns: list(tc_nlb_dns, SERVERS),
      wins: list(tc_nlb_wins, SERVERS),
      routes: list(tc_nlb_route, c_int::MAX),
      esp_target: match family {
        4 => Some(Ipv4Addr::new(a, b, c, d).into()),
        6 => Some(Ipv6Addr::from(target).into()),
        _ => None,
      },
    }
  }

  /// Everything openconnect logged so far.
  pub fn log(&self) -> Vec<Line> {
    // SAFETY: self.raw is live.
    let log = text(unsafe { tc_nlb_log(self.raw.as_ptr()) }).unwrap_or_default();
    let line = |line: &str| {
      let (level, text) = line.split_once('\t').expect("a level before each line");
      (level.parse().expect("a level"), text.to_owned())
    };
    log.split_terminator('\x1e').map(line).collect()
  }
}

#[cfg(test)]
mod tests {
  use gp_testgw::nlb::{
    self, Expected, Families, Framing, PRIVATE_GATEWAY, PRIVATE_GATEWAY6, ResponseFault, VIP, VIP6, datagram, seal,
  };
  use openssl::{
    base64,
    symm::{Cipher, encrypt_aead},
  };

  use super::*;

  const EINVAL: i32 = -libc::EINVAL;
  const KEY: [u8; 32] = [7; 32];
  const IV: [u8; 12] = [0xa0; 12];
  const ELEMENTS: (&[u8], &str, &str) = (&KEY, " enc & key\n", "opaque\t<1>");
  const GW_ADDRESS: &str = "10.99.0.1";
  const NOW: u32 = 0x6789_0abc;
  const RANDOM: [u8; 32] = [0x81; 32];

  const IPV4: Given<'static> = Given {
    elements: Some(ELEMENTS),
    vip: Some(GW_ADDRESS),
    ip: Some("10.0.0.2"),
    ipv6: None,
    dns: Some("10.0.0.53"),
    routes: &[],
  };
  const DUAL: Given<'static> = Given {
    ipv6: Some("fd00::2"),
    ..IPV4
  };
  const IPV6: Given<'static> = Given { ip: None, ..DUAL };

  /// A client that sent its first control request.
  fn waiting(given: Given<'_>) -> NlbClient {
    let mut client = NlbClient::new(given);
    client.prepare().unwrap();
    assert!(client.request(NOW, Some(&RANDOM)).unwrap().is_some());
    assert_eq!(client.state(), Some(State::Waiting));
    client
  }

  fn sealed(xml: &str) -> Vec<u8> {
    let field = seal(&KEY, &IV, format!("{xml}\0").as_bytes());
    datagram(Framing::ZeroPrefix, &[(4, field.as_bytes())])
  }

  fn success(xml: &str) -> Vec<u8> {
    sealed(&format!("<response status=\"success\">{xml}</response>"))
  }

  /// The lines a client logged after `before` of them, less the trace ones.
  fn lines(client: &NlbClient, before: usize) -> Vec<Line> {
    let log = client.log().into_iter().skip(before);
    log.filter(|(level, _)| *level < 3).collect()
  }

  fn has_line(client: &NlbClient, level: u8, text: &str) -> bool {
    client.log().iter().any(|line| *line == (level, text.to_owned()))
  }

  /// The request as design §3.18 describes it, built from its text alone.
  fn request_of_the_design(given: Given<'_>, random: &[u8; 32]) -> Vec<u8> {
    let (key, enc_hs_key, tunnel_opaque) = given.elements.unwrap();
    let plaintext = format!(
      "<client-info>\t<preferred-ip>{}</preferred-ip>\t<preferred-ipv6>{}</preferred-ipv6></client-infor>\0",
      given.ip.unwrap_or_default(),
      given.ipv6.unwrap_or_default()
    );
    let iv: String = random
      .chunks(4)
      .map(|chunk| (u32::from_le_bytes(chunk.try_into().unwrap()) & 0x7fff_ffff).to_string())
      .collect();
    let mut tag = [0; 16];
    let iv = &iv.as_bytes()[..12];
    let ciphertext = encrypt_aead(
      Cipher::aes_256_gcm(),
      key,
      Some(iv),
      &[],
      plaintext.as_bytes(),
      &mut tag,
    )
    .unwrap();
    let encoded = base64::encode_block(&ciphertext);
    let text: Vec<&[u8]> = encoded.as_bytes().chunks(64).collect();
    let text = text.join(&b'\n');
    let mut info = [&tag[..], &[0; 12], &text].concat();
    info.truncate(text.len());

    let mut request = datagram(
      Framing::ZeroPrefix,
      &[
        (1, enc_hs_key.as_bytes()),
        (2, tunnel_opaque.as_bytes()),
        (4, &info),
        (5, b"75cd47bf39517f376924a519c2355292a26ce63fd04eca117fb566aa0a222b41"),
      ],
    );
    request[8..10].copy_from_slice(&[1, 1]);
    request[12..16].copy_from_slice(&NOW.to_be_bytes());
    request
  }

  #[test]
  fn the_request_is_the_one_of_the_design_and_passes_at_gp_testgw() {
    let mut counting = [0; 32];
    for (index, byte) in counting.iter_mut().enumerate() {
      *byte = index as u8;
    }
    // Eight values of one digit, and one that starts with two of three.
    let mut short = [0; 32];
    short[..8].copy_from_slice(&[123, 0, 0, 0x80, 0xff, 1, 0, 0]);
    short[12..14].copy_from_slice(&[0, 1]);
    // Two with the addresses of gp-testgw's test of the client info's length.
    let another = Given {
      ip: Some("192.168.1.10"),
      ..IPV4
    };
    let another_dual = Given {
      ipv6: Some("fd00::1234"),
      ..another
    };
    let no_address = Given { ip: None, ..IPV4 };
    for given in [IPV4, IPV6, DUAL, no_address, another, another_dual] {
      for random in [RANDOM, counting, [0xff; 32], short] {
        let mut client = NlbClient::new(given);
        client.prepare().unwrap();
        let request = client.request(NOW, Some(&random)).unwrap().unwrap();
        assert_eq!(request, request_of_the_design(given, &random));
        let expected = Expected {
          enc_hs_key: ELEMENTS.1,
          tunnel_opaque: ELEMENTS.2,
          ip: given.ip,
          ipv6: given.ipv6,
        };
        assert_eq!(nlb::check_request(&request, &expected), Ok(NOW));
        let line = format!("Sent NLB tunnel-control request 1 ({} bytes)", request.len());
        assert!(has_line(&client, 2, &line), "{:?}", client.log());
      }
    }
  }

  /// Eight zeros are an IV of eight characters. Neither failure counts as a
  /// request.
  #[test]
  fn random_bytes_that_give_no_iv_send_nothing() {
    let mut client = NlbClient::new(IPV4);
    client.prepare().unwrap();
    assert_eq!(client.request(NOW, Some(&[0; 32])), Err(EINVAL));
    assert_eq!(client.request(NOW, None), Err(-libc::EIO));
    assert_eq!(client.state(), Some(State::Pending));
    assert!(client.request(NOW, Some(&RANDOM)).unwrap().is_some());
    assert!(
      client
        .log()
        .last()
        .unwrap()
        .1
        .starts_with("Sent NLB tunnel-control request 1 ")
    );
  }

  /// `oc/tests/gp-nlb-control:241-282`: the response of its `check_response`,
  /// with its key, its IV and its text.
  #[test]
  fn openconnects_sample_response_is_accepted() {
    let key: [u8; 32] = std::array::from_fn(|index| index as u8);
    let iv: [u8; 12] = std::array::from_fn(|index| 0xa0 + index as u8);
    let xml = b"<response status=\"success\"><ip-address>10.0.0.8</ip-address>\
                <in-tunnel-gw-ip>10.0.0.1</in-tunnel-gw-ip></response>\0";
    let field = seal(&key, &iv, xml);
    let response = datagram(Framing::ZeroPrefix, &[(4, field.as_bytes())]);
    assert_eq!(response[..17], *b"\0\0\0\0GPTC\0\0\0\0\0\0\0\0\x01");
    assert_eq!(response[17..20], [4, 0, 22]);

    let elements = (&key[..], ELEMENTS.1, ELEMENTS.2);
    let mut client = waiting(Given {
      elements: Some(elements),
      ..IPV4
    });
    let before = client.log().len();
    assert_eq!(client.response(&response), Taken::Accepted);
    assert_eq!(client.state(), Some(State::Ready));
    assert_eq!(
      client.settings(),
      Settings {
        ip: Some("10.0.0.8".into()),
        ipv6: None,
        dns: vec!["10.0.0.53".into()],
        wins: Vec::new(),
        routes: vec!["10.0.0.1/32".into()],
        esp_target: Some("10.0.0.1".parse().unwrap()),
      }
    );
    let received = format!(
      "Received NLB tunnel-control response: len={} framing=zero-prefix toc_count=1",
      response.len()
    );
    assert_eq!(
      lines(&client, before),
      [
        (2, received),
        (2, "NLB tunnel-info verified: ipv4=yes ipv6=no dns=0 wins=0".into()),
        (1, "NLB: add an access route for NLB private ip: 10.0.0.1.".into()),
        (
          1,
          "NLB tunnel-control established: vip=10.0.0.8 inner_gw=10.0.0.1".into()
        ),
      ]
    );
  }

  /// `oc/tests/gp-nlb-control:284-306`, and N9: in `Waiting` a datagram with
  /// neither form of header is dropped, an ESP packet too.
  #[test]
  fn a_response_is_known_by_its_first_eight_bytes() {
    let header = |start: &[u8; 8], len: usize| {
      let mut header = start.to_vec();
      header.resize(len, 0);
      header
    };
    let no_info = "NLB tunnel-control response does not contain tunnel info";
    for start in [b"\0\0\0\0GPTC", b"\0\0\0\x01CTPG", b"\0\0\0\0NONE"] {
      let mut client = waiting(IPV4);
      assert_eq!(client.response(&header(start, 17)), Taken::Refused(EINVAL));
      assert!(has_line(&client, 0, no_info), "{:?}", client.log());
    }
    for (datagram, line) in [
      (
        header(b"\0\0\0\x01GPTC", 17),
        "NLB tunnel-control received unexpected datagram: len=17 word0=0x00000001 marker=47505443",
      ),
      (
        header(b"\0\0\0\0GPTC", 16),
        "NLB tunnel-control received unexpected datagram: len=16 word0=0x00000000 marker=47505443",
      ),
      (vec![1; 7], "NLB tunnel-control received a truncated datagram: len=7"),
    ] {
      let mut client = waiting(IPV4);
      assert_eq!(client.response(&datagram), Taken::Refused(-libc::EPROTO));
      assert!(has_line(&client, 0, line), "{:?}", client.log());
      assert_eq!(client.state(), Some(State::Waiting));
    }
  }

  #[test]
  fn gp_testgws_response_is_accepted_and_each_of_its_faults_is_not() {
    let families = Families { ipv4: true, ipv6: true };
    for framing in [Framing::ZeroPrefix, Framing::Ctpg] {
      let mut client = waiting(DUAL);
      let response = nlb::response(framing, None, &KEY, &IV, families);
      assert_eq!(client.response(&response), Taken::Accepted);
      let settings = client.settings();
      assert_eq!(settings.ip.as_deref(), Some(VIP));
      assert_eq!(settings.ipv6.as_deref(), Some(VIP6));
      assert_eq!(settings.dns, nlb::DNS);
      let routes = [format!("{PRIVATE_GATEWAY6}/128"), format!("{PRIVATE_GATEWAY}/32")];
      assert_eq!(settings.routes, routes);
      assert_eq!(settings.esp_target, Some(PRIVATE_GATEWAY.parse().unwrap()));
    }
    let line = |fault| match fault {
      ResponseFault::Short | ResponseFault::Header => "NLB tunnel-control received unexpected datagram: ",
      ResponseFault::TableCut => "NLB tunnel-control response has truncated TOC: ",
      ResponseFault::FieldInTable | ResponseFault::FieldCut => "NLB tunnel-control TOC entry 0 is out of bounds: ",
      ResponseFault::NoTunnelInfo => "NLB tunnel-control response does not contain tunnel info",
      ResponseFault::TwoTunnelInfos => "NLB tunnel-control response contains duplicate tunnel-info fields",
      ResponseFault::Base64 | ResponseFault::NothingSealed => {
        "NLB tunnel-control response has invalid base64 tunnel info: "
      }
      ResponseFault::Tag => "NLB tunnel-control response failed AES-256-GCM authentication: ",
      ResponseFault::Xml | ResponseFault::Status => "NLB tunnel-control response contains invalid tunnel-info XML",
      ResponseFault::NoIpv4 => "NLB tunnel-control response is missing the IPv4 VIP or private gateway",
      ResponseFault::NoIpv6 => "NLB tunnel-control response is missing the IPv6 VIP or private gateway",
    };
    for fault in ResponseFault::ALL {
      let mut client = waiting(DUAL);
      let before = (client.settings(), client.log().len());
      let taken = client.response(&nlb::response(Framing::ZeroPrefix, Some(fault), &KEY, &IV, families));
      let expected = match fault {
        ResponseFault::Short | ResponseFault::Header => Taken::Refused(-libc::EPROTO),
        // N7: the fault stands behind a valid field.
        ResponseFault::TwoTunnelInfos => Taken::PassedOn,
        _ => Taken::Refused(EINVAL),
      };
      assert_eq!(taken, expected, "{fault:?}");
      assert_eq!(client.settings(), before.0, "{fault:?}");
      assert_eq!(client.state(), Some(State::Waiting), "{fault:?}");
      let last = lines(&client, before.1).pop().unwrap();
      assert!(last.0 == 0 && last.1.starts_with(line(fault)), "{fault:?}: {last:?}");
    }
  }

  /// One request a second, three in all, and then the exchange has failed.
  /// The clock is a whole second, so a request can come sooner than 1 s after
  /// the last one, and a second that went by unseen changes nothing.
  #[test]
  fn three_requests_without_an_answer_fail_the_exchange() {
    let mut client = NlbClient::new(IPV4);
    client.prepare().unwrap();
    let mut at = |seconds: u32| client.request(NOW + seconds, Some(&RANDOM)).unwrap().is_some();
    assert_eq!(
      [0, 0, 0, 1, 1, 3, 3].map(&mut at),
      [true, false, false, true, false, true, false]
    );
    assert_eq!([4, 4, 9].map(&mut at), [false; 3]);
    assert_eq!(client.state(), Some(State::Failed));
    let failed = "NLB tunnel-control failed: no valid response after 3 requests";
    assert_eq!(client.log().iter().filter(|(_, line)| line == failed).count(), 1);
    // It is too late for a response: this is ESP's now.
    assert_eq!(
      client.response(&success("<ip-address>10.0.0.8</ip-address>")),
      Taken::PassedOn
    );
  }

  /// N3: also with a key of another size, or an empty text.
  #[test]
  fn incomplete_elements_fail_the_setup() {
    let key = "NLB requires a 256-bit hs-key for the tunnel-control exchange";
    let texts = "NLB requires enc-hs-key and tunnel-opaque for the tunnel-control exchange";
    for (elements, line) in [
      ((&KEY[..16], "enc", "opaque"), key),
      ((&KEY[..0], "enc", "opaque"), key),
      ((&KEY[..], "", "opaque"), texts),
      ((&KEY[..], "enc", ""), texts),
    ] {
      let mut client = NlbClient::new(Given {
        elements: Some(elements),
        ..IPV4
      });
      assert_eq!(client.prepare(), Err(EINVAL));
      assert_eq!(client.log(), [(0, line.to_owned())]);
    }
    let mut without = NlbClient::new(Given { elements: None, ..IPV4 });
    assert_eq!(without.prepare(), Ok(()));
    assert_eq!(without.state(), None);
    assert!(without.log().is_empty());
  }

  /// N4, and N12: the line comes for every gateway.
  #[test]
  fn a_plain_start_tunnel_makes_the_vip_candidate_the_address() {
    let line = (1, "NLB SSL tunnel response: START_TUNNEL len=12".to_owned());
    let mut client = NlbClient::new(IPV4);
    client.prepare().unwrap();
    assert_eq!(client.tunnel_answer(b"START_TUNNEL"), Ok(()));
    assert_eq!(client.settings().ip.as_deref(), Some(GW_ADDRESS));
    assert!(client.settings().routes.is_empty());
    assert_eq!(client.log().last(), Some(&line));

    let mut without = NlbClient::new(Given { elements: None, ..IPV4 });
    assert_eq!(without.tunnel_answer(b"START_TUNNEL"), Ok(()));
    assert_eq!(without.settings().ip.as_deref(), IPV4.ip);
    assert_eq!(without.log(), [line]);
  }

  /// N2: from then on, every setup needs an `hs-key`.
  #[test]
  fn a_110_line_turns_nlb_on_without_any_element() {
    let mut client = NlbClient::new(Given {
      elements: None,
      vip: None,
      ..IPV4
    });
    assert_eq!(client.tunnel_answer(nlb::Line::Ipv4.text().as_bytes()), Ok(()));
    let settings = client.settings();
    assert_eq!(settings.ip.as_deref(), Some(VIP));
    assert_eq!(settings.routes, [format!("{PRIVATE_GATEWAY}/32")]);
    assert_eq!(client.prepare(), Err(EINVAL));
  }

  const ADDRESSES: &str = "<ip-address>10.0.0.8</ip-address><in-tunnel-gw-ip>10.0.0.1</in-tunnel-gw-ip>";

  /// N6: also on a full tunnel, which has no access route.
  #[test]
  fn the_private_gateways_route_comes_once() {
    let split = Given {
      routes: &["10.1.0.0/16", "10.2.0.0/16"],
      ..IPV4
    };
    for (given, routes) in [
      (split, &["10.0.0.1/32", "10.2.0.0/16", "10.1.0.0/16"][..]),
      (IPV4, &["10.0.0.1/32"]),
    ] {
      let mut client = waiting(given);
      assert_eq!(client.settings().routes.len(), given.routes.len());
      assert_eq!(client.response(&success(ADDRESSES)), Taken::Accepted);
      assert_eq!(client.settings().routes, routes);
      assert_eq!(client.tunnel_answer(b"START_TUNNEL"), Ok(()));
      assert_eq!(client.settings().routes, routes);
    }
  }

  /// N7. A JavaScript error counts as a success only when a fault stands
  /// behind it: on its own, the response lacks its addresses.
  #[test]
  fn a_fault_behind_the_tunnel_info_is_not_told_from_no_response() {
    let javascript = "var respStatus = \"Error\";\nvar respMsg = \"No\";\nthisForm.inputStr.value = \"\";\n";
    let good = seal(
      &KEY,
      &IV,
      format!("<response status=\"success\">{ADDRESSES}</response>").as_bytes(),
    );
    let error = seal(&KEY, &IV, javascript.as_bytes());
    let with = |fields: &[(u8, &[u8])], cut: bool| {
      let mut datagram = datagram(Framing::ZeroPrefix, fields);
      if cut {
        datagram.pop();
      }
      datagram
    };
    let missing = "NLB tunnel-control response is missing the IPv4 VIP or private gateway";
    for (fields, cut, expected) in [
      (&[(4, good.as_bytes()), (9, &b"x"[..])][..], false, Taken::Accepted),
      (&[(4, good.as_bytes()), (9, b"x")], true, Taken::PassedOn),
      (&[(9, b"x"), (4, good.as_bytes())], true, Taken::Refused(EINVAL)),
      (&[(4, good.as_bytes()), (4, error.as_bytes())], false, Taken::PassedOn),
      (&[(4, error.as_bytes())], false, Taken::Refused(EINVAL)),
      (&[(4, error.as_bytes()), (9, b"x")], false, Taken::Refused(EINVAL)),
      (&[(4, error.as_bytes()), (9, b"x")], true, Taken::Accepted),
      (&[(4, error.as_bytes()), (4, good.as_bytes())], false, Taken::Accepted),
    ] {
      let mut client = waiting(IPV4);
      let taken = client.response(&with(fields, cut));
      let types: Vec<u8> = fields.iter().map(|(kind, _)| *kind).collect();
      assert_eq!(taken, expected, "{types:?}, cut: {cut}: {:?}", client.log());
      let applied = fields[0].1 == good.as_bytes() && expected == Taken::Accepted;
      let ip = if applied { "10.0.0.8" } else { "10.0.0.2" };
      assert_eq!(client.settings().ip.as_deref(), Some(ip));
      let state = if applied { State::Ready } else { State::Waiting };
      assert_eq!(client.state(), Some(state), "a success that changes nothing");
      if fields[0].1 == error.as_bytes() {
        assert!(has_line(&client, 0, "No"), "{:?}", client.log());
        assert_eq!(has_line(&client, 0, missing), expected != Taken::Accepted);
      }
    }
  }

  /// N8.
  #[test]
  fn any_text_passes_as_a_server_and_zero_as_an_address() {
    let mut client = waiting(IPV4);
    let zeros = "<ip-address>0.0.0.0</ip-address><in-tunnel-gw-ip>0.0.0.0</in-tunnel-gw-ip>";
    let servers = "<dns><member>not an address</member><member>line\nfeed</member></dns>\
                   <wins><member/><member>b</member><member>c</member></wins>";
    assert_eq!(client.response(&success(&format!("{zeros}{servers}"))), Taken::Accepted);
    let settings = client.settings();
    assert_eq!(settings.ip.as_deref(), Some("0.0.0.0"));
    assert_eq!(settings.routes, ["0.0.0.0/32"]);
    assert_eq!(settings.dns, ["not an address", "line\nfeed"]);
    assert_eq!(settings.wins, ["", "b"], "two at most");

    // In a `110 ` line too, where the VIP counts whatever the gateway is.
    let mut client = NlbClient::new(IPV4);
    client.prepare().unwrap();
    let line = nlb::Line::Ipv4.text();
    let line = line.replacen(&format!("{PRIVATE_GATEWAY:<15}"), &format!("{:<15}", "0.0.0.0"), 1);
    assert_eq!(client.tunnel_answer(line.as_bytes()), Ok(()));
    let settings = client.settings();
    assert_eq!(settings.ip.as_deref(), Some(VIP));
    assert_eq!(settings.routes, ["0.0.0.0/32"]);
  }

  #[test]
  fn the_last_valid_value_counts_at_any_depth_and_the_v6_lists_win() {
    let mut client = waiting(DUAL);
    let xml = "<dns-v6><member>fd00::53</member></dns-v6><dns><member>10.0.0.54</member></dns>\
               <in-tunnel-gw-ipv6>fd00::1</in-tunnel-gw-ipv6><ip-address>10.0.0.7</ip-address>\
               <a><b><ip-address>10.0.0.8</ip-address><in-tunnel-gw-ip>10.0.0.1</in-tunnel-gw-ip></b></a>\
               <ip-address> 10.0.0.9</ip-address><ipv6-address>fd00::8</ipv6-address>";
    assert_eq!(client.response(&success(xml)), Taken::Accepted);
    let settings = client.settings();
    assert_eq!(settings.ip.as_deref(), Some("10.0.0.8"));
    assert_eq!(settings.ipv6.as_deref(), Some("fd00::8"));
    assert_eq!(settings.dns, ["fd00::53"]);
    assert!(has_line(
      &client,
      2,
      "NLB tunnel-info verified: ipv4=yes ipv6=yes dns=1 (IPv6) wins=0"
    ));
  }

  /// N10: every probe call fails, and none counts as a request, so nothing
  /// but the fallback ends it. `gpst.c:2942-2945` logs each.
  #[test]
  fn a_request_over_the_limit_fails_at_every_call() {
    let mut client = NlbClient::new(IPV4);
    client.prepare().unwrap();
    let request = client.request(NOW, Some(&RANDOM)).unwrap().unwrap();
    let rest = request.len() - ELEMENTS.1.len();
    let of = |len: usize| "x".repeat(len);
    let (fits, exceeds) = (of(2048 - rest), of(2049 - rest));
    let with = |enc_hs_key: &str| {
      let mut client = NlbClient::new(Given {
        elements: Some((&KEY, enc_hs_key, ELEMENTS.2)),
        ..IPV4
      });
      client.prepare().unwrap();
      let calls = [0, 0, 1, 9].map(|at| client.request(NOW + at, Some(&RANDOM)));
      (
        calls.map(|call| call.map(|request| request.map(|request| request.len()))),
        client.state(),
      )
    };
    assert_eq!(
      with(&fits),
      (
        [Ok(Some(2048)), Ok(None), Ok(Some(2048)), Ok(Some(2048))],
        Some(State::Waiting)
      )
    );
    assert_eq!(with(&exceeds), ([Err(-libc::E2BIG); 4], Some(State::Pending)));
  }

  /// N12: the plaintext of a refused response stands in the log.
  #[test]
  fn a_refused_plaintext_is_logged() {
    let xml = "<response status=\"failure\"><ip-address>10.0.0.8</ip-address></response>";
    let mut client = waiting(IPV4);
    assert_eq!(client.response(&sealed(xml)), Taken::Refused(EINVAL));
    assert!(
      has_line(&client, 2, &format!("Response was: {xml}")),
      "{:?}",
      client.log()
    );
  }

  /// N13, and what the line may look like around `START_TUNNEL`.
  #[test]
  fn the_whole_read_is_the_110_line() {
    let vips = |answer: &[u8]| {
      let mut client = NlbClient::new(DUAL);
      client.prepare().unwrap();
      let taken = client.tunnel_answer(answer);
      let settings = client.settings();
      taken.map(|()| (settings.ip.unwrap() == VIP, settings.ipv6.unwrap() == VIP6))
    };
    let (ipv4, both) = (nlb::Line::Ipv4.text(), nlb::Line::Both.text());
    let start = "START_TUNNEL";
    let without = ipv4.strip_suffix(start).unwrap();
    for (answer, expected) in [
      (ipv4.clone(), Ok((true, false))),
      (nlb::Line::Long.text(), Ok((true, false))),
      (both.clone(), Ok((true, true))),
      (format!("{both}\r\n\r\n"), Ok((true, true))),
      (format!("{both} "), Ok((true, false))),
      (format!("{both}\r\n\x1a\x2b\x3c\x4d"), Ok((true, false))),
      (format!("{both}\x1a\x2b\x3c\x4d\0"), Ok((true, false))),
      (format!("{without}\n{start}"), Ok((true, false))),
      (format!("{}{start}", &ipv4[..34]), Ok((true, false))),
      (format!("{ipv4:<188}"), Err(EINVAL)),
      (format!("{without}\0{start}"), Err(EINVAL)),
      (without.to_owned(), Err(EINVAL)),
      (ipv4.replace(VIP, " 10.107.0.10"), Err(EINVAL)),
      (ipv4.replace("110 ", "111 "), Err(EINVAL)),
    ] {
      assert_eq!(vips(answer.as_bytes()), expected, "{answer:?}");
    }
  }

  /// N14: with IPv6 alone, an IPv4 address in the response takes the ESP
  /// target away from the IPv6 private gateway.
  #[test]
  fn an_ipv4_address_in_the_response_becomes_the_target_of_an_ipv6_client() {
    let addresses =
      format!("<ipv6-address>{VIP6}</ipv6-address><in-tunnel-gw-ipv6>{PRIVATE_GATEWAY6}</in-tunnel-gw-ipv6>");
    let target = |xml: &str| {
      let mut client = waiting(IPV6);
      assert_eq!(client.settings().esp_target, Some(GW_ADDRESS.parse().unwrap()));
      assert_eq!(client.response(&success(xml)), Taken::Accepted);
      assert_eq!(client.settings().ipv6.as_deref(), Some(VIP6));
      client.settings().esp_target.unwrap().to_string()
    };
    assert_eq!(target(&addresses), PRIVATE_GATEWAY6);
    assert_eq!(
      target(&format!("{addresses}<in-tunnel-gw-ip>10.0.0.1</in-tunnel-gw-ip>")),
      "10.0.0.1"
    );
    assert_eq!(
      target(&format!("{addresses}<ip-address>10.0.0.8</ip-address>")),
      "10.0.0.8"
    );
  }
}
