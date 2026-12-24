//! The UDP socket of ESP (design §5.2).

use std::{
  net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
  sync::{Arc, Mutex},
  time::Duration,
};

use gp_testgw::{
  At, Certificates, ConfigTemplate, Fault, Gateway, Parts, RequestKind, Setup, Suite,
  device::{DEVICE, HOST as PINGED},
  esp::{EspCodec, OpenError, Opened, OpensslEsp, Sa},
  icmp::Echo,
  records::Carrier,
};
use gpst::Transport;
use log::Level;
use openssl::symm::{Cipher, encrypt_aead};

#[cfg(windows)]
use crate::support::value_of;
use crate::support::{LONG, Run, Script, limits, quick};

/// The gateway's ESP, but for the datagrams that `seal` makes itself.
pub struct Sealed<F>(pub F);

impl<F> EspCodec for Sealed<F>
where
  F: FnMut(&Sa, u32, &[u8], &[u8]) -> Option<Vec<u8>> + Send,
{
  fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
    (self.0)(sa, seq, iv, inner).unwrap_or_else(|| OpensslEsp.seal(sa, seq, iv, inner, next_header))
  }

  fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError> {
    OpensslEsp.open(sa, datagram)
  }
}

/// A gateway that seals with `seal`.
pub fn sealing(setup: Setup, seal: impl FnMut(&Sa, u32, &[u8], &[u8]) -> Option<Vec<u8>> + Send + 'static) -> Gateway {
  Gateway::with_codec(setup, Arc::new(Certificates::issue()), Box::new(Sealed(seal)))
}

/// Whether it is the answer to a ping of the device, and which.
pub fn ping_of(inner: &[u8]) -> Option<u16> {
  let echo = Echo::parse(inner)?;
  (!echo.request && echo.source == PINGED).then_some(echo.seq)
}

/// Some gateways send more than the MTU. The limit is headroom, 2048 bytes and
/// tailroom: 24 + 2048 + 81 (design §5.2).
#[test]
fn a_datagram_beyond_the_mtu_is_opened_up_to_the_limit() {
  const LARGEST: usize = 2153;
  let answer = |len: usize| Echo {
    source: PINGED.into(),
    destination: DEVICE.into(),
    request: false,
    id: 1,
    seq: 1,
    payload: vec![0xa5; len - 28],
  };
  for (size, arrives) in [(LARGEST, true), (LARGEST + 1, false)] {
    // The header, the nonce, the pad length, the next header and the tag.
    let inner = answer(size - 8 - 8 - 2 - 16).packet();
    let expected = inner.clone();
    let setup = Setup::esp(Suite::Aes128Gcm16).config(|config| ConfigTemplate {
      mtu: Some("1400".into()),
      ..config
    });
    let gateway = sealing(setup, move |sa, seq, iv, answer| {
      if ping_of(answer) != Some(0) {
        return None;
      }
      let mut datagram = [&sa.spi.to_be_bytes()[..], &seq.to_be_bytes(), iv].concat();
      let (key, salt) = sa.enc_key.split_at(16);
      let mut tag = [0; 16];
      let plain = [&inner[..], &[0, 4]].concat();
      let nonce = [salt, iv].concat();
      let sealed = encrypt_aead(
        Cipher::aes_128_gcm(),
        key,
        Some(&nonce),
        &datagram[..8],
        &plain,
        &mut tag,
      );
      datagram.extend(sealed.unwrap());
      datagram.extend(tag);
      assert_eq!(datagram.len(), size);
      Some(datagram)
    });
    let run = Run::start(&gateway, |_, _| ());
    run.carries(Transport::Esp);
    let device = run.device.try_clone().unwrap();
    device.set_read_timeout(Some(LONG)).unwrap();
    let mut packet = vec![0; 4096];
    let ping = |number| {
      device.send(&gp_testgw::device::ping(number).packet()).unwrap();
    };
    ping(0);
    if arrives {
      let len = device.recv(&mut packet).unwrap();
      assert!(packet[..len] == expected);
    }
    // The next one comes in any case, and nothing before it.
    ping(1);
    let len = device.recv(&mut packet).unwrap();
    assert_eq!(ping_of(&packet[..len]), Some(1));
    let forged = u64::from(!arrives);
    run.wait("the counters", || {
      (run.tunnel.esp_counters().forged == forged).then_some(())
    });
    assert_eq!(run.tunnel.transport(), Some(Transport::Esp));
    run.disconnect();
  }
}

#[test]
fn an_icmp_port_unreachable_moves_the_tunnel_to_tls() {
  let closed = Fault::UdpClosed {
    at: At::EspUp(Duration::from_millis(300)),
  };
  let gateway = Gateway::start(Setup::esp(Suite::Aes256Gcm16).strict().fault(closed));
  // ESP carried for longer than an attempt at it takes, so it is not tried
  // again now.
  let run = Run::start(&gateway, |_, hooks| {
    hooks.limits = limits(|limits| limits.esp_wait = Duration::from_millis(100));
  });
  run.carries(Transport::Esp);
  let device = run.ping(&gateway, Duration::from_millis(2));
  run.wait_line("ESP receive error: ");
  run.wait("the tunnel over TLS", || {
    (run.tunnel.transport() == Some(Transport::Tls)).then_some(())
  });
  let since = device.log().answers.len();
  run.wait("answers over TLS", || {
    (device.log().answers.len() >= since + 100).then_some(())
  });
  let log = device.stop();
  assert!(run.logged("Failed to connect ESP tunnel; using HTTPS instead."));
  assert!(!run.logged("ESP carried the tunnel"));
  assert_eq!(gateway.records().count(RequestKind::TunnelGet), 1);
  let over_tls = gateway
    .records()
    .data()
    .filter(|packet| packet.carrier == Carrier::Tls)
    .count();
  assert!(over_tls >= 100);
  // Only what was on its way to the closed socket is lost.
  let answered = log.answers.iter().map(|answer| answer.ping).collect::<Vec<_>>();
  let last = *answered.iter().max().unwrap();
  let lost = (0..last).filter(|ping| !answered.contains(ping)).collect::<Vec<_>>();
  assert!(
    lost.len() < 32 && lost.windows(2).all(|pair| pair[1] == pair[0] + 1),
    "{lost:?}"
  );
  run.disconnect();
}

/// A listener that has seen no connection and a socket that has seen no
/// datagram. `None` when another program has one of the ports at `address`.
fn bystander(address: Ipv4Addr, gateway: &Gateway) -> Option<impl Fn() + use<>> {
  let tcp = TcpListener::bind((address, gateway.port())).ok()?;
  tcp.set_nonblocking(true).unwrap();
  let udp = UdpSocket::bind((address, gateway.udp_port())).ok()?;
  udp.set_nonblocking(true).unwrap();
  Some(move || {
    assert!(tcp.accept().is_err(), "a connection to {address}");
    assert!(udp.recv(&mut [0; 16]).is_err(), "a datagram to {address}");
  })
}

#[test]
fn the_first_address_that_connects_is_kept() {
  let first = Ipv4Addr::new(127, 0, 0, 2);
  let second = Ipv4Addr::LOCALHOST;
  for serves in [first, second] {
    let gateway = || {
      let parts = Parts {
        address: Some(serves),
        ..Parts::default()
      };
      Gateway::with_parts(Setup::esp(Suite::Aes128Gcm16), parts)
    };
    let (gateway, seen) = if serves == first {
      let mut tries = (0..10).map(|_| gateway());
      let both = tries.find_map(|gateway| bystander(second, &gateway).map(|seen| (gateway, Some(seen))));
      both.expect("ports that are free at both addresses")
    } else {
      (gateway(), None)
    };
    #[cfg(unix)]
    let script = Script::new("echo \"$VPNGATEWAY\" >> \"$DIR/gateway\"");
    #[cfg(windows)]
    let script = Script::new(|script, _, env| {
      script.append("gateway", &format!("{}\n", value_of(env, "VPNGATEWAY")));
      gpst::ScriptStatus::Exited(0)
    });
    let asked = Arc::new(Mutex::new(0));
    let run = Run::start(&gateway, |spec, hooks| {
      hooks.limits = limits(quick);
      script.beside(&mut spec.network);
      let asked = Arc::clone(&asked);
      hooks.resolve = Some(Arc::new(move |_, port| {
        *asked.lock().unwrap() += 1;
        Ok([first, second].map(|ip| SocketAddr::from((ip, port))).to_vec())
      }));
    });
    run.carries(Transport::Esp);
    run.tunnel.pause();
    run.wait_request(&gateway, RequestKind::Getconfig, 0);
    run.carries(Transport::Esp);
    let ended = run.disconnect();
    if let Some(seen) = seen {
      seen();
      assert!(
        !ended
          .lines
          .iter()
          .any(|line| line.text.starts_with("Failed to connect to"))
      );
    } else {
      let line = format!("Failed to connect to {first}:{}: ", gateway.port());
      let refused = ended.lines.iter().filter(|line_| line_.text.starts_with(&line)).count();
      assert_eq!(refused, 1, "the first address is tried once: {:#?}", ended.lines);
      assert!(ended.lines.iter().any(|line| line.level == Level::Info));
    }
    assert_eq!(*asked.lock().unwrap(), 1);
    assert!(script.read("gateway").lines().all(|line| line == serves.to_string()));
    let records = gateway.stop();
    assert!(records.arrivals.iter().any(|packet| packet.probe));
    assert_eq!(records.count(RequestKind::Logout), 1);
  }
}
