//! The contract of a tunnel towards its owner.

use std::time::{Duration, Instant};

use gp_testgw::{Answer, At, ConfigTemplate, Conns, Fault, Gateway, RequestKind, Setup, Suite, certs::HOST};
use gpst::{ConnectEnd, Transport, Tunnel};
use log::Level;

use crate::support::{Run, Script, Seen, limits};

fn setup(suite: Option<Suite>) -> Setup {
  suite.map_or_else(Setup::tls_only, Setup::esp).strict()
}

#[test]
fn every_suite_carries_pings_and_ends_with_a_logout() {
  for suite in Suite::ALL.into_iter().map(Some).chain([None]) {
    let gateway = Gateway::start(setup(suite));
    let run = Run::start(&gateway, |_, _| ());
    let info = run.up();
    assert_eq!(info.tun_iface.as_deref(), Some("injected"));
    assert_eq!(info.ipv4.as_deref(), Some("10.0.0.2"));
    let carrier = if suite.is_some() {
      Transport::Esp
    } else {
      Transport::Tls
    };
    run.carries(carrier);

    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("50 answers", || (device.log().answers.len() >= 50).then_some(()));
    let log = device.stop();
    assert_eq!(log.other, 0, "{suite:?}");
    let statistics = run.tunnel.statistics().unwrap();
    assert!(statistics.rx_packets >= 50 && statistics.tx_packets >= 50);

    let ended = run.disconnect();
    assert!(ended.has(Level::Info, "Logout successful."), "{:#?}", ended.lines);
    assert_eq!(ended.tunnel.statistics(), None);
    assert_eq!(ended.tunnel.transport(), Some(carrier));
    let ups = ended.seen.iter().filter(|seen| matches!(seen, Seen::Up(_)));
    assert_eq!(ups.count(), 1);
    assert_eq!(gateway.records().count(RequestKind::Logout), 1);
  }
}

#[test]
fn the_configuration_is_the_one_of_the_gateway() {
  let gateway = Gateway::start(Setup::tls_only().strict().config(|config| ConfigTemplate {
    dns: vec!["10.0.0.53".into()],
    access_routes: vec!["10.99.0.0/16".into()],
    mtu: Some("1300".into()),
    lifetime: Some("3600".into()),
    ..config
  }));
  let run = Run::start(&gateway, |_, _| ());
  let info = run.up();
  assert_eq!(info.lifetime_secs, Some(3600));
  let configuration = run.tunnel.configuration().unwrap();
  assert_eq!(configuration.interface, "injected");
  assert_eq!(configuration.mtu, Some(1300));
  assert_eq!(configuration.dns, ["10.0.0.53"]);
  assert_eq!(configuration.gateway_ip.as_deref(), Some("127.0.0.1"));
  run.disconnect();
  let requests = gateway.stop().connections.swap_remove(0).requests;
  assert!(requests[0].http.header("Host").unwrap().starts_with(HOST));
}

#[test]
fn a_stop_is_latched_and_contacts_no_gateway() {
  let gateway = Gateway::start(Setup::tls_only());
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  let device = run.device.try_clone().unwrap();
  let ended = run.disconnect();
  let connections = gateway.records().connections.len();
  let again = Run::again(ended.tunnel, device).ended();
  assert_eq!(again.end, ConnectEnd::Cancelled);
  assert_eq!(gateway.records().connections.len(), connections);
}

#[test]
fn each_pause_is_told_before_the_gateway_answers() {
  let silent = Fault::Answer {
    request: RequestKind::Getconfig,
    connections: Conns::Only(1),
    opening_only: false,
    times: None,
    answer: Answer::Silent,
  };
  let gateway = Gateway::start(Setup::tls_only().fault(silent));
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  let configuration = run.tunnel.configuration();
  assert_eq!(
    run.seen()[0],
    Seen::Transport(Transport::Tls),
    "first, before the tunnel is up"
  );
  run.tunnel.pause();
  run.wait("the gateway keeps silent", || {
    gateway.records().connections.get(1)?.silent
  });
  assert_eq!(run.count(&Seen::Reconnected), 1);
  assert_eq!(run.tunnel.configuration(), configuration);
  assert!(run.tunnel.statistics().is_some());
  run.tunnel.pause();
  run.wait_line("Tunnel re-established");
  assert_eq!(run.count(&Seen::Reconnected), 3, "each pause, and the end of it");
  assert_eq!(run.tunnel.configuration(), configuration);
  assert_eq!(gateway.records().connections.len(), 3);
  let ended = run.disconnect();
  // A pause after a stop does nothing.
  ended.tunnel.pause();
  assert_eq!(ended.tunnel.configuration(), configuration);
}

#[test]
fn a_stop_or_a_pause_reaches_every_wait_of_the_first_setup() {
  type Command = fn(&Tunnel);
  for silence in [
    Fault::SilentHandshake {
      connections: Conns::All,
    },
    Fault::silent_at(RequestKind::Getconfig),
    Fault::silent_at(RequestKind::HipCheck),
    Fault::silent_at(RequestKind::TunnelGet),
  ] {
    for (command, end) in [
      (Tunnel::disconnect as Command, ConnectEnd::Cancelled),
      (Tunnel::pause, ConnectEnd::Exited(-libc::EINTR)),
    ] {
      let gateway = Gateway::start(Setup::tls_only().fault(silence.clone()));
      let run = Run::start(&gateway, |_, hooks| {
        hooks.limits = limits(|limits| limits.logout = Duration::from_millis(100));
      });
      run.wait("the gateway keeps silent", || {
        gateway.records().connections.first()?.silent
      });
      let start = Instant::now();
      command(&run.tunnel);
      let ended = run.ended();
      assert_eq!(ended.end, end, "{silence:?}");
      assert!(start.elapsed() < Duration::from_secs(1), "{silence:?}");
      assert_eq!(ended.tunnel.statistics(), None);
    }
  }
}

#[test]
fn a_refused_session_ends_the_attempt_for_good() {
  for (from, reconnects) in [(Conns::All, false), (Conns::LATER, true)] {
    let refused = Fault::Answer {
      request: RequestKind::Getconfig,
      connections: from,
      opening_only: false,
      times: None,
      answer: Answer::Status(403),
    };
    let gateway = Gateway::start(Setup::tls_only().fault(refused));
    let run = Run::start(&gateway, |_, _| ());
    if reconnects {
      run.up();
      run.tunnel.pause();
    }
    let ended = run.ended();
    assert_eq!(ended.end, ConnectEnd::Exited(-libc::EPERM));
    assert!(ended.end.session_ended());
    let line = "Cookie is no longer valid, ending session";
    assert_eq!(ended.has(Level::Warn, line), reconnects, "{:#?}", ended.lines);
  }
}

#[test]
fn a_second_attempt_at_the_same_time_is_refused() {
  let gateway = Gateway::start(Setup::tls_only().strict());
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  assert_eq!(run.tunnel.connect(|_| ()), ConnectEnd::Exited(1));
  assert!(run.tunnel.statistics().is_some(), "the first one goes on");
  run.disconnect();
}

#[test]
fn statistics_count_tun_packets_and_bytes() {
  for setup in [Setup::esp(Suite::Aes128CbcSha1), Setup::tls_only()] {
    let gateway = Gateway::start(setup.strict());
    let run = Run::start(&gateway, |spec, _| spec.dpd = 2);
    run.up();
    let zero = run.tunnel.statistics().unwrap();
    assert_eq!((zero.rx_packets, zero.tx_packets), (0, 0), "probes do not count");
    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("30 answers", || (device.log().answers.len() >= 30).then_some(()));
    let log = device.stop();
    let size = gp_testgw::device::ping(0).packet().len();
    let sent = log.sent.len() as u64;
    let statistics = run.wait("the last answer", || {
      let statistics = run.tunnel.statistics().unwrap();
      (statistics.rx_packets == sent).then_some(statistics)
    });
    assert_eq!((statistics.tx_packets, statistics.tx_bytes), (sent, sent * size as u64));
    assert_eq!(statistics.rx_bytes, sent * size as u64);
    run.disconnect();
  }
}

/// The driver holds 64 KiB for a connection that takes nothing, and leaves
/// the rest to the device.
#[test]
fn a_rekey_during_a_stalled_write_is_prepared_beside_the_tunnel() {
  let setup = Setup::tls_only().config(|config| config.rekey_every(Duration::from_secs(1)));
  let gateway = Gateway::start(setup.fault(Fault::TunnelNotRead {
    at: At::Config(1, Duration::from_millis(50)),
  }));
  let wrapper = Script::new("echo report");
  let run = Run::start(&gateway, |spec, _| spec.hip = Some(wrapper.hip()));
  run.up();
  run.device.set_nonblocking(true).unwrap();
  let packet = gp_testgw::icmp::Echo {
    payload: vec![0; 1300],
    ..gp_testgw::device::ping(0)
  };
  let packet = packet.packet();
  let sent = |run: &Run| run.tunnel.statistics().unwrap().tx_packets;
  let (mut last, mut since) = (0, Instant::now());
  run.wait("the driver takes no more", || {
    while run.device.send(&packet).is_ok() {}
    if sent(&run) != last {
      (last, since) = (sent(&run), Instant::now());
    }
    (last > 0 && since.elapsed() > Duration::from_millis(100)).then_some(())
  });
  assert!(!run.logged("GlobalProtect rekey due"));
  run.wait_line("GlobalProtect rekey due; preparing it beside the tunnel");
  assert_eq!(sent(&run), last, "it still takes no more");
  run.wait_request(&gateway, RequestKind::TunnelGet, 1);
  use RequestKind::{Getconfig, HipCheck, TunnelGet};
  assert_eq!(
    gateway.records().requests_on(1),
    [HipCheck, Getconfig, HipCheck, TunnelGet]
  );
  run.wait_line("Tunnel re-established");
  run.wait("the device's packets go on", || (sent(&run) > last).then_some(()));
  run.disconnect();
}
