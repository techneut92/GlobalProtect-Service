use super::*;

const DEAD: &str = "GPST Dead Peer Detection detected dead peer!";

fn sent(rig: &mut Rig, conn: ConnId) -> Vec<Vec<u8>> {
  let actions = std::mem::take(&mut rig.actions);
  let frames = actions.into_iter().map(|action| match action {
    Action::SendTls { conn: on, data } => {
      assert_eq!(on, conn);
      data.to_vec()
    }
    other => panic!("{other:?}"),
  });
  frames.collect()
}

#[test]
fn packets_go_both_ways_one_record_each_and_are_counted() {
  let (mut rig, conn) = Rig::up(config());
  let packet = Packet::new(&[0x45; 60]);
  rig.input(Input::Tun(packet.clone()));
  assert_eq!(sent(&mut rig, conn), [frame_of(&packet)]);

  // Two and a half frames in one read, then the rest.
  let mut stream = [frame(100), frame(200), frame(300)].concat();
  let rest = stream.split_off(stream.len() - 150);
  rig.data(conn, stream);
  let written = |rig: &mut Rig| match rig.next() {
    Action::WriteTun(packet) => packet.len(),
    other => panic!("{other:?}"),
  };
  assert_eq!([written(&mut rig), written(&mut rig)], [100, 200]);
  rig.quiet();
  rig.data(conn, rest);
  assert_eq!(written(&mut rig), 300);
  assert_eq!(
    rig.core.counters(),
    Counters {
      tx_packets: 1,
      tx_bytes: 60,
      rx_packets: 3,
      rx_bytes: 600,
    }
  );
}

fn frame_of(packet: &Packet) -> Vec<u8> {
  gpst::encode(packet.clone()).to_vec()
}

#[test]
fn packets_that_come_with_start_tunnel_wait_for_no_device() {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.serve_configuration(conn);
  rig.data(conn, [b"START_TUNNEL".to_vec(), frame(100)].concat());
  rig.bring_up_device();
  rig.quiet();
  assert_eq!(rig.core.counters(), Counters::default());
  rig.data(conn, frame(100));
  assert!(matches!(rig.next(), Action::WriteTun(_)));
}

#[test]
fn a_silent_gateway_is_asked_and_dead_after_two_intervals() {
  let (mut rig, conn) = Rig::up(CoreConfig {
    dpd: Some(3),
    ..config()
  });
  rig.data(conn, frame(100));
  rig.actions.clear();
  rig.pass(Duration::from_millis(6_000));
  let asked = sent(&mut rig, conn);
  assert_eq!(asked, vec![gpst::KEEPALIVE.to_vec(); 4], "at 3, 4, 5 and 6 s");
  assert_eq!(rig.count(DEAD), 0);
  rig.pass(Duration::from_millis(1));
  assert_eq!(rig.count(DEAD), 1);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
}

#[test]
fn answers_and_data_keep_the_tunnel_alive() {
  let (mut rig, conn) = Rig::up(config());
  for _ in 0..20 {
    rig.secs(11);
    assert!(!sent(&mut rig, conn).is_empty(), "no question after 10 s of silence");
    rig.data(conn, gpst::KEEPALIVE.to_vec());
  }
  assert!(rig.is_running());
  assert_eq!(rig.count(DEAD), 0);
}

#[test]
fn an_answer_that_waits_at_the_deadline_still_counts() {
  let (mut rig, conn) = Rig::up(config());
  rig.pass(Duration::from_secs(15));
  // The machine slept: the packet is read long after the peer would be dead.
  rig.now = rig.now.after(Duration::from_secs(100));
  rig.data(conn, frame(100));
  assert_eq!(rig.count(DEAD), 0);
  assert!(rig.is_running());
}

#[test]
fn an_unknown_packet_ends_the_session_with_a_logout() {
  let (mut rig, conn) = Rig::up(config());
  let mut stream = frame(100);
  stream.extend([0xff; 40]);
  stream.extend(frame(100));
  rig.data(conn, stream);
  assert!(matches!(rig.next(), Action::WriteTun(_)), "the frame before it");
  rig.closes(conn);
  rig.serve_logout(true);
  assert_eq!(rig.ended().connect_end(), tunnel_types::ConnectEnd::Exited(-5));
}

#[test]
fn a_reconnect_keeps_32_packets_and_reads_no_more() {
  let (mut rig, conn) = Rig::up(config());
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  let mut kept = Vec::new();
  for n in 0..32_u8 {
    assert!(rig.core.accepts_tun(), "packet {n}");
    let packet = Packet::new(&[0x45, n, 0, 0]);
    kept.push(frame_of(&packet));
    rig.input(Input::Tun(packet));
  }
  assert!(!rig.core.accepts_tun());
  rig.input(Input::Tun(Packet::new(&[0x45, 32])));
  rig.quiet();

  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  let script = rig.script(ScriptReason::Reconnect);
  assert_eq!(sent(&mut rig, conn), kept, "in order, and not the one too many");
  assert!(rig.core.accepts_tun());
  rig.script_done(script);
}

#[test]
fn the_transport_is_reported_once_and_stays_through_a_reconnect() {
  let (mut rig, conn) = Rig::up(config());
  assert_eq!(rig.core.transport(), Some(Transport::Tls));
  rig.closed_by_gateway(conn);
  assert_eq!(rig.core.transport(), Some(Transport::Tls));
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  assert_eq!(rig.core.tunnel_conn(), None);
  rig.serve_setup(conn);
  rig.runs(ScriptReason::Reconnect);
  let reports = rig.events.iter().filter(|event| matches!(event, Event::Transport(_)));
  assert_eq!(reports.count(), 1);
}

#[test]
fn empty_packets_go_nowhere() {
  let (mut rig, _) = Rig::up(config());
  rig.input(Input::Tun(Packet::new(&[])));
  rig.quiet();
  assert_eq!(rig.core.counters(), Counters::default());
}
