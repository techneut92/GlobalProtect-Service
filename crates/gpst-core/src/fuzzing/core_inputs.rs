//! `core_inputs`: the core under inputs a decoder makes of arbitrary bytes.

use std::{collections::VecDeque, net::SocketAddr, time::Duration};

use super::CountingRng;
use crate::{
  Action, Bytes, ConnId, Cookie, Core, CoreConfig, End, Event, Failure, HipConfig, Input, Packet, TaskId, Time,
  codec::gpst,
  core::{ConnError, HipError, NetError, ScriptReason, ScriptStatus},
  esp::PathInfo,
  verify::{Acceptance, Rejection},
};

const SECRET: &str = "5ec3e7c00c1e";

const CONFIG: &str = "<response status=\"success\"><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>\
                      <ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask>\
                      <lifetime>86400</lifetime></response>";
const NO_HIP: &str = "<response><hip-report-needed>no</hip-report-needed></response>";
const HIP: &str = "<response><hip-report-needed>yes</hip-report-needed></response>";
const DONE: &str = "<response status=\"success\"/>";
/// The packet of a gateway that sends one with its `START_TUNNEL`.
const EARLY: [u8; 40] = [0x46; 40];

/// Answers that are not the one a request asks for.
const OTHERS: [(&str, &str, &str); 9] = [
  ("401 Unauthorized", "", ""),
  ("403 Forbidden", "", ""),
  ("512 Custom", "", ""),
  ("302 Found", "Location: https://other.example.com/x\r\n", ""),
  ("200 OK", "Connection: close\r\n", ""),
  ("200 OK", "", HIP),
  ("200 OK", "", "errors getting SSL/VPN config"),
  (
    "200 OK",
    "",
    "<response status=\"error\"><error>Portal name not found</error></response>",
  ),
  ("200 OK", "Set-Cookie: a=b\r\n", "<response"),
];

/// What a run reached, to see that the inputs get somewhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Reached {
  pub tunnel_up: bool,
  pub reconnected: bool,
  pub hip_report: bool,
  pub cancelled: bool,
  pub refused: bool,
  pub failed_first: bool,
  pub early_packet: bool,
}

/// What the driver owes the core.
enum Owed {
  Addresses(TaskId),
  Connection(ConnId),
  Answer(ConnId, &'static str),
  Script(TaskId),
  Report(TaskId),
}

struct Run<'a> {
  bytes: &'a [u8],
  core: Core,
  now: Time,
  owed: VecDeque<Owed>,
  last_conn: ConnId,
  last_task: TaskId,
  no_device: bool,
  /// The connect script, and whether it is done.
  connect: Option<TaskId>,
  device_up: bool,
  /// Whether a packet comes with each `START_TUNNEL`.
  greets: bool,
  end: Option<End>,
  reached: Reached,
}

fn response((status, headers, body): (&str, &str, &str)) -> Bytes {
  let length = body.len();
  Bytes(format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {length}\r\n\r\n{body}").into_bytes())
}

/// The right answer to a request, by its first line.
fn answer_to(request: &[u8]) -> &'static str {
  let has = |needle: &str| request.starts_with(format!("POST /ssl-vpn/{needle}").as_bytes());
  if has("getconfig") {
    CONFIG
  } else if has("hipreportcheck") {
    NO_HIP
  } else if request.starts_with(b"POST ") {
    DONE
  } else {
    ""
  }
}

impl Run<'_> {
  fn byte(&mut self) -> u8 {
    match self.bytes.split_first() {
      Some((first, rest)) => {
        self.bytes = rest;
        *first
      }
      None => 0,
    }
  }

  fn some(&mut self) -> Vec<u8> {
    let len = usize::from(self.byte() % 64).min(self.bytes.len());
    let (taken, rest) = self.bytes.split_at(len);
    self.bytes = rest;
    taken.to_vec()
  }

  fn tell(&mut self, input: Input) {
    if let Input::ScriptDone { task, .. } = &input {
      self.device_up |= self.connect == Some(*task);
    }
    self.core.handle(self.now, input);
    self.check();
    while let Some(action) = self.core.poll_action() {
      assert_eq!(self.end, None, "{action:?} after the end");
      self.act(action);
    }
  }

  fn check(&self) {
    if let Err(violation) = self.core.check_invariants() {
      panic!("{violation}");
    }
  }

  fn act(&mut self, action: Action) {
    match action {
      Action::Resolve { task, .. } => {
        self.last_task = task;
        self.owed.push_back(Owed::Addresses(task));
      }
      Action::Connect { conn, .. } => {
        self.last_conn = conn;
        self.owed.push_back(Owed::Connection(conn));
      }
      Action::SendTls { conn, data } => {
        if data.data().starts_with(b"POST ") || data.data().starts_with(b"GET ") {
          self.owed.push_back(Owed::Answer(conn, answer_to(data.data())));
        }
      }
      Action::Close { conn } => self
        .owed
        .retain(|owed| !matches!(owed, Owed::Connection(of) | Owed::Answer(of, _) if *of == conn)),
      Action::CreateTun => {
        let input = if std::mem::take(&mut self.no_device) {
          Input::TunFailed {
            error: "no device".into(),
          }
        } else {
          Input::TunUp { name: "tun0".into() }
        };
        self.core.handle(self.now, input);
        self.check();
      }
      Action::WriteTun(packet) => {
        assert!(!packet.is_empty());
        assert!(self.device_up, "a packet for a device that is not up");
        self.reached.early_packet |= packet.data() == EARLY;
      }
      Action::RunScript { task, reason, .. } => {
        self.last_task = task;
        if reason == ScriptReason::Connect {
          self.connect = Some(task);
        }
        self.owed.push_back(Owed::Script(task));
      }
      Action::RunHip { task, args, .. } => {
        self.last_task = task;
        assert!(!args.iter().any(|arg| arg.contains(SECRET)), "{args:?}");
        self.owed.push_back(Owed::Report(task));
      }
      Action::Abandon { task } => self
        .owed
        .retain(|owed| !matches!(owed, Owed::Addresses(of) | Owed::Report(of) if *of == task)),
      Action::Log(line) => {
        assert!(!line.text.contains(SECRET), "{line:?}");
        assert!(!line.text.contains(|c: char| c.is_control() && c != '\t'), "{line:?}");
        self.reached.hip_report |= line.text == "HIP report submitted successfully.";
      }
      Action::Event(Event::TunnelUp(_)) => self.reached.tunnel_up = true,
      Action::Event(Event::Reconnected) => self.reached.reconnected = true,
      Action::Event(Event::Transport(_) | Event::Settings(_)) => {}
      Action::End(end) => {
        self.reached.cancelled |= end.cancelled;
        self.reached.refused |= end.failure == Some(Failure::Refused);
        self.reached.failed_first |= end.never_up && !end.cancelled;
        assert!(!(end.never_up && self.reached.tunnel_up));
        assert!(end.failure.is_some() || end.cancelled, "an end without a reason");
        self.end = Some(end);
      }
    }
  }

  fn connected(&mut self, conn: ConnId) {
    self.tell(Input::TcpConnected { conn });
    self.tell(Input::Connected {
      conn,
      local: SocketAddr::from(([192, 0, 2, 7], 50_000)),
      peer: SocketAddr::from(([192, 0, 2, 1], 443)),
      spki: [0; 32],
      path: PathInfo::default(),
      accepted: Acceptance::WebPki,
    });
  }

  /// Does what the core asked for first, as it should be done.
  fn serve(&mut self) {
    match self.owed.pop_front() {
      Some(Owed::Addresses(task)) => self.tell(Input::Resolved {
        task,
        addrs: (1..=2).map(|last| SocketAddr::from(([192, 0, 2, last], 443))).collect(),
      }),
      Some(Owed::Connection(conn)) => self.connected(conn),
      Some(Owed::Answer(conn, "")) => {
        let mut data = b"START_TUNNEL".to_vec();
        if self.greets {
          data.extend_from_slice(gpst::encode(Packet::new(&EARLY)).data());
        }
        self.tell(Input::TlsData {
          conn,
          data: Bytes(data),
        });
      }
      Some(Owed::Answer(conn, body)) => {
        let data = response(("200 OK", "", body));
        self.tell(Input::TlsData { conn, data });
      }
      Some(Owed::Script(task)) => self.tell(Input::ScriptDone {
        task,
        status: ScriptStatus::Exited(0),
      }),
      Some(Owed::Report(task)) => self.tell(Input::HipDone {
        task,
        result: Ok(Bytes(b"<hip-report/>".to_vec())),
      }),
      None => {
        if let Some(conn) = self.core.tunnel_conn() {
          let data = Bytes(gpst::encode(Packet::new(&[0x45; 40])).to_vec());
          self.tell(Input::TlsData { conn, data });
        }
      }
    }
  }

  /// A connection or a task: the last one, or one before it.
  fn conn(&mut self) -> ConnId {
    let back = u32::from(self.byte() % 3);
    ConnId(self.last_conn.0.wrapping_sub(back))
  }

  fn task(&mut self) -> TaskId {
    let back = u32::from(self.byte() % 3);
    TaskId(self.last_task.0.wrapping_sub(back))
  }

  fn step(&mut self) {
    let step = self.byte();
    match step % 20 {
      0..=6 => self.serve(),
      7 => {
        if let Some(deadline) = self.core.poll_deadline() {
          self.now = deadline;
        }
        self.tell(Input::Tick);
      }
      8 => {
        let quarters = u64::from(self.byte());
        self.now = self.now.after(Duration::from_millis(quarters * 250));
        self.tell(Input::Tick);
      }
      9 => {
        let (conn, data) = (self.conn(), Bytes(self.some()));
        self.tell(Input::TlsData { conn, data });
      }
      10 => {
        let (conn, which) = (self.conn(), usize::from(self.byte()));
        let data = response(OTHERS[which % OTHERS.len()]);
        self.tell(Input::TlsData { conn, data });
      }
      11 => {
        let conn = self.conn();
        let error = self.byte().is_multiple_of(2).then(|| NetError("reset".into()));
        self.tell(Input::TlsClosed { conn, error });
      }
      12 => {
        let conn = self.conn();
        let error = match self.byte() % 8 {
          0 => ConnError::Refused,
          1 => ConnError::Unreachable,
          2 => ConnError::TimedOut,
          3 => ConnError::Reset,
          4 => ConnError::Tls("alert\r\nforged".into()),
          5 => ConnError::Unsupported("nothing in common".into()),
          6 => ConnError::TokenGone,
          _ => ConnError::CertRejected(Rejection {
            pin: "pin-sha256:x".into(),
            reason: "signer not found".into(),
          }),
        };
        self.tell(Input::ConnectFailed { conn, error });
      }
      13 => self.tell(Input::Pause),
      14 => {
        for _ in 0..=self.byte() % 40 {
          self.tell(Input::Tun(Packet::new(&[0x45; 60])));
        }
      }
      15 => {
        let task = self.task();
        let status = match self.byte() % 4 {
          0 => ScriptStatus::Exited(1),
          1 => ScriptStatus::Killed(9),
          2 => ScriptStatus::NotStarted("no script".into()),
          _ => ScriptStatus::Exited(0),
        };
        self.tell(Input::ScriptDone { task, status });
      }
      16 => {
        let task = self.task();
        let result = match self.byte() % 5 {
          0 => Err(HipError::TooBig),
          1 => Err(HipError::Exited(1)),
          2 => Err(HipError::Killed(9)),
          3 => Err(HipError::NotStarted("no wrapper".into())),
          _ => Ok(Bytes(self.some())),
        };
        self.tell(Input::HipDone { task, result });
      }
      17 => {
        let conn = self.conn();
        self.connected(conn);
      }
      18 => match self.byte() % 4 {
        0 => self.no_device = true,
        1 => self.tell(Input::TunFailed { error: "gone".into() }),
        2 => self.tell(Input::TunUp { name: "tun1".into() }),
        _ => {
          let task = self.task();
          self.tell(Input::ResolveFailed { task });
        }
      },
      _ => {
        if self.byte() < 32 {
          self.tell(Input::Cancel);
        }
      }
    }
  }
}

pub(super) fn run(data: &[u8]) -> Reached {
  let Some((flags, bytes)) = data.split_first() else {
    return Reached::default();
  };
  let config = CoreConfig {
    hip: (flags & 1 == 0).then(HipConfig::default),
    reconnect_timeout: Duration::from_secs(if flags & 2 == 0 { 300 } else { 0 }),
    dpd: (flags & 4 == 0).then_some(3),
    ..CoreConfig::new(
      "gw.example.com",
      Cookie::new(format!("authcookie={SECRET}&portal=p&user=u")),
    )
  };
  let mut run = Run {
    bytes,
    core: Core::new(config, Box::new(CountingRng(1))),
    now: Time::from_secs(100),
    owed: VecDeque::new(),
    last_conn: ConnId(0),
    last_task: TaskId(0),
    no_device: false,
    connect: None,
    device_up: false,
    greets: flags & 8 != 0,
    end: None,
    reached: Reached::default(),
  };
  run.tell(Input::Start { unix: 1_800_000_000 });
  while !run.bytes.is_empty() {
    run.step();
  }
  // Whatever came before, a cancel and a driver that does its work end it.
  run.tell(Input::Cancel);
  for _ in 0..20 {
    run.serve();
  }
  assert!(run.end.is_some(), "a cancel did not end the attempt");
  assert_eq!(run.core.poll_deadline(), None);
  run.reached
}

/// `core_inputs`: a decoder turns bytes into inputs, right and wrong ones, and
/// time steps. The invariants hold after each step, `End` is the last action,
/// no line carries the cookie, and a cancel ends every attempt.
pub fn core_inputs(data: &[u8]) {
  run(data);
}
