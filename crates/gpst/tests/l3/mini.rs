//! A small gateway for what gp-testgw does not do: it sends as fast as it
//! can. It serves one tunnel.

use std::{
  io::{ErrorKind, Read, Write},
  net::{TcpListener, TcpStream, UdpSocket},
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
  thread::{self, JoinHandle},
  time::Duration,
};

use gp_testgw::{
  Suite,
  certs::HOST,
  device::{DEVICE, HOST as PINGED},
  esp::{EspCodec as _, OpensslEsp, Sa},
  frame,
  icmp::Echo,
};
use gpapi::testing::{Issued, issue};
use openssl::ssl::SslStream;

use crate::signer::acceptor;

pub type Tls = SslStream<TcpStream>;

/// The keys of a tunnel over ESP, and the gateway's socket.
pub struct Esp {
  pub c2s: Sa,
  pub s2c: Sa,
  pub socket: UdpSocket,
}

pub struct Mini {
  pub port: u16,
  pub ca: Issued,
  thread: JoinHandle<()>,
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ipsec(esp: &Esp) -> String {
  let suite = esp.c2s.suite;
  let key = |name: &str, key: &[u8]| {
    let bits = key.len() * 8;
    format!("<{name}><bits>{bits}</bits><val>{}</val></{name}>", hex(key))
  };
  let port = esp.socket.local_addr().unwrap().port();
  let mut xml = format!(
    "<ipsec><udp-port>{port}</udp-port><ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>{}</enc-algo>\
     <hmac-algo>{}</hmac-algo><c2s-spi>0x{:08x}</c2s-spi><s2c-spi>0x{:08x}</s2c-spi>",
    suite.enc_algo(),
    suite.hmac_algo().unwrap_or_default(),
    esp.c2s.spi,
    esp.s2c.spi
  );
  for (direction, sa) in [("c2s", &esp.c2s), ("s2c", &esp.s2c)] {
    xml.push_str(&key(&format!("ekey-{direction}"), &sa.enc_key));
    xml.push_str(&key(&format!("akey-{direction}"), &sa.mac_key));
  }
  xml + "</ipsec>"
}

/// The path of the next request.
fn request(tls: &mut Tls) -> Option<String> {
  let mut bytes = Vec::new();
  let mut buffer = [0; 4096];
  loop {
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if let Some((head, body)) = text.split_once("\r\n\r\n") {
      let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: "));
      if body.len() >= length.map_or(0, |length| length.parse().unwrap()) {
        return Some(head.split(' ').nth(1).unwrap().to_owned());
      }
    }
    match tls.read(&mut buffer) {
      Ok(len @ 1..) => bytes.extend(&buffer[..len]),
      _ => return None,
    }
  }
}

impl Mini {
  /// Runs `tunnel` on the connection of the tunnel over TLS. With `esp`,
  /// `tunnel` gets the connection of the first setup instead, which the
  /// client closes once ESP is up.
  pub fn start(esp: Option<&Esp>, tunnel: impl FnOnce(&mut Tls) + Send + 'static) -> Mini {
    let ca = issue("mini CA", (-1, 30), None, true);
    let acceptor = acceptor(&issue(HOST, (-1, 30), Some(&ca), false)).build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = format!(
      "<response status=\"success\"><ssl-tunnel-url>/tunnel</ssl-tunnel-url><gw-address>10.99.0.1</gw-address>\
       <ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask><mtu>1400</mtu>{}</response>",
      esp.map(ipsec).unwrap_or_default()
    );
    let over_esp = esp.is_some();
    let thread = thread::spawn(move || {
      let (stream, _) = listener.accept().unwrap();
      let mut tls = acceptor.accept(stream).unwrap();
      loop {
        let Some(path) = request(&mut tls) else { return };
        let body = match path.split('?').next().unwrap() {
          "/ssl-vpn/getconfig.esp" => &config,
          "/tunnel" => {
            tls.write_all(b"START_TUNNEL").unwrap();
            return tunnel(&mut tls);
          }
          _ => "<response status=\"success\"><hip-report-needed>no</hip-report-needed></response>",
        };
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        tls.write_all(answer.as_bytes()).unwrap();
        if over_esp && path.contains("hipreportcheck") {
          return tunnel(&mut tls);
        }
      }
    });
    Mini { port, ca, thread }
  }

  pub fn stop(self) {
    self.thread.join().unwrap();
  }
}

impl Esp {
  pub fn new(suite: Suite) -> Esp {
    let sa = |spi, seed: u8| Sa {
      spi,
      suite,
      enc_key: (0..suite.enc_key_len() as u8).map(|n| n ^ seed).collect(),
      mac_key: (0..suite.mac_key_len() as u8).map(|n| n ^ seed ^ 0x55).collect(),
    };
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    Esp {
      c2s: sa(0x1111_2222, 1),
      s2c: sa(0x3333_4444, 2),
      socket,
    }
  }

  pub fn seal(&self, seq: u32, inner: &[u8]) -> Vec<u8> {
    OpensslEsp.seal(&self.s2c, seq, &vec![0; self.s2c.suite.iv_len()], inner, 4)
  }

  /// Answers the client's first probe, and gives its address.
  pub fn answer_probe(&self) -> std::net::SocketAddr {
    let mut datagram = [0; 4096];
    let (len, from) = self.socket.recv_from(&mut datagram).unwrap();
    let opened = OpensslEsp.open(&self.c2s, &datagram[..len]).unwrap();
    let answer = Echo::parse(&opened.inner).unwrap().reply().packet();
    self.socket.send_to(&self.seal(1, &answer), from).unwrap();
    from
  }
}

/// A packet of `size` bytes for the device, with `number` in it.
pub fn numbered(number: u64, size: usize) -> Vec<u8> {
  let mut payload = vec![0; size - 28];
  payload[..8].copy_from_slice(&number.to_be_bytes());
  Echo {
    source: PINGED.into(),
    destination: DEVICE.into(),
    request: true,
    id: 7,
    seq: number as u16,
    payload,
  }
  .packet()
}

pub fn number_of(packet: &[u8]) -> u64 {
  u64::from_be_bytes(Echo::parse(packet).unwrap().payload[..8].try_into().unwrap())
}

/// Sends numbered packets over TLS until the client closes the connection,
/// and counts them in `sent`.
pub fn flood(size: usize, sent: Arc<AtomicU64>) -> impl FnOnce(&mut Tls) + Send + 'static {
  burst(u64::MAX, size, sent)
}

/// The same, but no more than `packets`.
pub fn burst(packets: u64, size: usize, sent: Arc<AtomicU64>) -> impl FnOnce(&mut Tls) + Send + 'static {
  move |tls| {
    while sent.load(Ordering::SeqCst) < packets {
      let packet = numbered(sent.load(Ordering::SeqCst), size);
      match tls.write_all(&frame::data(&packet)) {
        Ok(()) => sent.fetch_add(1, Ordering::SeqCst),
        Err(error) => {
          let gone = [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset, ErrorKind::Other];
          assert!(gone.contains(&error.kind()), "{error}");
          return;
        }
      };
    }
    while let Ok(1..) = tls.read(&mut [0; 4096]) {}
  }
}
