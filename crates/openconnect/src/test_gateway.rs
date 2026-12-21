use std::{
  ffi::{CStr, c_char, c_int, c_uint, c_void},
  io::Read,
  net::{TcpListener, TcpStream, UdpSocket},
  os::fd::AsRawFd,
  ptr,
  sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
    mpsc,
  },
  time::{Duration, Instant},
};

/// Where a [`silent_gateway`] stops answering.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Silence {
  /// The TLS handshake is never answered, as behind a middlebox that lets
  /// TCP through and drops the rest.
  Handshake,
  /// The tunnel's configuration request is never answered.
  GetConfig,
  /// The configuration request is answered, and the HIP check the tunnel
  /// sends next on the same connection never is.
  HipCheck,
}

/// The least configuration openconnect accepts.
const CONFIG: &str = "<response><ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask></response>";

/// A TLS gateway on 127.0.0.1 that takes one connection and stops answering
/// it at `silence`. Returns its URL, and a receiver told once the tunnel waits
/// for the gateway there. The connection stays open until the tunnel closes
/// it, or for a minute.
pub(crate) fn silent_gateway(silence: Silence) -> (String, mpsc::Receiver<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let url = format!("https://{}/", listener.local_addr().unwrap());
  let (waiting, waits) = mpsc::channel();
  std::thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let _tls = match silence {
      Silence::Handshake => {
        assert!(read_client_hello(&stream), "no TLS handshake");
        None
      }
      Silence::GetConfig | Silence::HipCheck => {
        let tls = TlsSession::accept(&stream, None);
        tls.read_request();
        if let Silence::HipCheck = silence {
          tls.send_response(CONFIG);
          tls.read_request();
        }
        Some(tls)
      }
    };
    waiting.send(()).unwrap();
    let _ = std::io::copy(&mut &stream, &mut std::io::sink());
  });
  (url, waits)
}

/// A TLS gateway on 127.0.0.1 that brings the tunnel up over TLS on its first
/// connection, with `config` as the tunnel's settings and no HIP report
/// needed. It then holds that connection until the tunnel closes it, and
/// closes the next one, the logout's, at once. Returns its URL.
pub(crate) fn tunnel_gateway(config: &'static str) -> String {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let url = format!("https://{}/", listener.local_addr().unwrap());
  std::thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let tls = TlsSession::accept(&stream, None);
    for response in [config, "<response><hip-report-needed>no</hip-report-needed></response>"] {
      tls.read_request();
      tls.send_response(response);
    }
    tls.read_request();
    tls.send(b"START_TUNNEL");
    let _ = std::io::copy(&mut &stream, &mut std::io::sink());
    drop(listener.accept());
  });
  url
}

/// What carries the tunnel to a [`slow_gateway`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Carrier {
  Esp,
  /// ESP comes up after a rekey, but the gateway then answers no probe, and
  /// sends a packet every second or so.
  LossyEspAfterRekey,
  Tls,
}

/// The request that opens the TLS tunnel, as [`SlowGateway::requests`] has it.
pub(crate) const TLS_TUNNEL: &str = "TLS tunnel";

/// A request's connection, counted from 0, and path.
pub(crate) type Request = (usize, String);

/// When a packet sent through the tunnel came in, and whether over TLS.
pub(crate) type Packet = (Instant, bool);

/// What a [`slow_gateway`] saw.
pub(crate) struct SlowGateway {
  pub(crate) url: String,
  pub(crate) requests: mpsc::Receiver<Request>,
  pub(crate) packets: mpsc::Receiver<Packet>,
}

/// The gateway's ESP keys, the same ones for both directions and each rekey.
const ESP_CIPHER_KEY: [u8; 16] = [0x11; 16];
const ESP_MAC_KEY: [u8; 20] = [0x22; 20];
/// The address the ESP probes go to.
const ESP_PROBE_ADDRESS: [u8; 4] = [10, 99, 0, 1];
/// An ESP probe's size on the wire. The packets of a test are smaller.
const ESP_PROBE_SIZE: usize = 84;

/// A gateway on 127.0.0.1 with a tunnel over ESP or TLS that is due a rekey
/// `rekey` after each configuration. It drops the old ESP keys as it hands out
/// new ones, and takes `delay` over the first answer on every connection after
/// the first.
pub(crate) fn slow_gateway(carrier: Carrier, rekey: Duration, delay: Duration) -> SlowGateway {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let url = format!("https://{}/", listener.local_addr().unwrap());
  let esp = UdpSocket::bind("127.0.0.1:0").unwrap();
  let esp_port = esp.local_addr().unwrap().port();
  let (requested, requests) = mpsc::channel();
  let (received, packets) = mpsc::channel();
  // The number of the current keys, which is also the SPI of both directions.
  let keys = Arc::new(AtomicU32::new(0));

  std::thread::spawn({
    let (keys, received) = (Arc::clone(&keys), received.clone());
    move || answer_esp(&esp, &keys, carrier, &received)
  });
  std::thread::spawn(move || {
    for (connection, stream) in listener.incoming().flatten().enumerate() {
      let (requested, received) = (requested.clone(), received.clone());
      let keys = Arc::clone(&keys);
      std::thread::spawn(move || {
        let tls = TlsSession::accept(&stream, None);
        let mut wait = if connection == 0 { Duration::ZERO } else { delay };
        while let Some(path) = tls.next_request() {
          // Only this request has the cookie in its path.
          let path = if path.contains("authcookie=") {
            TLS_TUNNEL.to_owned()
          } else {
            path
          };
          let _ = requested.send((connection, path.clone()));
          std::thread::sleep(std::mem::take(&mut wait));
          if path == TLS_TUNNEL {
            tls.send(b"START_TUNNEL");
            return tls.receive_packets(&received);
          }
          tls.send_response(&match path.as_str() {
            "/ssl-vpn/getconfig.esp" => {
              let spi = keys.fetch_add(1, Ordering::SeqCst) + 1;
              tunnel_config(rekey, (carrier != Carrier::Tls).then_some((spi, esp_port)))
            }
            "/ssl-vpn/hipreportcheck.esp" => {
              "<response><hip-report-needed>no</hip-report-needed></response>".to_owned()
            }
            _ => r#"<response status="success"/>"#.to_owned(),
          });
        }
      });
    }
  });
  SlowGateway { url, requests, packets }
}

/// A tunnel configuration, with ESP on the given SPI and port.
fn tunnel_config(rekey: Duration, esp: Option<(u32, u16)>) -> String {
  let key = |name: &str, key: &[u8]| {
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("<{name}><bits>{}</bits><val>{hex}</val></{name}>", key.len() * 8)
  };
  let ipsec = esp.map_or_else(String::new, |(spi, port)| {
    format!(
      "<ipsec><udp-port>{port}</udp-port>\
       <ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>aes-128-cbc</enc-algo><hmac-algo>sha1</hmac-algo>\
       <c2s-spi>0x{spi:08x}</c2s-spi><s2c-spi>0x{spi:08x}</s2c-spi>{}{}{}{}</ipsec>",
      key("akey-s2c", &ESP_MAC_KEY),
      key("ekey-s2c", &ESP_CIPHER_KEY),
      key("akey-c2s", &ESP_MAC_KEY),
      key("ekey-c2s", &ESP_CIPHER_KEY),
    )
  });
  let [a, b, c, d] = ESP_PROBE_ADDRESS;
  format!(
    "<response><ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask>\
     <gw-address>{a}.{b}.{c}.{d}</gw-address><timeout>{}</timeout>{ipsec}</response>",
    // openconnect rekeys a minute early.
    rekey.as_secs() + 60,
  )
}

/// Answer the ESP probes under the current keys, as far as `carrier` has it,
/// and report other packets.
fn answer_esp(socket: &UdpSocket, keys: &AtomicU32, carrier: Carrier, received: &mpsc::Sender<Packet>) {
  let mut packet = [0u8; 2048];
  let mut sequence = 0u32;
  let mut answered = 0;
  let mut packets = 0;
  while let Ok((size, tunnel)) = socket.recv_from(&mut packet) {
    let key = keys.load(Ordering::SeqCst);
    let spi = key.to_be_bytes();
    if packet[..4] != spi {
      continue;
    }
    let lossy = carrier == Carrier::LossyEspAfterRekey && key > 1;
    let payload = if size < ESP_PROBE_SIZE {
      let _ = received.send((Instant::now(), false));
      packets += 1;
      if !lossy || packets % 50 != 0 {
        continue;
      }
      b"stray packet    "
    } else {
      // ESP comes up with the first answer.
      if lossy && answered == key {
        continue;
      }
      answered = key;
      b"monitor\0\0pan ha "
    };
    sequence += 1;
    let _ = socket.send_to(&esp_echo_reply(spi, sequence, payload), tunnel);
  }
}

/// An ESP packet with an ICMP echo reply. openconnect waits for the one with
/// its probe's payload.
fn esp_echo_reply(spi: [u8; 4], sequence: u32, payload: &[u8; 16]) -> Vec<u8> {
  let mut inner = Vec::with_capacity(48);
  inner.extend([0x45, 0, 0, 44, 0, 0, 0, 0, 64, 1, 0, 0]);
  inner.extend(ESP_PROBE_ADDRESS);
  inner.extend([10, 0, 0, 2]);
  inner.extend([0; 8]);
  inner.extend(payload);
  // Two bytes of padding, their number, and IPv4 as the next header.
  inner.extend([1, 2, 2, 4]);

  let iv = [0x33u8; 16];
  let mut mac = [0u8; 20];
  let mut packet = Vec::with_capacity(ESP_PROBE_SIZE);
  // SAFETY: a cipher this function owns, which encrypts in place, and a MAC
  // written to a buffer of SHA-1's size.
  unsafe {
    let mut cipher = ptr::null_mut();
    let created = gnutls_cipher_init(
      &mut cipher,
      GNUTLS_CIPHER_AES_128_CBC,
      &Datum::of(&ESP_CIPHER_KEY),
      &Datum::of(&iv),
    );
    assert_eq!(created, 0);
    assert_eq!(gnutls_cipher_encrypt(cipher, inner.as_mut_ptr().cast(), inner.len()), 0);
    gnutls_cipher_deinit(cipher);
    packet.extend(spi);
    packet.extend(sequence.to_be_bytes());
    packet.extend(iv);
    packet.extend(&inner);
    let signed = gnutls_hmac_fast(
      GNUTLS_MAC_SHA1,
      ESP_MAC_KEY.as_ptr().cast(),
      ESP_MAC_KEY.len(),
      packet.as_ptr().cast(),
      packet.len(),
      mac.as_mut_ptr().cast(),
    );
    assert_eq!(signed, 0);
  }
  packet.extend(&mac[..12]);
  packet
}

/// A TLS 1.2 gateway on 127.0.0.1 that takes one connection and refuses the
/// client's renegotiation with a fatal alert. Returns its URL, and a receiver
/// told whether the client closed the connection within a second of that.
pub(crate) fn renegotiation_refusing_gateway() -> (String, mpsc::Receiver<bool>) {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let url = format!("https://{}/", listener.local_addr().unwrap());
  let (closed, closes) = mpsc::channel();
  std::thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let tls = TlsSession::accept(&stream, Some(c"NORMAL:-VERS-ALL:+VERS-TLS1.2"));
    let mut buf = [0u8; 256];
    // SAFETY: reads into, and alerts from, a session accept set up.
    unsafe {
      let received = gnutls_record_recv(tls.session, buf.as_mut_ptr().cast(), buf.len());
      assert_eq!(received, GNUTLS_E_REHANDSHAKE, "no renegotiation");
      assert_eq!(
        gnutls_alert_send(tls.session, GNUTLS_AL_FATAL, GNUTLS_A_HANDSHAKE_FAILURE),
        0
      );
    }
    stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let eof = loop {
      match (&stream).read(&mut buf) {
        Ok(0) => break true,
        Ok(_) => continue,
        Err(_) => break false,
      }
    };
    closed.send(eof).unwrap();
    let _ = std::io::copy(&mut &stream, &mut std::io::sink());
  });
  (url, closes)
}

/// Read the header of the TLS handshake record that opens a connection,
/// after which the client waits for the server. False when the connection
/// starts otherwise, or closes first.
pub(crate) fn read_client_hello(mut stream: &TcpStream) -> bool {
  let mut header = [0u8; 5];
  stream.read_exact(&mut header).is_ok() && header[0] == 22
}

/// A GnuTLS server session with openconnect's own test certificate.
struct TlsSession {
  session: *mut c_void,
  credentials: *mut c_void,
}

impl TlsSession {
  /// Complete the TLS handshake on `stream`, which outlives the session, with
  /// the given GnuTLS priorities or the default ones.
  fn accept(stream: &TcpStream, priorities: Option<&CStr>) -> Self {
    let cert = include_bytes!("../deps/openconnect/tests/certs/server-cert.pem");
    let key = include_bytes!("../deps/openconnect/tests/certs/server-key.pem");
    let mut tls = Self {
      session: ptr::null_mut(),
      credentials: ptr::null_mut(),
    };
    // SAFETY: GnuTLS objects this session owns and frees on drop.
    unsafe {
      assert_eq!(gnutls_certificate_allocate_credentials(&mut tls.credentials), 0);
      let key_set =
        gnutls_certificate_set_x509_key_mem(tls.credentials, &Datum::of(cert), &Datum::of(key), GNUTLS_X509_FMT_PEM);
      assert_eq!(key_set, 0);
      assert_eq!(gnutls_init(&mut tls.session, GNUTLS_SERVER), 0);
      let priorities_set = match priorities {
        Some(priorities) => gnutls_priority_set_direct(tls.session, priorities.as_ptr(), ptr::null_mut()),
        None => gnutls_set_default_priority(tls.session),
      };
      assert_eq!(priorities_set, 0);
      assert_eq!(
        gnutls_credentials_set(tls.session, GNUTLS_CRD_CERTIFICATE, tls.credentials),
        0
      );
      gnutls_transport_set_int2(tls.session, stream.as_raw_fd(), stream.as_raw_fd());
      let handshake = loop {
        let ret = gnutls_handshake(tls.session);
        if ret == 0 || gnutls_error_is_fatal(ret) != 0 {
          break ret;
        }
      };
      assert_eq!(handshake, 0, "the TLS handshake failed");
    }
    tls
  }

  fn read_request(&self) {
    self.next_request().expect("no request");
  }

  /// Read one request, which openconnect writes in one record, and return its
  /// path. `None` once the connection is closed.
  fn next_request(&self) -> Option<String> {
    let mut request = [0u8; 16384];
    // SAFETY: reads into a buffer of the given size.
    let read = unsafe { gnutls_record_recv(self.session, request.as_mut_ptr().cast(), request.len()) };
    let request = &request[..usize::try_from(read).ok().filter(|&read| read > 0)?];
    let path = request.split(|&byte| byte == b' ').nth(1)?;
    Some(String::from_utf8_lossy(path).into_owned())
  }

  /// Report the packets that come in through a TLS tunnel, until it closes.
  fn receive_packets(&self, received: &mpsc::Sender<Packet>) {
    let mut frame = [0u8; 16384];
    loop {
      // SAFETY: reads into a buffer of the given size.
      let read = unsafe { gnutls_record_recv(self.session, frame.as_mut_ptr().cast(), frame.len()) };
      if read <= 0 {
        return;
      }
      // The type of the packet, which is 0 for a keepalive.
      if frame[4..6] == [0, 0] {
        self.send(&frame[..16]);
      } else {
        let _ = received.send((Instant::now(), true));
      }
    }
  }

  fn send_response(&self, body: &str) {
    self.send(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
  }

  fn send(&self, response: &[u8]) {
    // SAFETY: writes from a buffer of the given size.
    let sent = unsafe { gnutls_record_send(self.session, response.as_ptr().cast(), response.len()) };
    assert_eq!(sent, response.len() as isize);
  }
}

impl Drop for TlsSession {
  fn drop(&mut self) {
    // SAFETY: frees what accept allocated, the session first.
    unsafe {
      if !self.session.is_null() {
        gnutls_deinit(self.session);
      }
      if !self.credentials.is_null() {
        gnutls_certificate_free_credentials(self.credentials);
      }
    }
  }
}

#[repr(C)]
struct Datum {
  data: *const u8,
  size: c_uint,
}

impl Datum {
  fn of(bytes: &[u8]) -> Self {
    Self {
      data: bytes.as_ptr(),
      size: bytes.len() as c_uint,
    }
  }
}

const GNUTLS_SERVER: c_uint = 1;
const GNUTLS_CRD_CERTIFICATE: c_int = 1;
const GNUTLS_X509_FMT_PEM: c_int = 1;
const GNUTLS_AL_FATAL: c_int = 2;
const GNUTLS_A_HANDSHAKE_FAILURE: c_int = 40;
const GNUTLS_E_REHANDSHAKE: isize = -37;
const GNUTLS_CIPHER_AES_128_CBC: c_int = 4;
const GNUTLS_MAC_SHA1: c_int = 3;

unsafe extern "C" {
  fn gnutls_certificate_allocate_credentials(credentials: *mut *mut c_void) -> c_int;
  fn gnutls_certificate_set_x509_key_mem(
    credentials: *mut c_void,
    cert: *const Datum,
    key: *const Datum,
    format: c_int,
  ) -> c_int;
  fn gnutls_certificate_free_credentials(credentials: *mut c_void);
  fn gnutls_init(session: *mut *mut c_void, flags: c_uint) -> c_int;
  fn gnutls_set_default_priority(session: *mut c_void) -> c_int;
  fn gnutls_priority_set_direct(session: *mut c_void, priorities: *const c_char, err_pos: *mut *const c_char) -> c_int;
  fn gnutls_alert_send(session: *mut c_void, level: c_int, description: c_int) -> c_int;
  fn gnutls_credentials_set(session: *mut c_void, kind: c_int, credentials: *mut c_void) -> c_int;
  fn gnutls_transport_set_int2(session: *mut c_void, recv_fd: c_int, send_fd: c_int);
  fn gnutls_handshake(session: *mut c_void) -> c_int;
  fn gnutls_error_is_fatal(error: c_int) -> c_int;
  fn gnutls_record_recv(session: *mut c_void, data: *mut c_void, size: usize) -> isize;
  fn gnutls_record_send(session: *mut c_void, data: *const c_void, size: usize) -> isize;
  fn gnutls_deinit(session: *mut c_void);
  fn gnutls_cipher_init(cipher: *mut *mut c_void, algorithm: c_int, key: *const Datum, iv: *const Datum) -> c_int;
  fn gnutls_cipher_encrypt(cipher: *mut c_void, text: *mut c_void, size: usize) -> c_int;
  fn gnutls_cipher_deinit(cipher: *mut c_void);
  fn gnutls_hmac_fast(
    algorithm: c_int,
    key: *const c_void,
    key_size: usize,
    text: *const c_void,
    size: usize,
    digest: *mut c_void,
  ) -> c_int;
}
