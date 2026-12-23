# Native GlobalProtect tunnel engine

Issue: #86. Status: PRs 1 to 10, 11a and 11b of §9 (`crates/tunnel-types`, `crates/gp-testgw`, `crates/tunnel-compare` with openconnect's baseline, the golden vectors and the C oracles, those of NLB included, the codecs, settings and script environment of `crates/gpst-core` with `fuzz/`, and its ESP: security associations, replay window, probes, health and LZO, and the core over ESP and TLS, with the HIP check and the rekey beside the tunnel and with NLB, and its virtual-time harness, gpapi's client identities, the driver `crates/gpst`, its comparison with openconnect, a proxy in front of the test gateway with openconnect's baseline through it, and the engine in gpservice, chosen in `tunnel.conf`, and in `gpclient connect`) are implemented, and so are the backend's part of PR 12 without the proxy, PR 12b, PR 13 and the first part of PR 11c, the sign-in through a proxy; the rest is design. Every new crate is licensed GPL-3.0-only.

**Conventions.**

- `oc/` stands for `crates/openconnect/deps/openconnect` with the patches of `crates/openconnect/deps/patches` (0007 to 0020) applied. Line numbers refer to that patched tree.
- `P0016` and the like name one of those patches.
- Every other path is relative to the repository root. Its line numbers refer to the tree after PR 1, except in the "From" columns of §2.9 and §4.2, which give the places before PR 1 (commit `f0d14b2`).
- "openconnect" means libopenconnect with those patches, as gpservice runs it today.
- "The engine" means the native engine this document describes.
- `gp-client/` stands for the GUI's repository, and a path that starts with a crate name and version, such as `reqwest-0.13.5/`, for that crate's published source.
- Line numbers in §3.18 to §3.20 and §4.7 to §4.11 refer to the tree after PR 5.

---

## 1. Purpose and scope

### 1.1 Purpose

The engine runs the GlobalProtect tunnel of a gateway session in Rust, starting from the cookie that gpapi's sign-in issued:

- the getconfig request;
- the HIP check and report;
- the TLS tunnel;
- ESP over UDP;
- the rekey, the reconnect and the logout.

The engine is the tunnel engine of gpservice and gpclient on Linux. The default moves to the engine in the last pull request of the plan (PR 13, §9), after the real-gateway stage. From then on libopenconnect is deprecated: an explicit choice (§4.5) until it is removed (§4.9, stage 5). gpservice picks one of the two per attempt, behind the seam it already has: the `Link` trait (`apps/gpservice/src/vpn_task.rs:215-229`) and the builder trait `Openconnect` (`:274-285`).

It exists for two reasons. The tunnel's behaviour then lives in Rust that the project controls, instead of in patches against C. And every rule becomes testable without root and without a gateway.

### 1.2 The bar

1. **At least as good as openconnect.** In every scenario of §8.5, on the user-visible measures of §8.6, the engine does at least as well as openconnect with P0016 to P0020.
2. **The patches' behaviour from the first version:**
   - the HIP check and the rekey run beside the tunnel (P0017, P0019);
   - limits on connect, request and handshake (P0015, P0016);
   - the replay check runs only after authentication, and no packet under the old SPI is accepted after a rekey (P0018);
   - lossy ESP is left, and TLS stays after early failures that follow a rekey (P0020).
3. **The rekey policy is a setting.** It offers openconnect's `<timeout>` minus 60 s, a rekey on the session `<lifetime>`, a fixed interval, or none. Issue #85 (ESP stops about 6 hours after the login) can then be tested by changing a setting (§3.11, §8.11).
4. **Least change to the attempt machine.** `apps/gpservice/src/attempt.rs` changes only in the two places that PR 12 needs (§4.1). The changes in `vpn_task.rs` are listed in §4.1.
5. **Tests without privileges.** Every automated test runs without root and without a real gateway, on loopback addresses and socketpairs.
6. **Light builds.** Builds run one at a time in a memory-capped container, so the dependency weight stays low. No C dependency is added beyond what the workspace already has.
7. **Safe parsing.** Every parser of gateway input is fuzzable, no gateway input can cause a panic, and MAC and ICV checks are constant time.
8. **Nothing left out.** The engine serves everything openconnect serves for GlobalProtect as gpservice and gpclient use it. §3.20 lists every openconnect feature on that path with its place in the engine, or with the evidence that this backend cannot reach it.

### 1.3 In the first version

- Linux: gpservice's attempts from both of its sign-in paths, v6 and the v5 `Connect`, and `gpclient connect` (§4.11).
- TLS 1.2 and 1.3 with the library that signed in: OpenSSL without a client certificate or with one from a file, rustls with ring for one on a PKCS#11 token (§3.16).
- Every ESP suite openconnect parses (`oc/gpst.c:359-392`), whatever the gateway chooses:
  - AES-128-CBC and AES-256-CBC, each with HMAC-MD5-96, HMAC-SHA1-96 or HMAC-SHA256-128;
  - AES-128-GCM with a 16-, 12- or 8-byte ICV;
  - AES-256-GCM with a 16-byte ICV.
  - LZO-compressed payloads in any of them (§3.7).
- Gateways behind a network load balancer (NLB): the control exchange over UDP and the NLB form of the TLS tunnel (§3.18).
- HTTP CONNECT and SOCKS5 proxies, with and without a user name and password (§3.19).
- HIP through the configured wrapper.
- Network setup through the vpnc-script, as today.

### 1.4 Not in the engine

- **Signing in.** Prelogin, portal and gateway login stay in gpapi. The engine starts from the issued cookie.
- **What neither gpservice nor gpclient can make openconnect do today.** §3.20 gives the evidence for each:
  - the getconfig and HIP bodies of iOS and Android clients;
  - NTLM, Digest and Kerberos authentication to a proxy, and PAC files (§3.19);
  - keys in a TPM or a system key store, and identities split between a token and a file.
- **The inline HIP check** that openconnect falls back to when a background check cannot start. The engine can always start one, through a proxy too (§3.19).
- **Later work** (§9): Windows and macOS drivers, where gpclient keeps openconnect; data-path speed-ups (vhost-net, GSO, GRO, `recvmmsg`, a multi-queue tun); overlapping the old transport with the new getconfig at a rekey.

---

## 2. Architecture

### 2.1 Crates

| Crate | Kind | Depends on | Purpose |
|---|---|---|---|
| `crates/tunnel-types` | library | std, libc, zeroize | The neutral types both engines produce and gpservice and gpclient consume (§2.9), and the reader of `tunnel.conf` (§4.5) |
| `crates/gpst-core` | library, `#![forbid(unsafe_code)]` | tunnel-types, RustCrypto, `xml` (xml-rs), httparse, zeroize, log | The sans-IO core: codecs, ESP and the session state machine. It has no tokio, no sockets, no clock and no random source of its own |
| `crates/gpst` | library; feature `testing` for tests only (§2.8) | gpst-core, tunnel-types, gpapi, tokio, openssl, rustls, rustls-native-certs, socket2, getrandom, libc, uzers, zeroize, anyhow, log | The driver, and the public `Tunnel`, whose surface mirrors `openconnect::Vpn` |
| `crates/gp-testgw` | dev only, `publish = false` | openssl, gpapi (feature `test-support`), std threads | The test gateway that both engines run against (§8.3) |
| `crates/tunnel-compare` | dev only, `publish = false` | gp-testgw, gpst (feature `testing`), gpst-core, tunnel-types, openconnect (feature `testing`); cc as a build dependency | One scenario set run against openconnect and the engine; byte-compatibility tests; the differential route test; the C oracles (§8.7) |
| `fuzz/` | outside the workspace | gpst-core | cargo-fuzz targets, run by hand on nightly |

The workspace takes `crates/*` as members (`Cargo.toml:4-9`), so the new crates join it without a change there. `fuzz/` sits outside that glob. A build that selects every member would unify the dev-only crates' features, such as `gpapi/test-support`, into the shipped binaries, whose sign-in would then ignore the machine's proxy, among others (§8.3). So the Makefile builds only `-p gpclient -p gpservice -p gpauth` (`Makefile:103`), and the workspace's `default-members` lists only those three (`Cargo.toml`), which is what the Nix package builds, as it passes no `-p`. The two dev-only crates therefore never reach a package; a gpservice test checks it (§8.10).

```
tunnel-types <------------------ openconnect (re-exports the moved types)
   ^     ^
   |     +---- gpst-core <---- gpst <---- gpservice, gpclient (Linux) ----> openconnect (kept)
   +--------------------------------------------+

dev only: gp-testgw <- gpst-core tests (L2), gpst tests (L3), tunnel-compare (L4), gpservice tests (L5)
          gpst-core, openconnect's patched build tree <- tunnel-compare (C oracles)
```

gp-testgw depends on neither gpst-core nor gpst, so gpst-core can dev-depend on it without a second copy of itself. The C oracles live in tunnel-compare for the same reason: a dev-dependency of gpst-core on a crate that depends on gpst-core would link a second copy of gpst-core, whose types do not match the first. Putting them in gpst-core's own build would give it the openconnect crate as a build dependency.

Licences:

- The core translates openconnect's LGPL-2.1 logic. Section 3 of the LGPL-2.1 allows that logic to move to the GPL.
- `crates/gpst-core/src/esp/lzo.rs` is a port, close to line by line, of `oc/lzo.c`, which openconnect took from FFmpeg. The file keeps FFmpeg's copyright and licence notice, says that and when it was changed, and stays under the LGPL-2.1-or-later. The crate it is part of is GPL-3.0-only. `packaging/deb/copyright` and the README's licence table name the exception; the licence expressions of the packages gain it with PR 10 (§4.10).
- The small additions to gpapi (§2.8) are new code and stay under gpapi's MIT licence (`crates/gpapi/Cargo.toml:6`).

### 2.2 Dependencies and build profile

**New crates compiled into gpservice:**

- `aes` 0.9.4;
- `aes-gcm` 0.11.1 with `default-features = false, features = ["aes", "hazmat", "zeroize"]`. `hazmat` provides the 8-byte ICV. It pulls in `ctr`, `ghash` and `polyval`;
- `hmac` 0.13, `sha1` 0.11, `sha2` 0.11 and `md-5`, of the same digest generation.

Each has its `zeroize` feature on (§7.5). The hashes need their own: `hmac`'s covers its buffer and output, not the keyed states.

These all belong to the RustCrypto generation whose base crates (`cipher`, `aead`, `crypto-common`, `hybrid-array`, `inout`, `ctutils`) are already compiled for `chacha20poly1305 = "0.11"` (`crates/gpapi/Cargo.toml:30`).

**Already in `Cargo.lock`:**

- `httparse`, `zeroize` (with `derive`, for the keys of §7.5);
- `socket2`, `getrandom`;
- `rustls` 0.23 with ring, `rustls-native-certs`;
- `xml` 1.x (xml-rs), the parser under gpapi's `xmltree` 0.12, which gpst-core uses directly through its own iterative tree builder (§3.4, Leniency);
- `uzers`, `libc`, `tokio`;
- `openssl`, which gpapi already has: gpst uses it for the tunnel's TLS without a PKCS#11 identity (§3.16), and gp-testgw for the test gateway;
- `base64` 0.23, for the NLB control exchange in gpst-core (§3.18).

The LZO decoder (§3.7) is a port of `oc/lzo.c` inside gpst-core, not a crate.

Nothing new is C.

**Not used, and why:**

| Candidate | Why not |
|---|---|
| reqwest, for the `.esp` requests | The tunnel GET and the rekey need the very TLS connection the requests used (§3.6, §3.10), and every deadline must run in virtual time. A small HTTP/1.1 client in the core does both |
| tokio-rustls, tokio-openssl | The handshake must run off the packet path, because a PKCS#11 signature can block (§2.3). The sans-IO `rustls::ClientConnection` allows that, and so does `openssl`'s `SslStream` over an in-memory pipe (§3.16); the crates' async streams do not |
| tun-rs | On Linux, about 60 lines over libc and `AsyncFd` do the job, and tun-rs would pull in `nix` and `ahash` for nothing yet. It stays the candidate for a Windows driver |
| `cbc` | Hand-written CBC on `aes` is about 40 lines and gives direct control over openconnect's IV chaining (§3.7) |
| the `md5` crate, in the core | `md-5` is needed for HMAC-MD5 anyway, so one hash family also serves the csd token |
| proptest, criterion, arbitrary | Dev-dependency weight in the capped container. Seeded generators, fuzz-lite and an ignored throughput test cover the same ground (§8.8) |
| tokio in gpst-core | The core must run in virtual time and inside fuzzers |

**Build profile.**

- The release profile builds for size: `opt-level = 'z'`, `lto`, `codegen-units = 1`, `panic = 'abort'`, `strip` (`Cargo.toml:65-70`).
- ESP must not be built for size. So `[profile.release.package.<name>] opt-level = 3` is added for `gpst-core`, `aes`, `aes-gcm`, `ghash`, `polyval`, `ctr`, `hmac`, `sha1`, `sha2` and `md-5`.
- `panic = 'abort'` stays. An engine panic would therefore abort the whole of gpservice, which is why the no-panic rule of §7.1 is a merge condition.

### 2.3 Threads, runtime and ownership

```
gpservice process
  tokio multi-thread runtime: D-Bus, attempt.rs, auth_flow.rs                        (unchanged)
  thread "tunnel-{attempt}": vpn_task.rs Worker (vpn_task.rs:502-505)                (unchanged)
    Link::connect -> gpst::Tunnel::connect
      tokio current_thread runtime, built per connect, owned by this thread
        driver task: owns the Core, the UDP socket, the tun fd and the single timer
        one task per TLS connection: owns a TcpStream and a TlsSession (rustls or OpenSSL)
        child processes: vpnc-script, HIP wrapper (tokio::process)
      blocking pool of that runtime: TLS handshake steps (PKCS#11 signatures), DNS lookups,
        opening the client certificate before the first connection
  other threads (D-Bus statistics, stop, resume) touch only gpst::Shared and the command channel
```

Rules:

1. **One owner.** The `Core` has exactly one owner, the driver task. Nothing else reads or writes it, so it needs no lock.
2. **One way back.** Work that runs outside the driver task reports back as an `Input` over one ordered channel: a TLS connection, a handshake step, a lookup, a child process. Each such piece of work carries an id that the core allocated.
3. **Late results are dropped.** The core drops any input whose id it no longer tracks. That single rule removes every late-result race (§2.7).
4. **Callbacks without locks.** Callbacks to gpservice run on the tunnel thread, from the driver, with no lock held. That is the contract openconnect has today: callbacks run on its thread (`crates/openconnect/src/vpn.rs:130-259`).

The runtime is a `current_thread` runtime on the thread gpservice already starts for the attempt. gpservice's own multi-thread runtime is not shared: a tunnel then never competes with D-Bus work for a worker, and a stuck tunnel cannot starve the service.

### 2.4 gpst-core modules

```
gpst-core/src/
  lib.rs           re-exports: Core, Input, Action, Event, End
  time.rs          Time (boot clock), deadline helpers
  ids.rs           ConnId, UdpGen, TaskId
  config.rs        CoreConfig, Limits (openconnect's numbers), VerifyPolicy, ClientOs
  rng.rs           trait Rng
  packet.rs        Packet: a buffer with head- and tailroom for the ESP and GPST headers
  cookie.rs        Cookie (secret): filter_opts, the csd token (md5)
  form.rs          openconnect's append_opt encoding; the getconfig, HIP check, HIP report and logout bodies
  codec/
    http.rs        POST encoder (openconnect's header order, X-Pad), response parser, cookie jar
    gpst.rs        GPST frame encoder and stream decoder
    tunnel_get.rs  the GET of the TLS tunnel and the decoder of its answer
    xml.rs         gateway XML: error forms, hipreportcheck answer, getconfig to GatewayConfig
    nlb.rs         the NLB control request, its response and the tunnel info in it
    proxy.rs       the HTTP CONNECT and SOCKS5 handshakes with a proxy
  esp/
    suite.rs       the suites: key, IV, ICV and MAC lengths
    keys.rs        EspKeys from the configuration (zeroized on drop)
    sa.rs          Outbound::seal, Inbound::open and unpack
    replay.rs      ReplayWindow, a port of esp-seqno.c
    probe.rs       ICMP and ICMPv6 probe builder, answer test
    lzo.rs         the LZO1X decoder, a port of oc/lzo.c
    mtu.rs         esp_calculate_mtu, the TLS MTU, the largest packet taken
    health.rs      EspHealth, a port of P0020
  settings.rs      GatewayConfig to Settings; the address-change rule; Configuration through tunnel-types
  script_env.rs    the vpnc-script environment, as openconnect builds it
  timers.rs        Keepalive (keepalive_action), Schedule (of the HIP check and the rekey), rekey_after, Backoff
  verify.rs        decide(): the certificate verdict as a pure function of facts and policy
  core/
    mod.rs         Core: handle, poll_action, poll_deadline, accessors, invariants
    io.rs          Input, Action, Event, End and what they carry
    out.rs         the action queue, the identifiers, and the account the invariants are checked against
    conn.rs        Link: one role's connection and the exchange on it; keep-alive, retry once, redirects
    setup.rs       the steps of one gpst_setup
    data.rs        Plane: what carries the tunnel; the TLS tunnel, the 32-packet queue, what waits for the device
    esp.rs         the tunnel over ESP: its association, probes, dead peer, health and UDP socket, and the fallback to TLS
    tun.rs         the tun device and the runs of the vpnc-script, one at a time
    background.rs  the HIP check and the rekey preparation beside the tunnel, and when they are due
    nlb.rs         NlbControl: the states of the NLB control exchange (§3.18)
    hip.rs         HIP steps and wrapper requests
    reconnect.rs   the reconnect loop and the pause
    end.rs         cancel, quit, logout
  fuzzing.rs       one pure entry point per fuzz target (cfg(any(test, fuzzing)))
```

`codec` and `esp` are public (`gpst_core::codec::*`, `gpst_core::esp::*`), for the tests, the fuzzers and tunnel-compare.

### 2.5 gpst-core API

```rust
pub struct Time(Duration);                 // since an arbitrary origin, on the boot clock
pub struct ConnId(u32);
pub struct UdpGen(u32);
pub struct TaskId(u32);

pub trait Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError>;
}

pub struct CoreConfig {
    pub host: String,
    pub port: u16,
    pub cookie: Cookie,                    // redacted Debug, zeroized on drop
    pub user_agent: String,
    pub client_os: ClientOs,               // Linux, Windows, Mac
    pub os_version: String,
    pub app_version: String,
    pub host_id: Option<String>,
    pub ipv6: bool,
    pub esp: bool,                         // false for no_dtls: decided before the first getconfig
    pub mtu: Option<u32>,                  // the user's, at least 576
    pub dpd: Option<u32>,                  // the forced DPD interval
    pub reconnect_timeout: Duration,       // 300 s from gpservice (vpn_task.rs:36)
    pub ip_family: IpFamily,
    pub hip: Option<HipConfig>,            // interval, 3600 s by default
    pub dns_domains: Option<String>,       // GP_DNS_DOMAINS for the script
    pub pid: u32,                          // VPNPID for the script
    pub rekey: RekeyPolicy,                // from tunnel-types (§3.11)
    pub verify: VerifyPolicy,              // ignore_errors, pin
    pub proxy: Option<Proxy>,              // §3.19; with one, `esp` is false
    pub limits: Limits,                    // Limits::OPENCONNECT outside tests
}

impl Core {
    pub fn new(config: CoreConfig, rng: Box<dyn Rng + Send>) -> Core;
    pub fn handle(&mut self, now: Time, input: Input);
    pub fn poll_action(&mut self) -> Option<Action>;
    pub fn poll_deadline(&self) -> Option<Time>;
    pub fn accepts_tun(&self) -> bool;
    pub fn accepts_data(&self) -> bool;    // whether the driver may read tunnel_conn() and the UDP socket (§3.6)
    pub fn tunnel_conn(&self) -> Option<ConnId>;
    pub fn transport(&self) -> Option<Transport>;
    pub fn counters(&self) -> Counters;    // tun bytes and packets; ESP counts and drops by kind
    pub fn check_invariants(&self) -> Result<(), Violation>;   // tests and the structured fuzzer
}
```

The core has no `proxy` yet; it comes with PR 11c. The ESP counts of `Counters` are of every SA of the attempt, probes and their answers included.

`Limits::OPENCONNECT` holds every number openconnect uses, plus the engine's one guard of its own. Tests shrink them through `CoreConfig::limits` in L1 and L2, and through gpst's `TestHooks` above that (§2.8); production never does.

| Limit | Value | openconnect |
|---|---|---|
| TCP connect, per address | 10 s | `oc/ssl.c:136-170` (P0016) |
| exchange, with its connection and handshake | 30 s | `oc/gpst.c:925-947` (P0016) |
| logout, with its connection | 5 s | `oc/auth-globalprotect.c:861-867` |
| HIP wrapper run | 60 s, output at most 1 MiB | `oc/gpst.c:1201-1202`, `:1511-1516` |
| wait for ESP after a configuration | 5 s | `oc/gpst.c:2414-2421` |
| ESP attempt period | 60 s | `crates/openconnect/src/ffi/vpn.c:511`, `oc/esp.c:452-461` |
| background retry | 60 s | `oc/gpst.c:1811` |
| reconnect interval | 10 s, growing by 10 s to at most 100 s | `oc/ssl.c:1344-1356`, `oc/openconnect-internal.h:319-320` |
| HIP interval | 3600 s | `oc/gpst.c:2134-2135` |
| DPD and keepalive, unless forced | 10 s | `oc/gpst.c:788-792` |
| queue while no transport carries packets | 32 packets | `oc/mainloop.c:75-80` |
| ESP health | window 2 s, at least 5 sent, ratio 2, probe every 1 s, 5 answers enough, 6 lost, pause 10 s, silence 5 s, rekey trial 10 min, starting 5 s, healthy log 10 min | `oc/gpst.c:2149-2163` |
| NLB control exchange | 3 requests, 1 s apart, of at most 2048 bytes; 2 s for the answer to a restoration keepalive | `oc/gpst_nlb.c:31-67`, `:310-319`, `:339-372` |
| shortest timed rekey the engine computes | 60 s | none: the engine's own guard against a rekey storm (§3.11). openconnect's `<timeout> - 60` for a `<timeout>` above 60 s is not subject to it |

The handshake has no limit of its own. Every connection is opened by an exchange (getconfig, HIP check, tunnel GET, logout), and the exchange's deadline covers the handshake. openconnect bounds the handshake at 40 s (`oc/gnutls.c:2497-2509`), but its request deadline of 30 s is the shorter one wherever a GlobalProtect request opens the connection.

### 2.6 Inputs and actions

```rust
pub enum Input {
    Start { unix: u64 }, Cancel, Pause, Tick,              // unix: wall-clock seconds, for the end of the login (`user_expires`) and the NLB request's time field (§3.18)
    Resolved { task: TaskId, addrs: Vec<SocketAddr> },
    ResolveFailed { task: TaskId },
    TcpConnected { conn: ConnId },                         // the TLS handshake starts now
    Connected { conn: ConnId, local: SocketAddr, peer: SocketAddr, spki: [u8; 32], path: PathInfo, accepted: Acceptance },
    ConnectFailed { conn: ConnId, error: ConnError },
    TlsData { conn: ConnId, data: Bytes },                 // Bytes and Packet show only their length in Debug
    TlsClosed { conn: ConnId, error: Option<NetError> },
    UdpOpened { socket: UdpGen },
    UdpOpenFailed { socket: UdpGen, error: NetError },
    Udp { socket: UdpGen, datagram: Packet },
    UdpError { socket: UdpGen, error: NetError },          // a receive error, ECONNREFUSED included
    UdpSendFailed { socket: UdpGen, error: NetError },     // about the last SendUdp
    Tun(Packet),
    TunUp { name: String },
    TunFailed { error: String },
    TunProgramExited,                                      // the program in the place of the device ended (§5.1)
    ScriptDone { task: TaskId, status: ScriptStatus },     // Exited(i32), Killed(i32), NotStarted(String)
    HipDone { task: TaskId, result: Result<Bytes, HipError> },   // TooBig, Exited, Killed or NotStarted
}

pub enum ConnError {
    Refused, Unreachable, TimedOut, Reset,
    Tls(String),                                           // any other handshake failure
    CertRejected(Rejection),                               // the pin and the reason
    Unsupported(String),                                   // only as §4.7 classifies a first-setup handshake
    Proxy(String),                                         // the proxy refused, and why (§3.19); from PR 11c on
    TokenGone,                                             // the signer failed and the token is absent
    PinRefused(String),                                    // the token refused the PIN (§3.12)
}

pub enum Acceptance { WebPki, ErrorsIgnored(String), Pinned(String), KnownKey }   // why the certificate passed (§3.16)

pub enum Action {
    Resolve { task: TaskId, host: String, port: u16 },
    Connect { conn: ConnId, addr: SocketAddr, server_name: String, port: u16, proxy: Option<Proxy>, verify: VerifyPolicy }, // with a proxy, addr is the proxy's
    SendTls { conn: ConnId, data: Packet },                // one TLS record each, or as few as its size allows
    Close { conn: ConnId },                                // once per Connect, also after ConnectFailed or TlsClosed
    OpenUdp { socket: UdpGen, local: Option<IpAddr>, remote: SocketAddr, send_buffer: usize },
    SendUdp { socket: UdpGen, datagram: Packet },
    CloseUdp { socket: UdpGen },
    CreateTun,
    WriteTun(Packet),
    RunScript { task: TaskId, reason: ScriptReason, env: Vec<(String, Option<String>)> },
    RunHip { task: TaskId, args: Vec<String>, app_version: String },
    Abandon { task: TaskId },                              // kill a child, drop a lookup
    Log(Line),                                             // openconnect's four levels (§6.1); its `cause`: may become the last error line (§6.6)
    Event(Event),
    End(End),
}

pub enum Event {
    Transport(Transport),
    Settings(Configuration),
    TunnelUp(VpnSessionInfo),              // from tunnel-types: what gpservice's on_connected takes
    Reconnected,
}

pub struct End {
    pub failure: Option<Failure>,
    pub cancelled: bool,
    pub never_up: bool,
    pub unsupported: Option<String>,       // what the engine cannot serve; only at an end before the main loop (§4.7)
    pub rejected: Option<Rejection>,       // the gateway's certificate, when its refusal failed the first setup
}
```

- `End::connect_end()` maps an end to `ConnectEnd` (§3.15).

- `PathInfo` carries the TCP path MTU and the MSS of the connection, from `TCP_INFO`, which the MTU calculation needs (`oc/mtucalc.c:42-120`).
- `VerifyPolicy` has two forms. `Main { ignore_errors, pin }` applies to the main and logout connections. `KnownKey([u8; 32])` applies to background connections (§3.16).
- `Acceptance` tells the core why a certificate passed, so that the core logs openconnect's lines for an ignored error or a pin (§6.3). A refused certificate comes back as `ConnectFailed { CertRejected }`, and the core logs the refusal.
- **Actions carry no deadlines.** The core enforces every limit with its own timer, and closes or abandons whatever ran out. The driver has no timeouts of its own, so every limit is visible and exact in virtual time.

### 2.7 Ordering rules and invariants

**Ordering rules:**

1. **Clock.** `now` never decreases. The driver reads it inside each `select!` arm, after the wait that woke it, never before the wait.
2. **Draining.** After each `handle`, the driver drains `poll_action` until it returns `None` and executes the actions in that order.
3. **Synchronous results.** These system calls are synchronous, so the driver feeds their results back before it executes the next action:
   - `UdpOpened` or `UdpOpenFailed` after `OpenUdp`;
   - `UdpSendFailed` after `SendUdp`;
   - `TunUp` or `TunFailed` after `CreateTun`.

   The core therefore knows at once whether a probe left the machine. A probe that did not leave never counts (`oc/gpst.c:2279-2281`, P0020). A socket that did not open gets no further action, `CloseUdp` included: the core takes back the datagrams it had queued for it.
4. **Per-connection order.** The inputs of one connection arrive in the order that connection produced them, over one channel.
5. **Ticks.** A `Tick` comes at or after `poll_deadline()`. An extra tick does no harm.
6. **Reading the tun.** The driver reads the tun only while `accepts_tun()` holds, the tunnel connection has less than 64 KiB unwritten and the UDP socket holds no datagram back (§5.2).
7. **Reading the tunnel.** The driver reads the connection of `tunnel_conn()` and the UDP socket only while `accepts_data()` holds (§3.6), so what the gateway sends meanwhile waits in the socket. Every other connection is always read.
8. **The end.** Nothing comes after `End`.

**Races, and how each is excluded:**

| Possible race | Exclusion |
|---|---|
| Data for a connection the core closed | dropped by `ConnId` |
| A background HIP result after a reconnect stopped the work | its connection and task ids are gone, so it is dropped |
| A rekey falls due while a HIP-only run is in flight | the same run takes the rekey (`rekey |= due`), on one connection |
| A datagram from the previous UDP socket | dropped by `UdpGen` |
| An old-SPI datagram after a rekey | dropped by SPI and counted as `unknown_spi` |
| An NLB control response after the exchange ended | only the state `Waiting` reads control responses (§3.18); later it is an ESP datagram with an unknown SPI |
| The HIP wrapper finishes after its deadline | the task id was abandoned and its process group killed; the result is dropped |
| A pause during a handshake that is signing | the connection task is aborted; the signature finishes on its blocking thread and is dropped; the next handshake waits on the token's mutex |
| A pause after a cancel | dropped, so it cannot interrupt the logout (`crates/openconnect/src/vpn.rs:215-220`) |
| A second cancel during the logout | the cancel is latched; the second one is a no-op |
| Two scripts at once | the core runs one at a time and queues the rest |
| Two tunnels at once | gpservice's `Hub.line` (`vpn_task.rs:416-430`, taken in `:867-895`), unchanged |
| A callback calls back into the tunnel | callbacks run with no lock held; commands go through the channel |
| `statistics()` from D-Bus during heavy traffic | reads `Shared` only and never touches the core |

**Invariants**, checked after every step in L2 and in the structured fuzzer through `check_invariants()`:

- `poll_deadline()` is `None` or later than `now`.
- No `SendUdp` goes out without both an inbound and an outbound security association (SA), and every one is sealed under the current client-to-server keys. The one exception is the NLB control request, which goes out only in the states `Pending` and `Waiting` (§3.18).
- With a proxy, there is no `OpenUdp` and no `SendUdp`, and every `Connect` carries the proxy.
- No packet is accepted under any SPI but the current inbound one.
- No data frame goes over TLS while ESP carries the tunnel (`oc/gpst.c:2653-2654`).
- No getconfig and no tunnel GET is sent while ESP carries the tunnel, except within a reconnect or a rekey.
- At most one exchange per connection, one background run, one script and one HIP wrapper at a time.
- The background run goes only beside a tunnel that carries packets, and waits for one thing at a time. When it ends, the same step takes its result.
- No setup runs from the start of the bring-up to `Event::TunnelUp`, so the device never comes up with a configuration that is no longer the last one (§3.10).
- Every open connection has a role: main, tunnel, background, prepared or logout.
- `End` is the last action.

### 2.8 gpst modules and API

```
gpst/src/
  lib.rs       Tunnel, Spec, re-exports of tunnel-types
  spec.rs      Spec, ClientCert, Network, SpecError; Spec to CoreConfig
  clock.rs     the boot clock (CLOCK_BOOTTIME) and its conversion to tokio deadlines
  driver.rs    the loop and the execution of actions
  conn.rs      one connection task: TCP, the proxy's handshake, the TLS pump, the handshake offload
  tls.rs       TlsSession: rustls, or OpenSSL over an in-memory pipe (§3.16)
  verify.rs    rustls's ServerCertVerifier and OpenSSL's verify callback, over one verdict
  identity.rs  the client certificate, from gpapi: a resolver for PKCS#11, an OpenSSL identity for a file
  udp.rs       socket2: SO_SNDBUF, bind, connect
  tun.rs       /dev/net/tun or an injected fd, behind AsyncFd
  script.rs    the vpnc-script runner
  hip.rs       the HIP wrapper runner
  hooks.rs     TestHooks
  shared.rs    Shared: what the getters read
```

```rust
pub struct Spec {
    pub server: String,
    pub cookie: String,                          // moved into a zeroizing Cookie at once
    pub user_agent: String,
    pub client_os: ClientOs,
    pub os_version: Option<String>,
    pub client_version: Option<String>,
    pub host_id: Option<String>,
    pub client_cert: Option<ClientCert>,
    pub ignore_tls_errors: bool,
    pub peer_cert_pin: Option<String>,
    pub hip: Option<HipWrapper>,                 // program path, csd uid
    pub hip_interval: Duration,
    pub reconnect_timeout: Duration,
    pub mtu: u32,
    pub disable_ipv6: bool,
    pub no_esp: bool,
    pub dpd: u32,
    pub ip_family: IpFamily,
    pub rekey: RekeyPolicy,
    pub proxy: Option<Proxy>,                    // §3.19; its password in a zeroizing type; from PR 11c on
    pub network: Network,
    pub advice: &'static str,                    // the end of §4.7's line; gpservice's by default
}

impl Spec {
    pub fn new(server: impl Into<String>, cookie: impl Into<String>, network: Network) -> Spec;  // openconnect's defaults for the rest
}

pub enum ClientCert {
    Pkcs11 { uri: String, key_uri: Option<String>, pin: Option<String>, uid: u32 },
    File { cert: Vec<u8>, key: Option<Vec<u8>>, password: Option<String> },
}

pub enum Network {
    Device { interface: Option<String>, script: PathBuf, dns_domains: Option<String> },
    Script { program: String },                              // gpclient --script-tun: a socketpair to this program (§5.1)
    #[cfg(feature = "testing")]
    Injected { fd: OwnedFd, script: Option<PathBuf> },      // one end of a socketpair instead of /dev/net/tun
}

// The surface of openconnect::Vpn (crates/openconnect/src/vpn.rs:130-259), plus three accessors.
impl Tunnel {
    pub fn new(spec: Spec) -> Result<Tunnel, SpecError>;
    pub fn connect(&self, on_connected: impl FnOnce(VpnSessionInfo) + Send + Sync + 'static) -> ConnectEnd;
    pub fn set_on_reconnected(&self, f: impl Fn() + Send + Sync + 'static);
    pub fn set_on_transport_changed(&self, f: impl Fn(Transport) + Send + Sync + 'static);
    pub fn disconnect(&self);
    pub fn pause(&self);
    pub fn configuration(&self) -> Option<Configuration>;
    pub fn transport(&self) -> Option<Transport>;
    pub fn statistics(&self) -> Option<Statistics>;          // never waits
    pub fn last_error_line(&self) -> Option<String>;
    pub fn peer_cert_rejection(&self) -> Option<PeerCertRejection>;
    pub fn unsupported(&self) -> Option<String>;            // §4.7
    pub fn refused_pin(&self) -> Option<TokenErrorKind>;    // §3.12
    pub fn refuse_pin(&self, error: &TokenError);           // the token refused it to a login beside the tunnel
    pub fn esp_counters(&self) -> EspCounters;              // tests and diagnostics
}

// Tests only. Each hook that is set replaces one production path; None keeps it.
#[cfg(feature = "testing")]
#[derive(Default)]
pub struct TestHooks {
    pub roots: Option<Vec<CertificateDer<'static>>>,                // trusted instead of the system store (§3.16)
    pub limits: Option<Limits>,                                      // instead of Limits::OPENCONNECT (§2.5)
    pub client_cert: Option<Arc<dyn ResolvesClientCert>>,           // a test signer, slow or failing, instead of spec.client_cert
    pub open_token: Option<Arc<dyn Fn() -> anyhow::Result<Arc<dyn ResolvesClientCert>> + Send + Sync>>, // how a token opens, or fails to, instead of gpapi's client_cert_resolver
    pub token_present: Option<Arc<dyn Fn() -> bool + Send + Sync>>,  // instead of gpapi's token_present (§3.12)
    pub resolve: Option<Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>>, // instead of the system resolver
    pub slow_script: Option<Duration>,                               // when a script that still runs gets its line, instead of 10 s (§5.3)
}

#[cfg(feature = "testing")]
impl Tunnel {
    pub fn with_test_hooks(spec: Spec, hooks: TestHooks) -> Result<Tunnel, SpecError>;
}
```

`Limits` is gpst-core's, re-exported under the feature. gpst wraps a test signer as it wraps gpapi's, so the signer rules of §3.12 and §4.7 apply to it. `with_test_hooks` also marks the tunnel as a test's, which then never opens `/dev/net/tun`. A run with `client_cert` or `open_token` uses rustls, as a PKCS#11 identity does (§3.16). Three crates enable the feature, each for its tests only: gpst (L3, through a dev-dependency on itself), tunnel-compare (L4) and gpservice (L5, through a dev-dependency). Resolver 2 keeps a dev-dependency's features out of every normal build, and a gpservice test checks that the shipped crates never have the feature (§8.10).

**gpapi additions** (PR 7). Two public functions give the client identity without a verifier, one per TLS library (§3.16). The line numbers of `pkcs11.rs` in this section are those before PR 7:

- `utils::pkcs11::client_cert_resolver(cert_uri, key_uri, pin, uid) -> Result<Arc<dyn ResolvesClientCert>>`. It wraps the certified key that `create_pkcs11_client_config` builds (`crates/gpapi/src/utils/pkcs11.rs:643-669`). It signs synchronously under the session mutex (`:389-397`) and ignores the CA hints, as openconnect sends its certificate whatever the hints say (`GNUTLS_FORCE_CLIENT_CERT`, `oc/gnutls.c:2360-2361`).
- `request::openssl_identity(cert, key, password) -> Result<OpenSslIdentity>`, the certificate, its key and its chain. It is the decoding part of `create_identity_from_bytes` (PEM, encrypted PKCS#8 and PKCS#12 through OpenSSL), which then uses it too. The certificate is the one that belongs to the key, wherever it stands in the file, and the chain follows in the order of its issuers. A key that belongs to none of the certificates is an error.

Two more help the engine with the first:

- `utils::pkcs11::protocol_versions(&dyn ResolvesClientCert) -> &'static [&'static SupportedProtocolVersion]`, TLS 1.2 alone for a key that signs no scheme of TLS 1.3, with the line of the table below, else rustls's defaults. The engine calls it on the identity before gpst wraps its key.
- `TokenError::unsupported_algorithm() -> Option<&str>`, the `{algorithm}` of §4.7 when nothing can sign with the client key.

**The PKCS#11 signer** gains what openconnect does through GnuTLS. Before PR 7 it signed with RSA-PSS, RSA PKCS#1 and ECDSA P-256, each with SHA-256 only (`pkcs11.rs:353-388`). It also gave TLS the ECDSA signature as the token makes it, two numbers side by side instead of DER, so no gateway took one. The sign-in uses the same signer, so it gains the same keys:

| Case | openconnect | The signer before | From PR 7 on |
|---|---|---|---|
| ECDSA P-384 and P-521 | any key GnuTLS can use through the token (`oc/gnutls.c:1247-1342`, `:1575-1640`) | no scheme offered (`:353-366`) | ECDSA with SHA-384 and SHA-512 on their curves |
| Ed25519 | the same | "unsupported PKCS#11 key type" (`:731-735`) | `CKK_EC_EDWARDS` with `CKM_EDDSA` |
| RSA with SHA-384 or SHA-512 | the same | no | PSS and PKCS#1 with SHA-256, SHA-384 and SHA-512 |
| RSA on a token without PSS | TLS 1.3 off, "Private key appears not to support RSA-PSS. Disabling TLSv1.3" (`oc/gnutls.c:1899-1922`) | fails while signing | PKCS#1 only and TLS 1.2 only, with the same line |
| a token without the combined mechanism | the same | fails while signing | the digest computed on the host, then `CKM_ECDSA`, `CKM_RSA_PKCS` or `CKM_RSA_PKCS_PSS` over it |
| a certificate URI whose label finds no key | the key is looked up by the certificate's `CKA_ID` (`oc/gnutls.c:1247-1342`) | the label only, or the first key on the token | by the URI, then by the certificate's `CKA_ID`, unless the key has a URI of its own; of several keys the one with the certificate's modulus or `CKA_ID`, never simply the first |
| the issuing CAs | added from the token and the system store, without the root (`oc/gnutls.c:1712-1793`) | the leaf alone (`:672-748`) | the same as openconnect |
| a key with `CKA_ALWAYS_AUTHENTICATE` (PIV slot 9c) | GnuTLS asks the PIN callback again (GnuTLS's documentation; its source was not read) | fails while signing | a context-specific login with the same PIN before each signature |
| a token that needs no login | no PIN asked | "a PIN is required" (`:654-667`) | no PIN needed when the token reports no `CKF_LOGIN_REQUIRED`, and one that is given is not used |
| several tokens in the readers | the ones that the `token`, `manufacturer`, `model` and `serial` of the URI fit, and of those the one with the certificate, first without a login (`oc/gnutls.c:1116-1119`) | the first with the label of the URI, or the first of all when it has none (`:312-326`), and the PIN went there | as openconnect, except rows 41 and 42 of §3.17 |
| a session that ended: the card was pulled and put back, or the module was finalized | left to GnuTLS (not checked) | every later signature with the same `ClientConfig` fails | a new session on the same token, by its serial number and label, with a login and the signature again, once. A PIN that is refused is never tried again by the same identity |

The schemes on offer come from what the token says of each mechanism the signer can use (`C_GetMechanismInfo`), so the engine offers none that the token says it lacks. A token that says it has none of them gets the mechanisms with SHA-256, as before, and one that says it signs with none of those it has gets them all. An RSA key on either is then tried for one PSS signature, as openconnect tries every RSA key, and gets TLS 1.2 alone when that fails (row 43 of §3.17). The signer does not read the list itself (`C_GetMechanismList`), as cryptoki logs an error for each entry it does not know.

`build_client_config` stays `pub(crate)` (`pkcs11.rs:751-778`). The engine builds its own `ClientConfig`, because its verifier differs (§3.16).

### 2.9 tunnel-types

**Moved from the openconnect crate** in PR 1, unchanged except for one documentation fix:

| Item | From, before PR 1 | To |
|---|---|---|
| `Transport`. Its doc says packets take the TLS channel while ESP negotiates; in fact they wait in the queue (`oc/gpst.c:2414-2421`). The doc is corrected | `crates/openconnect/src/tunnel.rs:6-15` | `crates/tunnel-types/src/tunnel.rs:3-13` |
| `InterfaceAddress`, `Configuration`, `Statistics` | `tunnel.rs:17-58` | `tunnel.rs:15-57` |
| `CertificateProblem`, `PeerCertRejection` with `problem()` | `tunnel.rs:60-94` | `tunnel.rs:59-91` |
| `ConnectEnd` with `session_ended()` | `crates/openconnect/src/vpn.rs:127-147` | `crates/tunnel-types/src/session.rs:25-48` |
| `VpnSessionInfo`, `VpnSessionWarning` | `vpn.rs:31-46` | `session.rs:8-23` |
| `LOGOUT_TIMEOUT` | `vpn.rs:23` | `session.rs:6` |

`crates/openconnect/src/lib.rs` keeps `pub use` of every moved item. So `use openconnect::{Configuration, ...}` in gpservice (`vpn_task.rs:21-24`) and in gpclient (`apps/gpclient/src/connect.rs:34`, `session.rs:9`) compiles as it is.

**New in tunnel-types:**

- `configuration::build`: settings to a `Configuration`, within the openconnect crate's budget of 1024 bytes per text, 256 entries and 16 KiB in total (`crates/openconnect/src/ffi/tunnel.rs:57-62`). It includes a Rust port of the route normalisation of `vpn_split_route` (`crates/openconnect/src/ffi/vpn.c:207-261`). The C function stays for openconnect. A differential test in tunnel-compare proves that both give the same routes. It reaches the C through `openconnect::testing::split_route`, a public wrapper over the private `ffi::tunnel::split_route` (`crates/openconnect/src/ffi/tunnel.rs:134-152`) that the openconnect crate's `testing` feature adds in PR 2; the crate's `ffi` module stays private (`crates/openconnect/src/lib.rs:2`).
- `Engine { Openconnect, Native }` and `RekeyPolicy` (§3.11), which gpservice, gpclient and gpst share. `Engine::default()` is the engine of an attempt without a setting, in one place: `Openconnect` until PR 13, then `Native` on Linux and `Openconnect` elsewhere.
- `Proxy` (§3.19), with a redacted `Debug` and a password zeroized on drop, and `proxy_credentials`, the reader of the file with its user name and password. gpapi takes the same type.
- `settings_file` (PR 10): the reader of `tunnel.conf` with its trust checks (§4.5), over std and libc. gpservice and gpclient read the file through it. The checks are in `trusted_file` since PR 11c-1, which the reader of the credentials shares. `Choice::advice` (PR 13) is the one rule for the advice to leave openconnect (§4.6).
- `testing` (PR 13), under the feature `testing`: the table of the ways to an engine, which the tests of this crate, gpservice and gpclient share.

**Stays in the openconnect crate:**

- `Vpn`, `VpnBuilder` and the FFI.
- `find_vpnc_script`, `find_csd_wrapper` and `check_executable`, in `crates/openconnect/src/vpn_utils.rs`. The Nix build rewrites paths in exactly that file (`flake.nix:84-86`, `substituteInPlace ... --replace-fail`). gpservice resolves both programs through these functions and passes the paths to gpst. **Rule:** a pull request that ever moves them must update `flake.nix:84` in the same pull request, or the Nix build breaks.

---

## 3. Behaviour

Each rule names the openconnect source it matches, or says why it differs. §3.17 collects every difference.

### 3.1 Time

- **One clock.** `Time` is the boot clock (`CLOCK_BOOTTIME`), which counts suspend, and it serves every timer. openconnect mixes whole seconds of `time(NULL)` (`oc/mainloop.c:446-520`) with boot-clock milliseconds for ESP health (`oc/gpst.c:2165-2177`).
- **Resolution.** Timers run at a millisecond or better, so openconnect's whole-second checks become exact durations. The durations themselves keep openconnect's whole-second values, `dpd/2` included (§3.6). Where that shows, the comparison rules of §8.6 allow 1 s: dead peer detection can end up to 1 s sooner, and the 5 s ESP wait up to 1 s later.
- **No clock in the core.** `now` comes with every `handle`. Wall time is needed in two places only. `user_expires`, when the gateway gives none, is now plus `<lifetime>` (`oc/gpst.c:556-558`); the driver adds it when it builds `VpnSessionInfo`. The NLB request carries the time (§3.18): `Start` brings the wall clock, and the core adds what the boot clock counted since.
- **Suspend.** tokio's timers stop during suspend. The driver converts a boot-clock deadline into a tokio deadline at every wake, and the core judges by the boot clock on that wake. logind's resume makes gpservice pause the tunnel anyway (§3.13).

### 3.2 Phases and data-plane states

```
Idle --Start--> FirstSetup --ok--> Running
                    |                 | DPD dead, TLS error, rekey, fallback out of reach
                    |                 v
                    |            Reconnecting --ok--> Running (+ Reconnected)
                    |                 | budget spent, or refused
                    v                 v
     Ended (no logout) <--+       Quitting: close main, logout (5 s),
       first failure      |       disconnect script if the tun is up --> Ended
       or cancel          +--- Cancel before FirstSetup succeeded
```

Inside `Running`, the data plane is in one of four states:

| State | openconnect `dtls_state` | Reported `Transport` |
|---|---|---|
| `Off`: no SA and no TLS tunnel (inside a setup, a reconnect or a fallback, whose tunnel GET is under way) | NOSECRET without TLS | `Tls` |
| `Probing`: SA installed, waiting for a probe answer; UDP open, or closed until the next probe after a dead peer, a lossy verdict, a receive error or a pause (§3.6) | SECRET, SLEEPING | `Negotiating` |
| `Esp`: a probe was answered, and ESP carries the tunnel | ESTABLISHED | `Esp` |
| `Tls { conn }`: `START_TUNNEL` arrived on `conn` | NOSECRET with TLS | `Tls` |

- **`esp_disabled`** stands for DISABLED. It lasts until the attempt ends, and four things set it:
  - `no_dtls`, from the start;
  - a proxy, from the start (§3.19);
  - a first configuration without usable ESP keys (§3.5);
  - the P0020 verdict "until the next login" (§3.8).
- **Reporting** follows openconnect's mapping of its UDP state (`crates/openconnect/src/ffi/tunnel.rs:49-55`). The core reports the transport after a `handle` in which it changed. The first report comes when `FirstSetup` succeeds, which is where openconnect's main loop starts (`oc/mainloop.c:170-188`), and none comes while the session ends, after that loop, or during a reconnect, which that loop waits for. A fallback reports TLS once the gateway has answered its tunnel GET, or at a pause meanwhile, not when it starts: until then nothing carries the tunnel, and a gateway that is out of reach leaves ESP in its report, as openconnect does.

### 3.3 Session setup

A `SetupRun` is one `gpst_setup` (`oc/gpst.c:2100-2142`). It serves the first connect, each reconnect try and each rekey. Its steps:

1. **Main connection.** On a rekey, the prepared connection (§3.10) becomes the main connection (`oc/gpst.c:2015-2023`). Otherwise the main connection opens on first use (§3.4).
2. **ESP shutdown.** The SA is dropped, `CloseUdp` goes out and the data plane goes `Off`. A new getconfig invalidates the old keys (`oc/gpst.c:2106-2108`).
3. **getconfig.** `POST /ssl-vpn/getconfig.esp`, with the body of `oc/gpst.c:870-923`:
   - on the first connect, the whole cookie;
   - later, `preferred-ip` and `preferred-ipv6` set to the current tunnel addresses, then the cookie without them.

   The body equals openconnect's byte for byte; the golden requests of PR 3 check that.
4. **Apply the configuration** (§3.5), with its NLB elements (§3.18).
5. **HIP check** (§3.9). The wrapper runs and the report goes out only if the gateway asks.
6. **HIP bookkeeping.** The HIP clock restarts and the "failed once" flag clears (`oc/gpst.c:2121-2136`).
7. **Tunnel GET**, on the main connection, without a usable SA or with ESP disabled (§3.6). openconnect's `gpst_connect` does nothing while ESP has keys (`oc/gpst.c:2137-2138`, `:2428`).
8. **Result.** `Probing` when an SA was installed, else `Tls(main)`.

A failure ends the run with a `Failure` (§3.15):

- A first setup that fails ends the attempt without a logout. gpservice then logs the ticket out itself (`apps/gpservice/src/gateway_sessions.rs:59-64`, `:71-113`).
- A reconnect try that fails goes to the backoff of §3.12.

### 3.4 Connections and HTTP

**Opening a connection.**

1. On first use, the core resolves the gateway and orders the addresses with the preferred family first (`gateway_ip_family`). With a proxy it resolves the proxy instead (§3.19).
2. The list serves the exchange that opened the connection. When all of it failed, the next exchange looks the name up again, as openconnect does. From the first successful connection on, it uses that one address, which is openconnect's same-address reconnect (`oc/ssl.c:343`).
3. `Connect { addr }` starts a 10 s timer for the address. The driver sets `TCP_NODELAY` before it connects, as `oc/ssl.c:361` and `:518` do. `TcpConnected` stops it; the handshake then runs within the exchange's deadline.
4. If the timer expires or `ConnectFailed` arrives with a TCP error (`Refused`, `Unreachable`, `TimedOut`, `Reset`), the core sends `Close` and tries the next address under a new `ConnId`. When every address has failed, the result is `OutOfReach`: openconnect turns every open failure into -EIO (`oc/http.c:915-924`).
5. A handshake failure does not try the next address. openconnect's handshake runs once, after `connect_https_socket` has picked an address (`oc/gnutls.c:2274`, `:2485-2487`). The exchange fails: `Tls` as `OutOfReach`, `CertRejected` as §3.15 says, `Proxy` as §3.19 says, `TokenGone` as §3.12 says, and `Unsupported` as §4.7 says.

**Exchanges.** An exchange is one request and its answer. Its deadline is start plus 30 s, and that deadline includes opening the connection (P0016, `oc/gpst.c:925-947`).

1. The request goes out as one `SendTls`, which is one TLS record, as openconnect writes it.
2. The answer goes into the parser.
3. When the deadline passes, the core sends `Close` and the exchange fails as `OutOfReach`.

**Encoding the POST** (`oc/http.c:865-890`):

- Headers, in this order: `Host` (with `:port` unless the port is 443), `User-Agent`, `Cookie` (only once the jar holds something), `X-Pad`, `Content-Type`, `Content-Length`.
- `X-Pad` is `64 * (1 + len/64) - len` zeros.
- There is no `Connection` header.

**Parsing the response:**

- `httparse` reads the status line and at most 64 headers in 16 KiB. It starts over at every call, so the parser searches the bytes that arrive, each once, and calls it only where it can take or refuse the head: at the end of the head, and before that at the version and the status code, a control character in the status line, a NUL, or a CR without a LF. So a head is refused at the same byte in whatever reads it arrives. The exception is a 65th header in a head that never ends: it is refused at the latest beyond 16 KiB or when the connection closes.
- The line breaks inside a folded header value are dropped, as openconnect drops them (`oc/http.c:179-229`), so none reaches a later request or a log line.
- A line without a colon, or with a name that HTTP does not allow, is skipped, as openconnect skips it (`oc/http.c:291-297`), but without a log line. One with a NUL is refused.
- A header with another control character than a tab in its value is skipped, unless it is one of the five the engine reads: `Set-Cookie`, `Connection`, `Location`, `Content-Length` and `Transfer-Encoding`. The answer is then `Invalid` (§3.17, row 28).
- The body is read by `Content-Length`, as chunks, or until the connection closes; in each case at most 1 MiB. The error line for a chunk of the wrong size gives the number of bytes that came instead, never the bytes, which may be a key (§7.5).
- `Set-Cookie` values go into the session's jar, `name=value` only. The jar holds at most 64 cookies, and 16 KiB of names and values, so those of one answer always fit an empty jar. A value beyond that is dropped, with one warning per answer that gives their number; if it was to replace another one, that one goes too, since the gateway no longer takes it (§3.17, row 32).
- `Connection: close` closes the connection after the answer.
- A connection that the gateway closes before the head is whole gives `Invalid`, as it gives openconnect -EINVAL (`oc/http.c:198-202`). One that fails, or closes within the body, gives `OutOfReach` (§3.17, row 34).

**Keep-alive:**

- A connection that closed while idle is not reused; the request opens a new one. This is openconnect's 0-byte `MSG_PEEK` check (`oc/http.c:787-801`).
- A request that fails on a reused connection is retried once on a new connection, within the same 30 s deadline (`oc/http.c:907-957`). "Fails" means that the connection closed or errored before the whole answer arrived, or that the answer broke the protocol: openconnect retries on every negative result of `process_http_response`. An error status is an answer, and is not retried. The tunnel GET has no retry (`oc/gpst.c:1041-1129`).
- Bytes that no request asked for, after an answer or on an idle connection, close the connection, so that the next request does not take them for its answer (§3.17, row 30).

**Answer status** (`oc/http.c:961-996`), checked in this order:

| Status | Result |
|---|---|
| 200 | the body, whether or not a `Location` header came with it |
| 401, with or without a `Location` header | `Invalid`: the gateway asks for HTTP authentication (below) |
| any other status with a `Location` header, 403 and 512 included | the redirect rule below; the request fails as `Invalid` |
| 403 | `Refused` |
| 512 | `BadCredentials` |
| 405 | `NotSupported` |
| any other, or an empty body | `Invalid` |

**HTTP authentication.** On a 401, openconnect tries to authenticate before it looks at a redirect or at the status table (`oc/http.c:961-964`). It has no user name or password for a gateway, so that fails (`oc/http-auth.c:43-46`, `:88-89`, `oc/digest.c:97-100`). The request ends with -EINVAL the first time, because Basic is off by default (`oc/http-auth.c:150-160`, `oc/library.c:101`), and with -ENOENT from the second 401 on (`oc/http-auth.c:169-176`). Neither is -EPERM, so a reconnect goes on within its budget (`oc/ssl.c:1338-1357`), and a HIP check beside the tunnel is tried once more (`oc/gpst.c:2067-2081`). The engine does the same with `Invalid` and one line, "Unexpected 401 result from server" (error), for an empty body too. It never authenticates, and a `Location` on a 401 has no effect.

**Redirects.** openconnect records any `Location` header (`oc/http.c:356-357`) and runs `handle_redirect` for every answer other than 200 and 401 that carried one (`oc/http.c:965-978`). GlobalProtect requests run with `HTTP_NO_FLAGS` (`oc/gpst.c:940-941`), so the redirect is not followed: the request ends without a body, which `gpst_xml_or_error` turns into -EINVAL, "Empty response from server" (`oc/gpst.c:225-229`). A failing `handle_redirect` gives -EINVAL as well. So a redirect is always `Invalid`, never `Refused` or `BadCredentials`, whatever its status. What else happens depends on the `Location` (`oc/http.c:646-728`), compared byte for byte as openconnect compares it:

| `Location` | Effect beyond the failed request |
|---|---|
| starts with `https://`, another host or port | the session switches host and port, closes the connection and clears the cookie jar (`oc/library.c:1021-1035`) |
| starts with `https://`, the same host and port | none |
| starts with `https://` but does not parse | none; "Failed to parse redirected URL '%s': %s" (error) |
| empty, or starting with `#` | none |
| contains `://` with another scheme, `HTTPS://` included | none; "Cannot follow redirection to non-https URL '%s'" (error) |
| a path, absolute or relative | none. `handle_redirect` sets the session's path, but `gpst_request` restores the path it saved once the request is done (`oc/gpst.c:928-946`), and `gpst_bye` does the same for the logout (`oc/auth-globalprotect.c:870-876`). The tunnel GET's path, from `<ssl-tunnel-url>`, never changes |

The engine does the same. On the main session, after a host switch, later connections go to the new host, resolved anew, with full certificate verification under the main policy against the new name. A first setup that is redirected therefore fails, and a reconnect try that is redirected to another host succeeds on the next try against that host. A redirect on a background connection only fails that background run (§3.10), as it changes only openconnect's session copy (`oc/gpst.c:1844-1915`).

**XML or error** (`gpst_xml_or_error`, `oc/gpst.c:214-356`), after the status. The engine ports its branches in their order:

| Answer | Result |
|---|---|
| no body | `Invalid`, "Empty response from server" (error) |
| root `<response status="error">` with an `<error>` child | the error text, by the table below |
| root `<response status="error">` without one | `Invalid` |
| root `<prelogin-response>` whose `<status>` is not `Success` | its `<msg>`, by the same table; without a `<msg>`, `Invalid` (`oc/gpst.c:280-297`) |
| root `<prelogin-response>` with `<status>` `Success`, or without a `<status>` | the request's own parser, as for any other root |
| root `<challenge>` | `Invalid`: no request of the tunnel takes a challenge |
| root `<html>` | the text of its `<body>` is read as JavaScript, below; without a `<body>`, `Invalid` |
| not XML | read as JavaScript |
| any other root | the request's own parser: getconfig and the HIP check need `<response>` and give `Invalid` otherwise; the HIP report and the logout have none and accept any such document (`oc/gpst.c:1243`, `oc/auth-globalprotect.c:884`) |

A document that the request's parser refuses logs "Failed to parse XML server response" (error), without the body.

**JavaScript** is `parse_javascript` (`oc/gpst.c:142-211`): `var respStatus = "..."`, `var respMsg = "..."` and `thisForm.inputStr.value = "..."`, separated by `;` and white space, with nothing after them. The message is decoded as a JSON string, as openconnect's build with JSON support decodes it (`oc/gpst.c:108-133`).

- `Error`: the message is logged at error, and the result is `Invalid`. openconnect returns 1 there (§3.17, row 20).
- `Challenge`: `Invalid`, with the message at debug.
- Anything else: `Invalid`, with "Failed to parse non-XML server response" (error). Only the answer's length is logged; openconnect logs the answer at debug.

**Error texts,** from `<error>` or from a prelogin `<msg>`, compared exactly (`oc/gpst.c:334-350`):

| Text | Result | Logged |
|---|---|---|
| "GlobalProtect gateway does not exist", "GlobalProtect portal does not exist" | `NoSuchGateway` | at debug |
| "Invalid authentication cookie", "Portal name not found", "Valid client certificate is required", "Allow Automatic Restoration of SSL VPN is disabled" | `Refused` | at error |
| any other | `Invalid` | at error |

For getconfig, a body that is exactly `errors getting SSL/VPN config` gives `Refused` (`oc/gpst.c:982-984`).

**Leniency.** openconnect parses with libxml2 and `XML_PARSE_RECOVER` (`oc/gpst.c:245-247`). The engine parses strictly, as every gpapi parser does, with `xml` 1.x (xml-rs, the parser under gpapi's xmltree), through an iterative tree builder that refuses more than 256 levels. A body that declares a DTD, `<!DOCTYPE` or `<!ENTITY` in any case and anywhere in it, is not XML (§3.17, row 21). xml-rs drops a leading byte-order mark itself. Before the engine gives up, it makes one recovery pass, linear in the body, then parses again. The pass makes text of what cannot be markup, wherever it stands:

- An `&` becomes `&amp;`, unless it starts one of the five predefined references or the number of a character that XML allows. `&nbsp;` therefore stays readable as text; libxml2 drops it.
- A `<` that starts no whole tag before the next `<` becomes `&lt;`, as in `a < b` or `<help@example.com>`. A `]` becomes `&#93;`, since `]]>` may not stand in a text.
- Bytes that are not in the encoding become U+FFFD, and characters that XML does not allow are dropped. The encoding is UTF-8 unless the declaration names ISO-8859-1. Of US-ASCII and windows-125x the pass reads the ASCII characters, all that an address, a number or a key has.
- Comments and processing instructions go. So does an XML declaration, which xml-rs reads only in its exact form and at the very start of the body. A CDATA section becomes text.

A body that still fails counts as not XML: unless it is the JavaScript form, it is `Invalid`, logged with its length and no content. §3.17, row 27, lists what the pass leaves alone. The real-gateway stage checks a real document first (§8.11).

### 3.5 Gateway answers and the settings

`codec::xml::getconfig` follows `gpst_parse_config_xml` (`oc/gpst.c:518-868`).

**The document.** The root must be `<response>`. Children are read in document order, and a later one overrides an earlier one.

**Addresses and lifetime:**

- `ip-address`; `ip-address-v6` unless IPv6 is off; `netmask`; `mtu`.
- `lifetime`, `user-expires` or `user_expires`, the two `lifetime-notify-*` elements, and `disconnect-on-idle` (`oc/gpst.c:552-578`). `Settings` carries all of them, for the session's end and its warning in the `SessionReport`.

**Tunnel:**

- `ssl-tunnel-url` sets the path of the tunnel GET, used as given, as openconnect uses it (`oc/gpst.c:578-583`). A value other than `/ssl-tunnel-connect.sslvpn` logs "Non-standard SSL tunnel path: %s" (info). A configuration without the element keeps the path in use. The engine's one check: a value with a space or a control character, which would break the request line, is `Invalid` (§3.17).
- `timeout` feeds the rekey schedule (§3.11). The engine logs openconnect's "Tunnel timeout (rekey interval) is %d minutes." (`oc/gpst.c:584-589`). Without the element there is no `<timeout>` rekey, as `oc/gpst.c:541` resets it for each configuration. Its value, like `lifetime`, is read as `atoi` reads it, so text that is not a number reads as 0.
- `gw-address` and `gw-address-v6` set the probe target; `0.0.0.0` is allowed.

**DNS and routes:**

- `dns` and `dns-v6` share one list of at most 3, without duplicates.
- `wins` holds at most 3.
- The members of `dns-suffix` are joined with spaces.
- The four route lists are prepended, so openconnect's reversed order is kept (`oc/gpst.c:655-675`).

**ESP** (`<ipsec>`, read only while ESP is not disabled, `oc/gpst.c:676-711`):

- `udp-port` gives the UDP target: the main connection's peer address with that port. A first configuration without it has no target, so its keys are not usable and the tunnel is TLS only. A later configuration without it keeps the previous target, address and port, as openconnect keeps `dtls_addr` (`oc/ssl.c:1157-1191`).
- SPIs are hex, read as `htonl(strtoul(s, NULL, 16))` reads them (`oc/gpst.c:687-688`): leading white space, an optional sign, an optional `0x`, then hex digits up to the first other character. A value beyond 32 bits keeps its low 32 bits, as the conversion to 32 bits does. openconnect logs nothing there; the engine logs it once as a warning (§6.1), which never becomes the last error line.
- Keys follow `xml_to_key` (`oc/gpst.c:429-450`), including its leniency on hex. `<bits>` must be a multiple of 8, and the byte count must match it. Each of the four keys must pass on its own and hold at most 64 bytes, the size of openconnect's key buffers; otherwise the keys are not usable (§3.17, row 19).
- **Key lengths.** Each key is used with its own length. An encryption key longer than the cipher's key is cut to it, as GnuTLS takes only the cipher's key size from the buffer (`oc/gnutls-esp.c:54-57`); with GCM the 4 bytes after the key are the salt. A shorter one is zero-filled to the cipher's length, as openconnect's zeroed buffer gives on first use, and logged once at debug, like the missing GCM salt (§10). MAC keys are used per direction at their own length; HMAC zero-pads a short key anyway, so this gives openconnect's MAC wherever openconnect's own keying can match the gateway (§3.17).
- The keys are usable only with a known `enc-algo` and an encryption key, plus, except for GCM, a known `hmac-algo` and its key.
- The SA of the previous configuration is gone. A packet under its SPI is no longer accepted (P0018, `oc/gpst.c:681-682`).
- An `ipsec-mode` other than `esp-tunnel` logs "GlobalProtect config sent ipsec-mode=%s (expected esp-tunnel)" at error, with `cause: true` (`oc/gpst.c:693-694`). Any other child of `<ipsec>` is ignored without a line.

**First configuration without usable keys.** When the first configuration of an attempt brings no usable ESP keys, ESP stays off for the whole attempt. Later configurations that do bring keys are ignored. That is what openconnect does: after the first setup, `connect_gateway` calls `openconnect_setup_dtls`, which fails without keys, and then `openconnect_disable_dtls` (`crates/openconnect/src/ffi/vpn.c:511-512`).

**NLB.** `hs-key`, `enc-hs-key` and `tunnel-opaque` say that the gateway sits behind a network load balancer (`oc/gpst.c:715-729`). §3.18 has the rules.

**Other elements,** as openconnect handles them (`oc/gpst.c:569-573`, `:617-629`, `:730-758`):

- `quarantine` other than `no` logs "WARNING: Config XML contains <quarantine> tag with value of "%s". VPN connectivity may be disabled or limited." at debug.
- `connected-gw-ip` that differs from the connected peer address logs openconnect's "Config XML <connected-gw-ip> address (%s) differs from external gateway address (%s). ..." at debug.
- `valid-period`, `default-gateway` and `in-tunnel-gw-cert-chksum` serve only NLB (§3.18) and bring no line. On their own they do not make a gateway NLB, in openconnect either.
- The elements of openconnect's ignore list (`:739-749`) are ignored without a line.
- Any other element whose name contains a `6` logs "Potential IPv6-related GlobalProtect config tag <%s>: %s" at error, with `cause: true`, so that it can become the last error line as in openconnect; any other unknown one logs "Unknown GlobalProtect config tag <%s>: %s" at debug.

**ESP target** (`oc/gpst.c:810-838`):

1. `gw-address-v6`, when the client got an IPv6 address;
2. else `gw-address`, when the client got an IPv4 address;
3. else, with NLB, the VIP candidate of §3.18, when the client got an IPv4 address (`oc/gpst.c:827-836`), with "ESP magic initialized from NLB virtual IP pending tunnel control" (info);
4. else none, and the tunnel is TLS only, with openconnect's error line.

**Applying a configuration** (`settings.rs`):

1. **No address at all** gives `Invalid` (`oc/library.c:663-681`).
2. **On a reconnect or a rekey,** a different IPv4 address, IPv4 netmask, IPv6 address or IPv6 netmask gives `Refused` (`oc/library.c:684-717`). With NLB, the address of the previous getconfig is no change either, nor is the VIP the gateway gave last (§3.18, N5). Routes and DNS may change, but the reported `Configuration` and the script environment stay those of the first setup.
3. **MTU,** computed at the first setup only, when `<mtu>` is 0: with an SA, `esp_calculate_mtu` (`oc/esp.c:36-44`); without, the TLS calculation, `calculate_mtu` with `TLS_OVERHEAD` of 5 bytes (`oc/gpst.c:1002`, `oc/openconnect-internal.h:375`). Both take the user's MTU as the payload budget when it is set, else the main connection's `PathInfo` (for TLS the MSS when it is known; otherwise, and always for ESP, the path MTU, raised to at least 1280, less the TCP or UDP and IP headers), and then subtract the transport's overhead (`oc/mtucalc.c:42-120`). A gateway `<mtu>` other than 0 is used as given. Later configurations keep the first MTU (`oc/library.c:717-720`). With `no_dtls` the engine has no SA, so it takes the TLS calculation, where openconnect sizes for ESP (§3.17, row 1).
4. **DPD:** `dpd` is the forced value, else 10 s, and `keepalive` equals `dpd` (`oc/gpst.c:788-792`). A forced value of 1 becomes 2, as `openconnect_set_dpd` raises it so that `dpd/2` is not 0 (`oc/library.c:1303-1310`); 0 means not forced.
5. **Rekey:** the rekey schedule restarts from this configuration (§3.11).

### 3.6 Transport

**Entering `Probing`** (`esp_setup`, `oc/esp.c:124-151`). This happens at a setup or reconnect that installed an SA:

1. `OpenUdp` from the main connection's local address (P0009). If that bind fails, the socket stays unbound.
2. The probe counter is set to 0 (P0020, `oc/esp.c:142-146`), so the probes of the previous keys cannot use up the repeats.
3. A burst of three probes goes out with ICMP sequence numbers 0, 1 and 2.
4. Any background work stops (`oc/gpst.c:2374-2377`).

Three other ways into `Probing` run none of these steps: ESP dead peer detection and a lossy verdict (below), a receive error (below) and a pause (§3.13). They keep the SA and the probe counter, close the socket, and leave the next probe to the rules that follow. That probe opens a new socket from the last local address of the main connection, or unbound if that address is gone.

With NLB, each place in this section and in §3.8 that sends a probe makes a probe call of §3.18 instead, which may send a control request, a keepalive or nothing. The rules, the counter and the times below are otherwise the same.

**While `Probing`,** three rules apply. `attempt_started` is the time of the configuration that brought the keys, or of the last new attempt. Rules 1 and 2 exclude each other: the first of them that matches applies (`oc/esp.c:444-470`).

1. **Repeats.** If the probe counter is at most 5 and 1 s has passed since `esp_last_tx`, the counter goes up by one and a probe with that sequence number goes out. `esp_last_tx` is the time of the last ESP transmission: the burst, a probe of rule 1 or 2 whether or not it left, or a data packet that left (`dtls_times.last_tx`, `oc/esp.c:58`, `:469`, `:595`). DPD and health probes raise the counter but do not set `esp_last_tx`. The counter stands at 2 after the burst, so its repeats carry sequence numbers 3 to 6.
2. **New attempt.** Else, from `attempt_started + 60 s` on: the counter is set to 1, `attempt_started = now`, and a probe goes out.
3. **Fallback.** From `attempt_started + 5 s` on, or at once after a lossy verdict, the tunnel falls back to TLS (`oc/gpst.c:2414-2433`).

Rule 3 is a check of its own. It runs after rules 1 and 2 in every `handle`, whether or not one of them sent a probe, as `gpst_mainloop` runs after `esp_mainloop` (`oc/mainloop.c:234-241`). One `handle` can therefore send a probe and fall back. Data packets that arrive over ESP are delivered in `Probing` too.

**A probe answer:**

1. The data plane goes to `Esp`.
2. The main connection closes, with "ESP tunnel connected; exiting HTTPS mainloop." (`oc/gpst.c:2384-2399`).
3. ESP health starts (§3.8).
4. The queued packets go out over ESP.

**In `Esp`,** dead peer detection runs `keepalive_action` with `dpd` (`oc/esp.c:473-490`, `oc/mainloop.c:476-520`):

- A probe goes out at `last_rx + dpd`, and again `dpd/2` after an unanswered one. `dpd/2` is openconnect's integer division of whole seconds (`oc/mainloop.c:498`), so DPD 3 repeats after 1 s, not 1.5 s.
- Dead means `now > last_rx + 2*dpd`. Then the health records the failure, `CloseUdp` goes out, and the data plane goes back to `Probing`, where rules 1 to 3 run in the same `handle` (`oc/esp.c:438-470`).
- A lossy verdict (§3.8) does the same, with the immediate fallback.
- **A receive error** (`UdpError`, ECONNREFUSED from an ICMP port unreachable included) follows `oc/esp.c:252-273`:
  1. "ESP receive error: %s" (error), `CloseUdp`, and the data plane goes back to `Probing` with the same SA and probe counter.
  2. The health records no failure: `failed()` does not run, so there is no "ESP carried the tunnel" line, and the later `replaced()` cannot disable ESP.
  3. Rules 1 and 2 are skipped in that `handle`, because `esp_mainloop` returns before its probe block. Rule 3 applies at once. Once `attempt_started + 5 s` has passed, which after ESP carried the tunnel is nearly always, the tunnel falls back to TLS in the same `handle`, and ESP returns only with the next configuration. Within those 5 s, the rules apply from the next `handle` on, and the next probe opens a new socket. Until then `poll_deadline()` gives rule 3 and, while the device is not up, 1 s after the error: openconnect's main loop sleeps with the timeout of that rule alone, but never longer than 1 s before it has a device (`oc/mainloop.c:200-205`). So ESP still comes up when the gateway's UDP port opens a moment after the first probes. Pings, or anything else that wakes the core, bring the next `handle` sooner.

  A receive error in `Probing` does the same: the socket closes, rule 3 still applies in that `handle`, and rules 1 and 2 go on from the next one, whose first probe opens a new socket. The engine reproduces openconnect here, `switches` and `time_to_tls` included: one ICMP error moves openconnect to TLS until the next configuration, and so it moves the engine. Retrying ESP with the same keys instead is a later experiment (§9).
- The HIP and rekey timers run as §3.10 says. openconnect's ESP rekey timer ("Rekey not implemented for ESP", `oc/esp.c:476-478`) never fires for GlobalProtect and is not ported.

**Fallback to TLS** (`gpst_connect`, `oc/gpst.c:1016-1131`):

1. The data plane goes `Off`, and the core reports `Tls`. The SA is retired here, with `CloseUdp`: openconnect reads no ESP during the blocking GET either, and starting the TLS tunnel or the next configuration ends the keys in any case (`oc/gpst.c:1116-1124`). The error line is "Failed to connect ESP tunnel; using HTTPS instead.".
2. **The tunnel GET goes on the main connection when it is still open,** which it is during the first 5 s after a setup: the setup's getconfig and HIP check ran on it, and only an ESP that came up closes it. openconnect's `openconnect_open_https` returns at once while a connection exists (`oc/gpst.c:1039`, `oc/gnutls.c:2261-2262`). A connection that closed meanwhile is replaced by a new one, under the keep-alive rule of §3.4. After ESP ran, the main connection is gone, so the GET opens a new one.
3. The GET runs under the 30 s exchange deadline (`oc/gpst.c:1035-1038`).
4. On `START_TUNNEL`:
   - the data plane goes to `Tls { conn }`;
   - `last_rx = last_tx = now`;
   - the health's `replaced()` runs (§3.8).
5. On failure: `OutOfReach` starts a reconnect; any other failure quits with "GPST connect failed" (`oc/gpst.c:2598-2606`).

**The tunnel GET** (`codec::tunnel_get`):

- **The request** is `GET <path>?<user and authcookie, raw, in cookie order> HTTP/1.1\r\n\r\n`, as one record (`oc/gpst.c:1047-1056`). With NLB, `&install=yes`, `&preferred-ip=` and `&preferred-ipv6=` follow the cookie fields, the last two with the client's current addresses and only when set (`oc/gpst.c:1047-1053`). `append_opt` writes them (§3.3), so unlike the cookie fields their values are URL-encoded, with lowercase hexadecimal: `&preferred-ipv6=2001%3adb8%3a%3a8` (`oc/auth-common.c:143-156`, `oc/textbuf.c:138-149`).
- **The answer,** read incrementally:
  - The first 12 bytes equal to `START_TUNNEL` mean success. Bytes after them feed the GPST decoder; openconnect drops them.
  - A line that starts with `HTTP` is read up to CRLF. Status 502 gives `Refused`; any other gives `Invalid` (`oc/gpst.c:1098-1110`).
  - A line that starts with `110 ` is the NLB form of `START_TUNNEL` (§3.18), within the same 512 bytes.
  - Anything else, or 512 bytes without a decision, gives `Invalid`. Only the length is logged; openconnect logs the bytes.
- **EOF** before any byte gives `GatewayClosed` ("Gateway disconnected immediately after GET-tunnel request"). EOF later gives `OutOfReach`.

**In `Tls`:**

- **Framing.** `codec::gpst::FrameDecoder` decodes a byte stream: a 16-byte header with the magic `1a2b3c4d`, the ethertype, the length, `01 00 00 00` and four zero bytes (`oc/gpst.c:2455-2526`, `:2653-2665`).
  - Each frame sets `last_rx`.
  - Ethertype 0 is a keepalive answer.
  - 0x0800 and 0x86DD carry data for the tun.
  - A bad magic or any other ethertype quits with "Unknown packet received".
  - Header bytes 8 to 15 that differ from the expected ones are only logged at debug.

  openconnect reads one frame per TLS record and skips a record whose length disagrees with its header. rustls does not expose record boundaries, so the engine cannot do that; for a gateway that sends one frame per record, both give the same frames. The engine sends one frame per record.
- **Timers** (`oc/gpst.c:2609-2650`): DPD at `last_rx + dpd`, then every `dpd/2` in whole seconds, as in `Esp`, and dead at `now > last_rx + 2*dpd`. The keepalive frame goes out at `last_tx + keepalive`, unless data waits, which then goes instead.
- **A stalled write** does not stop dead peer detection. Death at `last_rx + 2*dpd` still applies, as `ka_stalled_action` keeps it (`oc/mainloop.c:457-473`). DPD frames then queue behind the unwritten data. A rekey that falls due during a stall is prepared beside the tunnel like any other (§3.10). openconnect instead rekeys at once there, as a reconnect without a background run, because `ka_stalled_action` returns `KA_REKEY` straight to `do_rekey` (`oc/gpst.c:2541-2549`). The core does not track write stalls, so it has one rekey path; the difference is in §3.17.
- **Reconnect triggers:** DPD death, `TlsClosed` on the tunnel connection (an EOF, a read error or a write error), and the rekey.

**The queue.** While the data plane is `Off` or `Probing`, tun packets wait in a queue of at most 32 (`oc/mainloop.c:75-80`). Then `accepts_tun()` turns false and the driver stops reading the tun. The queue drains through the first transport that carries packets.

**Before the device is up.** openconnect brings the device up, its scripts included, before it reads the tunnel for the first time, over TLS or ESP (`oc/mainloop.c:220-241`, `oc/library.c:1844-1884`). What the gateway sends meanwhile waits in the socket, and none of it is lost. The core runs the scripts beside the tunnel, so it keeps those packets itself:

- A packet that comes before the connect script is done waits, one that came in the read of `START_TUNNEL` included. All of them go to the device in order, right after `Event::TunnelUp`, also when the tunnel's connection is gone by then. An end of the session drops them.
- From 64 KiB on, the room around each packet included, `accepts_data()` is false and the driver leaves the rest in the socket (§2.7). Beyond that bound the core keeps only what the reads under way bring.
- While `accepts_data()` is false, nobody hears the gateway's answers, so the tunnel's timers stand still, those of ESP with its probes and its fallback included. They start again when the device is up.

### 3.7 ESP data path

The client offers exactly openconnect's list: `enc-algo=aes-256-gcm,aes-128-gcm,aes-128-cbc,` and `hmac-algo=sha1,` (`oc/gpst.c:882-883`). It accepts every suite of §1.3.

**Sending: `Outbound::seal(packet, next_header, rng, lines)`** (`oc/esp.c:153-205`), which takes the core's `Rng` and log lines since the SA owns neither:

1. **Next header** is 41 when the first nibble of the packet is 6, else 4. Probes pass it explicitly.
2. **Sequence numbers** start at 1 for each SA (`oc/esp.c:690-692`). Internally the counter is a u64.
3. **Exhaustion:**
   - At 2^32 - 2^20, the core asks for a rekey, whatever the policy says. The log line gives the reason "ESP sequence numbers used up".
   - At 2^32 - 1, no more ESP goes out, and the tunnel falls back to TLS.

   openconnect wraps silently, and the gateway's replay window then drops every packet (`oc/esp-seqno.c:55-58`).
4. **CBC:**
   - Padding is `1, 2, ..., padlen` with `padlen = 15 - ((len + 1) % 16)`.
   - Encrypt, then MAC over `SPI | SEQ | IV | ciphertext`, truncated to 12 bytes for MD5 and SHA-1 and to 16 for SHA-256 (`oc/esp.c:658-661`).
   - The IV chains as in the GnuTLS build that runs today. The first IV is random per SA. Each next one is the AES encryption, in the continuing CBC chain, of the first 16 bytes of the full MAC output, which gives `AES_k(MAC[0..16] XOR C_last)` (`oc/gnutls-esp.c:410-416`). The OpenSSL build of openconnect differs here (`oc/openssl-esp.c:404-405`); the engine follows the build gpservice links. The IV stays unpredictable without the key, and consecutive packets match openconnect's golden vectors byte for byte.
5. **GCM:**
   - `padlen = (16 - ((len + 2 + 8) % 16)) % 16`.
   - The nonce is the 4-byte salt from the key's tail, followed by the 8-byte IV.
   - **The IV is 8 fresh bytes from the core's `Rng` for every packet,** as openconnect draws them (`oc/esp.c:175-179`). If the `Rng` fails, the packet is dropped with openconnect's "Failed to generate ESP GCM IV" (error) and does not count as sent.
   - The AAD is `SPI | SEQ`.
   - The tag is truncated to the suite's ICV, and no extra HMAC is added.

A `Packet` has headroom for the 24-byte header and tailroom for 81 bytes (`oc/esp.c:687-688`), so sealing happens in place.

**Receiving: `Inbound::open`,** in P0018's order (`oc/esp.c:207-221`):

1. **Length.** A datagram no longer than the header plus the ICV or MAC is dropped silently (`oc/esp.c:296-297`).
2. **SPI.** Only the current inbound SPI is accepted. Anything else counts as `unknown_spi`, with `last_unknown_spi`, and is dropped. No old SA is kept after a new configuration (P0018).
3. **Authentication,** in constant time (§7.2):
   - CBC: `Mac::verify_truncated_left` over header and ciphertext, then decryption with the IV from the wire. A ciphertext that is not a whole number of blocks is `forged`.
   - GCM: detached in-place decryption, which checks the tag in constant time.

   A failure counts as `forged`, and the replay window is not touched.
4. **Replay.** `ReplayWindow::accept(seq)` is an exact port of `verify_packet_seqno` (`oc/esp-seqno.c:32-141`), and replay protection is always on (`oc/gpst.c:540`). A failure counts as `stale`.
5. **Trailer.** Next header 4, 41 or 5 (LZO, below) is accepted; anything else counts as `malformed` and is dropped. CBC pad bytes must be `1..padlen` (`oc/esp.c:384-392`), for any `padlen` up to 255, as RFC 4303 lets a sender pad beyond a block. GCM pad bytes are not checked, as openconnect does not check them. `padlen + 2` must fit, with a byte of the packet before it (`oc/esp.c:370-383`). `Inbound::report` gives openconnect's error line for the first malformed packet of each kind of an SA (§3.17, row 11).

**On success:**

1. `esp_last_rx = now`.
2. The packet is a probe answer when it passes `gpst_esp_catch_probe` (`oc/gpst.c:3001-3034`), by the family of the probe address:
   - IPv4: at least 21 bytes, version 4, protocol 1, the probe address as source, type 0 (echo reply) at `4*IHL`, and the probe payload at `4*IHL + 8`, all within the packet;
   - IPv6: at least 41 bytes, version 6, next header 58, the probe address as source, type 129 (echo reply) at byte 40, and the probe payload at byte 48, all within the packet.

   Bytes after the payload are allowed. The id, the sequence number, the checksums and the destination are not checked.
3. The health records the packet (§3.8).
4. In `Probing`, an answer establishes ESP.
5. **LZO.** A packet with next header 5 that is no probe answer is decompressed (`esp::lzo`, `oc/esp.c:412-430`) into at most `max(2048, mtu + 256)` bytes, and never more than the 65535 of an IP packet (`esp::mtu::receive_mtu`). `Inbound::open` therefore gives the packet as it came, and `Inbound::unpack` turns it into the data packet. The whole payload must be used up. Otherwise the packet counts as `malformed` instead of taken and is dropped, with "LZO decompression of ESP packet failed" (error) for the first one of an SA, as in step 5 above. The health of step 3 has counted it by then, as in openconnect.

   openconnect's decoder reads the bytes of an instruction without looking for the end of the stream (`GETB`, `oc/lzo.c:35`, `:55-59`). So the trailer can complete an end marker cut short, for example with a pad length of 0 for its last byte. `esp::lzo` therefore gets the 3 bytes behind the stream too: more cannot play a part, as the next copy finds the end.

   The client asks for no compression, and openconnect names Juniper as the sender of such packets (`oc/esp.c:350-351`), but openconnect takes them from a GlobalProtect gateway too, so the engine does.
6. A data packet becomes `WriteTun` once the device is up. It waits while the device comes up (§3.6), and is dropped before that, while the first probes are out (`oc/mainloop.c:249-253`).

**Probes** (`oc/gpst.c:2731-2801`, `:2873-2905`):

- The payload is 16 bytes for CBC and 48 for GCM. With NLB it is 56 bytes for both, GCM's 48 followed by `10` to `17` (`oc/gpst.c:2897-2905`, `:3006-3014`).
- IPv4: id 0x4747, DF set, TTL 64, ICMP id 0x4747.
- IPv6: hop limit 128, a random 16-bit id.
- The source is the client's address of that family, read as `inet_addr` and `inet_pton` read it (`oc/gpst.c:2758`, `:2789`). An IPv6 address with a prefix length does not parse, so its probes come from `::`, as openconnect's do.
- The ICMP sequence number is the probe counter, which the bring-up, DPD and health probes share (`oc/gpst.c:2894`).

### 3.8 ESP health (P0020)

`esp::health::EspHealth` ports `struct gp_esp_health` and its functions (`oc/gpst.c:2149-2351`), with the constants of §2.5 and the core's `Time`.

| Method | Ports | Called |
|---|---|---|
| `started` | `gpst_esp_started` (`:2185-2194`) | at a probe answer that establishes ESP |
| `sent` | `gpst_esp_sent` (`:2196-2204`) | after every data packet that left over ESP; probes do not count |
| `received` | `gpst_esp_received` (`:2207-2232`) | after every authentic packet, in every state |
| `poll` | `gpst_esp_lossy` (`:2234-2293`) | in `Esp`, after the DPD check, as in `esp_mainloop` (`oc/esp.c:497-500`) |
| `failed` | `gpst_esp_failed` (`:2302-2323`) | at ESP DPD death (lossy = false) and at a lossy verdict (lossy = true) |
| `new_keys` | `gpst_esp_new_keys` (`:2326-2336`) | after every successful reconnect; only the rekey passes `rekeyed = true` |
| `replaced` | `gpst_esp_replaced` (`:2339-2351`) | after every successful fallback to TLS |

- **`poll(now)`** returns `None`, `Probe` or `Lossy`.
  - On `Probe`, the core sends a probe and reports whether it left the machine, by the synchronous rule of §2.7. A probe that did not leave does not count (`oc/gpst.c:2279-2281`).
  - `deadline()` gives the next probe time while probing. Otherwise it gives the window's end only once the window holds at least 5 sends. A window with fewer sends arms no timer, as `gpst_esp_lossy` arms none (`oc/gpst.c:2240-2247`). It is judged at the first `poll` after its end, whenever an input or another timer brings one, and sends made after its nominal end until then still count in it. The core takes `deadline()` into `poll_deadline()` only in `Esp`, where `poll` runs. `failed()` ends the window, but a rekey, a pause and a receive error leave `Esp` without telling the health.
- **Counting sends.** The core counts a send at seal time with `sent`, and takes it back with `unsent` on `UdpSendFailed`.
- **Probes that left.** After `Probe`, the core reports a probe that left the machine with `probe_left`. A probe call that sent an NLB control request, a restoration keepalive or nothing (§3.18) is no probe.
- **Drops.** `dropped` counts the datagrams the inbound SA dropped with an unknown SPI, as forged or as stale, for the failure report, as openconnect's `gp_esp` counts them (`oc/esp.c:207-221`, `:318-324`). Short and malformed ones are not counted there.
- **`answers_probes`** is set by a probe answer on an established tunnel more than 5 s after ESP started (`oc/gpst.c:2216-2218`). It is never reset within an attempt, as in openconnect. Without it a gateway is left to dead peer detection (`oc/gpst.c:2271-2276`). That rule explains openconnect's `loss-spi` baseline (§8.5).
- **One silence is forgiven** (`oc/gpst.c:2220-2225`).
- **Until the next login.** `replaced()` can set `esp_disabled` with "ESP failed soon after a rekey, while HTTPS works; using HTTPS until the next login". It does so when ESP failed within 10 minutes of a rekey, either lossy or for the second time. That needs a rekey, so under the policies `lifetime` and `off` it does not trigger while no rekey happens (§3.11).

The log lines of `oc/gpst.c:2240-2323` are kept word for word (§6.3).

### 3.9 HIP

**The check, in every setup** (`oc/gpst.c:1205-1260`):

1. `POST /ssl-vpn/hipreportcheck.esp` with `client-role=global-protect-full&<cookie>&client-ip=..&client-ipv6=..&md5=..`. The addresses go in only when set (`oc/gpst.c:1213-1240`).
2. The answer `<hip-report-needed>no` means done, and `yes` means a report is needed. Anything else is `Invalid` (`oc/gpst.c:1133-1155`).
3. **No wrapper configured:** openconnect's "Gateway requested a HIP report, but HIP reporting is not configured. VPN connectivity may be disabled or limited without HIP report submission." at error, with `cause: true`, at the first setup only, and done (`oc/gpst.c:1743-1749`).
4. **With a wrapper:** `RunHip { args }`, under a 60 s core timer that sends `Abandon` when it runs out. The arguments are those of `oc/gpst.c:1563-1588`:

   ```
   --client-version V --client-os Linux|Windows|Mac --os-version O [--host-id H]
     --cookie <portal, user, domain, computer, preferred-ip, preferred-ipv6 only>
     [--client-ip A] [--client-ipv6 A6] --md5 M
   ```

   `authcookie` and `persistent-cookie` never appear on a command line (P0008). The output must be non-empty, free of NUL and at most 1 MiB.
5. `POST /ssl-vpn/hipreport.esp` with `client-role=global-protect-full&<cookie>&client-ip=..&client-ipv6=..&report=<append_opt-encoded XML>`. Any XML answer that is not an error counts as success: "HIP report submitted successfully.".

**The csd token** is computed once per `Core` (`oc/gpst.c:1173-1200`). It is the lowercase hex MD5 of the raw cookie bytes without `authcookie`, `preferred-ip` and `preferred-ipv6`, the remaining fields joined by `&` in cookie order (`filter_opts`, `oc/gpst.c:82-105`). gpapi's `build_csd_token` re-encodes the cookie (`crates/gpapi/src/hip.rs:147-155`) and is not used.

**Wrapper failures:**

| Error | Failure |
|---|---|
| timeout | `Invalid` (-EINVAL). The collection gives -ETIMEDOUT, which P0016 turns into -EINVAL, "That was the script, not the gateway" (`oc/gpst.c:1755-1756`), so a slow wrapper never counts as an unreachable gateway |
| over 1 MiB | `HipTooBig` (-E2BIG) |
| non-zero or abnormal exit, a wrapper or a home directory that is not there included; empty output, a NUL | `Invalid` (-EINVAL) |
| spawn failure, which is one of `/bin/sh` (§7.4) | `Invalid`; openconnect gives -EPERM for a failed `pipe` or `fork`, which would end the session as a refused cookie |

No wrapper failure is ever `OutOfReach`. In the background check of §3.10 every one of them counts as "any other".

**The schedule** (`timers::Schedule`): due at `last + interval`, 3600 s by default. When it fires, `last = now`, as `trojan_check_deadline` does. Each setup sets `last = now`, so every reconnect restarts it. An interval of 0 gives the default.

How the wrapper process starts, with its user, group and descriptors, is in §7.4.

### 3.10 Work beside the tunnel (P0017, P0019)

**State:** at most one `Background`, with a connection of its own, a copy of where the session is (host, address, cookies), its purpose and its step; the two schedules; and the "failed once" flag. A run's cookies and a redirect it follows go with it, as openconnect's session copy does.

**When the core checks.** Never in `Probing` or `Off`. The order differs by transport, as in `gpst_mainloop`:

- **In `Esp`,** after ESP's dead peer handling and health poll, since `esp_mainloop` runs first. The rekey timer is read, then the background check runs with its result (`oc/gpst.c:2401-2402`).
- **In `Tls`,** after the frames read and the write, but before the DPD and keepalive check. The background check runs first without the rekey (`oc/gpst.c:2567`), so a finished run is handled before a dead peer in the same `handle`. Then `keepalive_action` reads the rekey timer first and DPD after it, and a due rekey joins or starts the run through a second check (`oc/gpst.c:2609-2612`).

Each check follows `background_action` (`oc/gpst.c:2030-2082`):

1. `rekey_due` is the rekey timer's result, `rekey.poll(now)`, which fires once and sets `rekey.last = now`. In `Esp` it is read before the check; in `Tls` the first check passes false, and only a due rekey brings the second one.
2. **No run yet, and a rekey or a HIP check is due:**
   - open a background connection to the main connection's peer address, with `VerifyPolicy::KnownKey` of the session's key (§3.16);
   - run the HIP steps of §3.9 on it;
   - log "GlobalProtect rekey due; preparing it beside the tunnel" or "GlobalProtect HIP check due; doing it beside the tunnel".
3. **A run exists:** `background.rekey |= rekey_due`. A HIP-only run in flight becomes the rekey preparation.
4. **The run finished:**

| Purpose | Result | Then |
|---|---|---|
| rekey | success | the attempt-reconnect script, if the tun is up, while the tunnel still carries packets (§3.17, row 36); then the reconnect of §3.12 with `rekeyed = true` on this connection, or on a new one if it closed meanwhile |
| rekey | failure | close the connection, then the reconnect with `rekeyed = true`, which opens a new connection |
| HIP | success | "GlobalProtect HIP check done"; the "failed once" flag clears |
| HIP | `Refused` or `BadCredentials` | "HIP check or report failed", quit with a logout (`oc/gpst.c:2067-2068`, `:2405-2412`) |
| HIP | `OutOfReach` | the "failed once" flag clears; retry in 60 s, without a limit |
| HIP | any other, while "failed once" is clear | set "failed once", retry in 60 s |
| HIP | any other, while "failed once" is set | quit as above (`oc/gpst.c:2069-2081`) |

So an out-of-reach failure between two other failures resets the count: the sequence other, out of reach, other retries each time, as `background_action` clears `gp_background_failed` for an out-of-reach result (`oc/gpst.c:2071-2072`). Each retry logs "GlobalProtect HIP check failed; trying again in 60 seconds". A HIP wrapper failure is never `OutOfReach` (§3.9).

openconnect polls for the background result every 100 ms (`oc/gpst.c:1809`). The engine gets it as an input at once.

**Stopping the background work** (`gpst_stop_background`, `oc/gpst.c:1993-2013`): close its connection, a prepared one included, `Abandon` its HIP task, take back a script that has not started, and make the stopped work due again (`rekey.last = now - interval`, or the same for HIP). This happens on entering `Probing`, at a reconnect (except for the connection the rekey is about to take), at a pause and at the end.

**A tunnel that fails during the script of a prepared rekey** does not stop that rekey. openconnect has closed the old transport by then and never sees it fail (`oc/gpst.c:2614-2627`, `oc/ssl.c:1308-1330`). So at a dead peer, a closed tunnel connection, an ESP receive error, a lossy verdict, the last sequence number or an unknown packet, the engine logs the failure and leaves the old transport at once. The reconnect with `rekeyed = true` then goes on from that script, on the prepared connection. Over TLS this includes a run that ends in the same `handle` as a dead peer, as the check comes first there; over ESP the dead peer comes first and stops the run.

**Connections.** There is one main connection and at most one background connection, under separate `ConnId`s. The tunnel keeps carrying packets while the background connection connects, while its handshake signs on the token (§2.3) and while its first answer takes 7 s. "Beside the tunnel" is a property that the L2 invariants and scenarios check.

**What a rekey does,** in openconnect's order:

1. The old transport closes: the reconnect closes the main connection, and the setup shuts ESP down first. A ping that is on its way at that moment can be lost (§8.6).
2. getconfig, the HIP check and, when needed, the tunnel GET run on the prepared connection, where the gateway answers at once (P0017).

The rekey connection therefore carries `[hipreportcheck, getconfig, hipreportcheck]`, plus the GET on TLS (`crates/openconnect/src/vpn.rs:1156-1181`). Keeping the old transport while the new getconfig runs is a later experiment: how a gateway treats two tunnels of one cookie is unknown. A gateway that asks for a HIP report after every configuration gets a second one there, as from openconnect, and the tunnel waits for the wrapper that time.

**While the tun comes up,** the tunnel can carry packets already, so a rekey can be due and prepared. Its script waits behind the connect script, so the configuration after the first one is fetched only once the tun is up.

### 3.11 Rekey policy

`RekeyPolicy` (in tunnel-types) is chosen per attempt (§4.5). `T` is the `<timeout>` and `L` the `<lifetime>` of the latest configuration, both read as `atoi` reads them, so text that is not a number reads as 0 (§3.5). The schedule counts from that configuration. `floor` is the shortest timed rekey the engine computes, 60 s (`Limits`, §2.5).

| Policy | `tunnel.conf` | Value | Rekey due after the configuration |
|---|---|---|---|
| `Gateway` (default) | `rekey = gateway` | `T > 60` | `T - 60 s`, exactly as openconnect, without the floor (`<timeout>` 61 gives 1 s, as the compressed tests use it) |
| | | `0 < T <= 60` | `floor`, with a warning |
| | | `T <= 0`, text that is not a number, or no element | no timed rekey; a warning when the element is present |
| `Lifetime` | `rekey = lifetime` | `L > 0` | `max(L - 60 s, floor)`. `<timeout>` is not used |
| | | `L <= 0`, text that is not a number, or no element | no timed rekey; a warning when the element is present |
| `Interval(d)` | `rekey = <seconds>`, 60 to 86400 | any | `max(d, floor)`, with a warning when `d` is below it, whatever the gateway says (experiments) |
| `Off` | `rekey = off` | any | never; only a reconnect fetches new keys |

- **`Gateway`** matches `oc/gpst.c:584-589` for every `T > 60`. For `T <= 60`, a value of 0 or below included, openconnect computes a rekey interval of zero or less and rekeys on every pass of its main loop (`oc/mainloop.c:476-484`). The engine instead rekeys every `floor` for `0 < T <= 60`, and treats `T <= 0` as no timeout, the way a missing element is treated (§3.17).
- **What `<lifetime>` counts.** Whether a gateway sends the session's total lifetime in every configuration, or what remains of it, is not in the sources. openconnect reads it as counting from the configuration that carries it (`auth_expiration = now + L`, `oc/gpst.c:556-558`), and so does the engine. Both readings stay bounded:
  - total: every configuration brings the same `L`, so the rekeys come every `L - 60 s`;
  - remaining: the first rekey comes 60 s before the session's end. The configuration it fetches carries an `L` of about 60 s, so the next rekey is due a `floor` later, at the session's end, where the gateway ends the session anyway. That is one rekey more, and no shrinking series of 30, 15, 7 s.

  Each configuration logs `L`, so the #85 runs show which reading the gateway uses: the second configuration's `L` is either the same as the first, or smaller by the time between them (§8.11).
- **The floor** applies to every interval the engine computes beyond openconnect's `T - 60`. The file and a request give no `Interval` below it (§4.5, §4.8); one that comes some other way is raised to it. Tests shrink it with the other limits.
- **The exhaustion rekey** of §3.7 applies under every policy.
- **What the setting changes besides the timer:**
  - Under `Lifetime` and `Off`, ESP that fell back to TLS comes back only with the next configuration, and without timed rekeys that is the next reconnect. openconnect's `outage-rekey` baseline shows ESP returning at the next rekey (§8.5).
  - P0020's "until the next login" needs a rekey within the last 10 minutes (§3.8), so without rekeys it never triggers. A lossy ESP still falls back to TLS.
  - If `L` is at least the length of the session, `Lifetime` behaves as `Off` until a minute before the session's end.
- **The HIP schedule** does not depend on the policy.
- **Logging.** Every configuration logs openconnect's "Tunnel timeout (rekey interval) is %d minutes." plus "Session lifetime is %d minutes; rekey policy %s: next rekey in %d s" ("is not given", "no timed rekey"). Every rekey logs "Rekey %d by policy %s (%s): %d s after the start, %d s after the one before", with the reason: "timer" or "ESP sequence numbers used up". The policy reads as in `tunnel.conf`.

### 3.12 Reconnect

This ports `ssl_reconnect` (`oc/ssl.c:1308-1369`) and `do_reconnect` (`oc/gpst.c:2623-2636`).

**Triggers:** TLS dead peer; `TlsClosed` on the tunnel connection; the rekey (`rekeyed = true`); `OutOfReach` from the tunnel GET of a fallback. An ESP death is not a trigger; it goes to `Probing` (§3.6).

**Steps:**

1. Stop the background work, keeping the connection a rekey prepared. A trigger that comes during the script of a prepared rekey starts that rekey (§3.10).
2. `Close` the main connection, which on TLS is the tunnel.
3. The data plane goes `Off`. The tun stays up, and the 32-packet queue applies.
4. The budget is `reconnect_timeout`, and the interval starts at 10 s.
5. **Loop:**
   1. If the tun is up: `RunScript(attempt-reconnect)`, and wait for `ScriptDone`. The packaged script restores the gateway's host route there. A prepared rekey has run it for its first try, or waits for the run that began beside the tunnel (§3.10).
   2. Run a `SetupRun` of kind reconnect or rekey.
   3. **Success:**
      - report the transport;
      - if the tun was up when this reconnect began: `RunScript(reconnect)`, then `Event::Reconnected`, which is gpservice's `on_reconnected`, with the line "Tunnel re-established" (info). `ssl_reconnect` reads `tun_up` once, at its start, and runs the script and the callback only then (`oc/ssl.c:1313`, `:1360-1366`). A reconnect before the tun came up, such as one after a failed tunnel GET at the first fallback, fires nothing;
      - `health.new_keys(rekeyed)`;
      - with an SA, enter `Probing` with a burst.
   4. **Failure,** checked in this order:
      1. If the budget is spent, stop.
      2. On `Refused`: "Cookie is no longer valid, ending session", stop (`oc/ssl.c:1340-1343`).
      3. Otherwise: "sleep %ds, remaining timeout %ds", wait the interval, take it from the budget, and add 10 s to the interval, up to 100 s (`oc/ssl.c:1344-1356`).
6. **Stop:** the error line "Reconnect failed", then quit with "GPST connect failed" (§3.14), which logs out. The attempt ends with the last failure's code, and gpservice's own reconnect with its 600 s budget takes over (`vpn_task.rs:946-1004`).

**Interruptions:**

- A pause during the loop restarts it at once with a fresh budget, after `Event::Reconnected` and the line "Resuming after a pause; reconnecting" (§6.3). openconnect's main loop returns 0 there (`oc/ssl.c:1351-1352`), and `vpn.c` fires the callback whether or not the tun is up (`crates/openconnect/src/ffi/vpn.c:519-539`).
- A cancel quits with a logout.

**`BadCredentials`** (HTTP 512) is retried like any other failure, as openconnect does: only -EPERM ends the loop (`oc/ssl.c:1336-1356`).

**A removed smart card.** When a handshake fails in the signer and gpapi's `token_present(uri)` (`crates/gpapi/src/utils/pkcs11.rs:297`) says the token is gone, the attempt ends at once with `TokenGone` (-ENODEV). openconnect retries for its whole `reconnect_timeout` first. gpservice's own check (`vpn_task.rs:925-938`) then turns the end into `SmartCardRemoved`. A background HIP check that fails this way counts as out of reach.

**A refused PIN is never tried again,** since a card locks after a few wrong ones. gpapi holds that rule for one identity (§2.8), and the engine for a whole `Tunnel`:

- The identity is opened once per attempt, before the first connection, and serves every handshake of it, the reconnects included.
- When the token answers with `TokenErrorKind::PinIncorrect`, `PinLocked` or `PinRejected`, while the identity opens or during a signature, the `Tunnel` keeps the token's words. From then on nothing of it asks the token again: neither a later `connect()`, nor the background check, nor the logout. Signatures take turns under the same lock, so two handshakes at once give a wrong PIN once.
- The attempt ends with `PinRefused` (-EKEYREJECTED), at the first setup and at a reconnect, without another try. The line with the token's words stays the last error line (§6.6).
- A background HIP check that meets it counts as out of reach, and the tunnel goes on until the next connection it needs.
- **gpservice** builds a new link for each rebuild (`vpn_task.rs:946-1004`), and with it a new `Tunnel`, which would give the wrong PIN again. So it treats this end as final, as `TokenGone`: `Tunnel::refused_pin()`, not the code, tells it apart. The user reads that the PIN is wrong or that the card is locked, as after a refusal at the sign-in, and automatic mode gives the PIN to no other gateway.
- **The rest of gpservice** opens the card with that PIN too, through a new identity of gpapi each time. So the client of the sign-in, the ticket, the extension and the `TunnelSpec` share one `RefusedPin` (`client_identity.rs`), which also asks the tunnel that runs, and tells it (`Tunnel::refuse_pin`) what the others met, for its reconnects. Once the PIN is refused, also by the card's answer to an extension, the ticket logs out without the certificate (§4.4), an extension fails with the PIN's failure before any request, and a tunnel that ends is not built again.

### 3.13 Pause

gpservice calls `Link::pause` after a resume from sleep (`vpn_task.rs:708-750`).

| Where the attempt is | What happens |
|---|---|
| Before `FirstSetup` succeeded | close everything and end with `Interrupted` (-EINTR), `never_up` |
| In `Reconnecting` | restart the loop, as §3.12 says |
| In `Running` | the steps below |

**In `Running`** (`oc/mainloop.c:292-318`, `crates/openconnect/src/ffi/vpn.c:519-539`):

1. Stop the background work; it becomes due again.
2. Close every connection, and `CloseUdp`. "Caller paused the connection" (info, `oc/mainloop.c:314`).
3. `Event::Reconnected` at once, before the gateway answers, with "Resuming after a pause; reconnecting" (info, §6.3). `vpn.c` fires this whether or not the tun is up.
4. Then, by data plane:
   - **with an SA** (`Probing` or `Esp`): `Probing` with the same keys and `attempt_started = 0`. openconnect's pause runs no `esp_setup`, and of the ESP state it resets only `new_dtls_started` (`oc/mainloop.c:292-318`), so there is no burst, and the probe counter and `esp_last_tx` keep their values. The rules of §3.6 then apply in order, at once:
     - **rule 1 matches,** with the counter at 5 or less and no ESP transmission in the last 1 s: one probe, and rule 3 falls back to TLS in the same `handle`, since `attempt_started + 5 s` is long past;
     - **otherwise,** with ESP data sent in the last 1 s or the counter above 5: rule 2 starts a new attempt at once, since `attempt_started + 60 s` is long past too: counter 1, `attempt_started = now`, one probe, then up to 5 s of repeats, and either ESP or a fallback (`oc/esp.c:444-470`). While traffic flows this is the usual case, because any packet the tunnel sent over ESP in the second before the pause rules out rule 1.

     The first probe opens a new socket from the last local address, or unbound if that address is gone. A fallback sends the tunnel GET on a new connection, without a new configuration;
   - **`Tls` or `Off`:** a reconnect (§3.12).

**Before the first setup,** openconnect ends a paused attempt with a code that depends on the stage it was waiting in: -EIO at the handshake and at the HIP check, -EINTR at the getconfig (`crates/openconnect/src/vpn.rs:1271-1306`). The engine always gives -EINTR. gpservice treats every end before the first `Up` the same way (`vpn_task.rs:840-853`), so the code is an artefact of where openconnect's wait sits. The scenario `pause_and_disconnect_at_each_stage` therefore compares the end by class: `Cancelled` for a disconnect, a negative `Exited` for a pause.

### 3.14 Cancel, quit and logout

**Cancel before `Start` or during `FirstSetup`:** close everything, then `End { cancelled, never_up }` without a logout. gpservice logs the ticket out (`gateway_sessions.rs:59-64`). `Tunnel::disconnect()` latches, so a `connect()` after it returns `Cancelled` at once without contacting the gateway (`crates/openconnect/src/vpn.rs:206-219`).

**Quit, once the first setup succeeded.** The quit reasons are openconnect's: "Aborted by caller", "GPST connect failed", "HIP check or report failed", "Unknown packet received", "Set up tun device failed", "Client connection terminated". The steps:

1. Stop the background work.
2. `Close` the main connection, which ends a TLS tunnel.
3. **Logout** on a new connection to the session's peer address, under the main `VerifyPolicy` (`oc/auth-globalprotect.c:840-896`):
   - `POST /ssl-vpn/logout.esp`, with the whole cookie as its body, verbatim;
   - 5 s for all of it, the connect included;
   - "Logout successful." or "Logout failed." at info and error. The failure never becomes the last error line (P0014, §6.6).
4. If the tun is up: `RunScript(disconnect)`, and wait for it.
5. `End`.

A second `Cancel` during the logout does nothing. Within gpservice's stop limit (`attempt.rs:31-38`), the 5 s of the logout dominate, as with openconnect.

**On `Action::End`, the driver:**

1. aborts the connection tasks;
2. kills and reaps the HIP wrapper;
3. drops the UDP socket and the tun fd;
4. shuts the runtime down with a limit of 500 ms, so that a cancel ends within 1 s also while a signature or a lookup blocks its thread, which then ends by itself;
5. maps `End` to `ConnectEnd` (§3.15);
6. clears `Shared.running`.

### 3.15 Failures and how an attempt ends

| `Failure` | errno | From |
|---|---|---|
| `Refused` | -EPERM | 403; the four error texts, in `<error>` or in a prelogin `<msg>`; "errors getting SSL/VPN config"; 502 on the tunnel GET; a changed address |
| `BadCredentials` | -EACCES | HTTP 512 |
| `NoSuchGateway` | -EEXIST | the error text (`oc/gpst.c:333-338`) |
| `NotSupported` | -EOPNOTSUPP | 405; a first-setup handshake that §4.7 classifies as unsupported |
| `Invalid` | -EINVAL | a 401 (§3.4), other errors, malformed answers, a close before the head of an answer is whole (§3.4), a JavaScript error or challenge answer (§3.4), redirects of any status, a failed HIP wrapper, its timeout included (§3.9) |
| `OutOfReach` | -EIO | connect, any other handshake failure, a certificate refused after the first setup, a proxy that refuses (§3.19), a deadline, a read or write error, a close within a body |
| `GatewayClosed` | -EPIPE | EOF right after the tunnel GET |
| `Interrupted` | -EINTR | a pause before the tunnel was first up |
| `HipTooBig` | -E2BIG | the HIP wrapper wrote over 1 MiB |
| `TokenGone` | -ENODEV | the signer failed and the token is absent (§3.12) |
| `PinRefused` | -EKEYREJECTED | the token refused the PIN (§3.12) |
| `TunProgramExited` | -EPIPE | the program in the place of the tun ended (§5.1) |
| `Local` | 1 | tun, random number generator, a script that cannot start |

**`End` to `ConnectEnd`:**

1. `PeerCertRejected` when no setup ever succeeded and the main connection's certificate was refused. This mirrors `connect_gateway` (`crates/openconnect/src/ffi/vpn.c:497-508`).
2. Else `Cancelled`, when cancelled.
3. Else `Exited(errno)`. `ConnectEnd::session_ended()` stays `Exited(-EPERM)`.

After the first setup, a refused certificate is `OutOfReach` and is retried, as openconnect gives -EIO for every open failure (`oc/http.c:915-924`). `ended_failure` in gpservice (`vpn_task.rs:1012-1029`) maps both engines' ends with the same code.

### 3.16 Certificates

**The tunnel uses the TLS library that signed in.** gpapi signs in with OpenSSL, through native-tls, when there is no client certificate or one from a file, and with rustls and ring when the certificate is on a PKCS#11 token (`crates/gpapi/src/gp_params.rs:436-465`). The engine chooses the same way; openconnect uses GnuTLS for all of them.

- rustls has no CBC suite and no RSA key exchange. ring signs with neither P-521 nor an RSA key outside 2048 to 4096 bits (`rustls-0.23.48/src/crypto/ring/sign.rs:12-75`, `ring-0.17.14/src/rsa/keypair.rs:177-179`). OpenSSL and GnuTLS do all of that under the usual crypto policies.
- So a gateway or a client key that the sign-in handled works for the tunnel as well, without a second try on another library. On rustls alone, a gateway with only CBC suites would pass the sign-in and then fail the tunnel, where openconnect works.
- Both sit behind one type, `TlsSession { Rustls(ClientConnection), OpenSsl(SslStream<Pipe>) }`, where `Pipe` is an in-memory reader and writer. The connection task has one pump and one handshake offload (§2.3) for both, and the core does not know which one runs.

`gpst::verify::Verifier` implements rustls's `ServerCertVerifier` and is OpenSSL's verify callback.

1. **The library's own check first.** For rustls an inner `WebPkiServerVerifier`, for OpenSSL its X.509 check with the host name or address set, both with the system roots through `rustls-native-certs`, loaded once per `Tunnel`. No extra CA file, like openconnect today. The one exception is for tests: `TestHooks::roots`, under gpst's `testing` feature (§2.8), builds the same verifier from the given roots instead of the system store. L3 uses it to trust gp-testgw's test CA (§8.3). L4 runs both engines with `ignore_tls_errors`, since openconnect takes no CA file. No environment variable such as `SSL_CERT_FILE` is used for that, since it is global to the process and parallel tests would share it. No normal build of gpservice has the feature (§8.10).
2. **On success,** the certificate is accepted.
3. **On failure,** the verifier gathers the facts: the pin (`pin-sha256:` and base64 of the SHA-256 of the SubjectPublicKeyInfo, computed as `crates/gpapi/src/gateway/authentication.rs:103-106` does), the library's error and the policy. `gpst_core::verify::decide(facts)` then gives the verdict, a pure and tested function that ports `validate_peer_cert` (`crates/openconnect/src/ffi/vpn.c:79-107`):

| Policy | Accepted when |
|---|---|
| `Main { ignore_errors: true }` | always |
| `Main { pin: Some(p) }` | the pin equals `p`, all 44 characters |
| `KnownKey(k)`, background connections | the SPKI hash equals `k`, the key of the session's last main connection. This is openconnect's `known_peer_only` (`oc/gnutls.c:2218-2220`, `oc/gpst.c:1872-1875`): only on a failed verification, and without the session's `ignore_errors` and pin |
| otherwise | never. The `Rejection { pin, reason }` is kept for `peer_cert_rejection()` |

**What is logged.** The driver passes the verdict to the core: an accepted certificate as `Connected { accepted }`, a refused one as `ConnectFailed { CertRejected { pin, reason } }`. The core logs openconnect's lines for it (`oc/gnutls.c:2213-2228`, `crates/openconnect/src/ffi/vpn.c:79-107`, §6.3). Every verdict other than `WebPki` is preceded by "Server certificate verify failed: %s" (info), with the reason.

| Verdict | Line |
|---|---|
| `Acceptance::WebPki`, `Acceptance::KnownKey` | none |
| `Acceptance::ErrorsIgnored(reason)` | "Accepting the server certificate though %s (TLS errors are ignored for this connection)" (warning) |
| `Acceptance::Pinned(reason)` | "Accepting the server certificate though %s: it is the one the gateway sign-in verified" (info) |
| `CertRejected` under `Main` | "Rejecting the server certificate %s: %s" (error), with the pin and the reason; it becomes the last error line (§6.6) |
| `CertRejected` under `KnownKey` | none; openconnect's `known_peer_only` check calls no callback |

**Reasons** use openconnect's words, so `PeerCertRejection::problem()` maps them as today (`crates/tunnel-types/src/tunnel.rs:81-90`):

| rustls's WebPKI error | OpenSSL's verify result (`crates/gpapi/src/error/server_tls.rs:158-171`) | Reason |
|---|---|---|
| unknown issuer | 2, 18, 19, 20, 21, 27 | "signer not found" |
| expired | 10 | "certificate expired" |
| not yet valid | 9 | "certificate not yet activated" |
| wrong name | 62, 64 | "certificate does not match hostname" |
| anything else | anything else | "certificate invalid" |

**Signatures.** `verify_tls12_signature` and `verify_tls13_signature` always delegate. A pin replaces only the chain and the name check, never the handshake signature. OpenSSL checks that signature itself, whatever the callback answered.

**TLS settings,** built once per `Tunnel`:

- **rustls:** the ring provider, TLS 1.2 and 1.3, or TLS 1.2 alone for an RSA key whose token has no PSS (§2.8).
- **OpenSSL:** `SslConnector::builder`, as native-tls builds it for the sign-in, with TLS 1.2 as the lowest version (`native-tls-0.2.18/src/lib.rs:489`). Suites, groups and signature algorithms are the system's, so the crypto policy holds for the tunnel as for the sign-in, and so does what `gpclient --fix-openssl` sets for the process (`crates/gpapi/src/utils/openssl.rs:44-52`). A gateway with TLS 1.0 or 1.1 only fails at the sign-in already.
- no ALPN;
- SNI from the host name, and none for an IP address, as `oc/gnutls.c:2374-2381` does.
- **Renegotiation** under TLS 1.2: OpenSSL answers a gateway's request within the session. rustls refuses it with a warning alert (`rustls-0.23.48/src/common_state.rs:208-216`), in the sign-in as well; a gateway that then closes gives a `TlsClosed`. openconnect renegotiates while it reads an answer (`oc/gnutls.c:191-196`, `:245-248`), and in its main loop the request ends in a reconnect (`:290-316`). The gateway has to show the certificate of the first handshake again, whatever the policy says: another one, also a valid one, ends the connection with "Server presented different cert on rehandshake", as in openconnect (`:2143-2158`). The same one is not judged again.
- **No session resumption.** openconnect does not resume, and a gateway that ties state to a TLS session then sees what it sees today.
- The client certificate from gpapi (§2.8), with "Using client certificate '%s'" (info) and openconnect's lines for a certificate that has expired or expires soon (`oc/gnutls.c:1678-1684`), or no client authentication.

### 3.17 Deliberate differences from openconnect

Each difference has its own test. Nothing else may differ on the wire, or in timing beyond the 1 s tolerance of §3.1.

| # | openconnect | The engine | Why |
|---|---|---|---|
| 1 | `no_dtls` applies after the first setup (`crates/openconnect/src/ffi/vpn.c:511-512`), so that setup sends no tunnel GET while ESP has keys, and a computed MTU is sized for ESP from the first getconfig's keys (`oc/esp.c:36-44`): for example 1422 for AES-CBC with SHA-1 on a 1500-byte IPv4 path | ESP is off before the first getconfig, the first setup sends the tunnel GET, and a computed MTU comes from the TLS calculation: 1455 there, the MSS of 1460 minus `TLS_OVERHEAD`, 5 bytes (`oc/gpst.c:1002`, `oc/openconnect-internal.h:375`, `oc/mtucalc.c:42-120`) | no detour through the fallback; the MTU fits the transport that carries the tunnel. A gateway `<mtu>` other than 0 is used as given by both. A user MTU is not: both take it as the payload budget and subtract the overhead (`oc/mtucalc.c:45`, `:112-114`), so it differs too, for example 1358 against 1395 for a user MTU of 1400 with AES-CBC and SHA-1 |
| 2 | one GPST frame per TLS record; bytes after `START_TUNNEL` dropped | stream decoder; those bytes kept | rustls does not expose records |
| 3 | `memcmp` for MAC and ICV | constant time | side channels |
| 4 | ESP keys at trace (`oc/esp.c:61-122`, with trace set at `crates/openconnect/src/ffi/vpn.c:377`); the getconfig answer at debug (`oc/gpst.c:970-973`); up to 15 bytes of a body whose chunks have the wrong size at error (`oc/http.c:440-444`, `:480-488`) | no secret and no XML body at any level | logs leave the machine |
| 5 | `time(NULL)` seconds for most timers | one boot clock, in milliseconds | suspend and clock steps |
| 6 | the 32-bit sequence number wraps | rekey before it wraps; TLS at the limit | RFC 4303 |
| 7 | a `<timeout>` of 60 s or less, 0, a negative value and text that is not a number included, rekeys on every pass of the main loop (`oc/gpst.c:584-589`, `oc/mainloop.c:476-484`) | `0 < T <= 60` rekeys every 60 s; `T <= 0` means no timed rekey, as a missing element does; both with a warning (§3.11) | no rekey storm |
| 8 | a failed `pipe` or `fork` for HIP gives -EPERM, "cookie refused" | `Invalid` | a local failure is not the gateway's verdict |
| 9 | `statistics()` waits up to 1 s | never waits | D-Bus responsiveness |
| 10 | NLB: state left over between configurations, a reconnect that always fails after some answers, a gateway address given to the client, and more | the points N1 to N15 of §3.18 | own-side faults; every message is openconnect's byte for byte |
| 11 | every malformed ESP packet logs an error line: an unknown next header, bad padding (`oc/esp.c:362-391`) or a failed LZO decompression (`:421-426`); a stream with nothing in it gives the tun a packet of no bytes | the same lines, for the first of each kind of each SA; all of them count as `malformed`, a stream with nothing in it included | no log flood from a gateway; a packet of no bytes is none |
| 12 | a pause before the first up gives -EIO or -EINTR by stage | -EINTR | gpservice treats them alike (§3.13) |
| 13 | reconnects go on while the token is absent | `TokenGone` ends the attempt at once | the session cannot sign again |
| 14 | a NUL in a gateway string cannot reach the script (libxml2) | such a value is dropped from the script environment with a warning | `Command::env` cannot pass a NUL |
| 15 | the tunnel GET may go on a connection the gateway closed while idle | a new connection | the keep-alive rule of §3.4 |
| 16 | the HIP child calls `setpgid` before dropping privileges | after, in std's order (§7.4) | setting one's own process group needs no privilege; the result is the same |
| 17 | any `<ssl-tunnel-url>` is sent as the GET's path (`oc/gpst.c:578-583`) | the same, except a value with a space or a control character, which is `Invalid` (§3.5) | such a value would break the request line; the gateway could only answer it as a malformed request |
| 18 | a rekey that falls due while a TLS write is stalled reconnects at once, without the background preparation (`oc/gpst.c:2541-2549`) | every rekey is prepared beside the tunnel (§3.10); the stall itself is still caught by dead peer detection at `2*dpd` | one rekey path; the core does not track write stalls. The cost is at most the one HIP check and getconfig of the preparation, on a connection of its own |
| 19 | `enc_key_len` and `hmac_key_len` are set from the last key element read and used for both directions; only that last element must parse; a key over 64 bytes is still counted, and the MAC then reads past the buffer (`oc/gpst.c:429-450`, `:676-711`) | each key is used at its own length, and an encryption key of the wrong length is cut or zero-filled to the cipher's length; any key that does not parse or exceeds 64 bytes makes the keys unusable (§3.5) | no read beyond a key, no direction keyed with the other one's length. A gateway that sends each key at the length its algorithm needs gets the same bytes from both engines |
| 20 | a JavaScript `respStatus = "Error"` answer makes `gpst_xml_or_error` return 1 (`oc/gpst.c:252-256`), which `connect_gateway` passes on as 1, its code for a local setup failure (`crates/openconnect/src/ffi/vpn.c:497-508`); the reconnect loop and the background check treat it as any other failure | `Invalid` (-EINVAL), with the same message at error | 1 is not an errno and names no local failure here. gpservice treats both codes alike: only -EPERM ends a session (`vpn_task.rs:852`), and the user sees the last error line, which is the gateway's message in both (`vpn_task.rs:1012-1029`) |
| 21 | libxml2 reads a document with a DTD, within its own limits on entity expansion (`oc/gpst.c:245-247`) | a body that declares a DTD, `<!DOCTYPE` or `<!ENTITY` in any case and anywhere in it, is not XML: `Invalid` with "Failed to parse non-XML server response" (§3.4) | xml-rs copies parameter entities into entity values without a bound, so a body of a few hundred bytes could take gigabytes (§7.1); no gateway document has a DTD. An HTML-wrapped JavaScript answer that starts with `<!DOCTYPE html>` therefore logs that line instead of the gateway's message; both engines treat the answer as a failure (row 20) |
| 22 | GnuTLS for every connection | the library that signed in: OpenSSL, or rustls for a PKCS#11 certificate (§3.16) | one TLS behaviour from the sign-in to the logout; no GnuTLS binding to maintain |
| 23 | with a proxy, the HIP check and the rekey run inline and hold up the tunnel (`oc/gpst.c:1933-1936`, `:2037-2039`) | beside the tunnel, as without a proxy (§3.19) | each connection of the engine has its own proxy handshake, so nothing is shared |
| 24 | with a proxy, `<connected-gw-ip>` is compared with the proxy's address (`oc/gpst.c:617-628`, `oc/ssl.c:521-545`) | not compared | the line would always appear and say nothing |
| 25 | a PKCS#11 certificate may come with a key file, or the reverse | refused before the first connection | gpapi's sign-in refuses it first (`crates/gpapi/src/utils/pkcs11.rs:643-669`) |
| 26 | a 401 gives -EINVAL the first time and -ENOENT from the second on; only a gateway that also sends openconnect's own header `X-HTTP-Auth-Support: fallback` gets -EPERM from the second on (`oc/http-auth.c:150-176`, `:235-239`) | `Invalid` (-EINVAL) every time (§3.4) | gpservice treats both alike: only -EPERM ends a session (`vpn_task.rs:852`) |
| 27 | libxml2 also recovers from what the recovery pass of §3.4 leaves alone, and connects with what it kept (`oc/gpst.c:245-247`) | `Invalid`, with "Failed to parse non-XML server response", for a document that is cut short, with a comment, CDATA section or instruction without its end included; an end tag that is wrong or not whole; an attribute given twice, also through two prefixes of one namespace; a start tag, with its end tag, in which an attribute has no value, a `<` in it or a name that starts with a colon, since the pass makes text of the start tag alone; a name that ends with a colon or has two; a namespace prefix without a declaration, or declared as empty; the prefix `xml` or `xmlns` on an element, or declared as another namespace, and a default namespace that is one of the two; more than 256 levels, or more attributes, longer values or more namespaces than §7.1 allows; and a declared encoding other than UTF-8, US-ASCII, ISO-8859-1 and windows-125x | a document in which an element is missing or in the wrong place may lack a route or a key, so it is not applied in part; the rest is not worth a parser of our own. What the pass repairs it repairs everywhere, so a few documents that libxml2 gives up on are read, such as one with a control character before its root |
| 28 | the status line and each header are read up to their line feed whatever they hold, so a cookie with a control character goes back in the next request, and a NUL ends the value; any number of headers is read (`oc/http.c:179-229`, `:253-386`) | `Invalid`, with "Failed to parse HTTP response: %s" or "HTTP response headers too large", for a control character other than a tab in the status line or in the value of a header the engine reads; for a NUL, or a CR without a LF, in any header; and for more than 64 headers or 16 KiB (§3.4) | HTTP allows none of these characters, no gateway is known to send one, and none may reach a later request or a log line; skipping the header instead would lose a cookie, or the length of the body, without a sign |
| 29 | a text of the gateway goes into the log with its line feeds and escape sequences (`oc/gpst.c:334-350`) | every control character in a log line other than a tab becomes a space (§6.1) | a gateway must not write log lines of its own |
| 30 | bytes that no request asked for stay on the connection; the next request takes them for its answer, fails on them, and is retried on a new connection (`oc/http.c:907-957`) | the connection closes as they arrive or when the answer before them is done, and the next request opens a new one (§3.4) | the same request succeeds without the detour, and an answer that nobody asked for is never read as one, the tunnel GET's included, which openconnect does not retry |
| 31 | a vpnc-script that cannot be started is logged and ignored, so the tunnel comes up without routes or DNS (`oc/script.c:709-719`, `oc/library.c:1853-1855`, `:1883`) | while the tun comes up it ends the attempt with `Local`, after a logout; later it is logged and ignored | a tunnel without routes looks connected and carries nothing; `/bin/sh` that does not start is a failure of this machine |
| 32 | every cookie of the gateway is kept and goes back with each request (`oc/http.c:47-98`) | at most 64, with 16 KiB of names and values; a cookie beyond that is dropped with a warning (§3.4) | a gateway that sets new names in every answer must not make the jar and each request grow for as long as the session lives (§7.1) |
| 33 | after a refused certificate, "Failed to open HTTPS connection to %s" is the last error line (`oc/http.c:915-918`) | "Rejecting the server certificate %s: %s" stays the last error line; the other one follows it as a warning (§6.6) | the user sees the pin and the reason instead of a line that says neither |
| 34 | a connection that closes within a body by length, or within a chunk, is read again and again, without an end and past every deadline (`oc/http.c:411-420`, `:468-478`) | `OutOfReach` at once, and one retry on a reused connection (§3.4) | a gateway must not be able to hang the session; an answer that breaks off is none |
| 35 | each probe of a burst tries to open the UDP socket if there is none, with an error line per try (`oc/gpst.c:2916-2929`), and none after the burst of a configuration, as the state stays at SECRET, so the tunnel goes over TLS at 5 s (`oc/mainloop.c:234`) | one try for the burst, and the next probes try again 1 s apart until then | the driver learns the result of `OpenUdp` before it sends (§2.7), and three tries within a millisecond meet the same failure; a socket that opens a second later still gives ESP |
| 36 | the attempt-reconnect script of a rekey runs after the old transport has closed (`oc/ssl.c:1308-1330`) | that of a prepared rekey runs before it, while the tunnel still carries packets (§3.10) | the script only restores the route to the gateway, which the tunnel has at that time anyway, and its run would be a gap in the traffic at every rekey. If the old transport fails meanwhile, the rekey goes on without it, on the prepared connection, as openconnect's does. A pause meanwhile finds a tunnel that is up, so it follows §3.13 and stops the rekey |
| 37 | a client key on P-521 signs in with TLS 1.2 | the same with TLS 1.3 only. With TLS 1.2 an OpenSSL gateway refuses it, "wrong curve", when the key is on a token | OpenSSL wants the certificate's curve among the groups of the ClientHello, and rustls has no key exchange on P-521 with ring. PIV cards have no such keys. A key in a file goes through OpenSSL (§3.16) and works |
| 38 | an Ed448 key on a token can sign in, as GnuTLS has Ed448 for TLS (not checked with a token) | `Unsupported("client key: Ed448 is not supported")` before any connection (§4.7) | rustls has no such scheme |
| 39 | a key with `CKA_ALWAYS_AUTHENTICATE` signs however the token takes the message (GnuTLS, not checked) | through `C_SignUpdate` and `C_SignFinal`; a token without these for its mechanism refuses, and the handshake fails with that error | cryptoki has no login between `C_SignInit` and `C_Sign` |
| 40 | a reader with a PIN pad of its own asks for the PIN there, `CKF_PROTECTED_AUTHENTICATION_PATH` (GnuTLS, not checked) | "a PIN is required", as the sign-in before the tunnel | the sign-in never knew such readers, so no session gets as far as the tunnel |
| 41 | when the URI fits several tokens and none shows the certificate without a login, it logs in to one after the other until it finds it (GnuTLS, not checked) | the first of them that opens gets the PIN, and no other | a card locks after a few wrong PINs. A `serial` in the URI chooses the token |
| 42 | the certificate and its key can be on two tokens (`oc/gnutls.c:1247-1342`) | "no PKCS#11 token matching ..." before any login, when their URIs name two | the signer has one session and one login, and a card holds a certificate with its key |
| 43 | one trial signature decides whether an RSA key can do PSS (`oc/gnutls.c:1899-1922`) | the word of the token decides, and a trial only when it gives none. If the token says it has PSS and refuses it, the handshake fails with a gateway that takes PSS | each trial can ask for a touch on the card, and the sign-in opens the card again for each of its requests |
| 44 | through a proxy: a password that is never sent again once an HTTP proxy refused it, a cookie of the proxy that goes to the gateway, a host that the proxy names in place of the gateway, and more | the points X1 to X6 of §3.19 | faults of its proxy code; each has a run in the `proxy_*` rows (§8.5) |
| 45 | a PIN that the token refuses fails the handshake like any other error, and the reconnects go on with it (GnuTLS, not checked) | `PinRefused` ends the attempt at once, and nothing of the same `Tunnel` gives the token a PIN again; gpservice builds no other for it (§3.12) | a card locks after a few wrong PINs |
| 46 | the last error line is "Failed to parse XML server response" after a getconfig without an address, behind "No IP address received. Aborting" (`oc/library.c:677-680`, `oc/gpst.c:326-331`), and "GlobalProtect IPv6 support is experimental. ..." after one with an IPv6 address until another error (`:795-799`) | "No IP address received. Aborting" stays the last error line; the line about IPv6 does not exist | the user sees that line when a session ends, and neither of openconnect's says why it did |
| 47 | each `100 Continue` before an answer logs its status line, however many come (`oc/http.c:271-272`, `:388-390`) | only the first before each answer (§6.3) | a gateway can send them until the deadline of the request, and must not fill the log |

---

### 3.18 NLB

A gateway behind a network load balancer (NLB) gives the client its tunnel address, the virtual IP (VIP), after the getconfig: in an exchange over the ESP socket, or in the answer to the tunnel GET. The engine ports `oc/gpst_nlb.c` and its hooks in `oc/gpst.c` and `oc/esp.c`.

No capture of a real NLB gateway exists, in openconnect's sources or here, and openconnect's own tests run hardly any of its NLB code: `oc/tests/gp-nlb-control` and `oc/tests/gp-nlb-ssl-parse` test copies of it, and its fake server has no UDP side. So the engine's messages are openconnect's byte for byte, and it corrects only what stays on this side. Both lists stand at the end of this section.

**What turns it on,** for each configuration on its own (`oc/gpst.c:494-512`, `:715-762`):

- `<hs-key>` with a key that parses, `<enc-hs-key>`, even an empty one, or `<tunnel-opaque>` with a `<val>` child. "NLB enabled: ..." (info) gives the lengths and the addresses, never a key or a blob.
- The exchange needs a 32-byte `hs-key` and a non-empty `enc-hs-key` and `tunnel-opaque`. Without them the line is openconnect's, "NLB requires a 256-bit hs-key for the tunnel-control exchange" or "NLB requires enc-hs-key and tunnel-opaque for the tunnel-control exchange" (error), and the configuration counts as one without usable ESP keys (§3.5), so the tunnel is TLS only.
- **The VIP candidate** is the last usable IPv4 `gw-address`, else `default-gateway`, else `ip-address`, where usable means an IPv4 address other than `0.0.0.0` (`oc/gpst.c:763-770`). It is the ESP target until the exchange, also when a `gw-address-v6` was there (`oc/gpst_nlb.c:105-108`).

**The states** of `NlbControl` (`oc/gpst_nlb.c:44-48`). Every configuration starts in `Pending`. The reported transport is `Negotiating` throughout.

| State | A probe call does (`oc/gpst.c:2930-2966`, `oc/gpst_nlb.c:297-372`) |
|---|---|
| `Pending` | sends the first control request and goes to `Waiting` |
| `Waiting` | nothing within 1 s of the last request; else the next request, up to 3 in all; after 3, goes to `Failed`. openconnect compares whole seconds of the wall clock (§3.1), so its next request can leave less than 1 s after the last |
| `Ready` | the first call sends three NLB keepalives, the activation burst; later ones send a probe. A keepalive of the burst that does not leave stops it, and the next call sends all three again (`oc/gpst.c:2949-2966`) |
| `Restoring` | the first call sends one NLB keepalive; for 2 s nothing; then `Pending`, and the request goes out in the same call. A keepalive that does not leave gives `Pending`, and the request goes out in the same call too (`oc/gpst_nlb.c:348-356`, `oc/gpst.c:2930-2947`) |
| `Failed` | nothing |

- **Bring-up without an answer:** the burst of §3.6 sends one request, the repeats after 1 and 2 s the second and third, and the call after 3 s fails the exchange. Rule 3 of §3.6 then falls back to TLS 5 s after the configuration, as without NLB. Before "Failed to connect ESP tunnel; using HTTPS instead." comes the reason, by state (the table below). After a lossy verdict only the fallback line comes, since the state is then `Restoring` and the reason would be false (`oc/gpst.c:2424-2425`).
- **A request that does not leave** logs its line, changes no state, and is tried again at the next call. The three calls of the opening burst make one try: the driver tells whether a datagram left before the core makes the next one (§2.7), so the next try comes 1 s later, where openconnect tries three times within a millisecond. The same goes for a keepalive of the activation burst: each is made when the one before it left. A request that is too long never can leave, and fails the exchange (N10).
- **An NLB keepalive** is an ESP packet with an ICMP echo request from the VIP to the private gateway, with the payload of §3.7 and a sequence counter of its own from 0 (`oc/gpst.c:2803-2871`).
- Every request and keepalive that left sets `esp_last_tx`.
- **A probe answer counts only once the gateway answered a request** under these keys. Before that no address in the tunnel exists that a probe could have gone to, so an echo reply is a packet like any other.

**The lines of these states,** word for word:

| When | Line | Level |
|---|---|---|
| the exchange is set up (`oc/gpst_nlb.c:122-129`) | "NLB tunnel control ready: vip=%s connected_gw=%s hs_key=%d bytes enc_hs_key=%lu bytes tunnel_opaque=%lu bytes opaque_valid_for=%llds" | debug |
| a request left (`:332-334`) | "Sent NLB tunnel-control request %u (%d bytes)" | debug |
| a request did not leave (`oc/gpst.c:2942-2945`) | "Failed to send NLB tunnel-control request: %s" | error |
| the third request went unanswered (`oc/gpst_nlb.c:315-317`) | "NLB tunnel-control failed: no valid response after %u requests" | error |
| an NLB keepalive left, or did not (`oc/gpst.c:2856-2864`) | "Send NLB ESP keepalive packet to %s: wire_len=%d"; "Failed to send NLB ESP keepalive: %s" | debug |
| the activation burst left (`oc/gpst.c:2963-2964`) | "Sent NLB ESP activation burst (3 keepalives)" | debug |
| the activation burst stopped (`oc/gpst.c:2957-2959`) | "Failed to send NLB ESP activation keepalive %d of 3" | error |
| the restoration keepalive left (`oc/gpst_nlb.c:358-360`) | "Sent NLB restoration keepalive; waiting %d seconds for ESP response" | debug |
| it did not leave (`:351-352`) | "NLB restoration keepalive failed; restarting tunnel control" | debug |
| it went unanswered for 2 s (`:367-368`) | "NLB restoration keepalive timed out; restarting tunnel control" | info |
| fallback in `Ready` (`:414-416`) | "NLB tunnel control succeeded, but no valid ESP keepalive response was received" | error |
| fallback in `Restoring` (`:417-419`) | "NLB tunnel restoration did not receive a valid ESP response" | error |
| fallback in any other state (`:420-423`) | "NLB tunnel control did not complete after %u request(s)" | error |

**The request** (`oc/gpst_nlb.c:146-295`) is one datagram on the ESP socket, at most 2048 bytes, with big-endian numbers:

| Bytes | Value |
|---|---|
| 0 to 3 | zero, where ESP has its SPI |
| 4 to 9 | `GPTC`, `01`, `01` |
| 10 to 11 | zero |
| 12 to 15 | the wall-clock time in seconds, 32 bits |
| 16 | `04`, the number of fields |
| 17 to 36 | per field its type (1 byte), offset (2) and length (2) |
| from 37 | the fields back to back: 1, the `enc-hs-key` text; 2, the `<val>` text of `tunnel-opaque`; 4, the client info; 5, the 64 characters `75cd47bf39517f376924a519c2355292a26ce63fd04eca117fb566aa0a222b41` |

Fields 1 and 2 are the element's text with its entities decoded and its white space kept. The client info is built in these steps:

1. The plaintext is `<client-info>`, a tab, `<preferred-ip>A</preferred-ip>`, a tab, `<preferred-ipv6>B</preferred-ipv6>`, `</client-infor>` with that spelling, and a NUL. A and B are the current addresses, or empty.
2. It is encrypted with AES-256-GCM under the `hs-key`, without additional data. The IV comes from 32 random bytes, which the core takes from its `Rng` in one call (`oc/gpst_nlb.c:177-193`): they are read as eight little-endian `u32` (openconnect reads them in host order, the same on x86-64 and aarch64), each is ANDed with `0x7fffffff`, and the eight are written in decimal, without padding, one after another. The IV is the first 12 ASCII characters. Fewer than 12, or an `Rng` that fails, is an error, and the request does not leave.
3. The ciphertext becomes base64 text of E bytes, with a line feed between lines of 64 characters.
4. The field is the 16-byte tag, 12 zero bytes and the base64 text, cut to E bytes in total.

The last 28 base64 characters are thus missing, and the IV is not in the datagram, so no gateway can decrypt the field. openconnect's comment calls the length deliberate (`oc/gpst_nlb.c:201-203`). The engine sends the same bytes: the tag and the ciphertext depend on the IV, so only its derivation above gives openconnect's request from the same random bytes.

**The response** (`oc/gpst_nlb.h:13-21`, `oc/gpst_nlb.c:470-610`, `:684-821`). In `Waiting`, a datagram of at least 17 bytes is one when its first four bytes are zero or bytes 4 to 7 are `CTPG`. The checks, all of them before anything changes:

1. Byte 16 counts the fields. Their table must fit, every field must lie behind it and inside the datagram, and exactly one must have type 4. Other types are ignored.
2. Field 4, without white space and up to a NUL, is base64 (non-zero trailing bits allowed) of more than 28 bytes: the tag (16), the IV (12) and the ciphertext.
3. AES-256-GCM under the `hs-key` without additional data, with the tag checked in constant time (§7.2).
4. The plaintext up to its first NUL is XML under the rules of §3.4, with the root `<response status="success">`.
5. The tunnel info. Names match at any depth, and the last valid value counts: `ip-address` and `ipv6-address` (the VIPs), `in-tunnel-gw-ip` and `in-tunnel-gw-ipv6` (the private gateways), `dns` or `dns-v6` with at most 3 members, `wins` or `wins-v6` with at most 2. A `-v6` list wins over the plain one.
6. Each family in which the getconfig gave an address needs a VIP and a private gateway, else "NLB tunnel-control response is missing the IPv4 VIP or private gateway" or its IPv6 form (error).

A response that fails a check logs that check's line (`oc/gpst_nlb.c:572-597`, `:692-700`, `:754-795`) and "Dropped invalid NLB tunnel-control response" (info), and the exchange goes on. Anybody can send such a datagram, so only the first 8 refused responses of an exchange get their lines. openconnect's trace line for each field of the table is left out. A valid one:

1. The client's addresses become the VIPs, the DNS and WINS lists replace those of the getconfig where present, and the ESP target becomes the private gateway: the IPv4 one, or the IPv6 one for a client with IPv6 alone (`oc/gpst_nlb.c:923-942`, N14).
2. `/32` and `/128` routes to the private gateways join the access routes, with "NLB: add an access route for NLB private ip: %s." (info).
3. The state is `Ready`, with "NLB tunnel-control established: vip=%s inner_gw=%s" (info). The probe counter is 0, and a probe call follows at once.

An answer from the private gateway then brings `Esp` (§3.6), and the tun comes up with these settings.

**The TLS tunnel** (`oc/gpst_nlb.c:823-911`, `:1011-1036`). The answer to the tunnel GET is `START_TUNNEL` as in §3.6, or one line, whatever the getconfig said:

| Characters | Content |
|---|---|
| 0 to 3 | `110 ` |
| 4 to 18, 19 to 33 | the IPv4 VIP and private gateway, padded with white space at the end; both must be there |
| 98 to 136, 137 to 175 | the IPv6 VIP and private gateway, both, only when `START_TUNNEL` stands at 176 to 187 |
| anywhere from 34 on | `START_TUNNEL`. In openconnect's two samples it ends the line, at 75 to 86 with IPv4 alone and at 176 to 187 with both families (`oc/tests/gp-nlb-ssl-parse:83-102`) |

- **The form is read as leniently as openconnect reads it,** since no capture of a real line exists. `START_TUNNEL` may stand anywhere after the IPv4 fields, before the line's end and within the 512 bytes of §3.6 (`oc/gpst_nlb.c:869-871`, `oc/gpst.c:1022`, `:1063`). Everything between the fields is skipped, and the line's length does not matter.
- **After `START_TUNNEL`,** the tunnel runs. Text is skipped up to and including the first line feed, or up to the GPST magic `1a2b3c4d` when that comes first; the rest feeds the GPST decoder. Skipping stops at byte 512 of the answer as well. The result does not depend on how the bytes are split over reads.
- The addresses and routes are applied as after a control exchange, with "NLB SSL tunnel response: vip=%s inner_gw=%s ipv6=%s cert_hash=%s" (info). `cert_hash` only says whether the getconfig had a checksum.
- A `110 ` line that does not parse, or that has no `START_TUNNEL` before its end or within the 512 bytes, is `Invalid`, with "Got unexpected SSL tunnel response (%d bytes)" (error).

**After the UDP socket closes** (a dead peer, a lossy verdict, a receive error, a pause; `oc/gpst_nlb.c:375-392`):

- `Ready` becomes `Restoring`, with "NLB UDP socket closed; restoration will try ESP before tunnel control" (debug).
- `Restoring` stays, with its keepalive due again.
- Every other state becomes `Pending`.
- In every case the request count, the activation burst and the time of the last send are reset.

A probe answer in `Restoring` brings `Ready` and `Esp`, without another activation burst, with "NLB tunnel restored by ESP keepalive; tunnel-control exchange not required" (info) (`oc/gpst_nlb.c:394-405`). One that comes after the 2 s, while the exchange has already begun again, does the same from the state it finds: the gateway still knows the client.

**Reconnect and rekey.** Each configuration brings a new exchange with its own keys. The getconfig offers the VIP as `preferred-ip` (`oc/gpst.c:915-918`). Its answer may name the VIP, the VIP of the exchange before or the address the previous getconfig named; anything else is `Refused` (§3.5). Once the tun is up, its address and the script environment stay, as in openconnect (`oc/library.c:1844`). A later VIP that differs from the interface's address logs "The gateway gives the client the address %s in the tunnel, but the interface keeps %s" (warning).

**Together with the rest of the core.** The exchange belongs to the ESP side of one configuration, so nothing else has to know of it:

- **The HIP check beside the tunnel** (§3.10) uses the current address, the VIP, as its `client-ip`, and does not touch the exchange.
- **A rekey beside the tunnel** is prepared as without NLB while the old transport carries the packets, and goes on when that fails. Its exchange starts with the new keys, since the request needs the elements of the new getconfig, so the gap has one more round trip than without NLB: the request and its response, then the probes. In L2 every gap at a rekey stays under 0.15 s with NLB as without it, and at most the ping on its way is lost. Only `stray_packets_on_old_spis`, which loses every fifth answer besides, has 0.16 s with NLB (§8.3). A HIP check beside the tunnel makes no gap at all.
- **The gap can be longer only on a path that loses datagrams,** and openconnect's protocol forces that. Without NLB three probes go out at once, so one lost datagram costs nothing. With NLB one request goes out per second (`oc/gpst_nlb.c:310-319`), and no probe can go before its answer, because the client does not know its address or the gateway's. A lost request or response therefore costs 1 s, and an exchange that stays unanswered 5 s, after which TLS takes over (rule 3 of §3.6). Asking faster, or exchanging ahead of the switch over a second socket, would be a guess about a gateway nobody here has seen.
- **A pause** (§3.13) and a dead peer keep the keys, so one keepalive restores the tunnel in one round trip. If the gateway forgot the client, that costs 2 s more, and then the exchange.
- **The fallback to TLS** needs no answer of the control side: the tunnel GET has its own form of the addresses, below.
- **Packets that come before the device is up** wait as in §3.6. The settings the device comes up with are those of the last response or `110 ` line.
- **ESP is off for the attempt** when the elements of its first configuration are incomplete, as when the ESP keys of that configuration are unusable (§3.5).

**Deliberate differences.** All are faults on openconnect's own side, and each has a test. None changes the bytes of a request, a keepalive or a probe. Some change which of them go out: with N1 there is no exchange with old elements, after N2, N3 and N5 the session goes on, and with N14 the keepalives and probes of a client with IPv6 alone do leave.

| # | openconnect | The engine |
|---|---|---|
| N1 | NLB on, the keys and the VIPs survive a later getconfig without them (`oc/gpst.c:761-770`; nothing clears `enabled`) | each configuration starts from its own elements |
| N2 | a `110 ` line turns NLB on, and without an `hs-key` every later setup fails until the reconnect budget is spent, which ends the session with -EINVAL (`oc/gpst_nlb.c:901`, `:110-114`) | the line's addresses apply; the exchange depends on the getconfig alone |
| N3 | incomplete NLB elements fail the whole setup, TLS included, and the attempt ends with -EINVAL (`oc/gpst_nlb.c:110-120`, `oc/gpst.c:2111-2117`) | TLS only, with the same line |
| N4 | a plain `START_TUNNEL` makes the VIP candidate, which can be the gateway's own address, the client's address (`oc/gpst_nlb.c:995-1000`, `:1018-1022`) | the client's address changes only through a response or a `110 ` line |
| N5 | a reconnect or a rekey whose getconfig repeats its own address instead of the VIP ends the session with -EPERM (`oc/library.c:684-691`) | both are accepted, and so is the last VIP of the attempt after a configuration whose exchange got no answer |
| N6 | the private gateway's route is always added; on a full tunnel without access routes it is then the only one, and the vpnc-script sets no default route (`oc/gpst_nlb.c:944-985`, `vpnc-script:1071-1100`) | added only to a family that already has access routes; a default route covers the private gateway anyway |
| N7 | a fault after a valid field 4 gives 0, so the datagram goes on to ESP. A JavaScript error in field 4 is refused for its missing addresses when it stands alone, but with a second field 4 or a field out of bounds behind it the datagram counts as a success that changes nothing (`oc/gpst_nlb.c:737`, `:777-786`) | the response is refused as a whole |
| N8 | `0.0.0.0` passes as a VIP or private gateway, and any text as a DNS or WINS server (`oc/gpst_nlb.c:84-89`, `:470-485`) | such a value is left out, and `::` is no address either. A response in which a family of the client then lacks its VIP or private gateway is refused (check 6). In a `110 ` line each counts for itself, and the tunnel runs: a VIP of zeros keeps the getconfig's address, and a private gateway of zeros only adds no route |
| N9 | in `Waiting`, every other datagram is dropped with two lines, ESP packets included (`oc/gpst_nlb.c:741-750`, `oc/esp.c:277-293`) | it goes to ESP, which authenticates it; one line per exchange for a datagram that is neither |
| N10 | a request over 2048 bytes fails with its error line at every probe call until the fallback: three times at once, for the burst of §3.6, and then after 1, 2, 3 and 4 s (`oc/gpst_nlb.c:276-280`, `oc/gpst.c:2942-2946`, `oc/esp.c:46-59`) | the exchange is `Failed` at once, with that line once; the fallback follows by rule 3 of §3.6, as after any failed exchange |
| N11 | the health check counts a call that sent a request or nothing as a lost probe (`oc/gpst.c:2278-2281`, `:2930-2947`) | only a probe that left counts (§3.8) |
| N12 | the plaintext of a refused response is logged at debug (`oc/gpst.c:326-331`), and "NLB SSL tunnel response: START_TUNNEL len=%d" appears for every gateway (`oc/gpst_nlb.c:1018-1020`) | only the length is logged (§7.5), and that line appears with NLB only |
| N13 | the whole read is the `110 ` line. Its IPv6 fields count only when the read, without its line end, is exactly 188 characters, so a frame in the same read hides them; every byte after `START_TUNNEL` in that read is dropped; and a `START_TUNNEL` after a line feed counts too (`oc/gpst_nlb.c:852-890`, `oc/gpst.c:1063-1094`) | the IPv6 fields count when `START_TUNNEL` stands at 176 to 187, the bytes after the line reach the decoder, and the line ends at its line feed. IPv6 fields that do not parse are left out whatever the length, where openconnect refuses the answer when the read is exactly 188 characters: with a frame behind the same line it would connect |
| N14 | when the response also names an IPv4 VIP or private gateway, a client with IPv6 alone gets the IPv4 address as its ESP target, and its keepalives and probes never leave (`oc/gpst_nlb.c:105-108`, `:717-728`, `:926-941`, `oc/gpst.c:2779-2780`) | the ESP target is the IPv6 private gateway |
| N15 | a CDATA section anywhere in the tunnel info crashes the process: `xmlnode_is_named` compares the name of a node that has none (`oc/auth-common.c:34-38`, `oc/gpst_nlb.c:487-530`) | text like any other |

**What openconnect was seen to do** (PR 6d). Each point but N11 was held against a run or against openconnect's C. None was wrong in substance; N7 and N10 were not exact and are corrected above, and N2, N3 and N5 now say how the session ends:

- N2 to N6 show in the baseline of their rows (§8.5): N2 in `nlb_110_line_without_elements`, N3 in `nlb_incomplete`, N4 in `nlb_plain_start_tunnel`, N5 in `nlb_first_address_repeated`, and N6 in every row without access routes, `nlb_on_esp_as_a_full_tunnel` first. The other rows went as the states and the lines above say.
- N2, N3, N4, N6 to N10 and N12 to N14 are pinned by the tests of the NLB oracle (§8.7), on openconnect's C itself. The second line of N9 comes from `oc/esp.c`, which the oracle does not run.
- N1 has no row, since a control request with old elements breaks gp-testgw's rules. A run against a gateway that gave its elements only once confirmed it: openconnect sent its old `enc-hs-key` after the next getconfig, and fell back to TLS after 5 s.
- N11 rests on the source alone.
- N15 came up in PR 6e, when the generator of the response oracle put a CDATA section into its texts.

**What only a real NLB gateway can confirm** (§8.11). Until then these follow openconnect:

- the client info: its cut, its zero bytes, `</client-infor>` and the NUL;
- the 64 characters of field 5, the same for every client, and what the gateway does with the time;
- the IPv4 private gateway as the only ESP target of a client with both families;
- the 56-byte payload, and whether the gateway needs the activation burst;
- `install=yes` and the preferred addresses in the tunnel GET;
- the address a getconfig names at a reconnect (N5);
- the form of the `110 ` line: whether `START_TUNNEL` ends it, how long it is, and what characters 34 to 97 of the 188-character form hold, which the code skips;
- `in-tunnel-gw-cert-chksum` and the 40 hexadecimal digits of the `110 ` line, which openconnect never compares.

### 3.19 Proxies

**Today** the tunnel never uses a proxy: gpservice sets none, and only the tests use the `proxy` option of the openconnect crate's builder (PR 11b). The sign-in can use one by accident: reqwest reads `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` from the environment (`reqwest-0.13.5/src/async_impl/client.rs:310`, `:417-419`), so in a shell that sets them gpclient signs in through the proxy and then connects the tunnel without it.

**What is supported,** by the sign-in and both engines alike:

| Setting | Protocol | Authentication |
|---|---|---|
| `http://host:port` | HTTP CONNECT, without TLS to the proxy | none, or Basic |
| `socks5://host:port` | SOCKS5 (RFC 1928); the proxy resolves the gateway's name | none, or user name and password (RFC 1929), each at most 255 bytes |

**What is not, and why:**

- **NTLM, Digest and Kerberos.** reqwest sends Basic or a fixed header to a proxy (`reqwest-0.13.5/src/proxy.rs:289`, `:317`), so the sign-in would fail first. openconnect knows NTLM and Digest, but its build here has no GSSAPI (`crates/openconnect/build.rs:126-144`). A relay on this machine that speaks these to the company proxy covers them, set as `http://127.0.0.1:<port>`.
- **PAC files and the desktop's proxy settings.** gpservice runs as root outside the user's session, where the desktop's settings do not exist, and a PAC file is JavaScript from the network that would need an engine inside a root service. openconnect's build has no libproxy either. The GUI may later read the desktop's settings and fill in the field; that belongs to the GUI.
- **An `https://` proxy.** openconnect takes only `http` and `socks` (`oc/http.c:1405-1417`).
- **The environment** stays as it is without a setting: it reaches the sign-in only. gpclient then logs "HTTPS_PROXY applies to the sign-in only; use --proxy for the tunnel as well" (info), with the name of the variable and never its value. With a setting, reqwest's `proxy()` turns the environment off (`client.rs:1423-1427`), so sign-in and tunnel agree. The one change without a setting comes with reqwest's `socks` feature (PR 11c-1): a SOCKS proxy in `ALL_PROXY` or `HTTPS_PROXY` works for the sign-in, where reqwest sent it an HTTP CONNECT before and failed (`reqwest-0.13.5/src/connect.rs:783-794`).

**In the engine:**

1. **Addresses.** The core resolves the proxy, orders its addresses by the preferred family and keeps the one that worked, as §3.4 does for a gateway. The gateway's name is never resolved here; the proxy does that, as with openconnect (`oc/http.c:1288-1292`, `:1206-1212`).
2. **Every connection goes through it,** each with a proxy handshake of its own: the main one, the background one of a HIP check or a rekey (§3.10), the one of a fallback, and the logout. The work beside the tunnel therefore stays beside it.
3. **The handshake** runs in the connection task between TCP and TLS, through the pure `codec::proxy::Handshake`. The exchange's deadline covers it (30 s, and 5 s for a logout).
   - **HTTP:** `CONNECT host:port HTTP/1.1` with openconnect's headers in its order: `Host`, `User-Agent`, `Proxy-Connection`, `Connection`, `Accept-Encoding: identity`, and last `Proxy-Authorization` (`oc/http.c:1287-1306`). The first request for a connection to the gateway carries no password. A 407 that offers `Basic`, alone or among other schemes, brings a second one with it, on the same connection, or on a new one when the 407 says `Connection: close` or `Proxy-Connection: close` or the connection closes (X5). Only 200 opens the tunnel, in HTTP/1.1 or 1.0, as in openconnect; a body that its headers announce is none, and what follows the empty line belongs to TLS.
   - **SOCKS5:** the methods "none" and, with a password set, "user name and password"; then a CONNECT with the gateway's name (X3 for an address). A name over 255 bytes, which SOCKS5 cannot carry, is a refusal (point 4), also when a redirect gave it (§3.4). The address in the answer can be of any of the three types, and is not used.
   - Bytes that follow the proxy's last answer belong to TLS, whose handshake fails when they are not the gateway's.
   - A disconnect ends the handshake at once.
4. **A refusal** is `ConnectFailed { Proxy(reason) }`. It tries no other address and counts as `OutOfReach`, openconnect's -EIO, so a first setup fails and a reconnect tries again. The line is an error with `cause: true`:
   - "The proxy {host}:{port} refused the user name or password";
   - "The proxy {host}:{port} asks for a user name and password";
   - "The proxy {host}:{port} asks for {schemes} authentication, which is not supported";
   - "The proxy {host}:{port} did not connect to the gateway: {status, SOCKS5 error, or "its name is longer than 255 bytes"}".
5. **ESP is off** from the start, with "A proxy is set, so ESP is off and the tunnel runs over TLS" (info). An HTTP proxy carries no UDP. SOCKS5 can (UDP ASSOCIATE), but openconnect does not implement it and few proxies allow it.
6. **Routes.** `VPNGATEWAY` and `Configuration.gateway_ip` are the proxy's address, as with openconnect (`oc/ssl.c:521-545`, and in every `proxy_*` row that brings a tunnel up), since the proxy is what must stay outside the tunnel. gpservice's route pinning then holds the route to the proxy.
   - **A proxy on this machine** has no route to pin: the vpnc-script skips a loopback `VPNGATEWAY` (`vpnc-script:1043-1046`), and gpservice captures none for a loopback address.
   - The relay's own connection to the outside is unknown to gpservice. On a full tunnel the default route would send it into the tunnel, and the tunnel would stop. gpservice and gpclient log a warning when a loopback proxy meets a tunnel without access routes, and the README says to give the relay's server a route of its own.
7. **gpservice's reachability probe** before a reconnect (`Host::reachable`, `vpn_task.rs:980`) connects to the proxy instead of the gateway.

**In the openconnect engine,** which gets the same setting through `VpnBuilder::proxy` and `proxy_login` (PR 11b):

- `openconnect_set_http_proxy` gets a URL that the builder makes from the setting, always with its port, and with the user name and password percent-encoded, since openconnect splits at `/`, `@` and `:` (`oc/http.c:537-603`, `:1391-1403`). openconnect logs a URL it cannot parse in full (`:1387`), so it only ever gets one that the builder has read, and no error of the builder repeats it. With SOCKS5 the builder refuses a gateway name over 255 bytes, which openconnect copies into a buffer of 1024 bytes on the stack whatever its length (`oc/http.c:1210-1211`). That covers the configured name only: a redirect of the gateway replaces the name (§3.4), and nothing limits the length of the new one.
- `openconnect_set_proxy_auth(vpninfo, "Basic")`. Basic is off by default (`oc/library.c:100`), and the call turns the other methods off, so both engines accept the same proxies.
- `no_dtls`. openconnect refuses a proxy only for DTLS (`oc/dtls.c:123-128`). Without `no_dtls` it sends its ESP probes to the proxy's address, on the gateway's ESP port (`oc/ssl.c:1157-1166`), never to the gateway, and the first answer comes at 6.1 s instead of 0.1 s, also when the port is closed there: 5 s for ESP, and 1 s more until its main loop brings the tun up.
- Its HIP check and rekey run inline there, because it starts no background copy with a proxy (`oc/gpst.c:1933-1936`). A slow gateway then stops the traffic for as long as it takes (§3.17, row 23).
- **Before users can set a proxy,** openconnect needs a patch with three changes to `oc/http.c`. It comes with PR 11c, as it makes every vector and baseline stale (§8.7):
  - **X4:** `i = (unsigned char)buf[4] + 2;` in `process_socks_proxy` (`:1254`).
  - **The length of the gateway's name,** checked before the copy (`:1210`): `if (strlen(vpninfo->hostname) > 255) return -EINVAL;`, with an error line. Without it, a gateway that answers a request of a running session with a redirect to a name of more than about 1000 characters makes the next connection, a try of the reconnect or the logout, write past that buffer, in the process that runs as root.
  - **X2:** with `connect` set, `process_http_response` stores neither a `Set-Cookie` nor a `Location` (`:304-336`, `:356-361`). Without it, a proxy can take the gateway's place.

**What openconnect does through a proxy,** as PR 11b recorded it (§8.5), and where the engine does otherwise:

| # | openconnect | The engine |
|---|---|---|
| X1 | Once an HTTP proxy has refused the password, it never sends it again in the attempt (`oc/http-auth.c:269-271`). One refusal at a reconnect therefore ends the session: every later try asks without a password, although the proxy takes it again, until the reconnect timeout is spent. A SOCKS5 proxy gets the password at each try. | sends it once per connection attempt, with both kinds |
| X2 | A `Set-Cookie` in the proxy's answer goes into the session's cookies, and from the second request on to the gateway. A `Location` stays, too, until the gateway answers something other than 200 or 401, and then counts as the gateway's (`oc/http.c:304-336`, `:356-357`, `:965`). After a 512 at a reconnect, the later tries and the logout therefore ask the proxy for the host that it named itself. The test proxy refuses that host, so what follows is read, not run: openconnect checks the certificate there against the new name, and sends it the cookie. | takes nothing from the proxy's headers but the status, `Proxy-Authenticate`, `Connection`, `Proxy-Connection` and the length of the body |
| X3 | A SOCKS5 proxy gets the gateway's address as a name (`oc/http.c:1209-1211`), an IPv6 address with its brackets, which no resolver takes: `Exited(-EIO)`. | address type 1 or 4 for an address |
| X4 | The length of a name in the SOCKS5 answer is read as a `char` (`oc/http.c:1254`), which is signed on x86. From 128 to 253 it becomes a huge length: openconnect waits for bytes until the 30 s are over, and a proxy that sends them writes past a buffer of 1024 bytes on the stack. | reads 0 to 255 |
| X5 | A 407 without a length of its body ends the exchange, also with `Connection: close`, where the body ends with the connection; so does one whose connection closes without a word, or in HTTP/1.0. | reads no body it does not need, and sends the password on a new connection |
| X6 | No line names a password that an HTTP proxy refused, or one it asks for: "No more authentication methods to try" (info), then "Failed to open HTTPS connection to %s". A silent proxy gives "Failed select() for socket recv: Connection timed out" at 30 s. | the lines of point 4 above, and the deadline's own line (§3.4) |

The rest is the same in both. Every refusal is -EIO, so it ends a first setup and leaves a reconnect to try again; a proxy that is gone for 18 s costs 30 s, as openconnect tries at 0, 10 and 30 s.

**In the sign-in:**

- `GpParams` gets the proxy, and `client_builder` (`crates/gpapi/src/gp_params.rs:428-435`), which every gpapi client goes through, applies it with `reqwest::Proxy::all` and `basic_auth`: prelogin, portal, gateway login, session extension and logout. SOCKS5 uses reqwest's `socks5h` form, so the proxy resolves the names (`reqwest-0.13.5/src/connect.rs:540-541`). That needs reqwest's `socks` feature, which adds no crate (`reqwest-0.13.5/Cargo.toml:178`).
- The gateway login looks up the gateway's address for its `server` and client address fields (`crates/gpapi/src/gateway/login.rs:81-101`). With a proxy it skips that, as when the lookup fails today.
- **What reqwest does with the login,** read in its sources and tested (`crates/gpapi/src/proxy_tests.rs`):
  - It puts the login in the proxy's URL and leaves a `%` as it is, and hyper-util decodes it (`hyper-util-0.1.22/src/client/proxy/matcher.rs`). A password with `%41` in it would arrive with an `A`, so gpapi encodes both parts before.
  - A URL that no longer fits an `http::Uri`, from 64 KiB on, gives no error: reqwest then connects without the proxy. The limits of `Proxy` stay far below that: 255 bytes for the host, and 4096 bytes each for the user name and password of an HTTP proxy.
  - It sends the login with the first CONNECT, where openconnect and the engine wait for the 407.
  - With a login it offers a SOCKS5 proxy only the method "user name and password", where openconnect and the engine offer "none" as well. A proxy that knows no login refuses the sign-in then, with "The proxy ... does not take a user name and password".
  - Its SOCKS5 handshake has room for 249 bytes of user name, password and server name together (252 for the name alone). openconnect and the engine carry 255 of each. More is an error that says so.
  - It drops the certificate of a server behind an HTTP proxy, and with the smart card's TLS backend also behind SOCKS5. The gateway login then gives the tunnel no fallback pin (§3.16), so the tunnel refuses a certificate that its own library does not accept, also when the sign-in's did.
- **The encoding of a login.** reqwest sends UTF-8 to both kinds of proxy: the Base64 of `user:password` for Basic, and the bytes themselves for SOCKS5. openconnect sends the bytes that the builder gives it (`oc/http.c`, `oc/http-auth.c`), which are UTF-8 as well. libsoup, behind the GUI's sign-in window, encodes Basic as ISO-8859-1. RFC 7617 leaves the encoding open unless the proxy names UTF-8, so the backend uses UTF-8 everywhere, and with an HTTP proxy that wants the other one a login has to stay within ASCII.
- **A refusal** reads as in point 4 above, with "to the server" in place of "to the gateway", and further: "The proxy {host}:{port} cannot be reached", "... does not take a user name and password", and "The connection through the proxy {host}:{port} failed" for one that ends before the server's TLS handshake is done. reqwest keeps neither the status nor the schemes of the proxy's answer, so any status but 200 and 407 is "its answer was not 200", and a 407 for NTLM reads as a refused, or a missing, user name and password. gpservice's `FailureKind` is `network` for all of them, with the line as the detail.
- `gpauth` asks for the prelogin itself (`apps/gpauth/src/cli.rs`), so it takes the same two options as gpclient. gpclient makes that request itself and gives gpauth the answer (`--saml-request`), and then gpauth does not read the credentials file: it runs as the user, who may not be able to.
- **The browser.** An external browser follows its own proxy settings. The sign-in window of the GUI gets the proxy in `SsoRequest`, which goes over stdin (`gp-client/crates/gp-sso/src/contract.rs`), and sets it with WebKit's `NetworkSession::set_proxy_settings`. It answers the proxy's password request through the `authenticate` signal when `is_for_proxy()` holds. Whether WebKit asks that way for SOCKS5 too is to be checked in that pull request.

**Where the setting lives:**

| Phase | Place | Password |
|---|---|---|
| 1 | `proxy` in `tunnel.conf` (§4.5), for gpservice and gpclient; `gpclient connect --proxy URL` goes first | `/etc/gpservice/proxy-credentials` (`username = ...`, `password = ...`), owned by root and closed to group and others; for `--proxy`, a file named with `--proxy-credentials PATH`, owned by the caller or root |
| 2 | `Target.proxy` in gp-protocol 1.8.0, so that the GUI's probe of the portal goes through it as well as the sign-in and the tunnel, and a field in the GUI (§4.8); a request's proxy goes before the file's | `Secret` in the protocol, the identity vault in the GUI |

A URL with a user name or password in it is refused in every place, with a line that points to the credentials file and does not repeat the URL. §7.5 has the rules for the password.

**The URL** has the same rules everywhere (`tunnel_types::Proxy::parse`): the scheme in lower case; a host of ASCII letters, digits, `-`, `.` and `_`, or an IPv6 address in brackets; and a port from 1 to 65535, with nothing behind it. There is no default port: without one openconnect takes 80 for both kinds, and reqwest 1080 for SOCKS5.

**The credentials file** has a `username` and a `password` line, each once, in UTF-8. A value is all that follows the first `=`, without the spaces and tabs around it: `=`, `#`, quotes, inner spaces and non-ASCII characters are its own, and a password that starts or ends with a space cannot be given. Only a whole line can be a comment. A control character, any other line, an empty user name, a `:` in the user name of an HTTP proxy, and an empty password for SOCKS5 are refused.

### 3.20 Parity with openconnect's GlobalProtect path

**In the engine.** Each row is something gpservice or gpclient uses today, or gets through §3.18 and §3.19. "gpclient" marks what only gpclient sets (`apps/gpclient/src/connect.rs:646-725`). The calls are those of `crates/openconnect/src/ffi/vpn.c:338-539`.

| openconnect | Where | The engine | Tests |
|---|---|---|---|
| gateway URL, address family (`openconnect_parse_url`, `openconnect_override_getaddrinfo`) | `oc/ssl.c:336-655` | §3.4 | `core::conn`; L3 `UDP` row |
| cookie, user agent, OS `linux`, `win` and `mac-intel`, OS version, app version, host ID | `oc/gpst.c:868-923`, `:1205-1260` | §3.3, §3.9 | `form`, `cookie`; golden requests |
| getconfig and every element of it | `oc/gpst.c:518-866` | §3.5 | `codec::xml`, `settings`; environment vectors |
| MTU, from the gateway, the user or the path | `oc/mtucalc.c:42-120`, `oc/esp.c:36-44` | §3.5 | `esp::mtu`; the MTU oracle |
| IPv6, and turning it off | `oc/gpst.c:552-554`, `:882` | §3.5 | `form`, `settings`, `codec::gpst` |
| routes, DNS, split DNS and the vpnc-script with its environment, `GP_DNS_DOMAINS` included | `oc/script.c:303-454`, `ffi/vpn.c:419-432` | §5.3, §5.4 | `script_env`; L3 vpnc-script row |
| tun device; its name (gpclient) | `oc/tun.c:220-271`, `:477-520` | §5.1 | L3 tun row |
| `--script-tun` (gpclient) | `oc/tun.c:477-520`, `:618-650` | §5.1, §4.11 | L3 `a_script_tun_gets_the_packets_and_the_environment` |
| HIP check, report and wrapper, with its user and group | `oc/gpst.c:1133-1760`, `oc/auth.c:1140-1206` | §3.9, §7.4 | `core::hip`; L3 wrapper row; `hip_*` rows |
| HIP check and rekey beside the tunnel (P0017, P0019) | `oc/gpst.c:1762-2100` | §3.10 | `core::background`; `*_beside_*` rows |
| TLS tunnel, framing, DPD and keepalive | `oc/gpst.c:1016-1131`, `:2439-2690` | §3.6 | `codec::gpst`, `timers`; `outage_on_tls` |
| ESP: every suite, probes, replay window, DPD, fallback, receive errors | `oc/esp.c`, `oc/gnutls-esp.c`, `oc/esp-seqno.c` | §3.6, §3.7 | `esp::*`, `core::data`; interop per suite; the replay oracle |
| LZO-compressed ESP | `oc/esp.c:412-430`, `oc/lzo.c` | §3.7 | `esp::lzo`; the LZO oracle; `lzo_from_the_gateway` |
| ESP health (P0020) | `oc/gpst.c:2149-2351` | §3.8 | `esp::health`; `loss_*` rows |
| NLB | `oc/gpst_nlb.c` | §3.18 | `codec::nlb`, `core::nlb`; `nlb_*` rows; the NLB oracle |
| no ESP (`no_dtls`), forced DPD | `ffi/vpn.c:473-512` | §3.2, §3.5 | `core::setup`, `timers` |
| rekey on `<timeout>` | `oc/gpst.c:584-589`, `:2541-2549` | §3.11 | `timers`; `rekey_*` rows |
| reconnect loop and its budget | `oc/ssl.c:1308-1369` | §3.12 | `core::reconnect`; `outage_*`, `reconnect_budget_spent` |
| time limits (P0015, P0016) | `oc/ssl.c:136-170`, `oc/gpst.c:925-947` | §2.5, §3.4 | `core::conn`; `silent_*`, `full_backlog` |
| redirects | `oc/http.c:646-728` | §3.4 | `codec::http`; `getconfig_redirected_to_another_host` |
| pause and resume | `oc/mainloop.c:292-318` | §3.13 | `core::data`; `pause_*` rows |
| cancel and logout | `oc/auth-globalprotect.c:840-896` | §3.14 | `core::reconnect`; `unanswered_logout` |
| quit reason and last error line (P0014) | `ffi/vpn.c:49-57` | §6.6 | L3 logging row |
| setup, reconnected, statistics and UDP state callbacks | `ffi/vpn.c:300-335`, `:372-376` | §4.4 | L3 and L5 `link_contract` |
| session lifetime and its warning | `ffi/vpn.c:318-332` | §3.5 | `settings`; `link_contract` |
| server certificate: system store, ignored errors, pin, refusal | `ffi/vpn.c:79-107`, `oc/gnutls.c:2186-2228` | §3.16 | `verify`; L3 certificates row, on both libraries |
| client certificate in a file: PEM, encrypted PKCS#8, PKCS#12, with password and chain | `oc/gnutls.c:1144-1192`, `:1393-1793` | §2.8, §3.16 | gpapi's identity tests; L3 `every_file_identity_signs_in_both_versions` |
| client certificate on a PKCS#11 token, every key type | `oc/gnutls.c:1040-1128`, `:1247-1342`, `:1899-1922` | §2.8 | PR 7's signer tests; the SoftHSM test |
| a fresh PKCS#11 session per attempt | `ffi/vpn.c:433-452` | §4.4 | the SoftHSM test |
| lines about the client certificate and its expiry | `oc/gnutls.c:1678-1684` | §3.16, §6.3 | L3 logging row |
| TLS versions, suites and renegotiation | `oc/gnutls.c:2412-2447`, `:191-316` | §3.16 | L3 TLS rows |
| HTTP CONNECT and SOCKS5 proxies, new in this app | `oc/http.c:1020-1420` | §3.19 | `codec::proxy`; `proxy_*` rows |
| log levels, redaction, the lines of §6.3 | `crates/openconnect/src/ffi/mod.rs:222-238` | §6 | L3 logging row; the log parity test of PR 9 |

**Not in the engine, because the app cannot reach it:**

| openconnect | Evidence |
|---|---|
| iOS and Android bodies (`oc/gpst.c:884-911`, `oc/library.c:541-573`) | the app sends only `linux`, `win` and `mac-intel` (`crates/gpapi/src/gp_params.rs:36-42`); the protocol and gpclient's `--os` have no other value (`gp-protocol-1.7.0/src/v5/os.rs:34-41`, `apps/gpclient/src/clap/args.rs:33-38`) |
| proxy authentication other than Basic; PAC and libproxy | §3.19; `CISCO_PROXY_PAC` is set only by AnyConnect (`oc/cstp.c:618`) |
| keys in a TPM or a system store (`oc/gnutls.c:1039`, `:1393-1400`) | gpservice takes only a `pkcs11:` URI or a file it opened itself (`apps/gpservice/src/guard.rs:526-571`), and for gpclient the sign-in cannot load them |
| a token certificate with a key file, or the reverse | the sign-in refuses it (§3.17, row 25) |
| `winsign:` certificates | gpservice refuses them, as a file path must be absolute (`apps/gpservice/src/guard.rs:840`), and gpclient drops them for openconnect today (`apps/gpclient/src/connect.rs:693-701`). With the engine it drops them the same way |
| HTTP authentication asked by the gateway (a 401) | the app gives openconnect no user name, password or bearer token for a gateway, and `vpn.c` does not call `openconnect_set_http_auth`, so Basic, Digest and Bearer fail (§3.4), and Negotiate is not compiled in (`crates/openconnect/build.rs:138`); only NTLM could go on, through winbind's `/usr/bin/ntlm_auth` when the host has it (`oc/ntlm.c:156-165`), and the engine does not imitate that. What a 401 does to the session is the same in both: §3.4, row `unauthorized_at_a_reconnect` |
| the sign-in inside openconnect, its tokens (stoken, HOTP, TOTP, YubiKey OATH), browser and form callbacks, and the built-in HIP generators | gpapi signs in; `vpn.c` calls none of `openconnect_obtain_cookie`, `openconnect_set_token_mode`, `openconnect_set_webview_callback` and `openconnect_set_gp_hip_generator` |
| DTLS and compression (deflate, LZS, LZ4) | the GlobalProtect protocol uses ESP for UDP (`oc/library.c:325-346`), and only AnyConnect negotiates compression (`oc/cstp.c:763`) |
| the periodic NLB keepalive and the ESP rekey timer in `esp_mainloop` (`oc/esp.c:476-499`) | neither timer is ever set for GlobalProtect (§3.6; `oc/mainloop.c:511-513`, `oc/cstp.c:509`) |
| the inline HIP check | only when a background check cannot start (§1.4) |
| dynamic DNS re-resolution | only AnyConnect's header sets it (`oc/cstp.c:583`) |
| `openconnect_set_sni`, `_set_cafile`, `_set_system_trust`, `_set_pfs`, `_set_allow_insecure_crypto`, `_set_pass_tos`, `_set_mca_cert`, `_set_protect_socket_handler`, `_set_configure_tun_handler`, the other tun setups | `vpn.c` calls none of them |
| `localname` and `no_xmlpost` | set by the app, but unused by the tunnel's requests (§4.3) |

**Used by openconnect today and later work here:** vhost-net for the tun, where `/dev/vhost-net` opens (`oc/tun.c:467`, `oc/vhost.c:243-262`). It changes the speed, not the behaviour. PR 9 measures both engines side by side.

---

## 4. Integration with gpservice and engine selection

### 4.1 What changes in gpservice

The traits of `attempt.rs` (`:212-234`) do not change, and neither does `sleep_monitor.rs`. `attempt.rs` itself changes in two places, both in PR 12: the entry it adds for a skipped gateway has the reason of §4.7 (`:1028-1031`), and `TunnelUp` (`:116-121`) names the engine of its tunnel, from which `ConnectedInfo.engine` comes. PR 13 adds the engine to change to, for `ConnectedInfo.advised_engine`.

PR 10 changes these files beside `vpn_task.rs`:

- `auth_flow.rs`: a refused PIN ends the walk of automatic mode, and the `Client` of an attempt holds the `RefusedPin` (§3.12);
- `client_identity.rs`: that `RefusedPin`;
- `gateway_sessions.rs` and `session_runtime.rs`: the logout and the extension follow it, so both keep the `Client` and not its parameters; and the log line of item 7;
- `failure.rs`: `refused_pin`, the failure of a refused PIN;
- `guard.rs`: `contents` reads a checked copy, for the certificate files of the engine and of `compat_v5.rs`, which had a function of its own for it.

Later, `auth_flow.rs`, `compat_v5.rs` and `gateway_pin.rs` change for the proxy (PR 11c, §3.19), and `failure.rs`, `auth_flow.rs` and the protocol for the warning of §4.7 (PR 12). In `vpn_task.rs` and one new module:

1. **`TunnelSpec`** (`vpn_task.rs:54-82`) gains `engine: Engine` and `rekey: RekeyPolicy`, and with PR 11c `proxy: Option<Proxy>`. `TunnelSpec::new` sets the defaults (`Engine::default()`, `RekeyPolicy::Gateway`, `None`), so `auth_flow.rs:421-458` and `compat_v5.rs:23-41` compile unchanged.
2. **`Host`** (`vpn_task.rs:289-304`) gains `fn engine_settings(&self) -> EngineSettings`. `System` reads `/etc/gpservice/tunnel.conf` through `tunnel_types::settings_file` (§4.5); the test fakes return fixed settings.
3. **`VpnTunnel::launch`** (`vpn_task.rs:464-508`) resolves the engine once per attempt, before the first build (§4.6). It stores the choice in the spec that the `Worker` keeps, and logs it. `Worker::reconnect` rebuilds from that stored spec (`vpn_task.rs:991`), so every rebuild of the attempt uses the same engine. `tunnel_spec` is called only from `start` (`vpn_task.rs:520`), which is why the resolution belongs in `launch` and not in `tunnel_spec`.
4. **The builder.** `VpnTunnel::new` (`vpn_task.rs:444-446`) uses `Engines` instead of `Library`. Every attempt and every rebuild goes through it (`vpn_task.rs:470`, `:991`):

   ```rust
   struct Engines {
       openconnect: Arc<dyn Openconnect>,     // Library; a fake in L5
       native: Arc<dyn Openconnect>,          // native::Builder; a fake in L5
   }
   impl Openconnect for Engines {
       fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String> {
           match spec.engine {
               Engine::Native => self.native.build(spec),
               Engine::Openconnect => self.openconnect.build(spec),
           }
       }
   }
   ```

   The trait keeps its name, `Openconnect`, so the diff stays small. Renaming it is a separate mechanical change. `VpnTunnel::with` (`vpn_task.rs:448`) stays as it is for the tests, which pass an `Engines` of fakes where they test the selection.
5. **`native.rs`** (new, about 200 lines): `TunnelSpec` to `gpst::Spec` (§4.3), `impl Link for gpst::Tunnel` with one-line forwards as in `impl Link for Vpn` (`vpn_task.rs:231-271`), and `native::Builder`. `Link` gains `fn unsupported(&self) -> Option<String>`, with `None` as its default, so `Vpn` needs no change (§4.7), and in the same way `fn refused_pin(&self) -> Option<TokenErrorKind>` (§3.12). The orphan rule allows the impl, because `Link` is gpservice's trait. Under `cfg(test)`, `native::Builder` has a second constructor that takes a closure giving, per build, one end of a socketpair and the `gpst::TestHooks` (§2.8); it builds `Network::Injected` with them, so no gpservice test opens `/dev/net/tun`.
6. **`tunnel_types::settings_file`** (new, about 200 lines with its tests): the reader of `tunnel.conf`, its trust checks and the resolution of §4.6, shared with gpclient (§4.11).
7. **Neutral wording,** because the lines name the wrong program once the engine runs:
   - "Attempt {n}: openconnect cannot take the request: {err}" (`vpn_task.rs:471`) becomes "Attempt {n}: the {engine} tunnel cannot take the request: {err}";
   - "openconnect cannot start: {err}" (`vpn_task.rs:472`, `:997`) becomes "The tunnel cannot start: {err}";
   - "Attempt {n}: openconnect started for {server}" (`vpn_task.rs:506`) becomes "Attempt {n}: the {engine} tunnel started for {server}";
   - "Attempt {n}: openconnect ended ({end:?}): {detail}" (`vpn_task.rs:833-837`) becomes "Attempt {n}: the tunnel ended ({end:?}): {detail}";
   - "openconnect ended with code {code}" (`vpn_task.rs:1022-1026`) becomes "The tunnel ended with code {code}";
   - "The session on {gateway} now belongs to openconnect" (`gateway_sessions.rs:62`) becomes "The session on {gateway} now belongs to the tunnel".

   The watch script matches none of these lines (§6.5).

### 4.2 What moves into neutral types

| Item | From, before PR 1 | To |
|---|---|---|
| `Transport`, `InterfaceAddress`, `Configuration`, `Statistics`, `CertificateProblem`, `PeerCertRejection` | `crates/openconnect/src/tunnel.rs:6-94` | `crates/tunnel-types/src/tunnel.rs`, re-exported by openconnect (PR 1) |
| `ConnectEnd`, `VpnSessionInfo`, `VpnSessionWarning`, `LOGOUT_TIMEOUT` | `crates/openconnect/src/vpn.rs:23-147` | `crates/tunnel-types/src/session.rs`, re-exported by openconnect (PR 1) |
| The configuration budget and route normalisation | `ffi/tunnel.rs:57-62` and `ffi/vpn.c:207-261` | ported to `tunnel_types::configuration`; the C stays for openconnect |
| `Engine`, `RekeyPolicy`, `Proxy`, the reader of `tunnel.conf` | new | `tunnel-types` |
| `find_vpnc_script`, `find_csd_wrapper`, `check_executable` | `crates/openconnect/src/vpn_utils.rs` | **stay** (`flake.nix:84-86`, §2.9) |
| `trait Link`, `TunnelSpec`, `Host` | gpservice | stay |

### 4.3 From TunnelSpec to gpst::Spec

| `gpst::Spec` | From |
|---|---|
| `server`, `cookie` | `spec.gateway`, `spec.cookie.expose()` |
| `user_agent`, `client_os`, `os_version`, `client_version`, `host_id` | the spec. Missing values take the openconnect crate's defaults |
| `client_cert` | `vetted.certificate` (`apps/gpservice/src/guard.rs:527-571`): `Credential::Pkcs11(uri)` becomes `Pkcs11 { uri, key_uri: vetted.sslkey, pin, uid: vetted.uid }`, where `pin` is `key_password` if the URI has no `pin-value`, as openconnect takes it; `Credential::File(fd)` becomes `File`, with the bytes read from the sealed copy and `key_password` |
| `ignore_tls_errors`, `peer_cert_pin` | `vetted.ignore_tls_errors`, `spec.peer_cert_pin` |
| `hip` | when `spec.hip`: `vetted.csd_wrapper`, else `openconnect::find_csd_wrapper()`, with `vetted.uid` |
| `reconnect_timeout`, `mtu`, `disable_ipv6`, `no_esp`, `dpd`, `ip_family` | the spec's fields |
| `network` | `Device { interface: None, script: vetted.vpnc_script` or `openconnect::find_vpnc_script()`, `dns_domains: scoped_dns_domains(..) }` (`vpn_task.rs:186-209`) |
| `rekey`, `proxy` | the spec's fields |

Fields that do not reach the engine:

- `local_hostname`, which openconnect's GlobalProtect requests do not use either;
- `no_xmlpost`, which matters only for the sign-in;
- `portal`, which stays in gpservice.

The L5 test `the_spec_reaches_the_chosen_engine` holds `vpn_builder` (`vpn_task.rs:153-179`) and this mapping to the same inputs, and the builders of both engines to the same default programs.

### 4.4 What gpservice relies on, and how the engine provides it

| Mechanism in gpservice | openconnect | The engine |
|---|---|---|
| `on_connected(info)` (`Run::connected`, `vpn_task.rs:643-672`) | in `setup_tun_handler`, after the connect script (`ffi/vpn.c:300-335`) | at `Event::TunnelUp`, after the connect script |
| `on_transport_changed` (`:682-703`) | at each change of its UDP state; the first as the main loop starts | at each change of the reported transport; the first as the main loop starts |
| `on_reconnected` (`:674-680`) | after `ssl_reconnect`, if the tun was up when it began (`oc/ssl.c:1313`, `:1360-1366`); as a paused loop resumes (`ffi/vpn.c:519-539`) | after §3.12 succeeded, under the same tun condition; as a pause resumes (§3.13) |
| `statistics()`, polled from D-Bus | waits up to 1 s for a pipe round trip | answers at once from atomics; `None` outside `connect`; the counted events are openconnect's (`oc/mainloop.c:72-99`) |
| resume (`Run::resume`, `:708-750`) | `pause()` | `pause()` (§3.13) |
| smart-card check (`:925-938`) | after every end | the same, plus the early `TokenGone` end (§3.12) |
| logout | on every quit after the main loop started | the same (§3.14) |
| reconnect budgets | 300 s inside openconnect, then gpservice's 600 s (`vpn_task.rs:946-1004`) | the same numbers and meaning |
| gateway route pinning (`gateway_pin.rs`) | `Configuration.gateway_ip` is the connected peer | the same value; every connection and the UDP socket use that one address (§3.4). With a proxy it is the proxy's address, for both engines (§3.19) |
| DNS revert on stop | by interface name | the same |
| one tunnel at a time (`Hub.line`) | per `VpnTunnel` | the same `Hub`, so it also serialises an openconnect tunnel and a native one |

**Who logs out:**

| Phase | gpservice ticket (`gateway_sessions.rs`) | openconnect | The engine |
|---|---|---|---|
| Before the main loop: setup failed or cancelled | logs out within its limit | no logout | no logout |
| Main loop reached, before `Up` | logs out (not handed over yet) | logs out | logs out; a second logout is harmless |
| After `Up` (`hand_over`) | never | on cancel and on every quit | on cancel and on every quit |
| Pause | never | never | never |
| The engine cannot serve the gateway (§4.7) | logs out, as after any setup that failed | not involved | never reached its main loop, so never logs out |
| The smart card refused the PIN (§3.12), before `Up` | logs out without the certificate, also after a cancel; a gateway that demands one refuses that, and the session is left to expire | not involved: it does not report a refused PIN | logs out as above, without the certificate |

**PKCS#11 in one process.** gpapi never finalises the module (`crates/gpapi/src/utils/pkcs11.rs:459-464`), so the sign-in, openconnect and the engine can share it. The engine builds its TLS configuration, and so its PKCS#11 session, at each `connect`. That is its counterpart of `gnutls_pkcs11_reinit` per attempt (`crates/openconnect/src/ffi/vpn.c:433-452`).

### 4.5 Phase 1: `/etc/gpservice/tunnel.conf`

The first switch needs no protocol change. The file is optional; without it every tunnel uses the default engine: openconnect until PR 13, the native engine from then on (§4.9).

```
# Tunnel engine: native (default) or openconnect (deprecated).
engine = openconnect
# Optional: the gateway hosts the engine setting applies to, space-separated.
# Absent: every gateway. Other gateways use the default engine.
gateways = vpn1.example.com vpn2.example.com
# Native engine only. Rekey policy: gateway (default), lifetime, off,
# or a number of seconds from 60 to 86400.
rekey = gateway
# Optional: a proxy for the sign-in and the tunnel, with either engine.
# http://host:port or socks5://host:port. A user name and password go into
# /etc/gpservice/proxy-credentials.
proxy = http://proxy.example.com:3128
# Kill switch: allowed (default) or off. off gives openconnect, whatever
# `engine`, gpclient's --engine or a request from the GUI says.
native = allowed
```

PR 10 reads every key but `proxy`, which PR 11c-1 reads. Until PR 11c-3, which connects through it, an attempt on a machine with that line fails with "Cannot use the proxy in /etc/gpservice/tunnel.conf: this version cannot connect through one yet". Before PR 13 the first comment reads "openconnect (default) or native".

- **Location.** `/etc/gpservice/` already holds trusted scripts (`apps/gpservice/src/guard.rs:41-48`). A file there survives package upgrades, needs root to change, needs no service restart, and needs no D-Bus or protocol change.
- **Trust.** The file is used only when it is a regular file owned by root and not writable by group or others. It is opened with `O_NOFOLLOW`, is at most 4 KiB, and sits in a directory that meets the same ownership rules. Otherwise gpservice warns "Ignoring /etc/gpservice/tunnel.conf: <why>. None of its settings count, native = off included" and uses the defaults. A file that changes while it is read is refused too, and so is a symbolic link in the place of the file or of one of its directories.
- **Format.** `key = value` lines, `#` comments, whitespace trimmed. A carriage return without a line feed ends a line too: otherwise a `proxy` or `native = off` behind one in a comment would not count, and nothing would say so. An unknown key or a bad value is warned about and ignored. A bad `engine` therefore gives the default engine, and a bad `rekey`, such as `rekey = 5` or `rekey = soon`, the `gateway` policy. A bad `proxy` is different: connecting without it would send traffic where the administrator did not want it, so the attempt fails with "Cannot use the proxy in /etc/gpservice/tunnel.conf: <why>" as its error line. One bad `proxy` line is enough for that, also beside a good one, and so is a line that starts with `proxy` and is none, such as `proxy http://...` or `proxy-url = ...`. Of several good ones the last counts. A file that is not trusted names no proxy (see Trust), so there the warning is all.
- **Hosts** match the host part of the gateway address case-insensitively, through the parser of `host_port`, which PR 10 moved from gpservice to `tunnel_types::address`.
- **When it is read:** once per attempt, in `launch`, through `Host::engine_settings`. The `proxy` line is read before the sign-in instead, and the spec carries it, so both use the same one. A change takes effect at the next connection.
- **Scope.** It applies to every attempt gpservice starts, the v5 `Connect` included, because both paths reach `launch`, and the engine needs nothing the v5 spec lacks. A v5 GUI signs in by itself, so there `proxy` covers the tunnel only. `gpclient connect` reads the same file (§4.11).
- **Packaging.** No package ships the file; the README documents it.

### 4.6 Resolution per attempt

In `launch`, before the first build:

```
engine = file `native = off`                    -> Openconnect   (kill switch)
         else the request's engine, if any       (gpclient's --engine; the GUI's from phase 2 on)
         else file `engine`, if `gateways` is absent or lists the host
         else Engine::default()                  (Native from PR 13 on)
spec.engine = engine
spec.rekey  = the request's rekey policy, if any (the GUI's from phase 2 on)
              else file `rekey`, else RekeyPolicy::Gateway
log "Attempt {n}: tunnel engine {engine} (from {source}), rekey {policy} (from {source})"
```

The log line leaves the rekey policy out for openconnect, which has its own.

The choice holds for the whole attempt, through every gpservice-level reconnect. No failure of one engine starts the other: openconnect runs only where a user or an administrator chose it.

**The advice to leave openconnect** (PR 13). `Choice::advice` decides it from the resolved choice, for gpservice and gpclient alike:

| openconnect comes from | The step in the log | `ConnectedInfo.advised_engine` |
|---|---|---|
| the request | choose the native engine in the app | `Native` |
| `--engine` | leave out the option; if the file gives this gateway openconnect too, also remove that line | gpclient has no state |
| `engine` in the file | remove that line | `Native`: the app's choice goes before the file |
| `native = off` in the file | remove that line; if a request, `--engine` or `engine` in the file would give openconnect without it, also the step of that row | `None`: no choice in the app changes it |

There is no other way to openconnect on Linux: a gateway outside `gateways`, a bad `engine` and a file that is not trusted all give the default. Whoever does all that the line says gets the native engine, and no part of it can be left out; a test tries both for every file and request. The log has it as a warning, once per attempt: not again for a reconnect, for the next gateway of automatic mode, or for a second tunnel of one `gpclient connect`. The line also asks to report it when the native engine does not work. On a system whose default is openconnect there is no other engine, so no advice either.

### 4.7 When the engine cannot serve a gateway

There is no fallback to openconnect. The engine serves what openconnect serves here (§3.20), so this end should never come up. When it does, the attempt ends at once, and the user reads why and what to do. That stays the choice of openconnect until its removal (§4.9, stage 5), as nothing else connects then. The README asks to report such a gateway.

**The causes.** Every other failure, a TLS one included, keeps its own class, so a gateway that is down or refuses the session never gives this advice.

1. **A client key without a signature scheme,** before any connection: the token has no mechanism for its key (§2.8), or it is of a kind that neither TLS library signs with. `Unsupported("client key: {algorithm} is not supported")`.
2. **The first handshakes.** The driver reports `ConnectFailed { Unsupported }` by the rules below for every handshake. The core acts on it only during the first setup, and only until one handshake has succeeded; after that `Unsupported` counts as `Tls`, which is `OutOfReach`, since a gateway that completed a handshake once can serve the engine.
   - rustls: `Error::PeerIncompatible(_)`, with the variant as the reason: no common version, cipher suite or key-exchange group. rustls returns these only for the gateway's offer, before any key is used;
   - OpenSSL: "unsupported protocol" and "no protocols available", the same case;
   - both: the alerts `protocol_version`, `handshake_failure` and `insufficient_security` before a ServerHello, when the gateway refused the ClientHello itself and no certificate was sent yet;
   - **no scheme that the gateway accepts for the client key:** gpst wraps the PKCS#11 identity's `SigningKey` and records when `choose_scheme` returns `None`. rustls then sends an empty Certificate message (`rustls` `client/common.rs:93-119`). If that handshake fails, whatever the error, the end is `Unsupported("client key: no signature scheme the gateway accepts")`. Under TLS 1.3 the client's side of the handshake is done before the gateway can refuse, so there the refusal is a closed connection, `OutOfReach`;
   - everything else is `Tls`: an alert after the ServerHello (`handshake_failure` for an unknown client certificate included), a certificate refusal (`CertRejected`), a vanished token (`TokenGone`), a reset or EOF.
3. **No next address.** An `Unsupported` handshake ends the attempt; it does not try the gateway's other addresses (§3.4). openconnect's handshake does not try them either.

The gateway login ran shortly before with the same library and the same key (§3.16), so for a session gpapi signed in, these causes can only follow a change on the gateway in between.

**The path to the user:**

1. **The engine** ends with `Exited(-EOPNOTSUPP)`, no logout, no tun and no script, and `unsupported()` returns the reason. Its last error line (§6.6) is "The native tunnel engine cannot serve this gateway: {reason}. To connect, choose the openconnect engine in the app. If the app makes no choice, set engine = openconnect in /etc/gpservice/tunnel.conf, with this gateway in its gateways line if there is one". The app comes first in it because its choice goes before the file's `engine` (§4.6). The `gateways` line is in it because a gateway outside it gets the default, so the native engine, whatever `engine` says.
2. **gpservice** maps the end in `ended_failure` (`vpn_task.rs:1012-1029`), as for any end, to `FailureKind::TunnelFailed` with that line as `detail`, redacted and at most 512 characters (`apps/gpservice/src/failure.rs:17-41`). `TunnelEvent::Ended(TunnelEnd::Failed(..))` carries it (`vpn_task.rs:849`).
   - A rebuild by `Worker::reconnect` that ends this way ends the attempt as well, instead of trying for 600 s (`vpn_task.rs:946-1004`): waiting does not help.
3. **The attempt.** With a gateway the user chose, the state becomes `Disconnected` with `DisconnectReason::Failed` and this failure (`attempt.rs:1023-1064`). In automatic mode `fall_back` logs the failure and the walk goes on to the next gateway, as after any failed tunnel (`auth_flow.rs:508-542`). The walk keeps only the last failure (`auth_flow.rs:1006-1046`), so a later gateway that is out of reach would hide the reason, and one that works would leave the user without it. From PR 12 on the reason therefore stays with the skipped gateway, in the new field `SkippedGateway.unsupported` (§4.8). `fall_back` (`auth_flow.rs:529-532`) and the attempt's own list (`attempt.rs:1028-1031`) fill it from the failure.
   - **No gateway is left:** `all_failed` (`auth_flow.rs:625-646`) looks for the last skipped gateway with a reason. If there is one, the detail of `AllGatewaysFailed` starts with "The native tunnel engine cannot serve {address}: {reason}. To connect, choose the openconnect engine in the app. If the app makes no choice, set engine = openconnect in /etc/gpservice/tunnel.conf, with this gateway in its gateways line if there is one", before the list of gateways, so that the limit of 512 characters cannot cut it off, and `Failure.unsupported` gets the reason.
   - **A later gateway works:** the user is connected, and `ConnectedInfo.skipped` carries the reason. The GUI shows it as a notice beside the connection, and in its details, which list the skipped gateways today with a fixed text (`gp-client/crates/gp-client/src/views/main/status.rs:701-720`).
4. **The GUI** gets the failure through the D-Bus state, and today it shows only a fixed text for the kind, "The tunnel could not be established"; `detail` goes to its log (`gp-client/crates/gp-client/src/i18n.rs:206`, `:226`). gp-protocol says the same of `detail` (`gp-protocol-1.7.0/src/failure.rs:9-13`). So the reason needs a field of its own (§4.8): `Failure.unsupported`, with the reason alone. `ended_failure` fills it from `Link::unsupported()`, and `all_failed` as step 3 says. The GUI then shows, in its window and as a notification, "The native tunnel engine cannot serve this gateway: {reason}. Choose the openconnect engine in the settings to connect."
   - The kind stays `TunnelFailed`: `FailureKind` has no catch-all, so a 1.7 GUI could not decode a new kind. It ignores the new field and shows its fixed text.
   - A v5 GUI gets no reason for any failed tunnel (`gp-protocol-1.7.0/src/v5/state.rs`), so there only the journal tells.
5. **gpclient** prints the same line, with advice of its own, and exits with an error (§4.11).

Until PR 12, the reason is therefore in gpservice's journal and in the GUI's log only, and in automatic mode the GUI's log has it only when no later gateway failed or worked. That is one reason why the default changes after it (§4.9).

**Tests:** the L5 rows of §8.9 follow the path from the engine's end to the D-Bus state, for a chosen gateway, for automatic mode with a second gateway that fails or works, and for a reconnect. L3 rows give each cause its reason and each neighbouring failure its own class (§8.4). PR 12 tests the GUI's text.

### 4.8 Phase 2: gp-protocol and the GUI

**gp-protocol 1.8.0** (its own repository, on crates.io) adds, additively:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TunnelEngine { Openconnect, Native }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TunnelRekey { Gateway, Lifetime, Off, Seconds(u32) }   // §3.11

pub struct ProxyOptions { pub url: String, pub username: Option<String>, pub password: Option<Secret> }

pub struct TunnelOptions {
    /* the 1.7.0 fields */
    #[serde(default)] pub engine: Option<TunnelEngine>,   // None: the backend decides (§4.6)
    #[serde(default)] pub rekey: Option<TunnelRekey>,     // None: the file's, if any (§4.6)
}
pub struct Target { /* the 1.7.0 fields */ #[serde(default)] pub proxy: Option<ProxyOptions> }   // None: the file's, if any (§3.19)
pub struct ConnectedInfo { /* the 1.7.0 fields */ #[serde(default)] pub engine: Option<TunnelEngine>, #[serde(default)] pub advised_engine: Option<TunnelEngine> }   // advised_engine: §4.6, from PR 13 on
pub struct Failure { /* the 1.7.0 fields */ #[serde(default)] pub unsupported: Option<String> }   // §4.7
pub struct SkippedGateway { /* the 1.7.0 fields */ #[serde(default)] pub unsupported: Option<String> }   // §4.7
```

`gp_protocol::features` names what a backend can do within its protocol version: `TUNNEL_ENGINE` (`tunnelEngine`) for the engine and the rekey policy, and `PROXY` (`proxy`). gpservice lists the names it supports in a new property `Features` (`as`) beside `ProtocolRange` on `GPService2`. A backend without the property has none of them. A version number would not do: a test build carries the one of the last release.

**Compatibility.** `PROTOCOL_MIN` and `PROTOCOL_MAX` stay 6.

- On the wire it works both ways. A GUI that does not know the field omits it, which reads as `None`. A 1.7 backend ignores the field, because no type has `deny_unknown_fields` (`gp-protocol-1.7.0/src/auth.rs:106-125`).
- In source it breaks struct-literal construction of `Target`, `TunnelOptions`, `ConnectedInfo`, `Failure` and `SkippedGateway`. So the backend's pin (`Cargo.toml:20`, `gp-protocol = "=1.7.0"`) and the GUI's pin move to `=1.8.0` together, and each construction site gets the field.

**The backend** reads `TunnelOptions.engine` into the spec through `with_options` (`vpn_task.rs:120-134`), applies the precedence of §4.6 (kill switch, then request, then file, then the default), and fills `ConnectedInfo.engine`, both `unsupported` fields and, from PR 13 on, `ConnectedInfo.advised_engine` (§4.6). A v5 state has none of them, and a 1.7 GUI ignores them. A request's proxy goes before the file's, and so does its rekey policy. `Seconds` outside 60 to 86400 is warned about and gives the `gateway` policy, also when the file has another one: the identity asked for something else than the file. An engine or a policy that the backend does not know, from a later GUI, is refused with `InvalidRequest`, never replaced by the default. So is a `Probe` or `ConnectAuth` that names a proxy, by `guard::vet_target`, until PR 11c: a connection past the proxy would send traffic where it was not wanted. The refusal repeats nothing of the proxy.

**The GUI** (gp-client, a pull request in that repository) gets, in one pull request:

- "Tunnel engine: default / native / openconnect" in the connection settings of an identity, where the default sends no value. It shows the option only when the backend lists `tunnelEngine`, and it shows the running engine in the connection details;
- the rekey policy beside it: "default / as the gateway says / at the session's lifetime / every N minutes / off", from 1 to 1440 minutes, where the default sends no value. Only the native engine uses it, so it is off while the identity asks for openconnect, and a line under it says so;
- the warning of §4.7, in each of its languages, in the window and as a notification, and the notice for a gateway that automatic mode skipped for such a reason;
- the notice for a connection whose `advised_engine` names an engine, in each of its languages: that openconnect will be removed soon, to choose the native engine in the settings, and to report it when that does not work. It comes with the release of stage 4 (§4.9), not with the rest;
- a proxy field in the same settings, with the password beside the identity's other secrets, and the proxy for its sign-in window (§3.19). The field shows when the backend lists `proxy`, or when the identity has a proxy. An identity with a proxy does not connect through a backend that does not list it, which would connect past the proxy: the attempt ends before the first call, with a text that says to update the backend.

The rekey policy started as a diagnostic for #85, and an identity can set it too, like the engine. If one policy proves better for everyone, it also becomes the engine's default.

### 4.9 Rollout

| Stage | What | Way back |
|---|---|---|
| 0 | PRs 1 to 11c merged (§9). No release: the maintainer gets a test build | nothing to undo |
| 1 | The maintainer's own thorough test of that build on a real gateway, and the #85 runs (§8.11) | `engine = openconnect` and reconnect, or the last release |
| 2 | The first release with the engine, the new PKCS#11 signer and the proxy support. openconnect stays the default, and the release notes announce the file switch, for users who want to try the engine | per user: the file; per gateway: `gateways`; per machine: `native = off` |
| 3 | gp-protocol 1.8.0, the backend release that reads it, and the GUI release with the warning, the engine option, the rekey policy and the proxy field (PR 12) | per identity in the GUI; per machine with `native = off` |
| 4 | The native engine becomes the default (PR 13), only when all of these hold: stage 1 passed on a real gateway, with daily use of the engine and no problem line openconnect lacks; the L4 matrix green on the release commit; #85 explained, or the engine at least equal there; the GUI of stage 3 released. In the same step openconnect becomes deprecated: an attempt that runs on it logs a warning, and the GUI shows a notice (§4.6, §4.8) | for now, `engine = openconnect` in the file, `--engine openconnect`, or the GUI option |
| 5 | openconnect is removed (#115), one to two months after the release of stage 4, only when both of these hold: no gateway is known that only openconnect serves; and it is decided what gpclient does on macOS and Windows, which have no other engine. With it go `Engine`, `engine`, `gateways` and `native` in the file, `--engine`, and the advice of §4.6 and §4.7 | the last release with openconnect |

There is no release with the engine before stage 1 has passed, and none with the new default before stage 4. PR 7 (the PKCS#11 signer) and PR 11c (the sign-in's HTTP client) change the sign-in for every user, whichever engine runs, so they wait for stage 1 as well. A fix that cannot wait is released from a branch off the last release tag, without PR 7 and what follows it. The changes to `README.md` and `changelog.md`, which users see from stage 2 on:

- **PR 10,** README, under a heading "Tunnel engine": the file, its keys and the trust rules of §4.5, and "GP Client has two tunnel engines: openconnect, the default, and its own engine, `native`. `native` is new; to try it, put `engine = native` in `/etc/gpservice/tunnel.conf` and connect again." Changelog, Added: "A second tunnel engine, `native`, chosen with `engine = native` in `/etc/gpservice/tunnel.conf`. The default stays openconnect."
- **PRs 11a and 11c** add a line each under Added: `gpclient connect --engine`, and the proxy setting for both engines.
- **PR 13,** README: the native engine is the default; openconnect is deprecated and will be removed soon; how to go back for now, in the app, in the file and with `--engine`; and to report a gateway that `native` does not work with, with a link to the issues. There is no automatic switch. Changelog, Changed: the new default and the way back; Deprecated: the openconnect engine.

### 4.10 Packaging

| Target | Change |
|---|---|
| rpm, deb, Arch, AUR (`packaging/rpm`, `packaging/deb`, `packaging/pkgbuild`, `packaging/aur`) | no new build input, no new runtime dependency; the licence expression, below |
| Alpine and musl (`packaging/apk`, `packaging/docker`) | the licence expression, below; otherwise none: socket2, OpenSSL (already linked for gpapi), rustls with ring and RustCrypto build on musl; the existing Alpine build covers it |
| Nix (`flake.nix`) | none, as long as `vpn_utils.rs` keeps its paths (§2.9) |
| Offline tarball (`make tarball OFFLINE=1`, COPR, PPA) | the vendored crates grow by about ten small crates; `--frozen` needs the lock committed in each pull request |

- **Licence expression.** PR 10 is the first to link `esp/lzo.rs` into gpservice (§2.1). It adds `LGPL-2.1-or-later` to `License` in the rpm's spec, to `license` in `PKGBUILD.in`, `APKBUILD.in` and the AUR `PKGBUILD` and `.SRCINFO` files, and to the list in `packaging/tests/scriptlets.sh` that they are checked against. `packaging/deb/copyright` has its entry since PR 5b.
- **No new system library.** CI compares the `NEEDED` entries of the `gpservice` and `gpclient` in the packages with committed lists (§8.10).
- **Size.** The engine and RustCrypto add 711 KiB to the stripped LTO binary of gpservice (§8.10).
- **aarch64.** AES and GHASH use the ARMv8 instructions through runtime detection.

### 4.11 `gpclient connect`

`gpclient connect` runs its tunnel in its own process, through the openconnect crate (`apps/gpclient/src/connect.rs:646-762`). On Linux it gets the engine too, in PR 11a; on macOS and Windows it keeps openconnect.

- **The choice:** `--engine native|openconnect`, else the file of §4.5 with the resolution of §4.6, else the default. `native = off` in the file overrides the option, as it overrides a request in gpservice. The log line is gpservice's, "Tunnel engine native (from the command line), rekey gateway (from the default)". There is no option for `rekey`; the file's applies. A connect that runs on openconnect logs the advice of §4.6 once. The option, the file and the advice exist on Linux only.
- **The options** it passes to openconnect today all reach `gpst::Spec`. `--interface` gives `Network::Device { interface }`, and `--script-tun` with `--script` gives `Network::Script` (§5.1). `--csd-wrapper`, `--hip`, `--hip-user`, `--mtu`, `--force-dpd`, `--no-dtls`, `--disable-ipv6`, `--reconnect-timeout`, `--os` and the certificate options map as in §4.3. An option that the engine has no use for gives a warning with the reason: `--interface` with `--script-tun`, `--no-xmlpost`, a `winsign:` certificate, a key without a certificate, `--hip-user` without `--hip`, and an `--mtu` below 576. Both engines raise such an MTU to 576 (`crates/openconnect/src/ffi/vpn.c:477-480`), but only the native path says so.
- **The PIN:** `--key-password` goes before a `pin-value` in the URI, the reverse of §4.3, because gpclient's sign-in opened the card with it. The session extension logs in to the card beside the tunnel. A PIN that the card refuses there reaches the tunnel through `Tunnel::refuse_pin`, and one it refuses to the tunnel stops the extension, so neither gives it again.
- **The ends:** today only a refused certificate becomes an error, and every other end returns success (`connect.rs:756-759`). An end that §4.7 describes becomes an error with its line. The line ends in "To connect, use --engine openconnect, or leave out --engine and set engine = openconnect in /etc/gpservice/tunnel.conf, with this gateway in its gateways line if there is one", since gpclient has no app. gpclient then logs the session out, as gpservice does, and signs in no second time. The rest stays as it is, for both engines.
- **Signals** call `gpst::Tunnel::disconnect`, as they call `Vpn::disconnect` today (`connect.rs:728-733`).
- **`--proxy URL` and `--proxy-credentials PATH`** (PR 11c, §3.19) apply to the sign-in and to both engines.
- **Tests:** `apps/gpclient/src/connect/engine_tests.rs` runs gpclient as a process against gp-testgw on both engines, with a program in the place of the tun device: the choice, traffic both ways, SIGINT and SIGTERM with the logout, and each end above. `apps/gpclient/tests/container.rs` does it with `/dev/net/tun` and a script of its own, in CI only, with a second SIGINT to the process group of gpclient during a slow disconnect script. It refuses to run without its name in `GPCLIENT_CONTAINER_TEST`, in the network namespace of the machine's first process, and in one that has routes or an interface other than `lo`.

---

## 5. Network setup

### 5.1 Tun

- **The device.** `open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC)`, then `TUNSETIFF` with `IFF_TUN | IFF_NO_PI` and no name, as gpservice asks today, or the name of gpclient's `--interface`. The kernel's name is read back (`oc/tun.c:220-271`). The device is not persistent, so it goes away when the fd closes. It is about 60 lines over libc, wrapped in `AsyncFd<OwnedFd>`.
- **An injected fd,** one end of a `SOCK_DGRAM` socketpair in tests, takes the same code path after `O_NONBLOCK`. A `Tunnel` with test hooks panics before it would open `/dev/net/tun`.
- **A program instead of a device** (`Network::Script`, gpclient's `--script-tun`), as `oc/tun.c:477-520` does it: a `SOCK_DGRAM` socketpair, one end in `VPNFD` of `/bin/sh -c <program>`, which runs in its own process group with the environment of §5.3 plus `VPNFD`, but without `TUNDEV` and `reason`, which openconnect sets only for a device and for a script (`oc/library.c:1849`, `:1868`, `oc/script.c:709`). No script runs for any reason, `attempt-reconnect` and `reconnect` included (`oc/script.c:693-694`): the driver answers each `RunScript` with `ScriptDone` at once. The program therefore starts exactly once per tunnel. The interface name is "(script)". The program's exit ends the tunnel with "Tunnel script exited" and -EPIPE (`oc/mainloop.c:208-213`). At the end its group gets SIGTERM, and SIGKILL after 2 s (`oc/tun.c:635-650`).
- **Reads** take at most MTU bytes per packet, as openconnect reads them, and at most the 65535 bytes of an IP packet, whatever MTU the gateway names. The script sets the device's MTU to the same value (§5.4), so the kernel never hands over a longer packet. A program can send a packet of no bytes: it is ignored, and the ones behind it are read as always. Only a read that would block makes the driver wait for the next event, since epoll tells of the packets already there once.
- **Writes:**
  - WouldBlock or ENOBUFS: wait for writability, with at most 32 packets queued, and drop beyond that;
  - ENOTCONN, ECONNREFUSED or EPIPE (the peer of a socketpair is gone) and EBADFD (the device was deleted): `TunFailed`, at a read as well. Under traffic the end of a program shows here first, so with a program it is `TunProgramExited`;
  - any other error: drop the packet, and log the first of each run of them. A device that is not up yet refuses every packet with EIO, so the core sends none before the connect script is done (§3.6).
- **When.** The first time the data plane reaches `Esp` or `Tls` without a tun (`oc/mainloop.c:107-140`):
  1. `RunScript(pre-init)`, with `TUNDEV` unset;
  2. `CreateTun`;
  3. on `TunUp`: `Event::Settings`, then `RunScript(connect)` with `TUNDEV` set to the name;
  4. on `ScriptDone`: `Event::TunnelUp`, which is gpservice's `on_connected`, as in `setup_tun_handler` (`crates/openconnect/src/ffi/vpn.c:300-335`), then the packets that came meanwhile (§3.6).

  `TunFailed` quits with "Set up tun device failed".

### 5.2 UDP

**`OpenUdp`:**

1. `socket2::Socket::new(Domain::for_address(remote), DGRAM, UDP)`.
2. `set_send_buffer_size(mtu * 32)` (`oc/ssl.c:1248`).
3. `bind((local, 0))`, where `local` is the main connection's local address (P0009). If that fails, the socket stays unbound (`oc/ssl.c:1196-1230`).
4. Non-blocking `connect(remote)`.
5. `tokio::net::UdpSocket::from_std`, then `UdpOpened` or `UdpOpenFailed` at once.

**Receive:** `try_recv` into a buffer of `Packet::HEADROOM + min(max(2048, mtu + 256), 65535) + Packet::TAILROOM` bytes, until it would block or 64 datagrams have come. For any MTU up to 1792 that is 24 + 2048 + 81 = 2153 bytes, as openconnect reads: its `recv` call adds the 24-byte header to the length with the trailer (`oc/esp.c:234-249`). Some gateways send packets larger than the MTU, and a datagram cut short would count as forged. A driver test, `the_largest_datagram_openconnect_reads_is_opened`, sends an authentic AES-GCM datagram of exactly 2153 bytes, whose packet must reach the device. Any other error, ECONNREFUSED from an ICMP port unreachable included, becomes `UdpError`. The core then logs "ESP receive error: %s", closes the socket and goes back to `Probing`, as `oc/esp.c:252-273` does; from `Esp` that usually means the fallback to TLS until the next configuration (§3.6). A new socket opens only if a probe goes out before that.

**NLB** needs nothing of its own here: the control exchange uses this socket to the load balancer's address, which is the gateway's one address, and the core tells the datagrams apart (§3.18).

**Send** at once. The driver asks the kernel itself, here and for the tun, because tokio refuses a `try_send` until its reactor has polled the socket once. It waits for errors as well as for data, since an ICMP message alone does not make a socket readable for tokio.

- WouldBlock or ENOBUFS: keep that one datagram, which counts as sent, and wait for writability, or for 2 ms after ENOBUFS, since the kernel tells no one when it has buffers again. Meanwhile no tun reads happen, which is openconnect's requeue. A second datagram meanwhile, such as a probe, is `UdpSendFailed`.
- Any other error becomes `UdpSendFailed`, and the datagram is dropped.

### 5.3 vpnc-script

**The run.** `/bin/sh -c <script>` through `tokio::process::Command` (`oc/script.c:679-738`):

- the environment is gpservice's own, with the core's list applied on top (each name set or removed) and `reason`;
- stdin is null; stdout and stderr are inherited, so they reach the journal;
- it runs in a process group of its own (`oc/script.c:699-703`): a Ctrl-C in the terminal of gpclient goes to gpclient's whole group, and must not stop a script halfway;
- `ScriptDone` reports the exit. A non-zero exit logs "The vpnc-script returned error %d (%s)" (error), with the reason, and is otherwise ignored, as in openconnect without `configure_tun` (`oc/library.c:1883-1884`). A script that does not even start while the tun comes up ends the attempt with `Local` (§3.17, row 31).

**Order.** Scripts run strictly one after another, and a cancel never kills a running script. The disconnect script runs after the running one ends. openconnect sets no time limit either. A script still running after 10 s logs "The vpnc-script still runs (reason {reason}) after 10 s", once.

**Reasons:**

| Reason | When |
|---|---|
| `pre-init` | before the tun exists |
| `connect` | after the tun exists, before `Up` |
| `attempt-reconnect` | before each reconnect try, while the tun is up |
| `reconnect` | after a successful reconnect |
| `disconnect` | at the end, if the tun was set up |

ESP coming up, the fallback to TLS and a pause run no script.

**The environment** comes from `script_env::build(settings, gateway_ip, mtu, tundev, dns_domains)`, a port of `oc/script.c:303-454`:

- It is computed once, from the configuration the tun comes up with, as openconnect prepares it in `openconnect_setup_tun_device` (`oc/library.c:1844`), and reused for every reason; only `TUNDEV` changes. That is the first setup's, unless a tunnel was lost before the tun was up.
- It keeps openconnect's quirks: IPv6 servers in `INTERNAL_IP4_DNS`; `INTERNAL_IP4_NBNS` only for `0.0.0.0`; the reversed route indices; `CISCO_CSTP_OPTIONS` in reverse parse order. The scripts in use read them that way.
- A value that contains a NUL cannot be passed, so it is dropped with a warning. No other filtering applies.

**Variables only the driver knows:**

| Variable | Value | openconnect |
|---|---|---|
| `TUNDEV` | unset at pre-init; the kernel's name afterwards | `oc/library.c:1841-1884` |
| `VPNGATEWAY` | the numeric peer address; with a proxy, the proxy's (§3.19) | `oc/ssl.c:524-527` |
| `VPNPID` | gpservice's pid; the script keys its backups on it | `oc/script.c` |
| `LOG_LEVEL` | `3`, as `vpn.c` sets trace (`crates/openconnect/src/ffi/vpn.c:377`) | `oc/script.c` |
| `INTERNAL_IP4_MTU` | the MTU of §5.4 | `oc/script.c:313` |
| `IDLE_TIMEOUT` | `<disconnect-on-idle>`, or unset | `oc/script.c:317-318` |
| `GP_DNS_DOMAINS` | the scoped DNS domains, comma-joined, or empty | `crates/openconnect/src/ffi/vpn.c:419-432` |

`GP_DNS_DOMAINS` differs in mechanism only. openconnect sets it with `setenv` on the whole process (`ffi/vpn.c:16-23`, `:419-432`). The engine sets it on each child explicitly, so a value left by an earlier openconnect attempt never leaks into the engine's scripts, and no `getenv` on another thread can race with it.

### 5.4 MTU, routes and DNS

- **MTU.** The core computes it as §3.5 says. The script sets the device MTU from `INTERNAL_IP4_MTU`; the engine never sets it itself, so the same script gives the same MTU.
- **Routes** are all the vpnc-script's, including the gateway's host route through `VPNGATEWAY`, which `gateway_pin.rs` captures and re-asserts on resume.
- **DNS.** The packaged script sets DNS through `resolvectl`, scoped by `GP_DNS_DOMAINS`. gpservice reverts the interface's DNS on a stop, unchanged, for both engines.

---

## 6. Logging

### 6.1 Bridge and levels

- Each `Action::Log` goes to the `log` crate under target `gpst`, with openconnect's levels mapped as today (`crates/openconnect/src/ffi/mod.rs:222-238`): error becomes `warn!`, info `info!`, debug `debug!` and trace `trace!`.
- `Level` has only those four values. "A warning" in this document names a line at error level with `cause: false`: the bridge writes it as `warn!`, as the C glue writes its `WARN()` lines (`crates/openconnect/src/ffi/vpn.h:153`), and it never becomes the last error line (§6.6). Warnings are either lines of the C glue, such as "Accepting the server certificate though %s (TLS errors are ignored for this connection)", or the engine's own lines without an openconnect counterpart: an SPI beyond 32 bits (§3.5), the rekey guards (§3.11) and a value dropped for a NUL (§5.3). A line that openconnect logs at error through `vpn_progress` is logged at error with `cause: true`, never as a warning.
- gpservice's logger prints `[time LEVEL module] message` and applies its redaction (`apps/gpservice/src/cli.rs:89-110`). Only the module path differs between the engines.
- Per-packet lines are trace, as in openconnect.
- **One line stays one line.** Many lines carry a text of the gateway: an error message, a header, an element. The core builds every line as a `gpst_core::Line`, which replaces each control character other than a tab, C1 controls and U+2028 and U+2029 included, with a space. A gateway can therefore neither start a log line of its own nor hide one with an escape sequence, and the last error line (§6.6) is one line too. No caller cleans a text itself. openconnect logs such a text as it came (§3.17, row 29).

### 6.2 Settings at the start

At each `connect`, the driver logs the settings under the keys of `start_attempt` (`crates/openconnect/src/ffi/vpn.c:340-365`): `USER_AGENT`, `OS`, `CLIENT_VERSION`, `HOST_ID`, `VPNC_SCRIPT`, `SCRIPT_TUN`, `CSD_USER`, `CSD_GROUP`, `CSD_WRAPPER`, `RECONNECT_TIMEOUT`, `MTU`, `DISABLE_IPV6`, `GATEWAY_IP_FAMILY`, `NO_DTLS`, `DPD_INTERVAL`, `NO_XMLPOST`, `IGNORE_TLS_ERRORS`, `SERVER_CERT_PIN`, `LOCAL_HOSTNAME`, `DNS_DOMAINS`.

Two of them mean nothing here and are left out: `NO_XMLPOST` and `LOCAL_HOSTNAME`. Three keys are new: `ENGINE: native`, `REKEY: <policy>` and, with a client certificate, `CLIENT_CERT`, which is the URI or "from a file". Both engines gain `PROXY: <scheme>://<host>:<port>, with|without a password`, when one is set. A PKCS#11 URI is logged through gpapi's `redact_pkcs11_pin`.

### 6.3 Lines kept word for word

The engine emits openconnect's text at openconnect's level for each of these events, so the journal, issue reports and the watch script read the same for both engines. The words the watch script matches are in bold.

| Event | Text | Level |
|---|---|---|
| ESP up | "**ESP tunnel connected**; exiting HTTPS mainloop." | info |
| ESP fallback | "Failed to connect ESP tunnel; **using HTTPS instead**." | error |
| ESP dead | "ESP detected **dead peer**" | error |
| TLS dead | "GPST Dead Peer Detection detected **dead peer**!" | error |
| P0020 | "ESP **loses most packets**"; "**ESP carried the tunnel** for %d s and received %u packets, the last %d ms ago"; "**Since few packets** came in: ..."; "**Few ESP packets** came in, but the gateway answered %d of %d probes"; "ESP failed soon after a rekey, while HTTPS works; using HTTPS **until the next login**" | error, info |
| HIP | "GlobalProtect **HIP check due**; doing it beside the tunnel"; "GlobalProtect **HIP check done**"; "GlobalProtect HIP check failed; **trying again in** 60 seconds"; "**HIP check or report failed**"; "**HIP report submitted** successfully." | info, error |
| Rekey | "GlobalProtect **rekey due**; preparing it beside the tunnel"; "GlobalProtect **rekey due**"; "Tunnel timeout (rekey interval) is %d minutes." | info |
| Reconnect | "sleep %ds, **remaining timeout** %ds"; "**Reconnect failed**"; "Cookie is **no longer valid**, ending session" | info, error |
| Logout | "Logout successful."; "**Logout failed**." | info, error |
| Reconnect done | "**Tunnel re-established**", only where §3.12 fires `Event::Reconnected` after a reconnect (`crates/openconnect/src/ffi/vpn.c:296`) | info |
| Pause | "Caller paused the connection" (`oc/mainloop.c:314`) | info |
| ESP receive error | "ESP receive error: %s" (`oc/esp.c:260`, `:267`) | error |
| Certificates | "Server certificate verify failed: %s"; "Accepting the server certificate though %s (TLS errors are ignored for this connection)"; "Accepting the server certificate though %s: it is the one the gateway sign-in verified"; "Rejecting the server certificate %s: %s" (§3.16) | info, warning, info, error |
| Tunnel path | "Non-standard SSL tunnel path: %s" (`oc/gpst.c:582`) | info |
| Client certificate | "Using client certificate '%s'" and the lines for one that expired or expires soon (`oc/gnutls.c:1678-1684`) | info, error |
| NLB | the lines of §3.18 at the levels named there | info, error, debug |
| malformed ESP packet, the first of each kind of an SA (§3.7) | "Received ESP packet of %d bytes with unrecognised payload type %02x", "Short ESP GCM packet", "Invalid padding length %02x in ESP", "Invalid padding bytes in ESP" (`oc/esp.c:362-391`), "LZO decompression of ESP packet failed" (`:421-426`) | error |
| Gateway answers | "Got HTTP response: %s" with the status line (`oc/http.c:271-272`), of several `100 Continue` only that of the first (§3.17, row 47); the gateway's error text or JavaScript message; "Empty response from server"; "Failed to parse XML server response"; "Failed to parse non-XML server response"; "Potential IPv6-related GlobalProtect config tag <%s>: %s"; "Gateway requested a HIP report, but HIP reporting is not configured. ..." (§3.4, §3.5, §3.9) | the status line at debug for 200 and 407 and at info for any other status, 100 included; the missing-gateway text at debug, the rest at error |

Lines that are artefacts of openconnect's C or of GnuTLS get the engine's own text, since a copy would mislead:

- "Failed select()" becomes "The gateway did not answer {what} within {n} s" (error). Like the line it replaces, it may become the last error line. On a connection that served a request before, openconnect first tries again on a new one, for which no time is left, and also logs "Failed to reconnect to host %s: Connection timed out"; the engine opens none;
- "openconnect_make_cstp_connection failed: %d" becomes "Connecting the tunnel failed: {reason}" (error). The C glue writes the original with `ERROR()`, which does not go through `attempt_log` (`crates/openconnect/src/ffi/vpn.c:505`, `vpn.h:151-156`), so it never becomes the last error line; the replacement is logged with `cause: false` for the same reason;
- "openconnect_mainloop returned 0, reconnecting" (`crates/openconnect/src/ffi/vpn.c:534`), logged where a pause fires `Event::Reconnected`, becomes "Resuming after a pause; reconnecting" (info). The engine has no main loop that returns;
- a pause before the first up ends the attempt with "The tunnel was paused before it was up" (error). openconnect's last error line is then what its interrupted wait leaves: "Failed to open HTTPS connection to %s", at the HIP check behind "Failed to reconnect to host %s: Interrupted system call", or "Error reading HTTP response: Interrupted system call". Without a line of its own the engine would show the user an older error that ended nothing, such as "No MTU received. ...". A stop there logs no error, since gpservice reads none after it;
- "Connected to HTTPS on %s with ciphersuite %s" (`oc/gnutls.c:2559`) ends at the host: the suite there is GnuTLS's own name for it;
- "Server '%s' requested Basic authentication which is disabled by default" (`oc/http-auth.c:155-157`), which openconnect logs at the first 401 whatever the gateway asked for, and "No more authentication methods to try" (`:169`) at the next ones, become "Unexpected 401 result from server" (error).

### 6.4 New lines

- **Per SA, when it ends** (at a fallback, a new configuration, a reconnect or the end), at info. The reason names what ended ESP first: dead peer, most packets lost, receive error, pause, no probe answered, or sequence numbers used up:

  ```
  ESP keys 0x%08x/0x%08x retired after %d s (%s): in %u, out %u, probes %u/%u answered;
  dropped %u with an unknown SPI (last 0x%08x), %u not authentic, %u old or repeated,
  %u malformed; %u send errors, %u receive errors
  ```

  The SPIs are public header values, not secrets. P0020's two failure lines stay as they are. The new line gives the drop counts for every SA, not only for failed ones, so a long watch log shows silent drops before a failure. A datagram that did not leave, because the socket refused it or did not open, counts as a send error and not as sent. That holds for the last ones of an SA too: the core writes the line when the driver takes it, behind those datagrams.
- **Rekey policy** after each configuration, and each rekey with its count, policy, reason, session age and time since the last one, at info; both lines are in §3.11.
- **gpservice:** "Attempt {n}: tunnel engine {engine} (from {source}), rekey {policy}" (info).
- **An attempt on openconnect,** of gpservice and of gpclient (PR 13): "openconnect will be removed soon as a tunnel engine. {step}. If the native engine does not work, report it at {issues}" (warning), with the steps of §4.6.
- **When the engine cannot serve the gateway:** the error line of §4.7.
- **Proxy:** "A proxy is set, so ESP is off and the tunnel runs over TLS" (info) and the refusals of §3.19 (error).
- **The vpnc-script still runs** (§5.3).

### 6.5 The watch script

The passive watch script moves into the repository as `scripts/tunnel-watch.py`, with its redaction helper, in PR 10. It reads only `journalctl _COMM=gpservice` and `/sys/class/net/tun0/statistics`, so it covers both engines.

- Its event pattern gains `ESP keys .* retired|tunnel engine|rekey policy|Resuming after a pause`. The last replaces the match on `mainloop returned 0` for the engine; the pattern keeps that too, for openconnect.
- Its problem pattern gains `did not answer .* within|cannot serve this gateway|ESP receive error|Rejecting the server certificate|NLB tunnel.control (failed|did not complete)|The proxy .* (refused|asks for|did not connect)`.
- A test runs both patterns over the log lines the engine and openconnect produce in the same L4 scenarios (a lossy ESP, a rekey, a HIP check, a pause). It asserts that the same events match, in the same order.

### 6.6 The last error line

An error-level line with `cause: true` becomes the attempt's last error line, unless the attempt already has a quit reason. This ports `attempt_log` (`crates/openconnect/src/ffi/vpn.c:49-57`, P0014). gpservice shows that line to the user through `failure::detail` (`apps/gpservice/src/vpn_task.rs:1012-1029`), so it must say what ended the session, not what failed during the logout.

- `cause: true` is the default for every error-level line openconnect logs through `vpn_progress`, which reaches `attempt_log`: the lines of §6.3, "Rejecting the server certificate %s: %s" and "The gateway did not answer {what} within {n} s" included.
- `cause: false` marks the error lines the C glue writes with `ERROR()` or `WARN()`, and so outside `attempt_log`, and the engine's own warnings (§6.1). Of the glue's lines that is "Connecting the tunnel failed: {reason}" (§6.3) and the certificate line for ignored errors (§3.16). Without the flag, "Connecting the tunnel failed" would replace the cause, such as the certificate refusal, at the end of every failed first setup.
- **One line of openconnect changes its flag.** After a refused certificate, openconnect also logs "Failed to open HTTPS connection to %s" (`oc/http.c:915-918`), and that line would hide the pin and the reason. The engine logs it there with `cause: false` (§3.17, row 33). After any other failure to connect it keeps `cause: true`.
- **After a failure of the token** (`TokenGone`, `PinRefused`), "SSL connection failure: %s", with "the smart card is gone" or the token's words about the PIN, stays the last error line: "Failed to open HTTPS connection to %s" and "Reconnect failed" have `cause: false` then.
- The driver keeps the last error line; `Tunnel::last_error_line()` returns it, as `Vpn::last_error_line()` does today.
- Lines below error level never become the last error line.

---

## 7. Security

### 7.1 Gateway input: parsers, bounds and the no-panic rule

- **Pure parsers.** Every parser of gateway input is a pure function of bytes or strings: HTTP, GPST frames, the tunnel GET answer, the NLB control response and its tunnel info, gateway XML, ESP, LZO, probe answers, a proxy's answers, and the gateway's route strings, which `tunnel_types::configuration::build` normalises (§2.9). Each is a fuzz target (§8.8).
- **Lints, a merge condition.** `gpst-core` is `#![forbid(unsafe_code)]`. Its modules `codec`, `esp`, `settings`, `script_env`, `cookie` and `core::nlb`, and the module `configuration` of tunnel-types, carry `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]`. Each exception is reviewed and commented. Arithmetic on lengths is checked.
- **No panic.** A panic aborts gpservice (`Cargo.toml:69`, `panic = 'abort'`). Fuzz-lite therefore runs in every `cargo test` with debug assertions on, so an overflow shows up as a failure.
- **Bounds.** Every allocation driven by gateway input has one:

| Input | Bound |
|---|---|
| HTTP headers | 64 headers, 16 KiB |
| HTTP body | 1 MiB |
| cookies of a session | 64 cookies, 16 KiB of names and values (§3.4) |
| tunnel GET answer | 512 bytes before a decision |
| GPST frame | 16 + 65535 bytes |
| packets that come before the device is up | 64 KiB, the room around each packet included, and what the reads under way bring; the rest stays in the socket (§3.6) |
| datagram | `Packet::HEADROOM + min(max(2048, mtu + 256), 65535) + Packet::TAILROOM`: 2153 bytes for any MTU up to 1792 (§5.2), and never more than 65640 |
| buffer for a packet from the tun | the MTU, and at most 65535 bytes (§5.1) |
| LZO output | `min(max(2048, mtu + 256), 65535)` bytes, in a buffer that grows with what is written; back references only into output already written |
| NLB control response | the datagram's own size; at most 255 fields, exactly one of type 4; 3 DNS and 2 WINS servers; the lines of 8 refused ones and of one stray datagram per exchange; time linear in its bytes, for its XML as for a gateway document (`crates/gpst-core/tests/linear.rs`) |
| `110 ` line, with the text skipped after it | the 512 bytes of the tunnel GET answer, searched once however small the reads are |
| proxy's answer to CONNECT | 16 KiB of headers; its body is not read |
| SOCKS5 answers | 2, 2 and at most 262 bytes |
| HIP wrapper output | 1 MiB + 1 byte read, then refused |
| `Configuration` | 1024 bytes per text, 256 entries, 16 KiB in total |
| bytes after an HTTP answer | those of the read that completed it; a later read is refused |
| gateway XML | no DTD; 256 levels; 256 attributes per element and 4 KiB per value, namespace URIs included and what is written as references not; 8 MiB of namespaces copied per document, counted for every declaration of every open element, those of the same prefix included, since xml-rs copies them all for each element; text within the body's 1 MiB; the recovery pass linear in the body |
| time for a gateway document | linear in the body for every shape of it, from the XML to the script environment (`crates/gpst-core/tests/linear.rs`) |
| time for an HTTP answer | linear in its bytes, however small the chunks in a read or the reads are; the parser moves the rest of its buffer up once per read, and searches each byte of a head or a chunk line once (§3.4, `crates/gpst-core/tests/linear.rs`) |
| time for an LZO stream | linear in the stream and its output (`crates/gpst-core/tests/linear.rs`) |

### 7.2 Constant-time checks

- **CBC:** `hmac::Mac::verify_truncated_left`, which compares through `ctutils`.
- **GCM,** for ESP and for the NLB control response: the `aes-gcm` detached decryption, which checks the tag through `ctutils`.
- `esp/sa.rs` has no `==` on a MAC or a tag. Review checks that, and an L1 test asserts that a flipped byte in any position fails without touching the window or any counter but `forged`.
- Probe payloads and SPKI hashes are not secrets and need no constant time.

### 7.3 Certificates and connections

- The rules of §3.16. A pin never overrides a bad handshake signature.
- Background connections accept only the session's key when the library's own check fails (`KnownKey`), as openconnect's background does.
- After a redirect to another host, every connection is verified against the new name under the main policy.
- The engine opens no listening socket. All its traffic goes to the gateway's one address, TCP connections and the UDP socket alike, or, with a proxy, to the proxy's.
- **A proxy** is an ordinary path: the gateway's certificate is checked inside the tunnel through it, against the gateway's name, so with the native engine a proxy cannot take the gateway's place. With openconnect it can until the patch for X2 is in, which PR 11c brings before users can set a proxy (§3.19). A proxy that intercepts TLS with its own CA is accepted only when that CA is in the system store, as in the sign-in, and it still fails the pin.

### 7.4 Privileges and processes

gpservice runs as root. The engine runs inside it and uses that privilege for the tun only. It needs `CAP_NET_ADMIN`, which gpservice has.

**The vpnc-script** runs as root, as with openconnect. Its path comes from `Vetted` or the packaged default, which `guard.rs` already checks.

**The HIP wrapper** gets the same resulting state as `set_csd_user` (`oc/auth.c:1140-1206`) and `run_hip_script` (`oc/gpst.c:1433-1604`) give it:

| Property | How the engine gets it |
|---|---|
| its own process group, in gpservice's session | `Command::process_group(0)`. openconnect calls `setpgid(0, 0)` in the child (`oc/gpst.c:1546`) and in the parent (`:1508`); its later `setsid()` fails for a group leader, so the session is the same |
| the CSD user's primary group and no supplementary groups, when the uid differs from gpservice's | `Command::gid(gid)` and `Command::uid(uid)`. std calls `setgroups(0, NULL)` itself when root sets a uid. The gid follows the openconnect crate's rule: no passwd entry, or group 0 for a non-zero uid, refuses the run (`crates/openconnect/src/vpn.rs:682-699`). gpst ports that rule with its tests |
| `HOME` and the working directory from the passwd entry, only when the uid differs | resolved through `uzers` before the spawn; `Command::env("HOME", ..)`, and `cd` in the shell that starts it |
| only stdout open; stdin and stderr on `/dev/null` when the uid differs | `Stdio::null()` and a pipe; in `pre_exec`, `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` marks every inherited descriptor close-on-exec, with an `fcntl(FD_CLOEXEC)` loop before Linux 5.11 |
| an empty signal mask | std empties the mask in the child before `exec` |
| `APP_VERSION` replaced | `env_remove`, then `env` (`oc/gpst.c:1404-1430`) |
| no secret cookie field on the command line | the arguments of §3.9 (P0008) |
| killed with its group at 60 s or at the end | `killpg(pid, SIGKILL)`, then a wait |

std applies the gid, the groups and the uid before it sets the process group, while openconnect sets the group first. Setting one's own process group needs no privilege, so the result is the same. `std::process::Command::spawn` returns only after `exec` succeeded, so the process group exists before the driver could ever kill it. It also blocks the tunnel thread until then, and a home directory or a wrapper on a file system that hangs would hold it for good, perhaps because that file system needs this tunnel. So what is spawned is `/bin/sh`, which changes to the home directory and then becomes the wrapper (`exec`), with the same process id, group and descriptors. A hang there is one of the wrapper: the tunnel goes on, and the 60 s limit or the end of the attempt kills it. A wrapper or a home directory that is not there ends the shell with an error, as openconnect's child. `pre_exec` makes only async-signal-safe system calls and takes no lock, so a wrapper spawned while another thread holds the log lock cannot hang (`crates/openconnect/src/ffi/vpn.c:108-119`).

### 7.5 Secrets

- **Never logged, at any level:** ESP keys, the cookie or any of its values, the PIN, getconfig or HIP XML bodies, the `hs-key`, the texts of `enc-hs-key` and `tunnel-opaque`, the plaintext of an NLB response, and the proxy's password. A URL that carries a password is never repeated in an error line (§3.19). `Cookie`, `EspKeys` and `Packet` have a redacted `Debug`. An L3 test runs a full scenario at trace and searches every line for key hex, the `authcookie` value and the PIN (§8.4).
- **Zeroized on drop:** the proxy's password, the `hs-key`, the two NLB texts, `Cookie`, `EspKeys` and the cipher state of the SAs: the AES round keys, the keyed HMAC states, the GHASH key and the GCM salt (`zeroize`, and the features of §2.2). The `gpst::Spec` cookie string is moved into a `Cookie` in `Tunnel::new`.
- **No command line carries** `authcookie`, `persistent-cookie` or the proxy's password. gpclient takes the password only from a file (§3.19).
- **Real-gateway material** (getconfig answers, captures, logs with addresses) never enters the repository. The golden vectors use test keys from gp-testgw only. The parser check against a real document reads a local file named by `GP_REAL_CONFIG` and prints only field names (§8.11).

### 7.6 The configuration file

`tunnel.conf` is trusted only under the rules of §4.5. It can select an engine, a rekey policy and a proxy, nothing more: no paths, no programs, no certificates. The proxy sees the gateway's name and the size and timing of the TLS traffic, not its content (§7.3). `proxy-credentials` is read under the same rules and must also be closed to group and others; otherwise the attempt fails with a line that names the file and why.

---

## 8. Tests

### 8.1 Levels and ground rules

| Level | What | Crate and place | Runs |
|---|---|---|---|
| L1 | codecs and components | `gpst-core` unit tests, `tunnel-types` tests | `cargo test`, CI |
| L2 | the core in virtual time against gp-testgw's gateway model, every scenario | `gpst-core/tests/sim/` | `cargo test`, CI |
| L3 | the driver on loopback: both TLS libraries, UDP, proxies, a socketpair tun, child processes | `gpst/tests/`, with gp-testgw's real shell | `cargo test`, CI; slow ones `#[ignore]` |
| L4 | openconnect and the engine through the same real-time scenarios | `tunnel-compare` | `#[ignore]`, by hand, or a manually started workflow |
| L5 | gpservice with each engine behind `Link` | `apps/gpservice` tests | `cargo test`, CI |
| L6 | a real gateway | by the maintainer only | §8.11 |

Ground rules for every automated test:

- Gateways listen on loopback addresses (127.0.0.0/8) only, and that is asserted before a client starts.
- A socketpair is the tun.
- A recorder replaces the vpnc-script: it writes its environment to a file and never touches the host.
- No system D-Bus, no root, no sudo.
- Fixed seeds.
- Builds and tests run one cargo command at a time (`scripts/cargo-serial`) in the memory-capped build container.

### 8.2 L1: unit tests

Each row names the tests a module must have; the source in parentheses is what the test reproduces.

| Module | Tests |
|---|---|
| `codec::gpst` | the 16-byte header (`oc/gpst.c:2656-2665`); ethertype 0x86DD for IPv6; the keepalive frame; frames split or joined across reads; bad magic and unknown ethertype end the session; a keepalive answer with a non-zero tail is accepted; every frame counts for DPD; openconnect's captured frames, encoded to the same bytes and decoded over any split |
| `esp::sa` | CBC and GCM padding; next header 4 and 41, and 5 through `esp::lzo`: the packet as it came for the probe check, then unpacked; the limit and a byte more, a stream cut short or with bytes after it, and one with nothing in it, each counted, with one line per SA; a trailer that completes the end marker; the first sequence number is 1; the MAC covers SPI, sequence, IV and ciphertext; MAC lengths; the GCM nonce is salt then wire IV; AAD is SPI then sequence; no extra MAC with GCM; wire header 16 or 24 bytes; bad pad bytes rejected; padding longer than a block, up to 255 bytes, accepted; a pad length beyond the payload rejected; the cipher state cleared on drop; unknown next header dropped; short datagrams dropped; `each_kind_of_malformed_packet_has_openconnects_line_once` (§3.17, row 11); CBC IV chaining (`oc/gnutls-esp.c:410-416`); `the_gcm_iv_comes_from_the_rng` (each packet's wire IV is the next 8 bytes of the test `Rng`, and no two of 10,000 packets share one; a failing `Rng` drops the packet with its line) (`oc/esp.c:175-179`); the exhaustion marks, with a counter started near them: the rekey request at 2^32 - 2^20, and nothing sealed at 2^32 - 1 (§3.17, row 6) |
| `esp::replay` | the 41 checks of `oc/tests/seqtest.c:45-85` in order; a forged packet does not move the window; wrap at `0xffffffff` (`oc/esp-seqno.c:55-58`). Equality with the C oracle runs in tunnel-compare (§8.7) |
| `esp::keys`, `settings` | no packet under the old SPI after new keys (P0018); unknown SPI counted; key bits not a multiple of 8, or hex not matching them, rejected (`oc/gpst.c:437-450`); GCM keys carry 4 salt bytes; directions not mixed up; inbound counts restart with new keys; `a_first_config_without_esp_keys_keeps_esp_off_for_the_session` (`crates/openconnect/src/ffi/vpn.c:511-512`); an encryption key too long is cut and one too short zero-filled and logged at debug; each MAC key used at its own length (§3.5) |
| `codec::xml`, `settings` | one test per getconfig element of §3.5, present, absent and malformed, against openconnect's reading (`oc/gpst.c:536-800`), `quarantine`, `connected-gw-ip`, the NLB-only elements, `ipsec-mode` and an unknown child of `<ipsec>` included, each with its line or none; rekey at timeout minus 60 (`oc/gpst.c:584-589`); `<timeout>` and `<lifetime>` read as `atoi` reads them; DPD 10 s unless forced, a forced 1 raised to 2, keepalive follows (`:788-792`, `oc/library.c:1303-1310`); a non-standard `ssl-tunnel-url` is used and logged, one with a space or a control character is `Invalid`, a missing one keeps the path; SPI `0x` prefix, sign and trailing text as `strtoul` reads them, and a value beyond 32 bits keeps its low 32 bits; a later configuration without `udp-port` keeps the UDP target; DNS servers de-duplicated, at most 3; suffixes joined with spaces; route order reversed; `gw-address` `0.0.0.0` valid; the IPv6 probe address wins with an IPv6 client; incomplete ESP config means TLS only; MTU computed when 0, and from the TLS calculation with `no_dtls`; "errors getting SSL/VPN config" is `Refused`; which of the NLB elements turn NLB on, alone and together, and the VIP candidate for each combination of address elements (§3.18); a leading BOM, which xml-rs drops itself; each repair of the recovery pass, each XML declaration that openconnect reads, and a test that pins what is still refused (§3.17, row 27); `crates/gpst-core/tests/linear.rs`: per shape of a document, whether read, repaired, refused or applied, bodies of 2 KiB to 1 MiB, where eight times the body may take at most three times the thread's CPU time of eight runs of the shorter one; a DTD is not XML, the parameter-entity amplification of the fuzz corpus included |
| gateway errors | `an_html_or_javascript_answer_is_parsed_as_openconnect_does` and its siblings, one per branch of §3.4 (`oc/gpst.c:214-356`): the four refused texts give `Refused`, the two missing-gateway texts `NoSuchGateway` and other texts `Invalid`, each in `<error>` and in a prelogin `<msg>`, with its log level; `<response status="error">` without `<error>` and a prelogin error without `<msg>` give `Invalid`; a prelogin `Success` goes to the request's parser, so getconfig gives `Invalid` and the logout succeeds; `<challenge>` gives `Invalid`; a JavaScript `Error`, bare or in `<html><body>`, logs its message at error and gives `Invalid` (§3.17, row 20); a JavaScript challenge and other non-XML give `Invalid`; escapes in the message decode as JSON; an empty body gives `Invalid`; 502 on the tunnel GET is `Refused` |
| `form`, `cookie` | the getconfig body for Linux, Windows and macOS, with and without a previous address and host id (`oc/gpst.c:870-921`); `filter_opts` keeps or drops whole keys (`:82-105`); the HIP check body; the csd token; a HIP report over 1 MiB or with a NUL refused; the tunnel GET; `START_TUNNEL` is exactly 12 bytes, and bytes after it in the same read reach the frame decoder (§3.17, row 2); the HIP check answer forms; the logout waits 5 s |
| `codec::http` | header order and X-Pad (`oc/http.c:865-890`); a line that is no header is skipped, and a control character in a header that is read refuses the answer (§3.17, row 28); status mapping (`:961-996`); keep-alive and retry once (`:787-801`, `:907-957`); a 401 gives `Invalid` with its one line, with and without a `Location` and a body, and never switches the host (`:961-964`, §3.4); a `Location` on 403, 512 or 302 gives `Invalid`, and on 200 is ignored (`:965-980`); `an_answer_cut_short_is_a_closed_connection` (before a whole head `Invalid`, within the body `OutOfReach`) (§3.17, row 34); each row of the redirect table of §3.4: another host switches the host and clears the jar; the same host and port, an empty or `#` value, a non-https scheme and an unparsable `https://` change nothing, the last two with their lines; an absolute or relative path changes nothing, the next request and the tunnel GET use the original path (`:646-728`, `oc/gpst.c:928-946`) |
| `esp::probe` | openconnect's ICMP echo byte for byte, IPv4 and IPv6 (`oc/gpst.c:2735-2801`); payload sizes per suite, and 56 bytes with NLB; each check of the answer rule of §3.7 fails the answer on its own: version, protocol or next header, source, echo-reply type, length and payload, and an answer passes with any id, sequence number and checksum, and with bytes after the payload (`:3001-3034`); probe sequence numbers follow the counter |
| `esp::mtu` | for every suite, IPv4 and IPv6, path MTU 1280 to 9000: an MTU packet fits the path and MTU + 1 does not (`oc/tests/gp-esp-mtu.c:46-55`, which checks 1500); a path below 1280, 576 included, gives the MTU of a 1280-byte path, as openconnect raises the base to 1280 (`oc/mtucalc.c:83-88`), so such a packet does not fit that path; a user MTU is a payload budget from which the overhead is subtracted; the TLS MTU is the MSS minus 5, or without an MSS the path less the TCP and IP headers and 5. Equality with the C oracle over 576 to 9000 runs in tunnel-compare (§8.7) |
| `timers` | rekey due at last + interval; DPD at `last_rx + dpd`; repeated after `dpd/2` in whole seconds, 1 s for DPD 3 and DPD 2 (`oc/mainloop.c:498`); dead after `2*dpd`; keepalive after silence, not while data waits; HIP hourly unless forced; `poll_deadline` is the earliest due time; each rekey policy of §3.11 with `T` and `L` of 61, 120, 60, 30, 1, 0, -5, `abc` and absent: `T - 60` without the floor above 60, the floor with a warning from 1 to 60, no timed rekey with a warning at 0 and below and for text, no warning when absent; `max(L - 60, floor)`; `Interval` as given, and one below the floor raised to it with a warning; a remaining-lifetime gateway (each `L` smaller by the time elapsed) gets one rekey 60 s before the end and then the floor, never a shrinking series; `Backoff`: waits of 10, 20, ... s up to 100 s and then 100 s, each taken from the budget after the wait, and the end once a try fails with the budget at 0 or below (`oc/ssl.c:1328-1357`) |
| `core::data`, `core::esp` (transport) | `packets_wait_until_the_connect_script_is_done`, `a_frame_that_start_tunnel_cuts_goes_on_in_the_next_read` (in a first setup and at a reconnect) (§3.17, row 2) and `a_flood_before_the_device_is_up_stays_in_the_socket` (no more reads from 64 KiB on, no dead peer meanwhile, nothing lost) (§3.6); the burst of three on entering `Probing`; a repeat 1 s after `esp_last_tx` while the counter is at most 5, so up to sequence 6, with a data packet that left also setting `esp_last_tx`, and DPD and health probes raising the counter without setting it (`oc/esp.c:444-470`, `:595`); a new attempt every 60 s, counter 1; a probe answer goes to `Esp` and closes the main connection; the fallback at `attempt_started + 5 s`; a lossy verdict falls back at once; ESP dead at `last_rx + 2*dpd` goes to `Probing` with the same keys; a TLS start drops the SA; `transport_events_follow_openconnects_order`; `new_keys_restart_the_bring_up_probe_count` (P0020); `a_pause_keeps_the_probe_count_and_last_tx` (the counter at most 5 and nothing sent over ESP in the last 1 s: one probe and the fallback in the same `handle`; ESP data sent within the last 1 s, or the counter above 5: a new attempt with counter 1, and `Esp` again on an answer) (§3.13); `a_udp_receive_error_falls_back_without_counting_a_failure` (from `Esp` after 5 s: the line, `CloseUdp`, TLS in the same `handle`, no `failed()`); `a_udp_receive_error_within_5_s_leaves_esp_its_time` (a new socket at the next probe, which nothing but another input brings), `before_the_device_is_up_the_probes_go_on_a_second_after_a_receive_error` and `a_port_that_stays_closed_gets_four_more_probes_before_tls` (§3.6); `the_line_of_retired_keys_knows_a_last_probe_that_did_not_leave` and the same for a packet (§6.4); `a_socket_that_does_not_open_is_tried_again_by_the_next_probe` (§3.17, row 35) and `without_a_socket_the_tunnel_falls_back_to_tls_in_time`; `packets_over_esp_wait_until_the_connect_script_is_done` and `a_flood_over_esp_before_the_device_is_up_stays_in_the_socket`; `a_loss_before_a_reconnect_leaves_the_new_keys_their_time`; `deadline()` arms no window timer below 5 sends |
| `core::reconnect` | `reconnects_wait_10_20_and_so_on_up_to_100_s_within_the_budget` (a 300 s budget and every try refused at TCP: tries at 0, 10, 30, 60, 100, 150, 210, 280 and 360 s, "sleep %ds, remaining timeout %ds" before each wait, then "Reconnect failed", a logout and `Exited(-EIO)`; a 1000 s budget reaches waits of 100 s and keeps them; the time a try takes is not taken from the budget) (`oc/ssl.c:1328-1357`); `a_refused_cookie_ends_the_reconnects` (each source of `Refused` at a reconnect try: 403, the four texts in `<error>` and in a prelogin `<msg>`, "errors getting SSL/VPN config", a changed address, 502 on the tunnel GET: "Cookie is no longer valid, ending session", no further try, a logout, `Exited(-EPERM)`) (`oc/ssl.c:1340-1343`); `a_401_or_512_at_a_reconnect_is_tried_again` (either one, then 200 after the 10 s wait: up again, `Event::Reconnected`); `a_pause_during_the_reconnect_loop_restarts_it` (a pause during a wait: "Resuming after a pause; reconnecting" and `Event::Reconnected` at once, with the tun up and with it not yet up, then a try at once with a fresh budget and a 10 s interval) (`oc/ssl.c:1351-1352`, `crates/openconnect/src/ffi/vpn.c:519-539`); `a_tls_dead_peer_reconnects` (in `Tls`, a silent gateway: the dead peer line at `last_rx + 2*dpd`, the tunnel connection closed, `attempt-reconnect`, a setup, `reconnect`, "Tunnel re-established" and `Event::Reconnected`); `a_closed_tunnel_connection_reconnects`; `out_of_reach_means_reconnect_not_the_end` (-EIO from the tunnel GET of a fallback; PR 6b); `a_cancel_during_the_reconnect_loop_quits_with_a_logout`; `nlb_may_come_and_go_between_configurations` (over ESP: without the elements in the second getconfig, three ordinary probes go to `gw-address`, no request goes out and ESP comes up; with them in the third, an exchange with its own keys) and `nlb_may_come_and_go_over_tls_too` (§3.18, N1); `a_vanished_token_ends_the_reconnects_at_once` (`ConnectFailed { TokenGone }` at a try: no further try, `Exited(-ENODEV)`) |
| `core::conn` | `each_address_gets_10_s_to_connect` (two addresses, the first silent: `Close` at 10 s, then the second under a new `ConnId`) (`oc/ssl.c:136-170`); `refused_moves_to_the_next_address_at_once`; `a_handshake_failure_tries_no_next_address` (`Tls` gives `OutOfReach`, the second address untouched) (`oc/gnutls.c:2274`); every address failed gives `OutOfReach`; the address that connected serves every later connection and the UDP target; the exchange's 30 s deadline includes the connect; `cookies_go_back_until_a_redirect_leaves_the_host`; `a_gateway_with_ever_new_cookies_fills_the_jar_and_no_more` (§3.17, row 32) |
| `core::setup`, `core::hip` | `no_dtls_sends_the_tunnel_get_in_the_first_setup` (no SA, the GET on the main connection, the TLS MTU) (§3.17, row 1); `ConnectFailed { Unsupported }` in the first setup's first handshake ends the attempt with `unsupported` set, no logout, no tun and no script, and the same one after a completed handshake is `OutOfReach` (§4.7); `an_answer_that_breaks_off_has_openconnects_code` (§3.4); a refused certificate ends a first setup and stays its last error line (§3.17, row 33); a proxy turns ESP off before the first getconfig (§3.19; PR 11c); each row of the wrapper-failure table of §3.9 gives its failure, a spawn failure `Invalid` (§3.17, row 8), none `OutOfReach`; the 60 s wrapper timer sends `Abandon` |
| `core::background` | Most tests run over ESP and over TLS, and see after each step that a packet goes out and one comes in at once. `a_hip_check_runs_beside_the_tunnel`, `a_report_beside_the_tunnel_holds_nothing_up` and `a_rekey_is_prepared_beside_the_tunnel` (P0017, P0019); `a_pause_or_cancel_stops_the_background_work_and_makes_it_due_again` and `a_tunnel_that_fails_stops_the_background_work_and_makes_it_due_again`, at each step of a run: the connection closed, the HIP task abandoned, a prepared connection freed except the one the rekey takes, the stopped check or rekey due at the next check, a late result dropped (`oc/gpst.c:1993-2013`, `:2374-2377`); `a_rekey_that_is_stopped_never_runs_the_script_that_waited`; `a_prepared_rekey_goes_on_when_the_tunnel_fails_during_its_script`, once for each failure of §3.10, with one script and the keys on trial, `a_rekey_whose_tunnel_failed_can_still_lose_its_connection_or_end`, `a_rekey_prepared_in_the_step_of_a_dead_peer_goes_on_over_tls` and `a_tunnel_that_fails_as_the_device_comes_up_leaves_the_rekey_its_script` (§3.17, row 36); `a_rekey_due_during_a_hip_only_run_joins_it` (one connection with [hipreportcheck, getconfig, hipreportcheck]) and `a_check_and_a_rekey_that_are_due_together_run_once`; `a_rekey_that_cannot_be_prepared_goes_on_on_a_new_connection` and `a_prepared_connection_that_closes_meanwhile_is_replaced`; `out_of_reach_between_two_other_failures_resets_the_count` (other, out of reach, other: three retries 60 s apart and no quit; other, other: the quit with a logout) (`oc/gpst.c:2069-2081`), and a success or a setup resets it too; `Refused` and `BadCredentials` quit; `TokenGone` and another key count as out of reach; a wrapper that fails is run once more; the check goes to the session's address; the check order in `Esp` and in `Tls` (§3.10); `without_a_wrapper_the_check_goes_out_every_hour`; `the_policies_give_the_time_of_the_rekey_and_say_so` and `an_interval_below_the_floor_makes_no_storm_of_rekeys` (§3.11); `the_sequence_numbers_never_wrap` (a counter started near the end: a rekey at 2^32 - 2^20 under every policy, `off` included, logged with the reason "ESP sequence numbers used up"; at 2^32 - 1 the fallback to TLS, and ESP again after the rekey) (§3.17, row 6); `a_loss_soon_after_a_rekey_keeps_esp_off_until_the_next_login` and `keys_of_a_later_try_of_a_rekey_are_on_trial_too` (§3.8); `no_configuration_comes_while_the_device_comes_up` (§3.10); each rule of §2.7 for this work, broken once. PR 6e: a rekey under NLB takes the new keys and runs a new exchange (§3.18) |
| `esp::health` | the P0020 rules one by one: window of 2 s with at least 5 sent and ratio 2; five answers end probing for 10 s; six unanswered leave ESP only with `answers_probes`; a 5 s silence is left to DPD; one silence forgiven; a probe that did not leave does not count; lossy within 10 min of a rekey keeps TLS until the next login; a silent failure after a rekey counts only the second time; ESP that lived 10 min forgets failed rekeys; `answers_probes` survives a rekey; the failure report names what came in and what was dropped; a window that spans a suspend; no deadline after a failure |
| `verify` | each row of §3.16; the pin as gpapi computes it; `KnownKey` only on WebPKI failure; the `Acceptance` each verdict gives |
| `script_env` | the environment for each getconfig document of the fixed corpus, against the environment PR 3 captured from openconnect for it (§8.7); the generated corpus runs against openconnect live in PR 9 |
| `tunnel_types::configuration` | the budget, in tunnel-types' own tests; route normalisation equal to `vpn_split_route` on a generated corpus, in tunnel-compare through `openconnect::testing::split_route` (§2.9) |
| `codec::nlb` | the request equals the golden vector byte for byte, with fixed keys, time and random numbers (§8.7): the table, the offsets, both big-endian fields, the client info with its line feeds, its cut and its zero bytes, for IPv4, IPv6 and both; the IV from the 32 random bytes, a value above `0x7fffffff` and one of fewer than 10 digits included; fewer than 12 characters and a failing `Rng` refused; a request over 2048 bytes refused; each check of the response on its own (header forms, field count, a field before the payload, beyond the datagram or overlapping the table, none or two of type 4, base64 with white space, a NUL and non-zero trailing bits, 28 bytes and fewer, a flipped tag, an XML error, a status other than `success`), with its line and nothing changed; the tunnel info at any depth, the last valid value, list limits, `-v6` lists; a missing VIP or private gateway per family; `the_response_of_openconnects_own_test_opens` (`oc/tests/gp-nlb-control:241-282`: its key, IV and XML); `the_secrets_are_cleared_on_drop` |
| `codec::tunnel_get`, NLB form | the IPv4 line and the 188-character line, split at every position; longer lines, and other text between the fields and `START_TUNNEL`; `START_TUNNEL` followed by text, a line end, frame bytes that hold a line feed, or several of them; a line end or 512 bytes without `START_TUNNEL`; `cert_hash` present or not; addresses that do not parse; the request equal to the golden one with both preferred addresses, `%3a` included, with one of them, and without NLB with none of the three fields |
| `core::nlb` | the state table of §3.18, call by call, and each line of its table at its level; three requests 1 s apart, then `Failed`; a request that does not leave is not counted; the activation burst, `an_activation_burst_that_fails_half_way_is_repeated_in_full` and `each_keepalive_of_the_burst_that_left_puts_off_the_next_try`; restoration by a keepalive, and the exchange after 2 s without an answer; `a_restoration_keepalive_that_does_not_leave_sends_the_request_in_the_same_call`; `a_socket_that_closes_while_restoring_brings_another_keepalive_and_no_request`; the reason before the fallback line, by state, and none after a lossy verdict; one test for each of N1 to N15 here, in `codec::nlb`, `codec::tunnel_get` or `settings`, N10 with the fallback 5 s after the configuration; the health check counts only probes; `a_request_in_a_state_that_sends_none_breaks_a_rule` (§2.7) |
| `esp::lzo` | the decoder's cases one by one (literal runs, long lengths, each kind of back reference, the end marker); an output of exactly the limit and one byte more; input left over; a back reference before the start; a stream cut short at every byte, with what stands behind it; openconnect's results for the captured streams. Equality with the C oracle runs in tunnel-compare (§8.7) |
| `codec::proxy` | CONNECT with and without a password, byte for byte; 200, 407 with each scheme and several at once, a second 407, other statuses, a body, `Connection: close`; SOCKS5 with each method, a refused password, each error code and address type, names and passwords over 255 bytes; answers split at every position; bytes after the answer kept for TLS |
| `tunnel_types::proxy` | the URL forms of §3.19, user names and passwords in a URL refused; the lengths of both kinds; no reason and no `Debug` with anything of the URL or the login |
| `tunnel_types::settings_file` | PR 10: `engine`, `gateways`, `rekey` and `native` with their bad values (§4.5); the trust checks; the resolution of §4.6 for each source, with `native = off` against the file's `engine` and against a request. PR 13: the advice of §4.6 for each way to an engine, and that following all of it gives the native engine and a part of it does not; that following the one of §4.7 gives openconnect, also with a `gateways` line for other gateways. PR 11c: `proxy`, `proxy-credentials` with its trust checks, a `Debug` without a password |

### 8.3 L2: the core in virtual time

The harness, `crates/gpst-core/tests/sim`, runs a `Core` against the sans-IO `GatewayModel` of gp-testgw, described below, in a virtual-time shell. It drives both with one virtual clock and a device that pings every 50 ms. The scenarios are those of `gp_testgw::matrix`, which L4 runs too.

- **Seeds.** The seed gives the latency and the jitter of the network, the time a script, the HIP wrapper and the lookup take, and how a read cuts the gateway's bytes. A result under way when the core drops its connection or its task still arrives.
- **Signer time.** A handshake in four takes up to 400 ms longer, to stand in for a slow PKCS#11 signature.
- **The device** takes packets, and pings, once the connect script is done; a packet before that fails the run. What the core does not read while `accepts_data()` is false waits in the connection. In `packets_from_before_the_device_is_up_reach_it` the gateway sends up to 200 KB right behind `START_TUNNEL`, or a packet now and then until after the device is up; in `packets_from_before_a_tunnel_closed_reach_the_device` it also closes the tunnel around that time.
- **UDP.** Datagrams keep their order, apart from one that now and then passes its neighbour, so a burst stays within the replay window. A gateway's closed socket answers with a receive error; in `a_udp_port_that_opens_late_still_gives_esp` it is closed for the first moments of a first setup (§3.6). A burst from the gateway right after ESP came up takes the place of the bytes behind `START_TUNNEL`.
- **At any moment.** Beside the rows, a disconnect or pauses fall at any moment of `outage_on_tls`, `outage_18_s`, `pause_during_the_reconnect_loop` and `pause_on_esp`: the session ends in time, or goes on without losing a packet outside the faults. The same holds while a rekey every 5 s and a HIP check every 2 s, with a report each time, keep work beside the tunnel for most of the run; what a pause stops is done after it.
- **Beside the tunnel.** Every connection of that work asks for the session's key, and the gateway of each run shows it. A connection that works beside the tunnel carries nothing of it, and nothing of it waits: `unnoticed` for a HIP check, `hardly_noticed` for a rekey, whose gap is at most a round of its requests and whose loss is at most the ping on its way (§8.6). Beside the rows, `a_rekey_with_a_report` runs the wrapper in the gap, `a_rekey_waits_for_the_device` has a connect script of 6 s, `esp_is_back_at_the_rekey_after_a_closed_port` has the rekey that `udp_port_unreachable` lacks, and `a_session_of_seven_hours_stays_on_esp` runs for that long with a rekey about every three hours (#85).
- **Controls.** The harness can lose packets, join two records, end the connect script before the device is up, and hold up the tunnel while a connection beside it is open, as openconnect did before P0017 and P0019; the ping measure, strict mode, the device and the gap must notice.
- **Rows.** Every row of the matrix of §8.5 with an L2 expectation runs at 100 seeds, in well under a second per seed, with that exact expectation.
- **With NLB too.** Every row that has no NLB of its own runs a second time, at its 100 seeds, against the same gateway behind a load balancer, with the same expectation, and so do the runs at any moment and those with work beside the tunnel. At the end the client must have the VIP. Where a run counts probes after a new socket, it counts control requests with NLB. One bound is wider with NLB, for the extra round trip: the gap of `stray_packets_on_old_spis`, 0.16 s instead of 0.15 s. `core::background` runs its tests with NLB as a third transport. That covers the HIP check and the rekey beside the tunnel, a prepared rekey that goes on when ESP fails during its script, a pause, the fallback to TLS and packets from before the device is up. Three more runs lose or refuse the keepalive after a pause, and hold a split tunnel over TLS to the private gateway's route.
- **Invariants.** After every step, `check_invariants()` holds and `End` is final.
- **Limits.** The harness uses `Limits::OPENCONNECT` with the scenario's DPD, rekey and HIP intervals, which are compressed as the existing tests compress them.

**gp-testgw** replaces `crates/openconnect/src/test_gateway.rs` and the Python gateway's knobs:

- **`GatewayModel`.** Inputs: accept, bytes and close per connection, datagram, tick. Outputs: send, close, datagram, records.
  - It parses HTTP and GPST frames as byte streams. A strict mode asserts openconnect's one message per record, for the openconnect runs.
  - It drops an authentic ESP datagram whose sequence number is repeated or behind a 64-packet window, as RFC 4303 asks of a receiver (§3.4.3 there), and counts it as `replayed`. Strict mode makes that a violation, and also a next header or an ethertype that does not match the packet's IP version. So an engine that starts its numbers again under the same keys fails every run in strict mode.
  - Keys and SPIs are random and distinct per direction and per configuration, for every suite.
  - It echoes ICMP over ESP and over TLS.
  - It records every request in full, and every arrival as `(time, transport, spi, seq, inner id and seq)`.
- **Faults** on the scenario's timeline: first-answer delay, outage (which also freezes open connections), ESP loss keyed on the packet's content, bad SPI instead of loss, probes unanswered after a time, data answered one in k, data unanswered after a time, strays on the old SPI, ESP ignored after a time, HIP check dropped, redirected or refused on later connections, getconfig or tunnel GET refused on later connections (403, an error text in either form, 502) or answered 401 or 512, HIP report needed, listener gone after the first connection, the listener refusing connections from one time to another, silence at the handshake, getconfig or HIP check, no listener, full backlog, unanswered logout, redirect to a second listener with its own certificate, NLB (below), LZO-compressed data packets, the UDP socket closed after a time (an ICMP port unreachable at the client), the tunnel connection no longer read from a time on, and `RefuseRenegotiation`.
- **`RefuseRenegotiation`** replaces `renegotiation_refusing_gateway` (`crates/openconnect/src/test_gateway.rs:281-314`), which serves only the openconnect crate's `a_refused_renegotiation_keeps_the_socket_until_the_connection_closes` (`crates/openconnect/src/vpn.rs:1472-1503`). The listener is TLS 1.2 only, allows client renegotiation (`SslOptions::ALLOW_CLIENT_RENEGOTIATION`), and has a client-hello callback that lets the first ClientHello of a connection through and answers a second one with a fatal `handshake_failure` alert, as the GnuTLS gateway did. It then reports whether the client closed the connection within 1 s. The test moves onto it unchanged in its assertions. The engine's counterparts are L3 rows (§8.4): OpenSSL answers a renegotiation, and rustls refuses it.
- **The real shell** listens on 127.0.0.1, or on an address and with an `SslAcceptor` per connection that the test gives (`Gateway::with_parts`). std threads, OpenSSL's `SslAcceptor`, one thread per connection, one for UDP and one for time, with the model behind a mutex.
- **Certificates.** gpapi's certificate issuance, today `pub(crate) fn issue` in the `cfg(test)` module `crates/gpapi/src/test_support.rs:34`, moves in PR 2 into the `testing` module that the `test-support` feature exposes (`crates/gpapi/src/lib.rs:15-16`), which gpapi's own tests then use too. The module becomes `cfg(any(test, feature = "test-support"))`. gp-testgw issues with it a test CA and, under that CA, a valid, an expired, a not-yet-valid and a wrong-host certificate, plus a self-signed one for an unknown issuer. The engine trusts the test CA through `TestHooks::roots` (§3.16). openconnect takes no CA file (`crates/openconnect/src/vpn.rs:1370-1378`), so its runs accept the shell's certificate with `ignore_tls_errors`, as its tests do today; in L4 both engines run that way, and the certificate rules are tested in L3.
- **Independent crypto.** Its ESP and framing are its own, on OpenSSL. That makes three implementations that must agree: the engine on RustCrypto, openconnect on GnuTLS, and gp-testgw on OpenSSL.
- **Shared loss.** Loss is keyed on content (`hash(seed, direction, inner id, seq)`), so two clients that send the same pings lose the same pings, whatever their probe counts and timing.
- **NLB** (PR 6d), after openconnect's fake server (`oc/tests/fake-gp-server.py:347-394`) and its C. It proves parity with openconnect, not that a real gateway works (§3.18).
  - `Setup::nlb` turns it on. The getconfig carries the NLB elements, all of them or a chosen subset, from a chosen configuration on, with new keys and texts each time and an `hs-key` of a chosen size. A later getconfig names the address the client has by then, the VIP, because openconnect accepts no other (N5); a knob makes it repeat the first one. The keys and addresses are test values. In each family, `ip-address`, `gw-address`, `default-gateway`, `connected-gw-ip`, the VIP and the private gateway are all different, so that a client that keeps or takes the wrong one shows. openconnect's fake server gives `gw-address` and the VIP the same address (127.127.127.127, `:348`, `:392-394`), which would hide N4; its private gateway is 192.168.255.43, and 10.1.2.3 is its `connected-gw-ip`.
  - The UDP socket has a control side with a strict check of each request: the header, the table, the fields 1 and 2 equal to the getconfig's texts, the length and the zero bytes of field 4, and field 5. Its time is recorded, and L4 holds it against the wall clock. It answers with a response sealed by OpenSSL. Its knobs: no answer, no answer to the first n requests, an answer that fails one named check, an answer without one family, either header form.
  - With NLB, the model answers ESP probes only when they go from the VIP to the private gateway with the 56-byte payload. A probe, a keepalive or a preferred address with any other of the test addresses is a violation. The tunnel GET's query is compared as a whole with what the configuration implies, for every gateway: the cookie's `authcookie` and `user`, and with NLB `install=yes` and the client's current addresses, encoded, for the families it has. The `preferred-ip` of a later getconfig and the `client-ip` of a HIP check must be the current addresses too. A violation of these checks never repeats a value from the request, so never the cookie. The answer is `START_TUNNEL` or one of the `110 ` lines: IPv4, 188 characters, or longer with text after `START_TUNNEL`.
- **LZO** (PR 5b): the model compresses the data packets it sends over ESP, with a small encoder that writes literal runs and one kind of back reference.
- **Proxies** (PR 11b): `gp_testgw::proxy` listens on loopback as an HTTP CONNECT or a SOCKS5 proxy and connects to its own test gateway alone; a request for any other host is refused and a violation, and so is a SOCKS5 message with a wrong version, reserved byte or address type. It knows the gateway by its certificate's name, which no resolver has, so a client that resolves the name itself fails. It records each request with a hash in place of the user name and password. Its faults: a wrong or refused password; only NTLM or Digest offered, or no SOCKS5 method; each way a 407 can treat the connection; a 502 or a SOCKS5 error; a close at the accept or at the request; silence; bytes, headers and a body in or behind the answer; every form of the SOCKS5 address; a `Location` with another host, whose refusal is then no violation; and an outage. It listens on 127.0.0.2, or on `::1`, and counts the datagrams that come to the gateway's ESP port there, unless that port is closed.
- **The machine's own proxy** has no part in any test. On Linux, a process with gpapi's `testing` module in it drops `http_proxy`, `HTTPS_PROXY`, `ALL_PROXY`, `no_proxy` and the like before `main`. Those are the tests of gpapi, gpservice and gpclient, whose HTTP clients look for these variables, and every test with gp-testgw, whose gateway does not start with one of them set. In gpapi, gpservice, gpclient and tunnel-compare, `no_test_uses_the_proxy_of_this_machine` runs tests again in a process that starts with all of them, and counts the connections to the proxy they name.

### 8.4 L3: the driver on loopback

| Test | Asserts |
|---|---|
| `link_contract` | against `gpst::Tunnel` directly: `on_connected` once with the session info; the first transport event as the loop starts; `on_reconnected` per pause, before the gateway answers; `configuration()` keeps the setup's settings after a reconnect; `statistics()` is `None` outside an attempt and never waits; `disconnect()` before `connect()` gives `Cancelled` without contacting the gateway; the end codes |
| certificates | each row of §3.16 against the shell's certificates, with its log line, on OpenSSL and on rustls; `the_background_connection_needs_the_sessions_key` (another self-signed key on the second connection is refused, then retried); `a_redirected_session_verifies_the_new_host`; `the_tunnel_trusts_the_system_store_alone` (a source check, as openconnect's counterpart is, `crates/openconnect/src/vpn.rs:1370-1378`: `Tunnel::new` takes its roots from `rustls-native-certs` alone; the only other root source is `TestHooks::roots`, which exists only under the `testing` feature; no CA file and no check turned off, so the distrust records of the system store apply; the test of §8.10 keeps the feature out of gpservice's normal build) |
| TLS classification | `tls_failures_are_classified_as_section_4_7_says`, against the shell: a listener that refuses the ClientHello with `handshake_failure` gives `Unsupported` on both libraries, and so does a TLS 1.2 listener with CBC suites only on rustls; at the first setup only, and `OutOfReach` when the shell switches to them after a handshake of the attempt succeeded; a listener that demands a client certificate and refuses the one sent gives `OutOfReach`; an `Unsupported` handshake tries no second address. A test signer without a scheme gives the client-key reason of §4.7 before any connection |
| statistics | `statistics_count_tun_packets_and_bytes`: over ESP and over TLS, a packet read from the tun counts as sent and a packet written to the tun counts as received; probes, keepalives, DPD frames and HTTP exchanges do not count (`oc/mainloop.c:72-73`, `:98-99`). `statistics_count_a_packet_that_never_leaves`: the 32 packets read while nothing carries count too, though the attempt ends before the gateway gets one |
| `a_handshake_that_blocks_in_the_signer_does_not_stop_the_tunnel`, `a_slow_wrapper_does_not_stop_the_tunnel` | over ESP and over TLS, a HIP check beside the tunnel whose signature (`TestHooks::client_cert`) or wrapper waits until the test has counted its answers: every ping is answered meanwhile. `a_slow_signer_and_a_slow_wrapper_leave_no_gap` does the same in real time, `#[ignore]`: with 3 s for the signature and 3 s for the wrapper the longest gap stays under 100 ms |
| `a_wrapper_whose_start_hangs_does_not_stop_the_tunnel` | the same with a wrapper whose file cannot be opened, which a lease on it (`F_SETLEASE`) does as a file system that hangs: 200 pings are answered meanwhile, the report is sent once the lease is gone, and a disconnect ends another such start within 1 s |
| `a_flood_waits_in_the_socket_until_the_device_is_up`, `nothing_that_came_before_the_device_was_up_is_lost` | a gateway that sends as fast as it can while the connect script runs comes to a stop, since the driver reads no further (§2.7, rule 7), and goes on afterwards, with no packet twice or out of its turn. Of 32 packets, 500 kB together, a part waits in the socket, and afterwards each arrives once and in order. The queue of §5.1 has room for them all, so it does not matter how many the socketpair takes |
| `an_attempt_leaves_nothing_behind` | a process of its own: attempts that end by a stop, a pause and the owner's end, during a handshake, a getconfig and a wrapper, and by a stop and the owner's end with a tunnel that is up and has been paused, leave no file descriptor, thread or child. The count is checked with one more of each |
| an MTU beyond any packet | `an_mtu_beyond_any_packet_costs_no_memory_and_carries`: with `<mtu>2147483647</mtu>`, over ESP and over TLS, a ping of 9000 bytes is answered and the process stays under 1 GiB |
| `a_refused_pin_is_never_tried_again` | a signer that refuses the PIN and counts its calls: one call at the first setup, a second `connect()` of the same `Tunnel` included; one after the tunnel is up, at a background check or the reconnect after it, whichever comes first, and none at the logout (§3.12). `a_pin_refused_while_the_token_opens_is_never_tried_again`: the same for the login before the first connection (`TestHooks::open_token`), with -EKEYREJECTED and no connection both times; any other error of the token is asked again |
| `a_cancel_during_a_blocking_signature_ends_within_1_s` | |
| `a_slow_signer_delays_only_the_reconnect` | the tunnel's connection closes while the test signer waits: the first try succeeds as soon as it signs. `a_slow_signer_during_a_dead_peer_delays_only_the_reconnect` is the same with a dead peer, which `Limits::dpd` shows within half a second |
| `a_vanished_token_ends_the_attempt_at_once` | a test signer that fails and a `token_present` hook that says false (§2.8): `Exited(-ENODEV)` at the first setup and at a reconnect, without a second try; with the hook saying true, the same failure is `OutOfReach` and retried (§3.12). Each case has its log line and its last error line |
| `a_rekey_during_a_stalled_write_is_prepared_beside_the_tunnel` | TLS only; gp-testgw sets a small `SO_RCVBUF` on the tunnel connection and stops reading it 1 s before the rekey falls due, while the device sends bulk traffic until the driver holds unwritten bytes for that connection, which the test asserts at the moment the rekey falls due: the rekey still opens the background connection, runs [hipreportcheck, getconfig, hipreportcheck] there and reconnects on it (§3.17, row 18) |
| HIP wrapper, as the test user | arguments; no secret cookie field; `APP_VERSION`; an empty signal mask, read by a test script from `/proc/self/status`; only stdout open; its own process group; killed with its group at the limit, shrunk through `TestHooks::limits`; the 1 MiB limit; a wrapper that is not there gives `Invalid`, and so does a shell that cannot be spawned (§3.17, row 8); its home directory is the working directory, and without it nothing runs; no hang while another thread holds the log lock. The uid and gid change runs only as root, `#[ignore]` |
| vpnc-script | the recorder's environment equals openconnect's for each document of the corpus (§8.7); scripts run in order and never overlap; a cancel during `connect` runs `disconnect` after it; `an_interrupt_of_the_clients_group_stops_no_script`: a SIGINT to the process group of a client, during a slow `connect` and again during a slow `disconnect`; the tun comes up only once a transport carries |
| UDP | `it_is_bound_to_the_address_of_the_connection` (P0009, on 127.0.0.2), a unit test, as on loopback the gateway sees 127.0.0.1 either way; `an_icmp_port_unreachable_moves_the_tunnel_to_tls` (the gateway's UDP socket closes while ESP carries: "ESP receive error", the socket closed, the fallback in the same step, no "ESP carried the tunnel" line, ESP back only after the next rekey); `the_first_address_that_connects_is_kept` (`TestHooks::resolve` gives gp-testgw on 127.0.0.2 first and, second, a listener on 127.0.0.1 that records any contact: every connection and the UDP socket go to 127.0.0.2, and the second listener sees nothing; with nothing on the first, every connection goes to the second) |
| NLB | `the_client_gets_its_address_from_the_load_balancer`: the exchange over the real socket, the script environment and `Configuration` with the VIP, the replaced DNS servers and the private gateway's route |
| TLS library, as unit tests of `TlsSession` in memory | `every_file_identity_signs_in_both_versions` (RSA 2048, one of over 8192 bits, P-256, P-384, P-521 and Ed25519 from PEM and PKCS#12, with an issuing CA in the file, under TLS 1.2 and 1.3); `a_gateway_with_cbc_suites_or_rsa_key_exchange_only_works_without_a_token`; `a_renegotiation_is_answered_on_openssl_and_refused_on_rustls`, without harm to the process; `a_renegotiation_with_another_certificate_ends_the_session_whatever_the_policy`, with a pin, a known key, `ignore_errors` and a valid certificate, each with the same certificate as a control; `a_session_is_not_resumed`; `a_pin_never_overrides_a_bad_handshake_signature`, on both libraries |
| a program as the tun | `a_script_tun_gets_the_packets_and_the_environment`: packets both ways over `VPNFD`; the environment of §5.1, without `TUNDEV` and `reason`; a reconnect in the middle, after which the program has been started exactly once and still carries packets, and no script has run; "Tunnel script exited" when it ends, its group killed at the end. `a_program_that_ends_under_traffic_ends_the_attempt_as_a_program`: the same line and -EPIPE while the gateway keeps sending, for a program that reads its packets and for one that does not |
| proxies (PR 11c) | per kind and mode of `gp_testgw::proxy`: the tunnel, HIP check, rekey and logout each arrive through the proxy; the gateway sees no other connection and no datagram; each refusal's line; the password in no log line and in no process's arguments; a pause and an outage of the proxy recover |
| tun | a socketpair tun whose peer closed ends the attempt; `an_empty_packet_from_the_device_hides_none_behind_it`; `the_tunnel_never_opens_dev_net_tun_in_tests` |
| logging | `secrets_never_reach_the_log`: a full scenario at trace with no key hex, no `authcookie` value and no PIN in any line, with NLB no `hs-key`, no blob and no response plaintext, and with a proxy no password. The secrets come from the gateway's records, and each is found in a line made for the check, in every form it is searched in; the PIN stands in the URI that two errors of a test signer repeat; `the_retired_keys_line_names_every_drop_class`; the lines of §6.3 appear at their levels; `the_last_error_line_is_the_cause_not_the_logout` (a refused certificate, a dead peer that ends in "Reconnect failed", and a quit whose logout fails each leave the cause as the last error line, never "Connecting the tunnel failed" or "Logout failed", as `crates/openconnect/src/vpn.rs:739-751` and `:912-961` assert for openconnect); "Tunnel re-established" after each reconnect with the tun up, and not after one before it |

### 8.5 The scenario matrix

Each row runs in L2 (exact, 100 seeds) and in L4 (real time, both engines, three seeds for the loss rows), unless its L2 column says otherwise. The openconnect column is the baseline recorded on 2026-12-22, `lzo_from_the_gateway` in PR 5b, `unauthorized_at_a_reconnect` in PR 6a, the `nlb_*` rows in PR 6d, the `proxy_*` rows in PR 11b (on 2026-12-23), `loss_90_percent` and `outage_right_after_a_rekey` again in PR 9 (on 2026-12-23) and the rest in PR 3, through `Vpn::connect` with `script_tun`, built from openconnect d5094312d26a with patches 5d74e94ecbc51d67 and GnuTLS 3.8.13. `crates/tunnel-compare/baseline/openconnect/<row>.txt` holds every run of a row with its build id, for the `nlb_*` rows also the control requests, the `110 ` lines and the addresses, DNS servers and routes of the script environment, and for the `proxy_*` rows what the proxy saw, openconnect's `VPNGATEWAY` and its error lines. Each row's test asserts this column, that the row's fault took effect, and that no ping was lost outside the fault window (§8.6). With `RECORD_BASELINE=1` a row whose assertions held writes its file again; the rows run one at a time. DPD is 2 to 3 s, the rekey 15 to 20 s and HIP 12 to 15 s, compressed as the existing tests are (`crates/openconnect/src/vpn.rs:1111`). With whole-second halves, DPD 2 and DPD 3 both repeat after 1 s (§3.6).

| Scenario | Setup | openconnect | The engine must also | L2 expectation | Green from |
|---|---|---|---|---|---|
| `hip_check_beside_esp` | ESP, HIP 15 s, 7 s first answer | gap 0.05 s | gap at most 0.1 s; background connection = [hipreportcheck] | no gap above 2 ping intervals | 6c |
| `hip_check_beside_tls` | TLS only, HIP 15 s, 7 s | gap 0.05 s | the same | the same | 6c |
| `rekey_beside_tls` | TLS only, rekey 15 s, 7 s | gap 0.05 s | the same; rekey connection = [hipreportcheck, getconfig, hipreportcheck, GET] | gap at most one round of those requests | 6c |
| `rekey_beside_esp_with_a_slow_gateway` | ESP, rekey about 1 s, 3 s first answer | gap 0.05 s | connection 0 = [getconfig, hipreportcheck]; connection 1 = [hipreportcheck, getconfig, hipreportcheck] (`vpn.rs:1156-1181`) | exact request order | 6c |
| `total_silence` | all ESP lost 3 s after the configuration | 6.85 s to TLS | TLS within `2*dpd` + 1 s, plus 5 s for a configuration over 60 s old | tunnel GET at `last_rx + 2*dpd` (+ 5 s when over 60 s) | 6b |
| `outage_18_s` | outage from 10 to 28 s | gap 18.33 s; ESP back at 28.3 s | no session end; gap at most the outage plus openconnect's recovery | recovery at the first try after the outage, per the backoff | 6b |
| `outage_right_after_a_rekey` | rekey 18 s, outage from 20 to 32.5 s | gap 13.40 s | the same; the dead peer within 0.1 s of `last_rx + 2*dpd` | the same | 6c |
| `loss_25_percent` | 25 % from config 1 + 3 s | stayed on ESP, gaps 0.25 to 0.35 s | stay on ESP | no verdict | 6b |
| `loss_60_percent` (3 seeds) | from config 1 + 8 s; and from config 2 + 6 s | no verdict in any of the six runs: the gateway answered five probes, or none after ESP came up; gaps 0.50 to 0.70 s | verdict no later; TLS until the next login within 10 min of a rekey | verdict after exactly the probes §3.8 prescribes | 6c |
| `loss_90_percent` | from config 2 + 6 s; dead peer detection at the default 10 s | verdict 16 s after the rekey in seed 3, then TLS until the next login; seeds 1 and 2, with no probe answered after ESP came up, stayed on ESP; gaps 1.40 to 2.65 s | the same or sooner | as above | 6c |
| `loss_95_percent` (3 seeds) | from config 1 + 8 s | verdict in every seed, TLS 10.15 to 27.10 s after the loss started; gaps 2.15 to 4.30 s | the same or better | as above | 6b |
| `loss_answered_with_an_unknown_spi` | 90 % answered on SPI `0xbad` | seeds 1 and 2 stayed on ESP; seed 3, with a probe answered, left it after 10.10 s and logged the drops on SPI `0xbad`; gaps 1.90 to 2.65 s | reproduce openconnect, count unknown SPIs | stays on ESP while `answers_probes` is unset, as openconnect | 6b |
| `one_way_traffic` | data unanswered 9 s after the configuration, probes answered | 5 of 5 probes answered, stayed on ESP; no answer at the device for 30.97 s | stay on ESP, no flapping | no verdict | 6b |
| `stray_packets_on_old_spis` | every 5th answer on the previous SPI after a rekey | gap 0.10 s | gap at most 0.15 s, with NLB (§8.3) 0.16 s; window undamaged | dropped as `unknown_spi` | 6c |
| `upload_with_few_answers` | probes unanswered after 3 s, 1 in 4 data answered | stayed on ESP, gap 0.20 s | stay on ESP | no verdict | 6b |
| `probes_answered_only_while_esp_comes_up` | lossy ESP after each rekey | TLS after the first rekey, never back; gap 2.50 s | the same request order on 4 connections (`vpn.rs:1183-1209`) | exact | 6c |
| `hip_check_dropped`, `_redirected`, `_refused` | on later connections | `_dropped`, `_redirected`: a retry after 60 s, whose failure ends the session with a logout, `Exited(-EINVAL)` at 74.6 and 74.4 s. `_refused`: a logout and `Exited(-EPERM)` at the first check, 14.4 s | retry after 60 s; quit with a logout when refused | exact | 6c |
| `hip_report_needed` | | one report, gap 0.05 s | report submitted, tunnel up | | 6a |
| `gateway_gone_after_the_first_connection` | | the tunnel stays, gap 0.05 s; the background checks at 14.8 and 74.8 s fail | the tunnel stays while it works; the background retries every 60 s | | 6c |
| `silent_at_handshake`, `_getconfig`, `_hip_check` | | `Exited(-EIO)` after 30.03 to 30.15 s | the same or sooner; a cancel within 1 s | ends at 30 s exactly | 6a |
| `no_listener` | nothing listens on the port | `Exited(-EIO)` at once (`vpn.rs:877-902`) | `Exited(-EIO)` at once | `Exited(-EIO)` at once: `Refused` from every address | 6a |
| `full_backlog` | the listener's backlog is full, so the SYN goes unanswered | `Exited(-EIO)` after 10.01 s (`vpn.rs:1342-1368`) | the same | `-EIO` at 10 s per address | 6a |
| `udp_port_unreachable` | the gateway's UDP socket closes 10 s after ESP came up | "ESP receive error", TLS 0.06 s after the socket closed, one ping lost; ESP not back, as the run has no rekey | the same `time_to_tls` and `switches`; ESP back at the next rekey | "ESP receive error", TLS in the same step, no health failure (§3.6) | 6b |
| `unanswered_logout` | | `Cancelled` 5.02 s after the disconnect | the same | 5 s plus the disconnect script | 6a |
| `pause_and_disconnect_at_each_stage` | | the end codes of `vpn.rs:1280-1287`: a pause gives `Exited(-EIO)` in the handshake and the HIP check, `Exited(-EINTR)` in the getconfig, and a reconnect on a running tunnel; a disconnect gives `Cancelled` | the same class (§3.13) | `Cancelled`, or `Exited(-EINTR)` | 6a |
| `pause_on_esp`, `pause_on_esp_quiet` | ESP carries the tunnel; a pause at 20 s. `_quiet`: no pings from 18 to 21 s | `pause_on_esp`: reconnected at once, ESP again, gap 0.05 s. `_quiet`: reconnected at once onto TLS ("Failed to connect ESP tunnel; using HTTPS instead"), gap 3.05 s, `time_to_tls` 3.00 s from the quiet time | `on_reconnected` at once; ESP back no later | `pause_on_esp`: a new attempt at once, one probe from a new socket, `Esp` on its answer, no tunnel GET; `_quiet`: one probe and the tunnel GET in the same step (§3.13) | 6b |
| `getconfig_redirected_to_another_host` | second listener with its own certificate | follows no redirect: `Exited(-EINVAL)` at 0.11 s; the second host sees nothing | the same requests per host | the first try fails, the next succeeds there | 6a |
| `outage_on_tls` | TLS only, outage from 10 to 28 s | no session end; the dead peer at 16.2 s, a try that timed out at 26.2 s, recovery at 36.3 s; gap 26.32 s | no session end; recovery no later | the TLS dead peer line at `last_rx + 2*dpd`, tries per the backoff, recovery at the first try after the outage, "Tunnel re-established" | 6a |
| `reconnect_budget_spent` | TLS only, `reconnect_timeout` 60 s; the gateway closes the tunnel connection at 10 s and refuses every connection from then on | tries at 10, 20, 40 and 70 s, after logged waits of 10, 20 and 30 s; "Reconnect failed", a logout that fails, `Exited(-EIO)` at 70.06 s | the same tries and the same end | tries at 10, 20, 40 and 70 s, after logged waits of 10, 20 and 30 s; then "Reconnect failed", a logout that fails, `Exited(-EIO)` | 6a |
| `refused_at_a_reconnect` | TLS only; the gateway closes the tunnel connection at 10 s and answers the next getconfig with `<error>Invalid authentication cookie</error>` | "Cookie is no longer valid, ending session" at the first try, one logout, `Exited(-EPERM)` at 10.11 s | the same end; one logout | "Cookie is no longer valid, ending session" after the first try, no second try, `Exited(-EPERM)` | 6a |
| `bad_credentials_at_a_reconnect` | as `refused_at_a_reconnect`, but HTTP 512 for the first reconnect getconfig and 200 after it | up again at the second try, 10 s after the first; gap 10.08 s | the same | up again at the second try, 10 s after the first, with `Event::Reconnected` | 6a |
| `unauthorized_at_a_reconnect` | as `bad_credentials_at_a_reconnect`, but HTTP 401 | up again at the second try, 10 s after the first, on the same connection; gap 10.07 s | the same | up again at the second try, 10 s after the first, with `Event::Reconnected` | 6a |
| `pause_during_the_reconnect_loop` | TLS only; the gateway closes the tunnel connection at 10 s and refuses connections from 10 to 14 s; a pause at 15 s | a try at once at the pause, up at 15.05 s; gap 5.07 s | `on_reconnected` and the tunnel up no later | "Resuming after a pause; reconnecting" and `Event::Reconnected` at 15 s, then a try at once with a fresh budget, which succeeds, instead of the try at 20 s | 6a |
| `rekey_policy_*` | 55 s run, `<timeout>` 75, `<lifetime>` 85 in every configuration, HIP 20 s, the floor shrunk to 10 s (`TestHooks::limits` in L4), `Interval` 12 s; times from the first configuration | `rekey_policy_gateway` only, as openconnect has no other policy: 3 rekeys, at 15.1, 30.1 and 45.1 s; no HIP check beside the tunnel | rekeys, and the first one: `gateway` 3, at 15 s; `lifetime` 2, at 25 s; `interval` 4, at 12 s; `off` none. HIP checks beside the tunnel: `off` at 20 and 40 s, `lifetime` at 20 and 45 s, none under the others, since each rekey's setup restarts the HIP clock (§3.9). No session end | those times exactly: a rekey from the configuration before it, a HIP check from the end of the last setup's check or from the check before it | 6c |
| `lzo_from_the_gateway` | ESP, every answer LZO-compressed, those to probes excepted | stayed on ESP; 398 answers, none lost; gap 0.05 s; no failed decompression | the same; no `malformed` | every answer arrives | 6b |
| `nlb_on_esp` | all NLB elements; the control side answers at once; with access routes, and as a full tunnel without | one request; ESP and the first answer at 0.1 s; the VIP, the DNS servers of the response, and the private gateway's route before the access routes; on the full tunnel it is the only route (N6) | ESP no later; the client's address, DNS and route from the response; request shape as openconnect's | one request, the burst, `Ready`, ESP | 6e |
| `nlb_answer_lost_twice` | no answer to the first two requests | requests at 0, 1 and 2 s; the third is answered, and the first answer to a ping comes at 2.1 s | the same | the third request at 2 s is answered | 6e |
| `nlb_without_an_answer` | the control side is silent; the tunnel GET gets the `110 ` line | requests at 0, 1 and 2 s, `Failed` at 3 s, the GET with its line at 5 s; the tun comes up at 6 s with the VIP of the line | TLS no later, with the VIP of the line | requests at 0, 1 and 2 s, `Failed` at 3 s, the GET with `install=yes` at 5 s with its line | 6e |
| `nlb_on_tls`, `_ipv6` | `no_dtls`; each `110 ` line form, one of them longer than openconnect's samples | the VIPs and the private gateways' routes of each family of the line; no control request; two getconfigs (§3.17, row 1) | the same addresses and routes | exact | 6e |
| `nlb_rekey` | rekey 15 s, a new `hs-key` and SPIs each time | gap 0.05 s; one answered request for each of the three configurations; the VIP stays | the VIP stays; gap no longer | a new exchange per configuration | 6e |
| `nlb_outage_18_s` | as `outage_18_s` | gap 18.54 s; the fallback out of `Restoring` finds no gateway; after the outage a new getconfig and one answered request, and ESP back at 28.5 s | no session end; recovery no later | `Restoring`, then an exchange | 6e |
| `nlb_pause` | ESP carries; a pause at 20 s | gap 0.05 s; "NLB tunnel restored by ESP keepalive" at 20.0 s, and no request | the same | "NLB tunnel restored by ESP keepalive", no request | 6e |
| `nlb_110_line_without_elements` | TLS only (`no_dtls`), no NLB element, `reconnect_timeout` 20 s; the tunnel GET is answered with a `110 ` line, and the gateway closes the tunnel connection at 10 s | getconfigs at 10, 20 and 40 s, each refused with "NLB requires a 256-bit hs-key"; then "Reconnect failed", a logout and `Exited(-EINVAL)` at 40.1 s (N2) | reconnects at the first try; the client's address is the line's VIP before and after | exact; the test asserts a tunnel GET answered with the `110 ` line before the close, and one after the reconnect | 6e |
| `nlb_plain_start_tunnel` | all NLB elements, a silent control side, and a plain `START_TUNNEL` as the answer to the tunnel GET | requests at 0, 1 and 2 s, TLS at 5 s, the tun at 6 s; the client's address is the VIP candidate, here `gw-address` (N4) | TLS no later; the client's address stays the getconfig's `ip-address` | exact: requests at 0, 1 and 2 s, the GET at 5 s, the address | 6e |
| `nlb_incomplete` | an `hs-key` of 128 bits | "NLB requires a 256-bit hs-key" and `Exited(-EINVAL)` at 0.1 s, without a HIP check, a tun or a logout (N3) | TLS with the same line | exact | 6e |
| `nlb_first_address_repeated` | a reconnect whose getconfig repeats the getconfig's own address: over TLS after the gateway closed the tunnel connection at 10 s, and at a rekey over ESP | "Reconnect gave different Legacy IP address", no second try, a logout and `Exited(-EPERM)`, at 10.1 s and at the rekey (N5) | reconnects | exact | 6e |
| `proxy_http`, `proxy_socks5` | TLS through a loopback proxy, without and with a password; HIP check at 8 s with a report, rekey at 12 s, 2 s first answer | gap 2.06 to 2.17 s, once at the HIP check and once at the rekey, both inline; on each of the four connections, the logout's too, an HTTP proxy is first asked without the password | the same requests at the gateway; gap at most as on `rekey_beside_tls` | L3 and L4 only: the proxy is the driver's work | 11c |
| `proxy_addresses` | the gateway as an IPv4 and as an IPv6 address; the proxy on `[::1]` | up at 0.1 s; an IPv6 address through SOCKS5 gives "SOCKS proxy error 04: host unreachable" and `Exited(-EIO)` (X3) | up, with all of them | the same | 11c |
| `proxy_407_forms` | a 407 with its body by length, in chunks or without a length; the connection stays, closes with a word, or closes without one | up when the body has a length and a close is announced; otherwise `Exited(-EIO)` at once (X5) | up, with all of them | the same | 11c |
| `proxy_answer_forms` | answers byte by byte; HTTP/1.0; a `Set-Cookie`; a SOCKS5 answer with an IPv6 address and with a name of 127 and of 128 characters | up at 0.1 s; the cookie goes to the gateway (X2); with 128 characters it waits, until a disconnect at 2 s here (X4) | up, with all of them; no cookie of the proxy at the gateway | the same | 11c |
| `proxy_names_another_host` | the proxy's 200 carries `Location: https://<another host>:<port>/`, and the proxy refuses that host; the tunnel closes at 3 s, and the first getconfig after that gets a 512; `reconnect_timeout` 20 s | the tries at 13 and 33 s and the logout ask for the other host (X2); "Reconnect failed" and `Exited(-EIO)` at 33.1 s | every CONNECT asks for the gateway; back at 13 s | the same | 11c |
| `proxy_bytes_behind_the_answer` | `hello` behind the answer, with and without a `Content-Length: 5` | TLS gets it: "An unexpected TLS packet was received." and `Exited(-EIO)` | the same end | the same | 11c |
| `proxy_wrong_password` | Basic, and SOCKS5, with a wrong password | `Exited(-EIO)` at once, after one try with it; an HTTP proxy is asked once more, on a new connection without it, and no line names the password (X6) | the same end; the engine's line names the password | the same | 11c |
| `proxy_asks_for_a_login` | a password asked for and none set; NTLM and Digest only; no SOCKS5 method; Basic among other schemes | `Exited(-EIO)` at once, and no password goes out; with Basic among them it is up | the same ends, with the lines of §3.19 | the same | 11c |
| `proxy_refuses`, `proxy_closes` | a 502, SOCKS5 error 5; a close at the accept, and at the request | `Exited(-EIO)` at once, after one connection | the same ends | the same | 11c |
| `proxy_silent` | the proxy takes the connection and never answers; the same with a disconnect at 2 s | `Exited(-EIO)` at 30.0 s; `Cancelled` at 2.0 s | the same ends | the same | 11c |
| `proxy_gone_for_18_s` | the proxy refuses connections and drops the open ones from 3 to 21 s | tries at 3, 13 and 33 s; gap 30.1 s | no session end; recovery no later | the same | 11c |
| `proxy_password_refused_once` | the tunnel closes at 3 s, and the proxy takes no password from 2 to 8 s; `reconnect_timeout` 20 s | HTTP: "Reconnect failed" and `Exited(-EIO)` at 33.1 s, without a logout (X1); SOCKS5: back at 13.0 s | back at 13 s, with both | the same | 11c |
| `proxy_esp` | ESP on, with a proxy that swallows datagrams, and with a closed port at its address | probes to the proxy's address and none at the gateway; "Failed to connect ESP tunnel; using HTTPS instead."; first answer at 6.1 s | no datagram at all, which only the proxy that swallows them can show; first answer as without ESP | the same | 11c |

`loss_answered_with_an_unknown_spi` reproduces openconnect first. `answers_probes` is set only by a probe answered more than 5 s after ESP came up (§3.8). With steady pings, no probe goes out before the loss starts, so the first probing episodes end without a verdict. That is why openconnect stayed on ESP in seeds 1 and 2 of PR 3's baseline; seed 3, whose probe was answered, left it. L2 reproduces both: a run leaves ESP only after a probe answered more than 5 s after ESP came up, and otherwise stays on it with every drop counted. There and in `loss_95_percent`, the test replays the rule of §3.8 over the probes and packets of each run: a verdict comes exactly when it is due, and none was due in a run without one. Whether the engine should leave ESP sooner there is still open. `loss_60_percent` and `loss_90_percent` replay the same rule across a rekey. Over their 100 seeds both ends occur in each scenario, a verdict and a run that stays on ESP. A verdict that falls during the script of a prepared rekey starts that rekey instead of the fallback (§3.10), so its keys are judged anew, as openconnect judges them; this occurs in both too.

`loss_90_percent` had the 3 s of dead peer detection of the other rows until PR 9, and seed 1 then left ESP in PR 3's baseline and stayed on it with the engine. The cause is openconnect's clock (§3.17, row 5). In a silence of 2.65 s it sends a probe for dead peer detection only if the silence began in the last 0.65 s of a second of the clock, and that probe moves every later one to the next sequence number, which the seeded loss goes by. Four runs of openconnect itself on seed 1 gave both: started at .000 and .250 of a second it stayed on ESP as the engine does, at .500 and .750 it left it. With the default of 10 s no such probe goes out in either client, and both give the same verdict in every seed. A model of both clocks over all such times found no other loss row whose verdict hangs on it.

The outage of `outage_right_after_a_rekey` ended at 32 s until PR 9. Both clients connect during it: the engine 6 s after the last packet, openconnect up to 1 s later (§3.17, row 5). Linux repeats a SYN about 1, 2, 3, 4, 5 and 7 s after the connect. So the fifth SYN of openconnect was just in time when its clock made it late, which gave TLS 12.15 s after the outage began and not 13.2 to 13.9 s, and that of the engine, which had noticed the dead peer sooner, never was. With the end at 32.5 s it is the sixth SYN of either client that gets through, whatever the clock. As the time to TLS does not show there how soon a client noticed, the row asserts the time of the dead peer line too.

The matrix of gp-testgw keeps the three `rekey_policy_*` rows that openconnect cannot run apart, as `ENGINE_ROWS`, and the `proxy_*` rows, which L2 cannot run, as `PROXY_ROWS`. There is a baseline for each of `ROWS` and `PROXY_ROWS`.

In `tests/matrix.rs` of tunnel-compare, `openconnect_alone::<row>` holds openconnect to its column, and `engine::<row>` runs each seed with openconnect and then with the engine and applies §8.6. `engine_alone::<row>` is for `ENGINE_ROWS`. The `proxy_*` rows are `openconnect_through_a_proxy::<row>`, and for the engine `engine_left_out::<row>`, which is ignored with the reason and fails with it when it is run, until PR 11c. A default test asserts that every row is run or left out by name. `broken_engine::<fault>` is the control of `engine::<row>`: an engine with another dead peer detection or another request, or one whose gateway damages some datagrams, goes through the same judges, which have to name the fault.

### 8.6 Comparison rules ("at least as good")

The measures, per scenario and seed:

| Measure | Definition |
|---|---|
| `longest_gap_rtt` | the longest time between two answers at the device, after the first answer, or from the last answer to the end of the run |
| `longest_gap_up` | the longest time between two pings arriving at the gateway, or from the last one to the end of the run |
| `first_answer` | from the start to the first answer |
| `time_to_tls` | from the start of the fault to the first ping over TLS at the gateway |
| `time_back_to_esp` | from the end of the fault to the first ping over ESP |
| `lost` | pings sent minus answered, in total and outside fault windows; pings sent in the last second of the run are left out, as their answers may still be on the way. A ping sent within 10 ms before the fault window, a reconnect (every rekey is one) or the gateway's close of the tunnel does not count as outside the window: it can be cut off on its way in any client |
| `answers` | total answers |
| `rtt_p50`, `rtt_p99` | round trips |
| `switches` | moves between ESP and TLS that the client reported; `Negotiating`, while ESP is set up, is none |
| `end` | the `ConnectEnd` and when, or still running |
| `gateway_load` | TLS connections, getconfig requests, HIP checks and reports, logouts |
| `requests_per_connection` | the request sequence per connection |
| `esp_drops` | the client's drops: unknown SPI, not authentic, old or repeated, malformed |

The engine passes a scenario and seed when:

- it did not end a session that openconnect kept, and ends with the same `ConnectEnd` (or class, §3.13) where both end;
- `longest_gap_rtt` and `longest_gap_up` are at most openconnect's × 1.10 + 0.25 s;
- `answers` is at least openconnect's × 0.95, and `lost` outside fault windows is 0;
- `time_to_tls` and `time_back_to_esp` are at most openconnect's + 1 s;
- `switches` is at most openconnect's + 1;
- `gateway_load` is at most openconnect's per minute;
- `requests_per_connection` is equal, unless the scenario lists the difference as intended.

Loss scenarios run three seeds, and both the worst and the median must pass. openconnect and the engine run back to back for each seed, never at the same time.

How PR 9 applies them (`tunnel_compare::rules` and `compare`):

- The engine is held to the run of openconnect just before it, and to the recorded baseline.
- More rules: `first_answer` is at most openconnect's + 1 s, two ends are within 1 s of each other, and `rtt_p50` and `rtt_p99` are at most openconnect's × 1.10 + 0.05 s, unless only one of the sessions ended. The share is that of the gap: a ping that waits for the end of an outage has it in its round trip.
- A count of `gateway_load` is too high when both the count and its rate per minute are. Where openconnect's session ended and the engine's did not, the rate alone says nothing.
- Each number of a loss scenario is ranked by itself. `time_to_tls` and `time_back_to_esp` are held to the same seed of openconnect too: where it left ESP in one seed of three, neither its worst nor its median run has a time.
- `esp_drops` of the engine are 0, in every scenario. Only `unknown_spi` is the number of answers the gateway sent on another SPI in the two scenarios with such answers, but for the last few on their way.
- Beside the numbers, the bytes of every request, the settings, the script environment, the counters, the last error line, the events of §6.5, and the transports and the number of reconnects that the client reported are equal. Where neither client ended by itself, one without counters differs from one with them. The timers of openconnect count whole seconds (§3.17, row 5), so what only one client did in the last second before the disconnect is left out, but not where a client ended by itself: that second is how it ended. Of that, only a connection which openconnect closes at once, before a handshake, may be missing: it opens one when the time for a request is over, and the gateway sees it only now and then. The lines that openconnect logs from its background thread count too; the harness finds their attempt by the kernel's name of the thread.
- `INTENDED` in `tests/matrix.rs` names, per scenario, each difference that §3.17, §3.18 or §6.3 lists, with the engine's value, and openconnect's where that does not depend on its timers. It covers nothing else: another value fails the row, and so does a listed difference that does not show.

### 8.7 Byte compatibility

- **Golden vectors,** captured once from openconnect through `vpn_run_mainloop` (`CAPTURE_VECTORS=1`, PR 3) into `crates/gpst-core/tests/vectors/`:
  - ESP per suite;
  - GPST frames;
  - requests, with the host normalised. Each file names its test cookie, shaped as gpapi builds it, so with `persistent-cookie`, `preferred-ip` and `preferred-ipv6`; one also carries `serialno`, `clientgpversion` and `host-id`. Each `filter_opts` of `oc/gpst.c` (`:918`, `:921`, `:1046`, `:1188`) therefore changes the captured bytes, and the Linux files hold the getconfig of a rekey;
  - for each getconfig document of a fixed corpus in the repository, the `Configuration` and the script environment openconnect gives, through `Vpn::connect` with `script_tun` and the recorder as the tun program (`crates/gpst-core/tests/vectors/env/`). L1 compares `settings` and `script_env` with these from PR 4 on. No captured value depends on the loopback connection's `TCP_INFO`: every corpus document, fixed or generated (PR 9), carries a non-zero `<mtu>`, or is captured with a user MTU, for which `calculate_mtu` reads no socket (`oc/mtucalc.c:50`, `:72`). The MTU computed from a `PathInfo` is checked against the MTU oracle below instead.

  Each file names the openconnect commit and the digest of the patches it was captured with. A default test in tunnel-compare fails when they are no longer the tree's, until the vectors are captured again; an `#[ignore]` test does the same for the baselines of §8.5, which take the whole matrix to record.

  - NLB control requests, responses and answers to the tunnel GET, with fixed keys, time and random numbers, each with what openconnect makes of it, from the NLB oracle below (PR 6d, `crates/gpst-core/tests/vectors/nlb/`). A case that falls under one of N1 to N15 names it, so the engine's tests can tell where it must differ. The tunnel GET with `install=yes` and both preferred addresses stands beside them in `client.txt`, captured from openconnect like the other requests (PR 6d), before and after a `110 ` line; the files of `requests/` are clients without NLB. And LZO streams with what openconnect's decoder makes of them (PR 5b, `crates/gpst-core/tests/vectors/lzo.txt`), from the LZO oracle below.

  Default `cargo test` then checks three things. Every vector decrypts to its plaintext. `seal_with_iv(plaintext, spi, seq, iv)` gives the captured bytes. And consecutive CBC packets follow openconnect's IV chaining from the same starting IV.
- **Interop both ways, per suite,** through gp-testgw, whose ESP sealer and opener are pluggable:
  - `openconnect_accepts_esp_built_by_the_engine`. openconnect logs none of "invalid HMAC", "Invalid padding", "unrecognised payload type" or "invalid ICV", and ESP comes up within 2 s.
  - `the_engine_decodes_esp_built_by_openconnect`, with zero failures.
  - `the_engine_works_with_an_independent_gateway`, which is gp-testgw on OpenSSL.
  - The same pair for GPST frames.

  All of them are in `tests/interop.rs` (PR 9), with pings that grow byte by byte, so every length of padding occurs. The gateway's codec is pluggable (`gp_testgw::esp::EspCodec`), its GPST frames included. `openconnect_names_the_damage_to_esp` is the control: with one byte changed, the lines above appear.
- **Requests** are compared byte for byte with the captures.
- **Settings and the script environment** are compared field by field: in L1 against the captures of the fixed corpus, and from PR 9 against openconnect's recorder live, over a generated corpus: 150 seeded documents with every element in any order, some twice, and with values a gateway should not send (`tests/parity.rs`). Each difference is either fixed or listed in §3.17.
- **Known-answer tests** per primitive, checked against the RFC texts.
- **C oracles,** in tunnel-compare, which depends on gpst-core. They need openconnect's patched tree and its generated `config.h`, which only the openconnect crate's build has:
  - **The tree reaches tunnel-compare through Cargo's `links` metadata.** The openconnect crate already declares `links = "openconnect"` (`crates/openconnect/Cargo.toml:6`) and emits `cargo:include=` (`crates/openconnect/build.rs:167`). Its build script adds `cargo:src=<OUT_DIR>/openconnect_build`, the patched sources it builds from (`build.rs:98`), and `cargo:build=<dst>/build`, where `config.h` lies. tunnel-compare's build script reads them as `DEP_OPENCONNECT_SRC` and `DEP_OPENCONNECT_BUILD`, since tunnel-compare depends on the openconnect crate. The two lines change nothing for gpservice.
  - **The sequence oracle.** tunnel-compare's build script compiles `esp-seqno.c` with `cc`, together with a small C file that carries the stub `openconnect_info` and `vpn_progress` of `oc/tests/seqtest.c`, as seqtest compiles it, and exposes one function: check a sequence number against a window, return the verdict and the new window.
  - **The MTU oracle.** A second C file does what `oc/tests/gp-esp-mtu.c` does: a zeroed `openconnect_info` with `ssl_fd = -1`, `basemtu` set to the path MTU, and a `peer_addr` of the family, then `openconnect_setup_esp_keys` and `esp_calculate_mtu`, linked against the static library the openconnect crate builds. With `ssl_fd = -1`, `calculate_mtu` reads no socket (`oc/mtucalc.c:42-80`), so `basemtu` alone decides. The TLS calculation is checked the same way, through `calculate_mtu` with `TLS_OVERHEAD`.
  - **The NLB oracle** (PR 6d). A C file includes `gpst_nlb.c` with `openconnect_random` and `time` replaced, so that both sides build the request from the same 32 bytes and the same second, over a zeroed `openconnect_info` with a socketpair as its ESP socket, linked as the MTU oracle is. It exposes a client that a getconfig set up, which builds a request, takes a response, reads a tunnel GET answer, and tells its state, its lines and its addresses, lists, routes and ESP target (`oracle::nlb::NlbClient`). Its own tests take openconnect's sample response (`oc/tests/gp-nlb-control:241-282`), hold the request against §3.18 and gp-testgw's check, and pin what §3.18 says of N2 to N4, N6 to N10 and N12 to N14. From PR 6e on, `the_nlb_request_equals_openconnects` (6,000 inputs), `the_nlb_response_reads_as_openconnect_reads_it` and `the_110_line_reads_as_openconnect_reads_it` (20,000 each) run over generated inputs in default `cargo test`: the bytes or the error of a request, and the verdict, the lines, the addresses, the servers and the routes after a response or an answer. The `110 ` lines include longer ones, text around `START_TUNNEL` and line ends. An input that hits one of N1 to N15 is left out by name, among them a frame behind a 188-character line (N13), an IPv4 address in the response of a client with IPv6 alone (N14) and a CDATA section (N15), and so is XML that is cut short (§3.17, row 27).
  - **The LZO oracle** (PR 5b). It compiles `lzo.c` and exposes `av_lzo1x_decode`. `the_lzo_decoder_equals_openconnects` compares result, output and unused input over generated valid and broken streams, with arbitrary bytes behind them, and `an_lzo_length_beyond_an_int_is_openconnects_error` does so at the end of C's `int`. `the_test_gateways_lzo_streams_decode_to_the_packet` holds gp-testgw's encoder to both decoders.
  - **The tests** `the_replay_window_equals_openconnects` (random sequences, including wraps and replays) and `the_esp_mtu_equals_openconnects` (every suite, IPv4 and IPv6, path MTU 576 to 9000, so the raise to 1280 is covered, and a set of user MTUs) run in default `cargo test`, on gpst-core's `esp::replay` and `esp::mtu`. Only the L4 matrix and the capture are `#[ignore]`.
  - `cc` is already a build dependency of the openconnect crate, so it adds nothing to the graph.

### 8.8 Property and fuzz tests

**Fuzz targets** live in `fuzz/fuzz_targets/`. Each calls one function in `gpst_core::fuzzing`, so `fuzz/` depends on gpst-core alone; the `configuration` entry reaches tunnel-types through it. Each target arrives with its code (§9):

| Target | Input | Properties |
|---|---|---|
| `http_response` | arbitrary bytes, in arbitrary read splits | no panic; `Content-Length` and chunked bodies give the same body over any split; bounds hold; no cookie or location has a control character other than a tab |
| `gpst_stream` | the same | no panic; encode then decode is the identity over any split; no frame claims more than its 16-bit length |
| `tunnel_get_answer` | arbitrary bytes, in arbitrary read splits | only the forms openconnect accepts are accepted, apart from N13; the result and the bytes left for the decoder do not depend on the split |
| `gateway_xml` | error forms, hipreportcheck answers, getconfig | no panic; parsing does not depend on where unknown tags sit; the recovery pass changes nothing of a document that parses without it |
| `esp_open` | per suite, fixed keys, arbitrary datagrams, authentic datagrams with an arbitrary payload and trailer, and valid packets with one byte flipped | no panic; reads stay in bounds; an opened packet holds at most the input plus a constant, or the LZO limit of §3.7; an authentic datagram opens only with a trailer that `oc/esp.c:328-398` accepts, and moves the window once; a flipped byte fails authentication and changes only `forged`; a replayed packet is refused |
| `replay_window` | sequences | equal to a plain reference model of the same window (a set of the numbers seen, judged against the highest) |
| `probe_answer` | arbitrary inner packets | no panic |
| `cookie` | arbitrary cookies | `filter_opts` and the md5 never panic |
| `script_env` | arbitrary settings strings | no panic; no NUL reaches the environment; no name is in it twice |
| `configuration` | arbitrary settings with arbitrary route, DNS and domain strings, through `tunnel_types::configuration::build` | no panic; the `Configuration` budget of §7.1 holds |
| `core_inputs` | a hand-written decoder turns bytes into inputs and time steps, with a gateway that answers over TLS and ESP, behind a load balancer or not | `check_invariants()` after each step, no panic, no packet for a device that is not up, `End` final |
| `nlb_response` | arbitrary datagrams, and authentic responses with an arbitrary plaintext | no panic; a refused response has its error line and changes nothing; an accepted one gives valid addresses for every family the client has, a probe target of the right family, and the same with either header form |
| `lzo` | arbitrary streams, bytes behind them and output limits | no panic; the output stays within the limit; a stream that decodes does so with a limit of its output's length and not with less; the bytes behind a stream play no part unless it is read to its end |
| `proxy_answer` | arbitrary bytes from an HTTP or a SOCKS5 proxy, in arbitrary splits | no panic; bounds hold; the result does not depend on the split |

- **Fuzz-lite in default `cargo test`:** every target over its committed corpus, plus 20,000 seeded random and mutated inputs from an in-tree splitmix64 generator, with debug assertions on. No new dependency.
- **Corpus.** A crash found by cargo-fuzz goes into the corpus as a regression input. The corpus holds synthetic inputs only.
- **When.** cargo-fuzz runs on nightly in the build container, by hand, for each pull request that changes a parser.

### 8.9 L5: gpservice

The existing `FakeLink` tests stay as they are. New tests:

| Test | Asserts |
|---|---|
| `link_contract_openconnect`, `link_contract_native` | the contract of §8.4, once per engine, through `Link`, against gp-testgw on loopback with a socketpair tun and the recorder; the native one built by the test constructor of `native::Builder` (§4.1, item 5) |
| `the_spec_reaches_the_chosen_engine` | one table of specs, for both `vpn_builder` and the native mapping (§4.3), with the expected inputs written once. The vpnc-script and the HIP wrapper are also absent, and the wrapper empty: both engines then take the one that the openconnect crate finds, or fail with the same text |
| `the_engine_follows_the_file` | table: file absent or present; `engine` and `gateways`; bad values; unknown keys; a host outside `gateways`; each without a value gives `Engine::default()` |
| `the_default_engine_is_the_one_released` | one line, changed by PR 13 alone |
| `an_attempt_on_openconnect_gets_its_advice_in_the_log` (PR 13) | the table of `tunnel_types::testing`: each way to an engine, with the engine that is built and the warning or its absence. gpclient has the same table in `a_connect_on_openconnect_gets_its_advice_once` |
| `the_log_has_the_advice_once_in_an_attempt` (PR 13) | not again for an in-place reconnect, a rebuild or the next gateway of the attempt; again for the next attempt |
| `a_tunnel_conf_not_owned_by_root_or_writable_by_others_is_ignored` | a temporary anchor with a fake owner, as `guard.rs` tests its anchor |
| `a_reconnect_keeps_the_engine_of_its_attempt` | the file changes between the attempt's start and a `Worker::reconnect`: the same engine is built |
| `a_gateway_the_engine_cannot_serve_ends_with_its_reason` | a fake native link ends with `-EOPNOTSUPP`, a reason and the line of §4.7. The state is `Disconnected` with `Failed`, kind `TunnelFailed`, the line in `detail` with the reason and the openconnect advice, and from PR 12 on the reason in `unsupported`; `Engines` built openconnect not once; gpservice logged the session out |
| `the_native_engine_names_what_it_cannot_serve` (PR 12) | the same end from the real engine, built by the test constructor: a gateway without a cipher suite in common, with either TLS library, and one that takes no signature scheme of the card. The reason in `unsupported`, the line in `detail`, openconnect built not once. The control: a gateway that misses a client certificate gives no reason |
| `automatic_mode_names_the_reason_when_no_gateway_is_left` | the same end on each of two gateways: the walk goes on, then `AllGatewaysFailed` with the line in `detail`. From PR 12 on also with only the first gateway unsupported and the second one unreachable: the first one's reason and the openconnect advice in `detail`, and the reason in `unsupported` |
| `automatic_mode_keeps_the_reason_when_a_later_gateway_works` | the first gateway unsupported, the second one up on the native engine: `Connected`, with the reason logged, and from PR 12 on in the `unsupported` field of the skipped gateway |
| `automatic_mode_keeps_the_reason_when_a_later_gateway_fails` (PR 12) | the first gateway unsupported, the second one with another failure, unreachable or refusing the sign-in: the reason and the address of the first one |
| `a_reconnect_the_engine_cannot_serve_ends_at_once` | a link that was up drops, and the rebuilt one ends that way: no further rebuild and no 600 s loop, and from PR 12 on the reason in `unsupported` |
| `the_request_goes_before_the_file_but_not_before_the_kill_switch` (PR 12) | table: the engine and the rekey policy with each source present and absent, and seconds at and outside the bounds |
| `every_state_of_a_connection_names_its_engine_and_the_one_to_change_to` (PR 12; the advice and its table PR 13) | `Connected` and `Reconnecting` through a resume, another transport and a rebuild, while the file changes, for each way to an engine |
| `an_engine_or_rekey_policy_this_backend_does_not_know_is_refused` (PR 12) | `InvalidRequest`, and no attempt |
| `a_request_with_a_proxy_is_refused` (PR 12, until PR 11c) | `Probe` and `ConnectAuth`: `InvalidRequest`, no attempt, no connection to the portal, and nothing of the proxy in the reply or the log. The same requests with `proxy: null` and without the field are taken |
| `an_attempt_on_a_machine_with_a_proxy_fails_before_its_first_request`, `a_probe_on_a_machine_with_a_proxy_is_refused` (PR 11c-1, until 11c-3) | a `proxy` line in the file, good or bad: an attempt and a probe of either protocol end with a line that says why, without a request to the portal and without a tunnel. The same without the line go on. gpclient has the same test, `a_machine_with_a_proxy_gets_no_connection` |
| `a_1_7_client_finds_its_fields_in_every_state`, `a_request_of_a_1_7_client_names_no_engine`, `a_request_of_a_1_7_client_starts_an_attempt`, `a_request_of_a_1_7_client_leaves_the_engine_to_the_file` (PR 12) | with what gp-protocol 1.7.0 wrote, its frozen snapshot, since Cargo takes only one 1.x version of a crate. The third sends its request over a private bus, for a portal that is a closed port, so it holds the attempt and not a connection. The last one holds the engine and the rekey policy that such an attempt starts with: those of the file, else the defaults. That the 1.7.0 crate reads what 1.8.0 writes is a test of gp-protocol |
| `the_features_are_read_without_starting_anything` (PR 12) | `Features` over a private bus; `authz.rs` reads it as a caller that polkit refuses |
| `the_native_engine_logs_out_only_after_its_main_loop` | gp-testgw counts `logout.esp`: a cancel during setup gives none from the engine; a cancel after `Up` gives one within 5 s |
| `a_removed_smart_card_ends_the_native_reconnects_at_once` | a failing test signer and a `token_present` hook that says false (§2.8), with the `Host` fake's `token_present` false too: `SmartCardRemoved` without waiting for `reconnect_timeout` |
| `a_refused_pin_reaches_the_card_once_in_an_attempt`, `a_pin_refused_while_the_tunnel_is_up_is_not_given_again` | a signer that counts its calls: the refused PIN reaches the card once over the whole attempt, at the first setup and at a reconnect, and the failure is the one of a wrong PIN |
| `a_pin_refused_beside_the_tunnel_is_not_given_by_its_reconnect` | the same signer, which would take the PIN: once a session extension met a refusal, the running tunnel's reconnect does not ask it, and the attempt ends with the failure of a wrong PIN |
| `automatic_mode_gives_a_refused_pin_to_no_other_gateway` | the walk ends at the first gateway, with that failure |
| `a_pin_refused_in_the_tunnel_is_given_to_the_card_no_more`, `a_logout_asks_the_card_unless_it_refused_the_pin`, `a_dropped_session_asks_the_card_unless_it_refused_the_pin` | a card in memory that counts its logins, as the client certificate of the request. After the tunnel's refusal it gets no PIN for the logout, for a chosen gateway, in automatic mode, after a cancel and for a ticket that is dropped, and the logout still goes out. The control: after another failure or a cancel the logout uses the certificate |
| `an_extension_does_not_give_a_refused_pin_again`, `a_pin_refused_beside_the_link_ends_its_reconnects_too` | a refusal met by the tunnel that stays up, or by an extension: a later extension fails with the PIN's failure without a request, and the tunnel is not built again once it ends. The control: an extension before it uses the certificate |
| `the_service_runs_the_native_engine_on_a_thread_of_its_own` | the attempt as gpservice starts it, on its multi-thread runtime, with a script and a HIP wrapper as processes, a resume and a disconnect |
| `an_nlb_gateway_connects_on_the_native_engine` | the real engine, built by the test constructor, against gp-testgw's NLB mode: `Connected`, with the VIP in `ConnectedInfo` |
| `the_proxy_reaches_the_sign_in_and_the_tunnel` (PR 11c) | the proxy of the file, for v6 and v5; a request's before the file's (PR 12); a bad `proxy` line fails the attempt before the sign-in; the reachability probe goes to the proxy; no route pin for a loopback proxy |
| `a_failure_of_either_engine_maps_to_the_same_failure` | `ended_failure` gives the same `Failure` for the same scenario end on both engines |
| `callbacks_may_call_back_into_the_native_link` | `disconnect`, `configuration`, `statistics` and `transport` called from inside each callback, without a deadlock |
| `statistics_of_the_native_engine_answer_at_once` | under 10 ms, with a fresh `sampled_at` |
| `no_test_opens_dev_net_tun` | gpservice tests build the engine only through the test constructor of `native::Builder`, so always with `Network::Injected` |

### 8.10 CI, packaging and build cost

CI runs `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` and `packaging/tests` (`build.yaml:91-105`). The checks on the build are part of those or beside them, so they also run on a workstation:

- In `apps/gpservice/tests/shipped_features.rs`: `cargo tree -e normal,build,features` without `-p`, so over the default members gpclient, gpservice and gpauth together, as a package build takes them (§2.1), must show none of `openconnect/testing`, `gpst/testing`, `tunnel-types/testing` and `gpapi/test-support`. gpservice's tests enable `gpst/testing` through a dev-dependency, which resolver 2 keeps out of every normal build.
- In the same file: `cargo tree -e normal -p gpst-core` must show none of `tokio`, `rustls` and `openssl`, which the same command shows for gpst. `-e normal` leaves out dev-dependencies: gpst-core's tests use gp-testgw, which pulls in gpapi and with it tokio and rustls, and a plain `cargo tree` would show them.
- `packaging/tests/needed.sh`, in the jobs that install the rpm and the deb: `readelf -d` on the installed gpservice and gpclient must list the libraries of `packaging/tests/needed/`. The names there have no version, since those differ between distributions (`libhogweed.so.6` and `.so.7`), and leave out the loader, which only aarch64 names. `libm` may be missing, as on musl, and `libxml2` too, which the packages link statically. The programs of all eight rpm, deb, Arch and Alpine packages of 1.7.1, for x86_64 and aarch64, pass with the same lists.
- The existing Alpine, arm64 and Nix builds and `packaging/tests/gpservice.sh` must pass.

**Build cost.** PR 5 and PR 10 record the compile time and peak memory of `gpservice`'s release build in the build container, before and after, together with the size of the stripped binary. A rise that the container cannot take blocks the pull request.

**Throughput.** PR 5 adds an ignored test that seals and opens 100 MiB per suite and prints the rate. PR 9 measures the TLS-mode path the same way. If AES-128-CBC with HMAC-SHA1 stays below 1 Gbit/s on the workstation even at `opt-level = 3`, the CBC suites get an `openssl` backend behind a feature; the `openssl` crate is already a dependency of gpapi.

**Recorded in PR 5** on 2026-12-22, in the build container (12 GiB, no swap, 8 CPUs, `CARGO_BUILD_JOBS=2`) on the workstation (AMD Ryzen 9 9950X3D2), each build from an empty `target/release`:

| Release build | Time (cargo) | Peak memory, anonymous | Stripped size |
|---|---|---|---|
| `gpservice`, before (PR 4) | 54.3 s, 230 crates | 0.78 GiB | 6,315,664 bytes |
| `gpservice`, after | 55.3 s, 230 crates | 0.78 GiB | 6,315,600 bytes |
| `gpst-core` on its own | 3.1 s, 30 crates | 0.21 GiB | |

gpservice did not link gpst-core then. Of the crates the overrides name, only `sha2` 0.10 is in its graph, so before and after differed by noise. The container's own peak, page cache included, stayed at 7.5 to 7.6 GiB of its 12. PR 10 measured again:

| Release build, PR 10, 2026-12-23 | Time (cargo) | Peak memory, anonymous | Stripped size |
|---|---|---|---|
| `gpservice`, before (PR 8) | 54.3 s, 230 crates | 0.81 GiB | 6,366,512 bytes |
| `gpservice`, after | 62 s, 244 crates | 0.77 GiB | 7,094,512 bytes |

The engine adds no library to those that gpservice links to.

In PR 11a the engine in gpclient takes its stripped release binary from 6,175,984 to 6,912,752 bytes, 719 KiB more, and adds no library either.

Throughput, 1400-byte IPv4 packets, `cargo test -p gpst-core --release --test throughput -- --ignored --nocapture`:

| Suite | Seal | Open |
|---|---|---|
| aes-128-cbc-md5 | 3.37 Gbit/s | 5.63 Gbit/s |
| aes-128-cbc-sha1 | 5.25 Gbit/s | 14.35 Gbit/s |
| aes-128-cbc-sha256 | 5.16 Gbit/s | 14.11 Gbit/s |
| aes-256-cbc-md5 | 3.13 Gbit/s | 5.58 Gbit/s |
| aes-256-cbc-sha1 | 4.73 Gbit/s | 14.05 Gbit/s |
| aes-256-cbc-sha256 | 4.65 Gbit/s | 13.28 Gbit/s |
| aes-128-gcm-16 | 28.08 Gbit/s | 28.77 Gbit/s |
| aes-128-gcm-12 | 30.42 Gbit/s | 28.23 Gbit/s |
| aes-128-gcm-8 | 30.33 Gbit/s | 28.24 Gbit/s |
| aes-256-gcm-16 | 28.06 Gbit/s | 24.27 Gbit/s |

AES-128-CBC with HMAC-SHA1 seals at 5.3 Gbit/s, well above 1 Gbit/s, so the CBC suites need no `openssl` backend. Sealing CBC is serial, while opening decrypts eight blocks at a time.

**Recorded in PR 8** on 2026-12-23, on the same workstation, from a socketpair in the place of the tun to a gateway on 127.0.0.1 and back, 1400-byte IPv4 packets, `cargo test -p gpst --release --test l3 throughput -- --ignored --nocapture`:

| Tunnel | To the client | From the client |
|---|---|---|
| TLS, OpenSSL | 8.07 Gbit/s | 8.88 Gbit/s |
| TLS, rustls | 8.54 Gbit/s | 8.86 Gbit/s |
| ESP, aes-128-cbc-sha1 | 5.08 Gbit/s | 2.59 Gbit/s |
| ESP, aes-256-cbc-sha256 | 4.73 Gbit/s | 2.42 Gbit/s |
| ESP, aes-128-gcm-16 | 5.59 Gbit/s | 3.76 Gbit/s |
| ESP, aes-256-gcm-16 | 5.51 Gbit/s | 3.67 Gbit/s |

The driver runs on one thread. From the client over ESP it was busy for 75 to 82% of the time, so there the test's own sender was a part of the limit. A real tun device costs more per packet than a socketpair.

**Recorded in PR 9** on 2026-12-23, with both clients on one harness: a socketpair in the place of the tun, the small gateway of the test of PR 8, 1400-byte IPv4 packets, 2 s each, one run, `cargo test --release -p tunnel-compare --test throughput -- --ignored --nocapture`. In brackets the rate per second of the client's thread:

| Tunnel | openconnect, to the client | the engine | openconnect, from the client | the engine |
|---|---|---|---|---|
| TLS | 3.91 (3.97) Gbit/s | 8.22 (8.43) | 3.55 (4.70) | 8.66 (9.15) |
| ESP, aes-128-cbc-sha1 | 2.07 (2.08) | 4.35 (4.83) | 2.83 (3.52) | 2.57 (3.17) |
| ESP, aes-256-cbc-sha256 | 3.03 (3.37) | 4.26 (4.69) | 2.09 (2.45) | 2.42 (2.95) |
| ESP, aes-128-gcm-16 | 2.31 (4.36) | 5.09 (5.50) | 3.79 (5.22) | 3.72 (4.98) |
| ESP, aes-256-gcm-16 | 4.91 (5.46) | 5.06 (5.45) | 3.69 (5.11) | 3.69 (4.92) |

The engine is faster towards the client and over TLS. From the client over ESP it is up to 10% slower per second of its thread with aes-128-cbc-sha1 and up to 5% with GCM, where the test's sender is a part of the limit for both. One run on a machine with other work says no more than that.

### 8.11 What needs a real gateway, and #85

**What a simulation cannot show:**

| Area | Why |
|---|---|
| the gateway's TLS | its versions, suites, chain, and the client certificate on a real token. SoftHSM covers the mechanics locally, through an ignored test in PR 7 that also checks the token mutex across gpapi's sign-in and the engine's handshake |
| ESP across NAT and the real path | UDP 4501 through home and office NAT; fragmentation and the real MTU; the source address with two uplinks (P0009) |
| the gateway's habits | when it answers probes, its first-answer time, its `<timeout>` and `<lifetime>`, its XML, IPv6 |
| NLB | the whole list at the end of §3.18. Without a gateway behind a load balancer, NLB rests on openconnect's code alone, and the release notes say so |
| HIP | that the gateway accepts the engine's check and report, and the hourly re-check |
| long runs | the ESP failure hours into a login that P0020 addresses, and #85 |
| the host | routes, DNS, sleep and resume through logind, Wi-Fi and Ethernet switches; these need gpservice as root |

**The stage,** run only by the maintainer, one step at a time, with the VPN off at install and nothing done by automation:

1. **Gate.** L1 to L5 are green, the L4 matrix passes every row, and the golden vectors and interop tests pass for every suite.
2. **Documents first.** An ignored test parses a real getconfig from a local file named by `GP_REAL_CONFIG`, outside the repository. It checks the engine's settings against openconnect's for the same document and prints only the names of the fields that differ, never their values.
3. **TLS offer.** When the sign-in uses a PKCS#11 certificate, gpapi already speaks rustls with ring to the same gateway (`crates/gpapi/src/gp_params.rs:444-453`), which settles the TLS question for that gateway. Without one, the engine uses OpenSSL as that sign-in did (§3.16), so the same holds.
4. **Install.** A test build, with `engine = native` in `/etc/gpservice/tunnel.conf`.
5. **Day runs.** One working day on openconnect as the baseline, then three working days on the engine under the default `rekey = gateway`. All four run with `scripts/tunnel-watch.py` and a 50 ms pinger to an internal host. The #85 runs below come after these three days. The exit criteria, over the three engine days:
   - no problem line that openconnect does not also show;
   - no gap above openconnect's worst on its baseline day;
   - at least one rekey and the hourly HIP checks seen on each of the three days;
   - five or more sleep and resume cycles in total, and at least one Wi-Fi and Ethernet switch, without a lost session;
   - DNS and routes identical to openconnect's.

**#85 through the setting.** Before the runs, record the gateway's `<timeout>` and `<lifetime>`. Both appear in the journal at each configuration (§3.11). Each run then uses one policy for at least one working day of 12 hours or more, logged in at a known time, with the watch log reviewed around 6 hours of login age:

| Run | Setting | Distinguishes |
|---|---|---|
| A | `rekey = gateway` | the baseline: openconnect's timing in the engine. It should reproduce the loss and P0020's exit to TLS |
| B | `rekey = lifetime` | whether rekeying at all matters. Skip it when `<lifetime>` is at least the session length, since it then equals C |
| C | `rekey = off` | whether ESP dies at a fixed login age without any rekey (a gateway-side limit), or only after rekeys |
| D | `rekey = 1800` | whether failures follow the number of rekeys or the age of the login |

Read for each run:

- whether ESP still carries after about 6 hours: the "ESP keys ... retired" lines, the P0020 lines, and the tun counters;
- whether the gateway ends the session or the keys at `<timeout>` without a rekey: `-EPERM` with "Cookie is no longer valid, ending session", or an ESP death at that age;
- whether a fallback to TLS then lasts for the rest of the day;
- whether `<lifetime>` is the session's total or what remains of it: the same value in every configuration, or one smaller by the time since the previous configuration (§3.11).

Known limits of B to D:

- Without timed rekeys, ESP that fell back to TLS returns only with the next reconnect (§3.11).
- P0020's "until the next login" never triggers, but a lossy ESP still goes to TLS.
- If the gateway expires the keys at `<timeout>`, the tunnel recovers through dead peer detection and a reconnect, with a gap of up to `2*dpd` plus the reconnect.

A make-before-break login, where gpservice signs in again before the session ends, is a separate experiment and belongs to gpservice, later.

---

## 9. Implementation plan

**Every pull request:**

- stands on its own, with its tests, and is useful and verifiable without the ones after it;
- adds an entry to `CHANGES.md` for code it adds or moves (GPLv3 §5(a)), and to `changelog.md` under `[Unreleased]` for anything a user sees;
- passes `fmt`, `clippy -D warnings` and the tests of the crates it touches, one gate at a time, then `cargo test --workspace` once before the push;
- states which L2 rows it turns green, and from PR 9 on, which L4 rows it must keep passing;
- uses a branch named `<type>/86/<name>`.

| # | Branch | Scope | Tests | Done when |
|---|---|---|---|---|
| 1 | `refactor/86/tunnel-types` | `crates/tunnel-types` with the moved types (§2.9) and the `Transport` doc fix; the openconnect crate re-exports them | the existing suite | `cargo test --workspace` green, with no diff in gpservice or gpclient |
| 2 | `test/86/gp-testgw` | `crates/gp-testgw` (§8.3): model, real shell on OpenSSL, scenarios, device, measures. The openconnect crate's tests move onto it, the renegotiation test onto `RefuseRenegotiation`, and `test_gateway.rs` (`#[cfg(test)] mod test_gateway`, `crates/openconnect/src/lib.rs`) goes. The openconnect crate gets a `testing` feature that exposes `run_mainloop`, a HIP interval option and `testing::split_route` (§2.9); the test that no shipped crate has it. In gpapi, certificate issuance moves from the `cfg(test)` module `test_support.rs` into the `testing` module of the `test-support` feature, and gpapi's tests use it from there (§8.3) | every existing openconnect test, now on gp-testgw, strict mode on; gpapi's own tests | all pass |
| 3 | `test/86/openconnect-baseline` | `crates/tunnel-compare` with the two openconnect clients (`vpn_run_mainloop` and the full `Vpn::connect` with `script_tun`) and the scenario matrix; a fresh baseline with its build id; golden vectors captured, including the `Configuration` and script environment of each document of the fixed getconfig corpus (§8.7); the `cargo:src` and `cargo:build` lines in the openconnect crate's build script, and the C oracles built in tunnel-compare's build script, each with a smoke test against openconnect's own test values (§8.7) | the L4 matrix for openconnect alone (`#[ignore]`); the oracle smoke tests in default `cargo test` | a baseline per row; vectors committed (test keys only); the oracles reproduce `oc/tests/seqtest.c` and `oc/tests/gp-esp-mtu.c`; the Python scenario scripts are no longer needed |
| 4 | `feat/86/gpst-core-codecs` | `crates/gpst-core`: time, ids, config, packet, cookie, form, `codec::*`, `esp::suite`, `esp::keys` and `esp::mtu` (which `settings` needs for the known algorithms, the usable keys and the MTU), `settings`, `script_env`, `verify::decide`; `tunnel_types::configuration`; lints; `fuzz/` with the targets `http_response`, `gpst_stream`, `tunnel_get_answer`, `gateway_xml`, `cookie`, `script_env` and `configuration`; fuzz-lite | L1 for these modules (§8.2), `settings` and `script_env` against the captured environments; in tunnel-compare, the differential route test and `the_esp_mtu_equals_openconnects` against PR 3's oracle | requests equal the captures byte for byte; settings and environments equal the captures, or differ only as §3.17 lists; the MTU oracle test green in default `cargo test` |
| 5 | `feat/86/gpst-core-esp` | `rng`; `esp::sa`, `esp::replay`, `esp::probe` and `esp::health` on RustCrypto; the fuzz targets `esp_open`, `replay_window` and `probe_answer`; the release profile overrides; the build-cost record | L1 for these modules at component level, and the `esp::keys` rows that need `esp::sa`; known-answer tests; vectors from PR 3; in tunnel-compare, `the_replay_window_equals_openconnects` against PR 3's oracle; ignored throughput test | every vector decrypts and re-encrypts identically; the replay oracle test green in default `cargo test`; throughput and build cost recorded |
| 5b | `feat/86/esp-lzo` | `esp::lzo`, a port of `oc/lzo.c` with its LGPL-2.1-or-later notice; next header 5 in `esp::sa`; the fuzz target `lzo`; the LZO sender of gp-testgw; the LZO oracle | L1 for `esp::lzo`; `the_lzo_decoder_equals_openconnects`; the baseline of `lzo_from_the_gateway` | the decoder equals openconnect's over the generated corpus; the row recorded for openconnect |
| 6a | `feat/86/core-session-tls` | the `Core` with ESP disabled: setup, exchanges with deadlines, keep-alive and retry, redirects, tunnel GET, TLS mode, DPD and keepalive, the reconnect loop, pause, cancel, quit and logout, tun and script steps, events, the `End` mapping; a 401 as `Invalid` in `codec::http`, where PR 4 gave `Refused` (§3.4); the L2 harness; the fuzz target `core_inputs`; openconnect's baseline of `unauthorized_at_a_reconnect` | the `core::reconnect`, `core::conn`, `core::setup` and `core::hip` tests and the `Backoff` timer tests (§8.2); L2: the rows marked 6a | those rows green at 100 seeds |
| 6b | `feat/86/core-esp` | ESP in the core: `Probing`, `Esp`, the fallback on the main connection, ESP DPD, the UDP receive error, health wiring, `replaced` and `new_keys`, the first-configuration rule, a pause with an SA, the per-SA counters line; the `core::data` transport tests (§8.2) | L2: the rows marked 6b | those rows green at 100 seeds |
| 6c | `feat/86/core-background-rekey` | the HIP schedule; the background HIP check and rekey preparation on ESP and TLS; the prepared connection; `RekeyPolicy` with its guards; the exhaustion rekey | the `core::background` tests (§8.2); L2: the rows marked 6c | every row of §8.5 marked 6a, 6b or 6c green in L2 |
| 6d | `test/86/nlb-baseline` | gp-testgw's NLB mode with its UDP control side and the `110 ` lines (§8.3); openconnect's baseline of the `nlb_*` rows; the NLB oracle and its golden vectors, and the golden tunnel GET (§8.7). No engine code | the `nlb_*` rows for openconnect (`#[ignore]`); an oracle smoke test with openconnect's sample response (`oc/tests/gp-nlb-control:241-282`) | a baseline per row, what N2 to N5 predict included; vectors committed (test keys only) |
| 6e | `feat/86/core-nlb` | `codec::nlb`, the NLB elements in `codec::xml` and the `110 ` lines in `codec::tunnel_get`, which gave `NotSupported` until then; `core::nlb` with its hooks in setup, probing, tunnel GET, reconnect and rekey; the access route and address replacement in `settings`; the fuzz target `nlb_response` | L1 for `codec::nlb` and `core::nlb`, one test per difference of §3.18; the three oracle tests; L2: the rows marked 6e | the request and the tunnel GET equal openconnect's byte for byte; the rows green at 100 seeds; every earlier row still green |
| 7 | `feat/86/gpapi-tls-identity` | gpapi: `pkcs11::client_cert_resolver`, `request::openssl_identity`, and the signer's new key types, mechanisms, key lookup, issuers and logins (§2.8). The sign-in uses them from this pull request on, so it is released only after stage 1 of §4.9 | unit tests for each row of the signer table; ignored SoftHSM tests: a TLS 1.2 and a TLS 1.3 handshake per key type SoftHSM offers, the token without PSS, the token mutex | the SoftHSM tests pass in the build container; the sign-in's tests stay green |
| 8 | `feat/86/gpst-driver` | `crates/gpst`: the loop, connection tasks with the handshake offload, both TLS sessions behind `TlsSession`, the verifier, UDP, tun with a name or a program behind it, scripts, the HIP wrapper, `Shared`, the `Tunnel` API; the `testing` feature with `TestHooks` and `Network::Injected` (§2.8), added to the test of §8.10; the test that gpst-core has no tokio | L3 (§8.4) | L3 green |
| 9 | `test/86/compare-engines` | the engine as a client in tunnel-compare; interop both ways per suite; request, settings and environment parity; TLS-mode throughput; the log-line parity test for the watch patterns | the L4 matrix for both engines (`#[ignore]`) | every row of §8.5 marked 6a to 6e passes the rules of §8.6 against openconnect, the `lzo_*` and `nlb_*` rows included; the rows openconnect cannot run or gets wrong, `rekey_policy_*` other than `rekey_policy_gateway` and those of N2 to N5, pass on their own column of §8.5; the `proxy_*` rows follow in PR 11c |
| 10 | `feat/86/gpservice-native-engine` | `TunnelSpec` fields; `Host::engine_settings`; `tunnel_types::settings_file` with the trust checks; resolution and log line in `launch`; `Engines`; `native.rs` with `impl Link for gpst::Tunnel`; `Link::unsupported` and the end of an attempt the engine cannot serve (§4.7); neutral wording; `scripts/tunnel-watch.py`; the `NEEDED` guard; `LGPL-2.1-or-later` in the packages' licence expressions (§4.10); the README section; the build-cost record | L1: the PR 10 part of `tunnel_types::settings_file` (§8.2); L5 (§8.9), except its rows for the proxy and the protocol | the default is still openconnect; the engine runs when the file asks for it, and only then, and never with `native = off`; no end of the engine starts openconnect: the user's `detail` and the journal name the reason and the openconnect choice; the L4 rows that passed in PR 9 still pass |
| 11a | `feat/86/gpclient-engine` | the engine in `gpclient connect` on Linux: `--engine`, the file, `--interface`, `--script-tun`, the error for §4.7's end (§4.11) | unit tests for the mapping and the resolution; an ignored container test of `gpclient connect` with `/dev/net/tun` against gp-testgw, for both engines | both engines pass the container test; without the option and the file, gpclient behaves as before |
| 11b | `test/86/proxy` | `gp_testgw::proxy` (§8.3); a `proxy` option in the openconnect crate's builder, used by the tests only so far; openconnect's baseline of the `proxy_*` rows. No engine code | the `proxy_*` rows for openconnect (`#[ignore]`) | a baseline per row; no password in any recorded line |
| 11c-1 | `feat/86/proxy-sign-in` | §3.19, phase 1, in three parts. The first: `Proxy` in tunnel-types; the readers of the file's `proxy` line and of the credentials file; gpapi's sign-in through a proxy, and `gpauth`. Until the third part, gpservice and gpclient refuse an attempt on a machine whose file names a proxy | per kind, without and with a password: each gpapi request arrives through the proxy and none past it, the server's name is never looked up here, each refusal has its error, and no log line has the login; both files with their bad values | without a proxy, no request changes; no password in any log line or argument list |
| 11c-2 | `feat/86/proxy-engine` | the second part: the patch of openconnect for X2, X4 and the length of the gateway's name (§3.19), with the vectors and baselines recorded again; `codec::proxy` and the fuzz target `proxy_answer`; the engine's connections | L1 and L3 of §3.19; the `proxy_*` rows for both engines; a new row in which the gateway answers the getconfig of a reconnect through SOCKS5 with a `Location` whose name has 255, 256 and 1100 characters (the last never against openconnect without the patch): from 256 on, an error line and no request to the proxy | with openconnect too, no cookie and no `Location` of the proxy has an effect; every `proxy_*` row passes the rules of §8.6; the earlier L4 rows still pass |
| 11c-3 | `feat/86/proxy` | the third part, the wiring in gpservice and gpclient: both engines through the proxy, gpclient's options, `Target.proxy` and the feature name (§4.8), the route pin, the reachability probe and the loopback warning | L5 of §3.19 | no password in any log line or argument list; without a setting, no request changes |
| | maintainer | the real-gateway stage and the #85 runs (§8.11) | | the exit criteria of §8.11 |
| 12 | `feat/86/engine-option` | gp-protocol 1.8.0 (its own repository) with the engine, the rekey policy, the proxy and `unsupported` on `Failure` and `SkippedGateway`; both pins to `=1.8.0`; the request's engine and rekey policy in the order of §4.6; the reason kept in automatic mode (§4.7); `ConnectedInfo.engine`; the `Features` property; in gp-client the warning of §4.7, the engine option, the rekey policy, the proxy field and the proxy of its sign-in window | protocol round trips both ways between 1.7 and 1.8, a 1.7 GUI reading a failure with `unsupported` included; precedence tests for the engine and the rekey policy, a value out of range included; the L5 rows of §8.9 with `unsupported`; in gp-client, the texts of the warning and the notice in each language, and that no other failure shows them | released together with the GUI |
| 12b | `refactor/86/rekey-policy-name` | the rekey policy that follows the gateway's `<timeout>` is called `gateway`, and no longer `openconnect`: in gp-protocol (by the commit that renames it, which also has `ConnectedInfo.advised_engine` and makes a proxy a matter of the native engine only: PR 11c brings §3.19, §4.4, §4.5, §4.9, §4.11, §6.2, §7.3, §10 and its own rows, which name both engines, in line with that), `tunnel.conf`, the log lines, the code, the tests and this document | the suites as they are, under the new name; `rekey = openconnect`, which was in no release, is a bad value with its warning and the default | nothing calls the policy `openconnect`, and no behaviour changes |
| 13 | `feat/86/native-default` | `Engine::default()` becomes `Native` on Linux; openconnect becomes deprecated: the advice of §4.6 in the log of gpservice and gpclient and in `ConnectedInfo.advised_engine`; the comments of §4.5; README and changelog (§4.9) | the L5 suite, whose expectations of the default change; one table of the ways to an engine with their advice, for gpservice and gpclient; that a reconnect does not repeat the warning; the full L4 matrix on the release commit | stage 4 of §4.9 holds: first of all, the maintainer's own test on a real gateway has passed. Until then it is a draft that is not merged |

**Order.** The backend's part of PR 12, without the proxy, comes right after PR 10 and before PRs 11a and 11c, so that the engine can be chosen in the GUI during the tests of §8.11. `Target.proxy` and the feature name `proxy` come with PR 11c; until then a request with a proxy is refused (§4.8). The branch takes gp-protocol 1.8.0 by git rev until it is published, and `scripts/release-sources.sh` refuses a release until then.

**Later, each on its own:**

- overlapping the old transport with the new getconfig at a rekey;
- counting the 5 s ESP wait from the burst instead of from the configuration;
- after a UDP receive error, retrying ESP with the same keys instead of staying on TLS until the next configuration (§3.6);
- a faster data path: vhost-net, which openconnect uses today where it can (§3.20), GSO and GRO, `recvmmsg` and `sendmmsg`, a multi-queue tun;
- ESP through a SOCKS5 proxy's UDP ASSOCIATE, which openconnect does not have either;
- the desktop's proxy settings as a suggestion in the GUI's proxy field;
- a Windows driver (Wintun, routes and DNS without the vpnc-script; the core unchanged), and a macOS driver (utun).

---

## 10. Decisions on the open questions

**Architecture:**

| Question | Decision | Reason |
|---|---|---|
| Where the core runs | a `current_thread` runtime on gpservice's existing tunnel thread, with handshake steps in that runtime's blocking pool | No locks around the core, and a PKCS#11 signature never stalls packets. A shared multi-thread runtime would mix tunnel work with D-Bus work |
| HTTP client | the core's own HTTP/1.1 client | the tunnel GET and the rekey need the connection the requests used, and every deadline must run in virtual time |
| Timeouts in the driver | none; every limit is a core timer | limits stay exact and testable in virtual time |
| `now` in the driver | read inside each `select!` arm, after the wait | a clock read before the wait is stale by the length of the wait |
| Test gateway crypto | OpenSSL in gp-testgw | a third implementation, independent of RustCrypto and GnuTLS for ESP and framing |
| TLS library | the one the sign-in used: OpenSSL, or rustls for a PKCS#11 certificate (§3.16) | rustls alone has no CBC suites, no RSA key exchange and fewer client keys; OpenSSL alone cannot use gpapi's PKCS#11 signer; a second try on the other library would hide which one works |
| tun | libc `TUNSETIFF` and `AsyncFd` | 60 lines, no new crates |
| Route normalisation | ported to Rust in tunnel-types; the C stays for openconnect | no change to openconnect's behaviour; a differential test proves equality |
| `vpn_utils.rs` items | stay where they are | `flake.nix:84-86` substitutes paths in that file |
| The reader of `tunnel.conf` | in tunnel-types | gpservice and gpclient must read the file alike |
| The builder trait's name | kept as `Openconnect` for now | a smaller diff in PR 10; a rename is mechanical and separate |

**Protocol behaviour:**

| Question | Decision | Reason |
|---|---|---|
| `no_dtls` ordering | ESP off before the first getconfig; the tunnel GET in the first setup | no detour through the fallback (§3.17, row 1) |
| First configuration without ESP keys | ESP off for the attempt | openconnect does exactly that (`ffi/vpn.c:511-512`) |
| Tunnel GET after the setup | on the main connection while it is open | openconnect reuses it (`oc/gpst.c:1039`, `oc/gnutls.c:2261-2262`); a new connection would add a handshake to every fallback |
| HTTP 512 | retried in the reconnect loop, final in the background check | as openconnect; revisit only with evidence from a real gateway |
| Failed `pipe` or `fork` for HIP | `Invalid` | a local failure is not the gateway's verdict |
| Redirect on `.esp` | any answer other than 200 with a `Location` fails as `Invalid`, whatever its status; only an `https://` URL to another host or port changes the session, and only for later requests, verified under the main policy; a path never outlives its request | as openconnect (`oc/http.c:646-728`, `:963-979`, `oc/gpst.c:928-946`), which then recovers in its reconnect loop |
| Bytes after `START_TUNNEL` | kept and decoded | nothing is lost if a gateway sends a frame in the same record |
| HIP at every reconnect, twice at a rekey | kept | as openconnect; the request order is part of the matrix |
| `localname` | unused | openconnect's GlobalProtect requests do not use it |
| Pin for publicly trusted certificates | a fallback only, as today | enforcing it is a separate decision with its own risk (a certificate renewed in a session) |
| XML leniency | strict xml-rs (`xml` 1.x, the parser under xmltree) through an iterative builder of at most 256 levels, plus one recovery pass that repairs text and the declaration, but not the structure (§3.4); a DTD is not XML | libxml2's recovery cannot be matched in full, and a document with elements missing should not be applied; the corpus check of §8.11 shows what real documents need |
| TLS framing | stream decoder; one frame per record when sending | rustls has no record boundaries |
| GCM salt when `<bits>` stops short of it | zeros, as openconnect's zeroed buffer gives, logged once at debug | a stricter rule could lose ESP where openconnect has it |
| GCM IV | 8 random bytes per packet from the core's `Rng` | as openconnect (`oc/esp.c:175-179`, §3.7) |
| CBC IV | GnuTLS's chaining, random first IV per SA | byte parity with the build in use; unpredictable without the key |
| LZO | decoded, as openconnect does | openconnect accepts it from a GlobalProtect gateway, and whether one sends it cannot be shown here |
| Idle timeout and lifetime | not enforced; reported as today | as openconnect |
| Blackout during a rekey | openconnect's order with the 32-packet queue | how a gateway treats two tunnels of one cookie is unknown |
| Pause semantics | openconnect's: the old keys, no burst, the probe counter and `esp_last_tx` kept, then the rules of §3.6 as §3.13 applies them. Never a new configuration | a full reconnect on resume costs a HIP round; real data decides later (§3.13) |
| UDP receive error | openconnect's: the socket closes, no health failure is recorded, and from `Esp` the tunnel falls back to TLS at once, until the next configuration | `switches` and `time_to_tls` stay openconnect's; a retry with the same keys is a later experiment (§9) |
| `<timeout>` of 60 s or less, `<lifetime>` | `0 < T <= 60` rekeys every 60 s, `T <= 0` not at all; `<lifetime>` counts from its configuration, never below the 60 s floor | no rekey storm whatever the gateway sends, and a bounded result under either reading of `<lifetime>` (§3.11) |
| TLS failures that give the advice to choose openconnect | only an offer the TLS library cannot meet, a version, handshake or security alert before the ServerHello, and a client key without a usable scheme, in the first setup only | for a gateway that is down or refuses the session, the advice would be wrong (§4.7) |
| The 5 s ESP wait | from the configuration, as openconnect | a later experiment may count it from the burst |
| Pause before the first up | -EINTR at every stage; the scenario compares by class | §3.13 |
| TLS session resumption | none | openconnect does not resume |
| NLB | in the engine; the wire format exactly as openconnect's, its own-side faults corrected (§3.18) | the wire format cannot be checked without a real NLB gateway, so any change to it would be a guess |
| NLB elements that are incomplete | TLS only, with openconnect's line | openconnect fails the setup, though the TLS tunnel needs none of them |
| Proxies | HTTP CONNECT and SOCKS5, with Basic or a user name and password, for both engines and the sign-in (§3.19) | what the sign-in can do as well; other schemes through a local relay |
| ESP with a proxy | off | an HTTP proxy carries no UDP, and openconnect has no UDP over SOCKS5 |
| PAC and system proxy settings | no | a root service has no desktop session, and a PAC file is a script from the network |

**Selection and settings:**

| Question | Decision | Reason |
|---|---|---|
| What "rekey on lifetime" means | the session `<lifetime>`, as the policy `Lifetime`; `<timeout>` itself is reachable through `Interval` | the experiment needs a policy with no rekey before the session's own end, and one with a fixed interval |
| A rekey policy in the protocol | yes, from gp-protocol 1.8.0 on, before the file's | an identity can set it, like the engine |
| When `tunnel.conf` is read | once per attempt, in `launch` | rebuilds reuse the stored spec (`vpn_task.rs:991`), and `tunnel_spec` runs only at the start (`:520`) |
| The v5 path | included | both paths reach `launch`, and the engine needs nothing the v5 spec lacks |
| Precedence | kill switch, then the request, then the file, then the default engine | the administrator's off overrides everything; an explicit choice beats a machine default |
| Default engine | the native engine, once it has passed the real-gateway stage (PR 13); openconnect only when chosen, and deprecated from then on | one engine to improve; until the removal (§4.9, stage 5) the choice is there for a gateway where something is wrong, which users are asked to report |
| Automatic fallback | none; the attempt ends with a warning that names the reason and the openconnect choice (§4.7) | a silent switch would hide the engine's faults and leave users unsure which engine runs |
| Proxy credentials | a root-only file beside `tunnel.conf`; a file for gpclient; `Secret` in the protocol | never in logs, in a process's arguments or in a file others can read |

---

## 11. Risks

| # | Risk | Effect | Mitigation |
|---|---|---|---|
| 1 | A gateway's TLS offer fits neither library | the engine cannot connect there | OpenSSL covers what the sign-in without a token covers, and rustls what the sign-in with a token covers (§3.16), so such a gateway fails at the sign-in already; else the attempt ends with §4.7's warning, and the user can choose openconnect |
| 2 | A PKCS#11 token behaves differently from SoftHSM (its mechanisms, its logins) | the sign-in or the engine cannot sign with a key that openconnect can use | the signer works from the token's own mechanism list and has a software digest as the way out (§2.8); the maintainer's token is part of the real-gateway stage; a failure at the sign-in comes before any engine runs, as today |
| 3 | `panic = 'abort'`: an engine panic kills gpservice | every client loses the service and the tunnel | no-panic lints as a merge condition, fuzz-lite in every test run, fuzzing, bounded allocation, checked arithmetic (§7.1) |
| 4 | RustCrypto is slower than GnuTLS, above all CBC with SHA-1 | lower throughput | `opt-level = 3` overrides; the throughput tests; an `openssl` backend for the CBC suites (§8.10) |
| 5 | Unknown gateway habits: one frame per record, header order, keep-alive timing | breakage only on real gateways | byte parity with openconnect's requests and records (§8.7); strict mode in gp-testgw |
| 6 | xml-rs is stricter than libxml2 with `XML_PARSE_RECOVER`, and the engine refuses a DTD | a getconfig with a broken structure (§3.17, row 27), or one with a DTD, works on openconnect but not on the engine | the recovery pass; the corpus check against a real document before the first run; gpapi already parses the same gateway's XML with xml-rs, through xmltree, and refuses a DTD in the login answer as well |
| 7 | Timing differs by up to 1 s from openconnect's whole seconds | L4 rows on the edge | the tolerances of §8.6; exact values in L2 |
| 8 | tokio timers stop during suspend | a late wake after resume | the core judges by the boot clock on every wake; gpservice pauses the tunnel on resume |
| 9 | Two tokio runtimes with children in one process (SIGCHLD) | a child is not reaped | tokio's process-wide reaping; an L3 test that runs the wrapper and scripts while gpservice's runtime runs its own children |
| 10 | Two engines to maintain | fixes needed twice | one scenario set and one gateway for both; the openconnect patches stay frozen unless a scenario fails; after PR 13, new behaviour goes into the engine only, and stage 5 of §4.9 ends it |
| 11 | The engine translates openconnect's logic | licence | GPL-3.0-only for every new crate, as LGPL-2.1 §3 permits; gpapi additions are new code under MIT |
| 12 | A second session for the same user during real-gateway tests | the live session ends | only the maintainer runs them, with the VPN off; automation never connects to a real gateway |
| 13 | The script environment differs in an untested corner | routes or DNS differ | parity against openconnect's recorder over a generated corpus (§8.7) |
| 14 | The token's mutex serialises two handshakes | a reconnect waits behind a background handshake for one signature | bounded by one signature; measured in L3 with a slow test signer |
| 15 | Under `lifetime` or `off`, the gateway may end an idle session or expire the keys at `<timeout>` | a gap until dead peer detection and a reconnect, or a session end, during #85 runs | the runbook names it (§8.11); the default stays `gateway` |
| 16 | A redirect moves the session to a host that gpservice's route pinning did not capture | after a reconnect, traffic to the new gateway may take the tunnel route | the same as openconnect today; logged with the new host; covered by the redirect scenario |
| 17 | The new crates raise compile time or memory beyond the build container's cap | builds fail or crowd out other work | build cost recorded in PR 5 and PR 10; no tun-rs, no reqwest in gpst itself, no tokio-rustls, no tokio-openssl, no proptest |
| 18 | The size of the work | a long road to the first useful build | PRs 2 and 3 replace the Python harness and record openconnect's baseline before any engine code exists; each later PR is useful on its own |
| 19 | NLB rests on openconnect's code alone, which was never seen to work against a real gateway here, and parts of its request look faulty (§3.18) | the exchange fails on a real NLB gateway, on either engine | the tunnel falls back to TLS with the `110 ` line, which needs no exchange; the list of §3.18 for a tester behind such a gateway; the release notes call NLB untested on a real gateway |
| 20 | Two TLS libraries behind one interface | a rule holds on one and not on the other | one verdict function for both (§3.16), and every certificate and TLS row of L3 on both |
| 21 | The default engine changes for every user | a fault reaches everyone at once, with no automatic fallback | the conditions of §4.9, the maintainer's real-gateway test first; the warning of §4.7 names the way back; one line in the file or one choice in the GUI undoes it |
| 22 | A relay on the same machine as proxy, with a full tunnel | the relay's own traffic goes into the tunnel, which then stops | the warning and the README's advice of §3.19: a route of its own for the relay's server |
| 23 | A proxy password in the wrong place | it leaks through a log, a process list or a file | refused in a URL everywhere; the rules of §7.5 and §7.6; an L3 test searches logs and arguments |
