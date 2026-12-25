//! The process for the calls to a card, as a real one. It is this program once
//! more, with a card in memory. So this has no harness of the usual kind, which
//! writes to the output of the process as well.
//!
//! A folder has all that the processes of one test share. Its path is the name of
//! the key.

use std::{
  env,
  fs::{self, File, OpenOptions},
  io::{self, BufRead, BufReader, Write},
  panic,
  path::{Path, PathBuf},
  process::{Command, ExitCode, Stdio, exit},
  sync::Arc,
  thread,
  time::{Duration, Instant},
};

use gpapi::{
  testing::{Issued, verifies},
  utils::{
    cng::{COMMAND, Calls, CardIdentity, Code, FakeCard, PinCache, serve},
    pkcs11::{TokenError, TokenErrorKind},
  },
};
use openssl::{pkey::PKey, x509::X509};
use rustls::{SignatureScheme, client::ResolvesClientCert};
use tempfile::TempDir;

const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;
/// For what comes at once unless this machine is very busy.
const LONG: Duration = Duration::from_secs(60);
/// The argument of a program that has a card and is then killed.
const SERVICE: &str = "service";

const TESTS: [(&str, fn()); 11] = [
  ("a_card_signs_in_a_process_that_has_no_pin_to_show", a_card_signs),
  ("clones_share_one_process_which_ends_with_the_last", clones_share_one),
  (
    "a_refused_pin_is_not_given_twice_and_a_changed_one_works",
    a_refused_pin,
  ),
  ("a_process_that_ends_before_it_has_the_pin_is_replaced", an_end_before),
  ("a_process_that_ends_with_the_pin_does_not_get_it_again", an_end_with),
  ("a_process_that_ends_after_a_signature_is_replaced", an_end_after),
  ("an_answer_that_is_none_ends_the_process", nonsense),
  ("a_call_that_hangs_ends_with_its_process", a_call_that_hangs),
  ("a_process_that_does_not_let_go_is_ended", one_that_does_not_let_go),
  ("it_ends_with_the_service", it_ends_with_the_service),
  ("without_the_service_it_does_nothing", without_the_service),
];

fn main() -> ExitCode {
  let given: Vec<_> = env::args().skip(1).collect();
  match &given.iter().map(String::as_str).collect::<Vec<_>>()[..] {
    [COMMAND] => return ExitCode::from(u8::from(serve(Faulty::new).is_err())),
    [SERVICE, folder] => be_a_service(folder),
    _ => {}
  }
  // As much of the usual harness as cargo and a developer use.
  let names: Vec<_> = given.iter().filter(|word| !word.starts_with('-')).collect();
  let has = |option: &str| given.iter().any(|word| word == option);
  let wanted = |name: &str| names.is_empty() || names.iter().any(|part| name.contains(part.as_str()));
  let (mut passed, mut failed) = (0, 0);
  for (name, test) in TESTS.iter().filter(|(name, _)| wanted(name) && !has("--ignored")) {
    if has("--list") {
      println!("{name}: test");
      continue;
    }
    let ok = panic::catch_unwind(test).is_ok();
    println!("test {name} ... {}", if ok { "ok" } else { "FAILED" });
    *(if ok { &mut passed } else { &mut failed }) += 1;
  }
  let result = if failed == 0 { "ok" } else { "FAILED" };
  let left_out = TESTS.len() - passed - failed;
  println!("\ntest result: {result}. {passed} passed; {failed} failed; 0 ignored; 0 measured; {left_out} filtered out");
  ExitCode::from(u8::from(failed > 0))
}

/// The folder of one test, with a card that has [`FakeCard::PIN`].
struct Shared {
  folder: TempDir,
  card: FakeCard,
}

impl Shared {
  /// Each process does something wrong at `fault`, or nothing.
  fn new(fault: &str) -> Self {
    let shared = Self {
      folder: tempfile::tempdir().unwrap(),
      card: FakeCard::new(),
    };
    let key = shared.card.client.key.private_key_to_der().unwrap();
    fs::write(shared.path("key"), key).unwrap();
    shared.pin_is(FakeCard::PIN);
    shared.fault_is(fault);
    shared
  }

  fn path(&self, name: &str) -> PathBuf {
    self.folder.path().join(name)
  }

  fn pin_is(&self, pin: &str) {
    fs::write(self.path("pin"), pin).unwrap();
  }

  fn fault_is(&self, fault: &str) {
    fs::write(self.path("fault"), fault).unwrap();
  }

  fn identity(&self, pin: &str) -> CardIdentity {
    self.identity_with(pin, LONG)
  }

  fn identity_with(&self, pin: &str, limit: Duration) -> CardIdentity {
    let chain = vec![self.card.client.cert.to_der().unwrap()];
    CardIdentity::in_a_process(self.folder.path().to_str().unwrap(), chain, pin, limit)
  }

  /// What was asked of all processes until now.
  fn calls(&self) -> Vec<String> {
    let calls = fs::read_to_string(self.path("calls")).unwrap_or_default();
    calls.lines().map(str::to_owned).collect()
  }

  fn count(&self, call: &str) -> usize {
    self.calls().iter().filter(|made| *made == call).count()
  }

  /// Whether no process has the card.
  fn is_free(&self) -> bool {
    in_use(&self.path("in use")).unwrap().try_lock().is_ok()
  }

  fn soon_free(&self, limit: Duration) {
    let end = Instant::now() + limit;
    while !self.is_free() {
      assert!(Instant::now() < end, "the process goes on: {:?}", self.calls());
      thread::sleep(Duration::from_millis(10));
    }
  }
}

/// Every process has gone by the end of its test, and with it the PIN.
impl Drop for Shared {
  fn drop(&mut self) {
    if !thread::panicking() {
      self.soon_free(LONG);
    }
  }
}

/// The processes for a card have a lock on it for as long as they run.
fn in_use(file: &Path) -> io::Result<File> {
  OpenOptions::new().write(true).create(true).truncate(false).open(file)
}

/// The card in the process for it, with the fault of that test.
struct Faulty {
  card: FakeCard,
  folder: PathBuf,
  fault: String,
  _in_use: File,
}

struct FaultyKey {
  key: Option<<FakeCard as Calls>::Key>,
  hangs: bool,
}

impl Drop for FaultyKey {
  fn drop(&mut self) {
    if self.hangs {
      hang();
    }
    self.key.take();
  }
}

fn hang() -> ! {
  loop {
    thread::sleep(LONG);
  }
}

impl Faulty {
  fn new(folder: &str, leaf: &[u8]) -> Option<Self> {
    let folder = PathBuf::from(folder);
    let read = |name: &str| fs::read_to_string(folder.join(name)).ok();
    let issued = || {
      let key = PKey::private_key_from_der(&fs::read(folder.join("key")).ok()?).ok()?;
      let cert = X509::from_der(leaf).ok()?;
      Some(Issued { key, cert })
    };
    let card = FakeCard::of(issued()?, issued()?);
    card.card().pin = read("pin")?;
    let in_use = in_use(&folder.join("in use")).ok()?;
    in_use.lock_shared().ok()?;
    let card = Self {
      card,
      fault: read("fault")?,
      folder,
      _in_use: in_use,
    };
    let shows_it = |text: &str| text.contains(FakeCard::PIN);
    let mut around = env::args_os().chain(env::vars_os().map(|(_, value)| value));
    if env::args_os().len() != 2 || around.any(|text| shows_it(&text.to_string_lossy())) {
      card.note("started with too much");
    }
    #[cfg(windows)]
    if env::current_dir().ok().as_deref() != env::current_exe().ok()?.parent() {
      card.note("started elsewhere");
    }
    card.at("start");
    Some(card)
  }

  fn note(&self, what: &str) {
    let mut calls = OpenOptions::new();
    let mut calls = calls.append(true).create(true).open(self.folder.join("calls")).unwrap();
    calls.write_all(format!("{what}\n").as_bytes()).unwrap();
  }

  fn at(&self, call: &str) {
    self.note(call);
    let Some(fault) = self.fault.strip_suffix(call) else {
      return;
    };
    match fault {
      "ends at " => exit(3),
      "hangs at " => hang(),
      "nonsense at " => say(b"The driver says hello\r\n"),
      "no end of nonsense at " => loop {
        say(&[0; 4096]);
      },
      _ => {}
    }
  }
}

fn say(what: &[u8]) {
  let mut output = io::stdout();
  if output.write_all(what).and_then(|()| output.flush()).is_err() {
    exit(4);
  }
}

impl Calls for Faulty {
  type Key = FaultyKey;

  fn open(&self) -> Result<FaultyKey, Code> {
    self.at("open");
    let hangs = self.fault == "hangs at close";
    self.card.open().map(|key| FaultyKey { key: Some(key), hangs })
  }

  fn pin_cache(&self, _: &FaultyKey) -> Option<PinCache> {
    Some(PinCache::Normal)
  }

  fn give_pin(&self, key: &FaultyKey, pin: &str) -> Result<(), Code> {
    self.at("pin");
    self.card.give_pin(key.key.as_ref().unwrap(), pin)
  }

  fn sign(&self, key: &FaultyKey, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    self.at("sign");
    if self.fault == "ends after sign" {
      thread::spawn(|| {
        thread::sleep(Duration::from_millis(200));
        exit(3);
      });
    }
    self.card.sign(key.key.as_ref().unwrap(), scheme, digest)
  }
}

fn sign(identity: &CardIdentity) -> Result<(), TokenError> {
  sign_as(&identity.client_cert_resolver()?)
}

/// A signature as rustls asks for it.
fn sign_as(resolver: &Arc<dyn ResolvesClientCert>) -> Result<(), TokenError> {
  let certified = resolver.resolve(&[], &[SCHEME]).unwrap();
  let signer = certified.key.choose_scheme(&[SCHEME]).unwrap();
  let signature = signer.sign(b"handshake").map_err(|error| match error {
    rustls::Error::Other(error) => error.0.downcast_ref::<TokenError>().unwrap().clone(),
    error => panic!("not an error of a token: {error}"),
  })?;
  let certificate = X509::from_der(&certified.cert[0]).unwrap();
  assert!(verifies(&certificate, SCHEME, b"handshake", &signature));
  Ok(())
}

fn kind(identity: &CardIdentity) -> Option<TokenErrorKind> {
  sign(identity).err().map(|error| error.kind)
}

fn a_card_signs() {
  let shared = Shared::new("");
  let identity = shared.identity(FakeCard::PIN);
  assert!(shared.is_free(), "nothing was asked of it yet");
  sign(&identity).unwrap();
  assert!(identity.present());
  sign(&identity).unwrap();
  assert_eq!(shared.calls(), ["start", "open", "pin", "sign", "open", "sign"]);
}

fn clones_share_one() {
  let shared = Shared::new("");
  let identity = shared.identity(FakeCard::PIN);
  let clone = identity.clone();
  thread::scope(|scope| {
    for identity in [&identity, &clone, &identity, &clone] {
      scope.spawn(|| (0..5).for_each(|_| sign(identity).unwrap()));
    }
  });
  let other = shared.identity(FakeCard::PIN);
  sign(&other).unwrap();
  let counts = ["start", "open", "pin", "sign"].map(|call| shared.count(call));
  assert_eq!(counts, [2, 2, 2, 21], "one for the two clones, and one for the other");
  drop(other);
  let resolver = clone.client_cert_resolver().unwrap();
  drop((identity, clone));
  assert!(!shared.is_free());
  sign_as(&resolver).unwrap();
  assert_eq!(shared.count("start"), 2);
  drop(resolver);
  shared.soon_free(LONG);
}

fn a_refused_pin() {
  let shared = Shared::new("");
  let identity = shared.identity("wrong");
  let clone = identity.clone();
  for identity in [&identity, &clone, &identity] {
    assert_eq!(kind(identity), Some(TokenErrorKind::PinIncorrect));
  }
  assert_eq!((shared.count("pin"), shared.count("start")), (1, 1));

  // The PIN of this one is the right one until the user changes it.
  let before = shared.identity(FakeCard::PIN);
  sign(&before).unwrap();
  shared.pin_is("a-new-pin");
  sign(&shared.identity("a-new-pin")).unwrap();
  assert_eq!(shared.count("pin"), 3);
}

fn an_end_before() {
  for call in ["start", "open"] {
    let shared = Shared::new(&format!("ends at {call}"));
    let identity = shared.identity(FakeCard::PIN);
    let error = sign(&identity).unwrap_err();
    assert_eq!(
      (error.kind, error.is_final()),
      (TokenErrorKind::TokenError, false),
      "{call}"
    );
    assert!(error.to_string().contains("its process ended"), "{call}: {error}");
    assert!(identity.present(), "{call}: that does not say that the card is gone");
    shared.fault_is("");
    sign(&identity).unwrap();
    assert_eq!(shared.count("pin"), 1, "{call}");
  }
}

/// The PIN can be wrong for all that is known, and the card can have counted it.
fn an_end_with() {
  for call in ["pin", "sign"] {
    let shared = Shared::new(&format!("ends at {call}"));
    let identity = shared.identity(FakeCard::PIN);
    let clone = identity.clone();
    let error = sign(&identity).unwrap_err();
    assert_eq!(
      (error.kind, error.is_final()),
      (TokenErrorKind::TokenError, true),
      "{call}"
    );
    shared.fault_is("");
    for identity in [&identity, &clone] {
      assert_eq!(sign(identity).unwrap_err(), error, "{call}");
    }
    assert_eq!((shared.count("pin"), shared.count("start")), (1, 1), "{call}");
    shared.soon_free(LONG);
    sign(&shared.identity(FakeCard::PIN)).unwrap();
  }
}

fn an_end_after() {
  let shared = Shared::new("ends after sign");
  let identity = shared.identity(FakeCard::PIN);
  sign(&identity).unwrap();
  shared.soon_free(LONG);
  shared.fault_is("");
  let error = sign(&identity).unwrap_err();
  assert_eq!((error.kind, error.is_final()), (TokenErrorKind::TokenError, false));
  sign(&identity).unwrap();
  sign(&identity).unwrap();
  assert_eq!((shared.count("pin"), shared.count("start")), (2, 2));
}

fn nonsense() {
  for fault in ["nonsense", "no end of nonsense"] {
    let shared = Shared::new(&format!("{fault} at pin"));
    let identity = shared.identity(FakeCard::PIN);
    let error = sign(&identity).unwrap_err();
    assert_eq!(error.kind, TokenErrorKind::TokenError, "{fault}");
    assert!(error.to_string().contains("that does not fit"), "{fault}: {error}");
    // It ends, though the identity is still there.
    shared.soon_free(LONG);
    shared.fault_is("");
    assert_eq!(kind(&identity), Some(TokenErrorKind::TokenError), "{fault}");
    assert_eq!(shared.count("pin"), 1, "{fault}");
  }
}

fn a_call_that_hangs() {
  let shared = Shared::new("hangs at pin");
  let identity = shared.identity_with(FakeCard::PIN, Duration::from_secs(5));
  let start = Instant::now();
  let error = sign(&identity).unwrap_err();
  assert_eq!(error.kind, TokenErrorKind::TokenError);
  assert!(error.to_string().contains("did not answer in time"), "{error}");
  assert!(start.elapsed() >= Duration::from_secs(5));
  shared.soon_free(LONG);
  assert_eq!(kind(&identity), Some(TokenErrorKind::TokenError));
  assert_eq!(shared.count("pin"), 1);
}

fn one_that_does_not_let_go() {
  let shared = Shared::new("hangs at close");
  let identity = shared.identity(FakeCard::PIN);
  sign(&identity).unwrap();
  let start = Instant::now();
  drop(identity);
  assert!(start.elapsed() < Duration::from_secs(2), "the drop waited for it");
  assert!(!shared.is_free());
  shared.soon_free(LONG);
  assert!(
    start.elapsed() >= Duration::from_secs(4),
    "it got time to end by itself"
  );
}

fn be_a_service(folder: &str) -> ! {
  let leaf = fs::read(PathBuf::from(folder).join("leaf")).unwrap();
  let identity = CardIdentity::in_a_process(folder, vec![leaf], FakeCard::PIN, LONG);
  sign(&identity).unwrap();
  say(b"it signs\n");
  hang();
}

/// Also when it is killed, and while the driver hangs. Only Windows has a job that
/// sees to that.
fn it_ends_with_the_service() {
  let faults: &[&str] = if cfg!(windows) { &["", "hangs at close"] } else { &[""] };
  for fault in faults {
    let shared = Shared::new(fault);
    fs::write(shared.path("leaf"), shared.card.client.cert.to_der().unwrap()).unwrap();
    let mut service = Command::new(env::current_exe().unwrap());
    let service = service.arg(SERVICE).arg(shared.folder.path());
    let mut service = service.stdin(Stdio::null()).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    let output = service.stdout.take().unwrap();
    BufReader::new(output).read_line(&mut line).unwrap();
    assert_eq!(line, "it signs\n");
    assert!(!shared.is_free());
    service.kill().unwrap();
    service.wait().unwrap();
    shared.soon_free(LONG);
  }
}

fn without_the_service() {
  for input in ["", "hello\n", "the words of a user who started it by hand\n"] {
    let mut process = Command::new(env::current_exe().unwrap());
    let process = process.arg(COMMAND).stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut process = process.spawn().unwrap();
    // It can have ended by then.
    let _ = process.stdin.take().unwrap().write_all(input.as_bytes());
    let output = process.wait_with_output().unwrap();
    assert!(!output.status.success() && output.stdout.is_empty(), "{input:?}");
  }
}
