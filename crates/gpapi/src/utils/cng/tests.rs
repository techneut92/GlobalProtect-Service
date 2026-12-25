//! The rule about a refused PIN, on a card in memory, and on Windows signatures
//! by keys of CNG that are not stored. No test reaches a card, a reader or the
//! certificates of the user. The process for the calls is a thread here, and a real
//! one in `tests/card_process.rs`.

use std::{
  io::{self, PipeReader, PipeWriter, Write},
  sync::mpsc,
  thread,
  time::{Duration, Instant},
};

use rustls::DEFAULT_VERSIONS;

use super::{fake::played, wire::Question, *};
use crate::{
  test_support::{logged, only, sign_in_with},
  testing::{certify, verifies},
  utils::pkcs11::{client_config, protocol_versions},
};
use openssl::{
  bn::BigNum,
  pkey::{PKey, Public},
  rsa::Rsa,
  ssl::SslVersion,
};

const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;

fn open(card: &FakeCard, pin: &str) -> Result<CardKey<FakeCard>, TokenError> {
  let key = CardKey::new(card.clone(), &card.chain()[0], pin)?;
  key.0.run(None)?;
  Ok(key)
}

fn ready(card: &FakeCard) -> CardKey<FakeCard> {
  open(card, FakeCard::PIN).unwrap()
}

fn sign(key: &CardKey<FakeCard>) -> Result<(), TokenError> {
  let signature = key.sign(SCHEME, b"handshake")?;
  assert!(verifies(&key.0.calls.client.cert, SCHEME, b"handshake", &signature));
  Ok(())
}

fn resolver(card: &FakeCard) -> Result<Arc<dyn ResolvesClientCert>, TokenError> {
  ready(card).resolver(card.chain())
}

/// What an identity says of a signature for a handshake, as rustls asks for it.
fn sign_with(identity: &CardIdentity) -> Result<(), TokenErrorKind> {
  sign_as(&identity.client_cert_resolver().map_err(|error| error.kind)?)
}

fn sign_as(resolver: &Arc<dyn ResolvesClientCert>) -> Result<(), TokenErrorKind> {
  let certified = resolver.resolve(&[], &[SCHEME]).unwrap();
  let signer = certified.key.choose_scheme(&[SCHEME]).unwrap();
  let signature = signer.sign(b"handshake").map_err(|error| match error {
    rustls::Error::Other(error) => error.0.downcast_ref::<TokenError>().unwrap().kind,
    error => panic!("not an error of another crate: {error}"),
  })?;
  let certificate = X509::from_der(&certified.cert[0]).unwrap();
  assert!(verifies(&certificate, SCHEME, b"handshake", &signature));
  Ok(())
}

/// Waits for what another thread does.
fn soon(what: &str, done: impl Fn() -> bool) {
  let end = Instant::now() + Duration::from_secs(30);
  while !done() {
    assert!(Instant::now() < end, "{what}");
    thread::sleep(Duration::from_millis(5));
  }
}

/// Windows holds on to a card for a moment only. A PIN from before that is gone
/// at the handshake, however right it was.
#[test]
fn the_card_gets_the_pin_with_the_first_signature_and_not_before() {
  for cache in [PinCache::Normal, PinCache::Timed(1), PinCache::None] {
    let card = FakeCard::new();
    card.card().cache = cache;
    let counted = || {
      let card = card.card();
      (card.opened, card.pins_given)
    };
    let resolver = resolver(&card).unwrap();
    assert_eq!(counted(), (1, 0), "{cache:?}");
    let signer = resolver.resolve(&[], &[SCHEME]).unwrap().key.choose_scheme(&[SCHEME]);
    signer.unwrap().sign(b"handshake").unwrap();
    assert_eq!(counted(), (1, 1), "{cache:?}");
  }
}

#[test]
fn a_refused_pin_reaches_the_card_once() {
  let unknown = Some(Code::NOT_SUPPORTED);
  for (late, cache, cache_gives) in [
    (false, PinCache::Normal, None),
    (true, PinCache::Normal, None),
    (true, PinCache::Normal, unknown),
    (false, PinCache::None, None),
    (false, PinCache::None, unknown),
  ] {
    let card = FakeCard::new();
    card.card().late = late;
    card.card().cache = cache;
    card.card().cache_gives = cache_gives;
    let what = format!("late: {late}, {cache:?}, {cache_gives:?}");
    let key = open(&card, "wrong").unwrap();
    let error = sign(&key).unwrap_err();
    assert_eq!(error.kind, TokenErrorKind::PinIncorrect, "{what}");
    for _ in 0..5 {
      assert_eq!(sign(&key).unwrap_err(), error, "{what}");
      assert_eq!(key.clone().signs_pss(), Ok(true), "it asks no card");
    }
    let card = card.card();
    assert_eq!((card.wrong_tries, card.pins_given), (1, 1), "{what}");
    assert!(card.signed_for.is_empty(), "{what}");
  }
}

#[test]
fn a_pin_that_became_wrong_is_tried_once_by_all_that_share_it() {
  let card = FakeCard::new();
  let key = ready(&card);
  let keys = [key.clone(), key.clone(), key];
  keys.iter().for_each(|key| sign(key).unwrap());
  card.card().pin = "another".into();
  thread::scope(|scope| {
    for key in keys.iter().chain(&keys) {
      scope.spawn(|| assert_eq!(sign(key).unwrap_err().kind, TokenErrorKind::PinIncorrect));
    }
  });
  assert_eq!(card.card().wrong_tries, 1);
}

#[test]
fn a_changed_pin_works_at_the_next_connection_and_a_wrong_one_goes_to_the_card() {
  let card = FakeCard::new();
  let identity = |pin| card.identity("the-card-whose-pin-changes", pin);
  let first = identity(FakeCard::PIN);
  sign_with(&first).unwrap();
  // Another user, or the same one with a mistake, while the first is connected.
  let wrong = identity("wrong");
  for _ in 0..3 {
    assert_eq!(sign_with(&wrong), Err(TokenErrorKind::PinIncorrect));
    assert_eq!(sign_with(&wrong.clone()), Err(TokenErrorKind::PinIncorrect));
  }
  assert_eq!(card.card().wrong_tries, 1);
  sign_with(&first).unwrap();

  card.card().pin = "a-new-pin".into();
  sign_with(&identity("a-new-pin")).unwrap();
  assert_eq!(sign_with(&first), Err(TokenErrorKind::PinIncorrect));
  assert_eq!(sign_with(&first), Err(TokenErrorKind::PinIncorrect));
  sign_with(&identity("a-new-pin")).unwrap();
  let card = card.card();
  assert_eq!((card.wrong_tries, card.pins_given), (2, 4));
}

/// The PIN that Windows keeps for a process goes with it.
#[test]
fn all_that_signs_for_an_identity_has_one_process_which_ends_with_the_last_of_it() {
  let card = FakeCard::new();
  let processes = || {
    let card = card.card();
    // Without that of this test.
    (card.processes - 1, card.running - 1)
  };
  let identity = card.identity("the-card-with-one-process", FakeCard::PIN);
  let clone = identity.clone();
  assert_eq!(processes(), (0, 0), "nothing was asked of it yet");
  thread::scope(|scope| {
    for identity in [&identity, &clone, &identity, &clone] {
      scope.spawn(|| (0..5).for_each(|_| sign_with(identity).unwrap()));
    }
  });
  assert!(identity.present());
  let resolver = identity.client_cert_resolver().unwrap();
  let signer = resolver.resolve(&[], &[SCHEME]).unwrap().key.choose_scheme(&[SCHEME]);
  {
    let card = card.card();
    assert_eq!((card.signed_for.len(), card.pins_given), (20, 1));
    assert_eq!((card.most_at_once, card.threads.len()), (1, 1));
  }
  drop((identity, clone));
  sign_as(&resolver).unwrap();
  drop(resolver);
  signer.as_ref().unwrap().sign(b"handshake").unwrap();
  assert_eq!(processes(), (1, 1));
  drop(signer);
  soon("the process goes on", || processes() == (1, 0));
  let card = card.card();
  assert_eq!(card.opened, card.closed);
  assert!(!card.threads.contains(&thread::current().id()));
}

/// Such as a driver that hangs with the card of another user.
#[test]
fn a_call_that_hangs_holds_up_nobody_else_and_ends_at_its_limit() {
  let card = FakeCard::new();
  let (hung, hangs) = mpsc::channel();
  let hanging = identity_of(&card, Duration::from_secs(3), move |_from, _to| {
    let _ = hung.send(());
    thread::sleep(Duration::from_secs(3600));
  });
  let start = Instant::now();
  thread::scope(|scope| {
    let call = scope.spawn(|| hanging.client_cert_resolver().map(|_| ()).unwrap_err());
    hangs.recv().unwrap();
    sign_with(&card.identity("the-card-beside-the-one-that-hangs", FakeCard::PIN)).unwrap();
    assert!(!call.is_finished(), "the other one waited for it");
    let error = call.join().unwrap();
    assert_eq!(error.kind, TokenErrorKind::TokenError);
    assert!(error.to_string().contains("did not answer in time"), "{error}");
  });
  assert!(start.elapsed() >= Duration::from_secs(3));
}

/// The certificate of `card`, with `process` in the place of each process for it.
fn identity_of(
  card: &FakeCard,
  limit: Duration,
  process: impl Fn(PipeReader, PipeWriter) + Clone + Send + Sync + 'static,
) -> CardIdentity {
  let chain = card.chain().iter().map(|certificate| certificate.to_vec()).collect();
  CardIdentity::with(|_| remote_of(limit, process), chain, FakeCard::PIN)
}

fn remote_of(limit: Duration, process: impl Fn(PipeReader, PipeWriter) + Clone + Send + Sync + 'static) -> Remote {
  let start = move || {
    let process = process.clone();
    played(process)
  };
  Remote::new(start, limit, "a key", b"a certificate")
}

#[test]
fn a_process_that_does_not_start_is_no_refusal_and_no_missing_card() {
  let card = FakeCard::new();
  let start = || Err(io::Error::other("there is no program"));
  let remote = Remote::new(start, Duration::from_secs(60), "a key", b"a certificate");
  let key = CardKey::new(remote, &card.chain()[0], FakeCard::PIN).unwrap();
  let error = key.sign(SCHEME, b"handshake").unwrap_err();
  assert_eq!(error.kind, TokenErrorKind::TokenError);
  assert!(error.to_string().contains("did not start"), "{error}");
  assert!(key.present());
}

/// Each process opens the key, and gives an `odd` answer when it gets the PIN, or to
/// the first signature after that.
#[test]
fn an_answer_that_does_not_fit_ends_the_process_and_is_no_answer() {
  type Odd = fn(u32) -> Vec<u8>;
  const NO_SIGNATURE: &str = "an empty signature";
  let nothing: Odd = |number| wire::answer(number, Ok(&[])).unwrap().to_vec();
  let odd: [(&str, Odd); 8] = [
    (NO_SIGNATURE, nothing),
    ("of another question", |number| {
      wire::answer(number + 1, Ok(&[])).unwrap().to_vec()
    }),
    ("more than there is to say", |number| {
      wire::answer(number, Ok(b"more")).unwrap().to_vec()
    }),
    ("of no kind", |number| {
      [&5u32.to_le_bytes()[..], &number.to_le_bytes(), &[9]].concat()
    }),
    ("a code that is cut", |number| {
      [&7u32.to_le_bytes()[..], &number.to_le_bytes(), &[1, 0, 0]].concat()
    }),
    ("too long", |_| u32::MAX.to_le_bytes().to_vec()),
    ("the words of a driver", |_| b"The driver says hello\r\n".to_vec()),
    ("nothing at all", |_| Vec::new()),
  ];
  for (what, odd) in odd {
    let card = FakeCard::new();
    let (told, processes) = mpsc::channel();
    let identity = identity_of(&card, Duration::from_secs(60), move |mut from, mut to| {
      let mut pins = 0;
      while let Ok(Some(message)) = wire::read(&mut from) {
        let (number, question) = Question::read(&message).unwrap();
        let answer = match question {
          Question::Card { .. } | Question::Close { .. } => continue,
          Question::Open => {
            let cache = wire::cache(Ok(PinCache::Normal));
            wire::answer(number, Ok(&cache)).unwrap().to_vec()
          }
          Question::GivePin { .. } => {
            pins += 1;
            if what == NO_SIGNATURE {
              nothing(number)
            } else {
              odd(number)
            }
          }
          Question::Sign { .. } => {
            assert_eq!(what, NO_SIGNATURE, "it goes on");
            odd(number)
          }
        };
        if answer.is_empty() || to.write_all(&answer).is_err() {
          break;
        }
      }
      let _ = told.send(pins);
    });
    let resolver = identity.client_cert_resolver().unwrap();
    let kinds = [sign_as(&resolver), sign_as(&resolver), sign_with(&identity)];
    // Nobody knows what became of the PIN, so the card does not get it again.
    assert_eq!(kinds, [Err(TokenErrorKind::PinRejected); 3], "{what}");
    let error = identity.client_cert_resolver().map(|_| ()).unwrap_err().to_string();
    let said = if odd(1).is_empty() {
      "ended"
    } else {
      "that does not fit"
    };
    assert!(error.contains(said), "{what}: {error}");
    assert!(identity.present(), "a look goes on, in a process that gets no PIN");
    drop((resolver, identity));
    let pins: Vec<_> = processes.iter().collect();
    assert_eq!(pins.iter().sum::<i32>(), 1, "{what}");
  }
}

/// Without the right first message, as when a user starts it by hand.
#[test]
fn a_process_that_the_service_did_not_start_does_nothing() {
  let card = FakeCard::new();
  let leaf = card.chain()[0].to_vec();
  let right = Question::Card {
    container: "a key",
    leaf: &leaf,
  }
  .write(0)
  .unwrap();
  let serve = |input: &[u8], known: bool| {
    let mut output = Vec::new();
    let served = serve::serve_over(input, &mut output, |_, _| known.then(|| card.clone()));
    assert!(output.is_empty());
    served
  };
  let open = Question::Open.write(1).unwrap();
  for (what, input) in [
    ("nothing", &[][..]),
    ("the words of a user", b"hello\r\n"),
    ("a question", &open),
    ("the first message twice", &[&right[..], &right].concat()),
    ("half a message", &right[..right.len() - 1]),
  ] {
    assert!(serve(input, true).is_err(), "{what}");
  }
  assert!(serve(&right, false).is_err(), "a key that is none");
  serve(&right, true).unwrap();
  assert_eq!(card.card().opened, 0);
}

/// What Windows can say of a wrong PIN when it does not say that it is one.
const OTHER_WORDS: [Code; 12] = [
  Code::NOT_AUTHENTICATED,
  Code::PIN_CACHE_EXPIRED,
  Code::NO_PIN_CACHE,
  Code::RESET_CARD,
  Code::REMOVED_CARD,
  Code::NO_SMARTCARD,
  Code::NO_SERVICE,
  Code::SILENT_CONTEXT,
  Code::SECURITY_VIOLATION,
  Code::COMM_ERROR,
  Code::CANCELLED_BY_USER,
  Code(0x1234),
];

#[test]
fn a_wrong_pin_costs_one_try_whatever_windows_says_of_it() {
  for says in OTHER_WORDS {
    let card = FakeCard::new();
    card.card().late = true;
    card.card().says = says;
    let key = open(&card, "wrong").unwrap();
    for _ in 0..6 {
      assert!(sign(&key).is_err(), "{says}");
    }
    assert_eq!(card.card().wrong_tries, 1, "{says}");
  }
}

/// Windows still has the old PIN, and a passing failure looks the same. So it
/// goes to the card once more, and then it is a refused one.
#[test]
fn a_pin_that_became_wrong_costs_two_tries_at_most() {
  for says in OTHER_WORDS {
    let card = FakeCard::new();
    card.card().late = true;
    card.card().says = says;
    let key = ready(&card);
    sign(&key).unwrap();
    card.card().pin = "another".into();
    let kinds: Vec<_> = (0..6).map(|_| sign(&key).unwrap_err().kind).collect();
    let tries = card.card().wrong_tries;
    assert!(tries <= 2, "{says}: {tries}");
    assert_eq!(kinds[5], TokenErrorKind::PinRejected, "{says}");
  }
}

/// What a code leads to: the kind of the error, how often the card got the PIN
/// in all, and whether the key asks the card again afterwards.
type Row = (Code, Option<TokenErrorKind>, usize, bool);

/// The codes at `at`, each once and then never again.
fn check(at: &str, prepare: impl Fn(&FakeCard, Code), proven: bool, rows: &[Row]) {
  for (code, kind, pins, asks_again) in rows {
    let what = format!("{code} {at}");
    let card = FakeCard::new();
    if !proven {
      prepare(&card, *code);
    }
    let key = ready(&card);
    if proven {
      sign(&key).unwrap();
      prepare(&card, *code);
    }
    let result = sign(&key);
    assert_eq!(result.err().map(|error| error.kind), *kind, "{what}");
    let asked = card.card().asked;
    assert_eq!(sign(&key).is_ok(), *asks_again, "{what}");
    assert_eq!(card.card().asked > asked, *asks_again, "{what}");
    assert_eq!(card.card().pins_given, *pins, "{what}");
    assert_eq!(card.card().wrong_tries, 0, "{what}");
  }
}

#[test]
fn every_code_of_the_pin_is_a_refusal_unless_it_says_what_it_is() {
  use TokenErrorKind as K;
  let gives = |card: &FakeCard, code| card.card().pin_gives.push_back(code);
  check(
    "for the PIN",
    gives,
    false,
    &[
      (Code::WRONG_CHV, Some(K::PinIncorrect), 1, false),
      (Code::INVALID_CHV, Some(K::PinIncorrect), 1, false),
      (Code::CHV_BLOCKED, Some(K::PinLocked), 1, false),
      (Code::NO_SMARTCARD, Some(K::TokenRemoved), 1, false),
      (Code::NO_READERS, Some(K::TokenRemoved), 1, false),
      (Code::NO_SERVICE, Some(K::TokenRemoved), 1, false),
      (Code::CANCELLED_BY_USER, Some(K::PinRejected), 1, false),
      (Code::SILENT_CONTEXT, Some(K::PinRejected), 1, false),
      (Code::NOT_AUTHENTICATED, Some(K::PinRejected), 1, false),
      (Code::PIN_CACHE_EXPIRED, Some(K::PinRejected), 1, false),
      (Code::UNSUPPORTED_FEATURE, Some(K::PinRejected), 1, false),
      (Code::SECURITY_VIOLATION, Some(K::PinRejected), 1, false),
      (Code(0x1234), Some(K::PinRejected), 1, false),
      (Code::REMOVED_CARD, Some(K::PinRejected), 1, false),
      (Code::RESET_CARD, Some(K::PinRejected), 1, false),
      // An app holds a PIN back that was rejected, and gives another one again.
      (Code::PROCESS_BAD_ANSWER, Some(K::PinRejected), 1, false),
      (Code::PROCESS_NO_ANSWER, Some(K::PinRejected), 1, false),
    ],
  );
}

#[test]
fn until_the_first_signature_an_unknown_code_is_a_refusal() {
  use TokenErrorKind as K;
  let gives = |card: &FakeCard, code| card.card().sign_gives.push_back(code);
  // What a code says wherever it comes. A card that is back gets no PIN that no
  // signature came of.
  let rows = |proven: bool| {
    [
      (Code::WRONG_CHV, Some(K::PinIncorrect), 1, false),
      (Code::INVALID_CHV, Some(K::PinIncorrect), 1, false),
      (Code::CHV_BLOCKED, Some(K::PinLocked), 1, false),
      (
        Code::NO_SMARTCARD,
        Some(K::TokenRemoved),
        1 + usize::from(proven),
        proven,
      ),
      (Code::NO_READERS, Some(K::TokenRemoved), 1 + usize::from(proven), proven),
      (Code::NO_SERVICE, Some(K::TokenRemoved), 1 + usize::from(proven), proven),
      (Code::CANCELLED_BY_USER, Some(K::PinRejected), 1, false),
      (Code::UNSUPPORTED_FEATURE, Some(K::TokenError), 1, true),
      (Code::NOT_SUPPORTED, Some(K::TokenError), 1, true),
      // The padding, where the provider knows it by its flag or by its hash.
      (Code::BAD_FLAGS, Some(K::TokenError), 1, true),
      (Code::BAD_ALGID, Some(K::TokenError), 1, true),
    ]
  };
  check("for the first signature", gives, false, &rows(false));
  check("for a later signature", gives, true, &rows(true));

  let lost = [
    Code::REMOVED_CARD,
    Code::RESET_CARD,
    Code::NOT_AUTHENTICATED,
    Code::PIN_CACHE_EXPIRED,
    Code::SILENT_CONTEXT,
    Code::NO_PIN_CACHE,
  ];
  let unknown = [Code::SECURITY_VIOLATION, Code::COMM_ERROR, Code(0x1234)];
  for code in lost.into_iter().chain(unknown) {
    let refused = [(code, Some(K::PinRejected), 1, false)];
    check("for the first signature", gives, false, &refused);
  }
  for code in lost {
    // From NO_PIN_CACHE on the card gets the PIN for each signature.
    let pins = 2 + usize::from(code == Code::NO_PIN_CACHE);
    check("for a later signature", gives, true, &[(code, None, pins, true)]);
  }
  for code in unknown {
    let failed = [(code, Some(K::TokenError), 2, true)];
    check("for a later signature", gives, true, &failed);
  }
}

#[test]
fn a_pin_that_windows_lost_is_given_once_more_and_not_again() {
  for code in [
    Code::NOT_AUTHENTICATED,
    Code::PIN_CACHE_EXPIRED,
    Code::NO_PIN_CACHE,
    Code::SILENT_CONTEXT,
    Code::RESET_CARD,
  ] {
    let card = FakeCard::new();
    let key = ready(&card);
    sign(&key).unwrap();
    card.card().sign_gives = [code; 9].into();
    for _ in 0..3 {
      assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::PinRejected, "{code}");
    }
    assert_eq!(card.card().pins_given, 2, "{code}");
  }
}

#[test]
fn a_card_that_keeps_no_pin_gets_it_for_each_signature_until_it_refuses_one() {
  let card = FakeCard::new();
  card.card().cache = PinCache::None;
  let key = ready(&card);
  for signatures in 1..=3 {
    sign(&key).unwrap();
    assert_eq!(card.card().pins_given, signatures);
  }
  card.card().pin = "another".into();
  for _ in 0..3 {
    assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::PinIncorrect);
  }
  let card = card.card();
  assert_eq!((card.pins_given, card.wrong_tries, card.asked), (4, 1, 3));
}

/// Windows can refuse the padding before the card looked at the PIN.
#[test]
fn a_card_that_keeps_no_pin_gets_it_again_only_when_its_driver_had_it() {
  use TokenErrorKind::{PinRejected, TokenError};
  for (code, later, pins) in [
    (Code::BAD_FLAGS, PinRejected, 1),
    (Code::BAD_ALGID, PinRejected, 1),
    (Code::UNSUPPORTED_FEATURE, TokenError, 4),
    (Code::NOT_SUPPORTED, TokenError, 4),
  ] {
    for said_at_the_pin in [false, true] {
      let card = FakeCard::new();
      if said_at_the_pin {
        card.card().pin_gives = [Code::NO_PIN_CACHE; 4].into();
      } else {
        card.card().cache = PinCache::None;
      }
      card.card().sign_gives = [code; 4].into();
      let key = ready(&card);
      let kinds = [(); 4].map(|()| sign(&key).unwrap_err().kind);
      let what = format!("{code}, said at the PIN: {said_at_the_pin}");
      assert_eq!(kinds, [TokenError, later, later, later], "{what}");
      assert_eq!(card.card().pins_given, pins, "{what}");
    }
  }
}

#[test]
fn an_unknown_code_for_a_later_pin_is_a_refusal_too() {
  let card = FakeCard::new();
  card.card().cache = PinCache::None;
  let key = ready(&card);
  sign(&key).unwrap();
  card.card().pin_gives.push_back(Code::COMM_ERROR);
  for _ in 0..3 {
    assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::PinRejected);
  }
  assert_eq!(card.card().pins_given, 2);
}

#[test]
fn a_card_that_only_a_window_can_unlock_gets_no_pin() {
  let card = FakeCard::new();
  card.card().cache = PinCache::AlwaysPrompt;
  let error = open(&card, FakeCard::PIN).map(|_| ()).unwrap_err();
  assert_eq!(error.kind, TokenErrorKind::TokenError);
  assert!(error.to_string().contains("in a window of its own"), "{error}");
  assert_eq!(card.card().pins_given, 0);
}

/// The driver does not say what Windows does with the PIN, so it goes as if Windows
/// keeps it. That costs no try, whatever it is.
#[test]
fn a_policy_that_is_not_known_costs_no_try_and_is_logged() {
  for (cache, signs, pins) in [
    (PinCache::Normal, true, 1),
    (PinCache::None, true, 4),
    (PinCache::AlwaysPrompt, false, 1),
  ] {
    let card = FakeCard::new();
    card.card().cache = cache;
    card.card().cache_gives = Some(Code::BAD_FLAGS);
    let ((), lines) = logged(|| {
      let identity = card.identity("the-card-with-an-unknown-policy", FakeCard::PIN);
      let made = (0..4).filter(|_| sign_with(&identity).is_ok()).count();
      assert_eq!(made, if signs { 4 } else { 0 }, "{cache:?}");
    });
    let said = "is not known: NCryptGetProperty returned 0x80090009 (NTE_BAD_FLAGS)";
    assert_eq!(
      lines.iter().filter(|line| line.contains(said)).count(),
      1,
      "{cache:?}: {lines:?}"
    );
    assert_eq!(card.card().pins_given, pins, "{cache:?}");

    // One that became wrong meanwhile goes to the card once.
    card.card().pin = "another".into();
    let wrong = card.identity("the-card-with-an-unknown-policy", FakeCard::PIN);
    (0..4).for_each(|_| assert!(sign_with(&wrong).is_err()));
    assert_eq!(card.card().wrong_tries, usize::from(signs), "{cache:?}");
  }
}

#[test]
fn a_pulled_card_is_missed_and_signs_again_when_it_is_back() {
  let card = FakeCard::new();
  let key = ready(&card);
  sign(&key).unwrap();
  card.pull();
  assert!(!key.present());
  for _ in 0..3 {
    assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::TokenRemoved);
  }
  assert_eq!(card.card().pins_given, 1);
  card.card().present = true;
  assert!(key.present());
  sign(&key).unwrap();
  assert_eq!(card.card().pins_given, 2);
  // Another card has no key by that name.
  card.card().sign_gives.push_back(Code::REMOVED_CARD);
  card.card().open_gives.push_back(Code::BAD_KEYSET);
  assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::TokenRemoved);
  assert_eq!(card.card().pins_given, 2);
}

/// Such as after sleep, or when another program resets it.
#[test]
fn only_a_card_that_is_gone_at_a_second_look_is_missed() {
  for (looks, there) in [
    (&[Code::RESET_CARD][..], true),
    (&[Code::RESET_CARD, Code::RESET_CARD], true),
    (&[Code::REMOVED_CARD], true),
    (&[Code::NO_SMARTCARD], true),
    (&[Code::REMOVED_CARD, Code::REMOVED_CARD], false),
    (&[Code::RESET_CARD, Code::REMOVED_CARD], false),
    (&[Code::REMOVED_CARD, Code::NO_SMARTCARD], false),
    (&[Code::NO_READERS, Code::NO_READERS], false),
    // No card that is in has the key, or Windows wants to ask for the one that has it.
    (&[Code::BAD_KEYSET], true),
    (&[Code::BAD_KEYSET, Code::BAD_KEYSET], false),
    (&[Code::SILENT_CONTEXT, Code::SILENT_CONTEXT], false),
    (&[Code::REMOVED_CARD, Code::BAD_KEYSET], false),
    // These say nothing of whether it is there.
    (&[Code::COMM_ERROR, Code::COMM_ERROR], true),
    (&[Code::SHARING_VIOLATION, Code::SHARING_VIOLATION], true),
    (&[Code::BAD_FLAGS, Code::BAD_FLAGS], true),
    (&[Code(0x1234), Code(0x1234)], true),
    (&[Code::REMOVED_CARD, Code::COMM_ERROR], true),
  ] {
    let card = FakeCard::new();
    let key = ready(&card);
    card.card().open_gives = looks.iter().copied().collect();
    assert_eq!(key.present(), there, "{looks:?}");
    assert_eq!(card.card().pins_given, 0, "{looks:?}");
  }
  let nameless = CardIdentity::new(
    "a key",
    FakeCard::new().chain().iter().map(|c| c.to_vec()).collect(),
    "",
  );
  assert!(nameless.present(), "that there is no PIN says nothing of the card");
  // Another call has the key open already.
  for code in [Code::BAD_KEYSET, Code::SILENT_CONTEXT] {
    assert!(!Call::ExportKey.failed(code).is_without_card(), "{code}");
  }
}

/// The reader and the smart card service come back some seconds after the computer.
#[test]
fn a_card_gets_time_to_come_back_after_sleep_and_no_pin_for_it() {
  let card = FakeCard::new();
  let key = ready(&card);
  sign(&key).unwrap();
  card.pull();
  assert!(!key.present(), "somebody took it out");
  key.sleeps();
  assert!(
    key.present(),
    "the tunnel can notice the wake-up before this hears of it"
  );
  key.clone().woke();
  assert!(key.present());
  card.card().present = true;
  card.card().open_gives = [Code::BAD_KEYSET; 2].into();
  assert!(key.present(), "Windows can say so of a reader that is not ready");
  card.pull();
  assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::TokenRemoved);
  assert_eq!(card.card().pins_given, 1);
  card.card().present = true;
  sign(&key).unwrap();
  assert_eq!(card.card().pins_given, 2, "once, as after any time that it was out");

  card.pull();
  *lock(&key.0.sleep) = Instant::now().checked_sub(WAKES).map(Sleep::Until);
  assert!(!key.present(), "it does not come back");
}

/// What a process had of the smart card service is of no use once that ended.
#[test]
fn a_card_signs_again_after_the_service_of_windows_ended() {
  let card = FakeCard::new();
  let identity = card.identity("the-card-whose-service-ends", FakeCard::PIN);
  let resolver = identity.client_cert_resolver().unwrap();
  let made = |card: &FakeCard| {
    let card = card.card();
    (card.processes - 1, card.pins_given)
  };
  sign_as(&resolver).unwrap();
  sign_as(&resolver).unwrap();
  assert_eq!(made(&card), (1, 1));
  for ended in 1..=2 {
    card.restart_service();
    assert_eq!(sign_as(&resolver), Err(TokenErrorKind::TokenRemoved));
    assert!(identity.present(), "the second look is that of a new process");
    sign_as(&resolver).unwrap();
    assert_eq!(made(&card), (1 + ended, 1 + ended));
  }
  assert_eq!(card.card().wrong_tries, 0);
}

/// A YubiKey is a reader with its card, and both go when it is pulled. Without
/// a reader Windows ends its smart card service too.
#[test]
fn a_card_that_went_with_its_reader_is_removed_and_refused_no_pin() {
  for code in [
    Code::NO_SMARTCARD,
    Code::NO_READERS,
    Code::READER_UNAVAILABLE,
    Code::UNKNOWN_READER,
    Code::UNPOWERED_CARD,
    Code::SERVICE_STOPPED,
    Code::NO_SERVICE,
  ] {
    for proven in [false, true] {
      let card = FakeCard::new();
      let key = ready(&card);
      if proven {
        sign(&key).unwrap();
      }
      card.card().sign_gives.push_back(code);
      let error = sign(&key).unwrap_err();
      assert_eq!(error.kind, TokenErrorKind::TokenRemoved, "{code}, proven: {proven}");
    }
  }
}

#[test]
fn a_card_that_cannot_be_opened_gets_no_pin() {
  for (code, kind) in [
    (Code::NO_SMARTCARD, TokenErrorKind::TokenRemoved),
    (Code::NO_READERS, TokenErrorKind::TokenRemoved),
    (Code::NO_SERVICE, TokenErrorKind::TokenRemoved),
    (Code::BAD_KEYSET, TokenErrorKind::TokenError),
    (Code::SILENT_CONTEXT, TokenErrorKind::TokenError),
    (Code::ANOTHER_KEY, TokenErrorKind::TokenError),
    (Code::CANCELLED_BY_USER, TokenErrorKind::TokenError),
    (Code(0x1234), TokenErrorKind::TokenError),
  ] {
    let card = FakeCard::new();
    card.card().open_gives.push_back(code);
    let error = open(&card, FakeCard::PIN).map(|_| ()).unwrap_err();
    assert_eq!(error.kind, kind, "{code}");
    let other_card = error.to_string().ends_with("is not on the card that is in");
    assert_eq!(other_card, code == Code::BAD_KEYSET, "{error}");
    let card = card.card();
    assert_eq!((card.pins_given, card.asked), (0, 0), "{code}");
  }
  let card = FakeCard::new();
  for pin in ["", "a\0b"] {
    assert!(open(&card, pin).is_err());
  }
  assert_eq!(card.card().opened, 0);
}

/// The message that sent somebody the wrong way named another call, and the code of a
/// kind of key that the card does not have.
#[test]
fn a_key_that_does_not_open_fails_with_the_call_that_came_furthest() {
  use Call::{ExportKey, OpenKey, Provider};
  let none = OpenKey.failed(Code::BAD_KEYSET);
  let gone = OpenKey.failed(Code::NO_SMARTCARD);
  let flags = ExportKey.failed(Code::BAD_FLAGS);
  let other = ExportKey.failed(Code::ANOTHER_KEY);
  for (kinds, failure, tried) in [
    ([none, none, none], none, 3),
    ([none, flags, none], flags, 3),
    ([none, other, flags], other, 3),
    ([flags, none, gone], gone, 3),
    ([gone, flags, flags], gone, 1),
    (
      [Provider.failed(Code::NOT_FOUND); 3],
      Provider.failed(Code::NOT_FOUND),
      3,
    ),
  ] {
    let asked = std::cell::Cell::new(0);
    let open = |kind| {
      asked.set(asked.get() + 1);
      Err::<(), _>(kinds[kind as usize])
    };
    assert_eq!(open_as_one_of(&[0, 1, 2], open), Err(failure), "{kinds:?}");
    assert_eq!(asked.get(), tried, "{kinds:?}");
  }
  let second = |kind| if kind == 1 { Ok(kind) } else { Err(none) };
  assert_eq!(open_as_one_of(&[0, 1, 2], second), Ok(1));

  assert_eq!(flags.to_string(), "NCryptExportKey returned 0x80090009 (NTE_BAD_FLAGS)");
  let asks = OpenKey.failed(Code::SILENT_CONTEXT).to_string();
  assert!(
    asks.ends_with("Windows wants to ask for the card in a window of its own"),
    "{asks}"
  );
  assert_eq!(
    other.to_string(),
    "the card has another key by that name than the one of the certificate, at NCryptExportKey"
  );
}

/// A public key as CNG gives it: `head` numbers of 32 bits, and then `parts`.
fn blob(head: &[usize], parts: &[&[u8]]) -> Vec<u8> {
  let head = head.iter().flat_map(|number| (*number as u32).to_le_bytes());
  head.chain(parts.concat()).collect()
}

#[test]
fn the_public_key_on_the_card_is_the_whole_one_of_the_certificate() {
  let rsa = |modulus: &[u8], exponent: &[u8]| {
    let head = [0x3141_5352, 8 * modulus.len(), exponent.len(), modulus.len(), 0, 0];
    PublicKey::read(&blob(&head, &[exponent, modulus]), true).unwrap()
  };
  let card = FakeCard::with_rsa();
  let key = card.client.key.rsa().unwrap();
  let (modulus, exponent) = (key.n().to_vec(), key.e().to_vec());
  let of = |certificate: &X509| PublicKey::of(certificate).unwrap();
  let own = of(&card.client.cert);
  assert_eq!(rsa(&modulus, &exponent), own);
  assert_eq!(rsa(&modulus, &[&[0], &exponent[..]].concat()), own);

  // The certificate of somebody who wants the key to fit.
  let certificate = |modulus: &[u8], exponent: &[u8]| {
    let [modulus, exponent] = [modulus, exponent].map(|number| BigNum::from_slice(number).unwrap());
    let key: PKey<Public> = PKey::from_rsa(Rsa::from_public_components(modulus, exponent).unwrap()).unwrap();
    of(&certify(&key, "client", (-1, 1), &card.ca))
  };
  assert_eq!(certificate(&modulus, &exponent), own);
  for (modulus, exponent) in [
    (&modulus[1..], &exponent[..]),
    (&modulus[128..], &exponent),
    (&modulus, &[3]),
  ] {
    assert_ne!(certificate(modulus, exponent), own, "{} bytes", modulus.len());
  }

  let card = FakeCard::new();
  let own = of(&card.client.cert);
  let PublicKey::Ec(point) = &own else {
    panic!("not on a curve")
  };
  let (x, y) = point.split_at(32);
  let ecdsa = blob(&[0x3153_4345, 32], &[x, y]);
  assert_eq!(PublicKey::read(&ecdsa, false).unwrap(), own);
  assert_ne!(PublicKey::read(&blob(&[0, 32], &[y, x]), false).unwrap(), own);
  assert_ne!(of(&card.with_another_key().client.cert), own);

  // Whatever a driver gives, it is a key or none.
  let rsa = blob(&[0, 0, exponent.len(), modulus.len(), 0, 0], &[&exponent, &modulus]);
  for (blob, is_rsa) in [(&rsa, true), (&ecdsa, false)] {
    for length in 0..blob.len() {
      assert_eq!(PublicKey::read(&blob[..length], is_rsa), None, "{length} bytes");
    }
  }
  assert_eq!(PublicKey::read(&[0xff; 100], true), None);
  assert_eq!(PublicKey::read(&[0xff; 100], false), None);
}

/// The rules of the engine and the service look for this type, or a refused PIN
/// goes to the card again without a sign.
#[test]
fn a_failure_reaches_rustls_as_a_token_error() {
  let card = FakeCard::new();
  let resolver = resolver(&card).unwrap();
  let signer = resolver.resolve(&[], &[SCHEME]).unwrap().key.choose_scheme(&[SCHEME]);
  card.card().sign_gives.push_back(Code::CHV_BLOCKED);
  let rustls::Error::Other(error) = signer.unwrap().sign(b"handshake").unwrap_err() else {
    panic!("not an error of another crate");
  };
  let error = error.0.downcast_ref::<TokenError>().unwrap();
  assert_eq!(error.kind, TokenErrorKind::PinLocked);
  assert!(
    error.to_string().contains("0x8010006C (SCARD_W_CHV_BLOCKED)"),
    "{error}"
  );
}

#[test]
fn the_trial_of_pss_is_made_once_and_decides_the_version_of_tls() {
  let versions = |resolver: &Arc<dyn ResolvesClientCert>| protocol_versions(resolver.as_ref()).len();
  let card = FakeCard::with_rsa();
  for _ in 0..3 {
    assert_eq!(versions(&resolver(&card).unwrap()), DEFAULT_VERSIONS.len());
  }
  assert_eq!(card.card().signed_for, [SignatureScheme::RSA_PSS_SHA256]);

  let card = FakeCard::with_rsa();
  card.card().pss_gives = Some(Code::UNSUPPORTED_FEATURE);
  for _ in 0..3 {
    let resolver = resolver(&card).unwrap();
    assert_eq!(versions(&resolver), 1);
    let config = || client_config(Arc::clone(&resolver), true).unwrap();
    sign_in_with(config(), &card.ca, |_| {}).unwrap();
    assert!(sign_in_with(config(), &card.ca, only(SslVersion::TLS1_3)).is_err());
  }
  assert_eq!(card.card().signed_for, [SignatureScheme::RSA_PKCS1_SHA256; 3]);
  assert_eq!(card.card().asked, 4, "one trial and three signatures");

  // This card looks at the PIN each time, also when it cannot sign that way.
  let card = FakeCard::with_rsa();
  card.card().pss_gives = Some(Code::UNSUPPORTED_FEATURE);
  card.card().cache = PinCache::None;
  let config = client_config(resolver(&card).unwrap(), true).unwrap();
  sign_in_with(config, &card.ca, |_| {}).unwrap();
  assert_eq!(card.card().pins_given, 2);

  // Of this answer nobody knows whether the card looked at the PIN. The next connection
  // needs no trial, and signs.
  let card = FakeCard::with_rsa();
  card.card().pss_gives = Some(Code::BAD_FLAGS);
  card.card().cache = PinCache::None;
  let sign_in = |resolver| sign_in_with(client_config(resolver, true).unwrap(), &card.ca, |_| {});
  assert!(sign_in(resolver(&card).unwrap()).is_err());
  assert_eq!(card.card().pins_given, 1);
  sign_in(resolver(&card).unwrap()).unwrap();
  assert_eq!(card.card().pins_given, 2);

  // Nobody knows whether this PIN is right, so nothing more goes to the card.
  let card = FakeCard::with_rsa();
  card.card().pss_gives = Some(Code::INTERNAL_ERROR);
  assert_eq!(resolver(&card).unwrap_err().kind, TokenErrorKind::PinRejected);
  let card = card.card();
  assert_eq!((card.pins_given, card.asked), (1, 1));
}

#[test]
fn no_pin_is_shown_by_an_error_a_log_line_or_debug() {
  let card = FakeCard::new();
  let (shown, lines) = logged(|| {
    let identity = card.identity("the-card-in-the-log", FakeCard::PIN);
    let resolver = identity.client_cert_resolver().unwrap();
    let mut shown = vec![format!("{identity:?} {resolver:?}")];
    let certified = resolver.resolve(&[], &[SCHEME]).unwrap();
    let signer = certified.key.choose_scheme(&[SCHEME]).unwrap();
    shown.push(format!("{:?} {signer:?}", certified.key));
    let key = ready(&card);
    sign(&key).unwrap();
    for code in [Code::NOT_AUTHENTICATED, Code::SILENT_CONTEXT, Code::WRONG_CHV] {
      card.card().sign_gives.push_back(code);
      if let Err(error) = key.sign(SCHEME, b"handshake") {
        shown.push(format!("{error} {error:?}"));
      }
    }
    // Its process ends when it gets the PIN.
    let ends = remote_of(Duration::from_secs(60), |mut from, mut to| {
      for answer in [None, Some(wire::cache(Ok(PinCache::Normal)))] {
        let message = wire::read(&mut from).unwrap().unwrap();
        let (number, _) = Question::read(&message).unwrap();
        if let Some(cache) = answer {
          to.write_all(&wire::answer(number, Ok(&cache)).unwrap()).unwrap();
        }
      }
      let _ = wire::read(&mut from);
    });
    let ends = CardKey::new(ends, &card.chain()[0], FakeCard::PIN).unwrap();
    let error = ends.sign(SCHEME, b"handshake").unwrap_err();
    shown.push(format!("{error} {error:?}"));
    shown
  });
  assert!(
    lines.iter().any(|line| line.contains("SCARD_W_CARD_NOT_AUTHENTICATED")),
    "{lines:?}"
  );
  assert!(lines.iter().any(|line| line.contains("its process ended")), "{lines:?}");
  for text in shown.iter().chain(&lines) {
    assert!(!text.contains(FakeCard::PIN), "{text}");
  }
}

#[cfg(windows)]
mod windows {
  use super::*;
  use crate::testing::{Issued, issue};

  fn client(algorithm: Algorithm) -> (SoftwareKey, X509, Issued) {
    let ca = issue("ca", (-1, 1), None, true);
    let key = SoftwareKey::new(algorithm).unwrap();
    let certificate = certify(&key.public_key(), "client", (-1, 1), &ca);
    (key, certificate, ca)
  }

  /// The calls for `key` at the other end of two pipes.
  fn remote(key: SoftwareKey) -> Remote {
    remote_of(Duration::from_secs(60), move |from, to| {
      serve::serve_over(from, to, |_, _| Some(key.clone())).unwrap();
    })
  }

  /// The provider for smart cards itself, as far as it goes without a card: it opens, and
  /// then looks for a key. Elsewhere a card can be in the reader of whoever runs the tests.
  #[test]
  fn the_provider_for_smart_cards_takes_the_flags_to_open_and_misses_the_card() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
      return;
    }
    let (_, certificate, _) = client(Algorithm::Rsa);
    let card = SmartCard::new("a-key-that-no-card-has", &certificate.to_der().unwrap()).unwrap();
    let (told, looked) = mpsc::channel();
    thread::spawn(move || told.send(look_at(&card)));
    // GitHub shows it with the job. `eprintln!` is not seen of a test that passes.
    let say = |what: &str| writeln!(io::stderr(), "\n::notice::The provider for smart cards {what}").unwrap();
    // A service that Windows is slow to start says nothing of the flags.
    let Ok(looked) = looked.recv_timeout(Duration::from_secs(60)) else {
      return say("did not answer in time, so its flags were not tested");
    };
    let failure = looked.unwrap_err();
    say(&format!("without a card: {failure}"));
    assert_ne!(failure.code, Code::BAD_FLAGS, "{failure}");
    // Or a tunnel goes on without its card.
    assert!(failure.call != Call::OpenKey || failure.is_without_card(), "{failure}");
  }

  #[test]
  fn keys_of_windows_sign_for_every_scheme() {
    use SignatureScheme as S;
    let rsa = [
      S::RSA_PSS_SHA256,
      S::RSA_PSS_SHA384,
      S::RSA_PSS_SHA512,
      S::RSA_PKCS1_SHA256,
      S::RSA_PKCS1_SHA384,
      S::RSA_PKCS1_SHA512,
    ];
    let ecdsa = [
      S::ECDSA_NISTP256_SHA256,
      S::ECDSA_NISTP384_SHA384,
      S::ECDSA_NISTP521_SHA512,
    ];
    for (algorithm, schemes) in [
      (Algorithm::Rsa, &rsa[..]),
      (Algorithm::P256, &ecdsa),
      (Algorithm::P384, &ecdsa),
    ] {
      let (key, certificate, _) = client(algorithm);
      let key = CardKey::new(remote(key), &certificate.to_der().unwrap(), "any").unwrap();
      for scheme in schemes {
        let signature = key.sign(*scheme, b"handshake").unwrap();
        let what = format!("{algorithm:?}, {scheme:?}");
        assert!(verifies(&certificate, *scheme, b"handshake", &signature), "{what}");
        assert!(!verifies(&certificate, *scheme, b"another", &signature), "{what}");
      }
      assert_eq!(key.signs_pss(), Ok(true));
    }
  }

  #[test]
  fn keys_of_windows_sign_in_with_both_versions_of_tls() {
    for algorithm in [Algorithm::Rsa, Algorithm::P256, Algorithm::P384] {
      let (key, certificate, ca) = client(algorithm);
      let der = certificate.to_der().unwrap();
      let key = CardKey::new(remote(key), &der, "any").unwrap();
      let resolver = key.resolver(vec![der.clone().into()]).unwrap();
      for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
        let config = client_config(Arc::clone(&resolver), true).unwrap();
        let seen = sign_in_with(config, &ca, only(version))
          .unwrap_or_else(|error| panic!("{algorithm:?}, {version:?}: {error}"));
        assert_eq!((seen.version, &seen.certificates[..]), (version, &[der.clone()][..]));
      }
    }
  }
}
