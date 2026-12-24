//! The rule about a refused PIN, on a card in memory, and on Windows signatures
//! by keys of CNG that are not stored. No test reaches a card, a reader or the
//! certificates of the user.

use std::sync::{
  Barrier,
  atomic::{AtomicUsize, Ordering},
};

use rustls::DEFAULT_VERSIONS;

use super::{fake::Card, *};
use crate::{
  test_support::{logged, only, sign_in_with},
  testing::{certify, issue_for, verifies},
  utils::pkcs11::{client_config, protocol_versions},
};
use openssl::{
  bn::BigNum,
  pkey::{PKey, Public},
  rsa::Rsa,
  ssl::SslVersion,
};

const SCHEME: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;
/// Numbers that no text has by accident.
const USER: u32 = 424_242;
const ANOTHER: u32 = 535_353;

fn open(card: &FakeCard, pin: &str) -> Result<CardKey<FakeCard>, TokenError> {
  open_for(USER, card, pin)
}

fn open_for(user: u32, card: &FakeCard, pin: &str) -> Result<CardKey<FakeCard>, TokenError> {
  open_with(&card.chain()[0], user, card, pin)
}

/// `leaf` is the certificate as the request has it.
fn open_with(leaf: &[u8], user: u32, card: &FakeCard, pin: &str) -> Result<CardKey<FakeCard>, TokenError> {
  CardKey::open(card.clone(), leaf, pin, user)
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
  client_cert_resolver(card.clone(), card.chain(), FakeCard::PIN, USER)
}

/// Windows holds on to a card for a moment only. A PIN from before that is gone
/// at the handshake, however right it was.
#[test]
fn the_card_gets_the_pin_with_the_first_signature_and_not_before() {
  for cache in [
    Some(PinCache::Normal),
    Some(PinCache::Timed(1)),
    Some(PinCache::None),
    None,
  ] {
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
  for (late, cache) in [
    (false, Some(PinCache::Normal)),
    (true, Some(PinCache::Normal)),
    (true, None),
    (false, Some(PinCache::None)),
  ] {
    let card = FakeCard::new();
    card.card().late = late;
    card.card().cache = cache;
    let what = format!("late: {late}, {cache:?}");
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
fn a_pin_that_was_changed_meanwhile_is_tried_once_by_every_key_together() {
  let card = FakeCard::new();
  let keys = [ready(&card), ready(&card), ready(&card)];
  keys.iter().for_each(|key| sign(key).unwrap());
  card.card().pin = "another".into();
  for key in keys.iter().chain(&keys) {
    assert_eq!(sign(key).unwrap_err().kind, TokenErrorKind::PinIncorrect);
  }
  assert_eq!(card.card().wrong_tries, 1);
  // A PIN that came after the refusal is another one.
  sign(&open(&card, "another").unwrap()).unwrap();
  assert!(sign(&keys[0]).is_err());
  assert_eq!(card.card().wrong_tries, 1);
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

/// How `user` is refused with `pin`, by this process and not by the card.
fn refused(user: u32, card: &FakeCard, pin: &str) -> TokenError {
  refused_with(&card.chain()[0], user, card, pin)
}

fn refused_with(leaf: &[u8], user: u32, card: &FakeCard, pin: &str) -> TokenError {
  let counted = || {
    let card = card.card();
    (card.pins_given, card.asked)
  };
  let before = counted();
  let error = open_with(leaf, user, card, pin).map(|_| ()).unwrap_err();
  assert_eq!(counted(), before, "the card had a part in it");
  error
}

/// Windows has the right PIN for this process by then, so a signature would say
/// nothing of the one that came with this request, perhaps of another user.
#[test]
fn another_pin_than_the_one_that_signed_is_refused_without_the_card() {
  let card = FakeCard::new();
  let first = ready(&card);
  let unknown = open(&card, "another-pin").map(|_| ());
  assert!(unknown.is_ok(), "nothing signed yet");
  sign(&first).unwrap();
  let error = refused(USER, &card, "another-pin");
  assert_eq!(error.kind, TokenErrorKind::TokenError);
  assert!(!error.to_string().contains("another-pin"), "{error}");
  sign(&ready(&card)).unwrap();
}

/// The card did not refuse it, so whoever keeps the PIN has to go on keeping it.
#[test]
fn a_changed_pin_is_no_refused_one_and_the_user_hears_what_to_do() {
  let card = FakeCard::new();
  let first = ready(&card);
  sign(&first).unwrap();
  card.card().pin = "a-new-pin".into();
  let error = refused(USER, &card, "a-new-pin");
  assert!(!error.kind.is_pin(), "{error}");
  assert!(error.to_string().ends_with("restart the computer"), "{error}");

  // Once the card refused the old one, the new one may go to it.
  assert!(sign(&first).unwrap_err().kind.is_pin());
  sign(&open(&card, "a-new-pin").unwrap()).unwrap();
}

/// Else a program finds the PIN here, with as many guesses as it likes.
#[test]
fn after_three_guesses_the_right_pin_gets_the_answer_of_a_wrong_one() {
  let card = FakeCard::new();
  let first = ready(&card);
  sign(&first).unwrap();
  let answers: Vec<_> = (0..50)
    .map(|guess| refused(USER, &card, &format!("guess-{guess}")))
    .collect();
  let right = refused(USER, &card, FakeCard::PIN);
  assert!(answers.iter().all(|answer| *answer == right), "{answers:?}");
  // What signs already goes on, and that opens nothing for a guess.
  sign(&first).unwrap();
  assert_eq!(refused(USER, &card, FakeCard::PIN), right);
  assert_eq!(refused(USER, &card, "guess"), right);
  assert_eq!(card.card().wrong_tries, 0);
}

#[test]
fn the_guesses_of_one_user_are_not_those_of_another() {
  let card = FakeCard::new();
  let name = "the-card-that-two-users-guess-at";
  card.insert(name);
  let sign_for = |user, pin| {
    let chain = card.chain().iter().map(|certificate| certificate.to_vec()).collect();
    let resolver = CardIdentity::new(name.into(), chain, pin, user).client_cert_resolver()?;
    let signer = resolver.resolve(&[], &[SCHEME]).unwrap().key.choose_scheme(&[SCHEME]);
    signer.unwrap().sign(b"handshake").unwrap();
    Ok::<_, TokenError>(())
  };
  sign_for(USER, FakeCard::PIN).unwrap();
  for _ in 0..5 {
    sign_for(ANOTHER, "guess").unwrap_err();
    sign_for(USER, FakeCard::PIN).unwrap();
  }
  let right = sign_for(ANOTHER, FakeCard::PIN).unwrap_err();
  assert_eq!(right, sign_for(ANOTHER, "guess").unwrap_err());
  sign_for(USER, FakeCard::PIN).unwrap();
}

/// The caller sends the certificate, so it can be any that fits the key.
#[test]
fn another_form_of_the_certificate_gets_no_new_guesses() {
  for named in [true, false] {
    let card = FakeCard::new();
    if !named {
      card.card().names = None;
    }
    let own = card.chain()[0].to_vec();
    let longer = [&own[..], &[0]].concat();
    let another = issue_for(card.client.key.clone(), "another", (-1, 1), None, false);
    let another = another.cert.to_der().unwrap();
    let first = ready(&card);
    sign(&first).unwrap();
    let answers = [&longer, &another, &longer, &another, &own].map(|leaf| refused_with(leaf, USER, &card, "guess"));
    for leaf in [&longer, &another, &own] {
      let right = refused_with(leaf, USER, &card, FakeCard::PIN);
      assert!(answers.iter().all(|answer| *answer == right), "{answers:?}");
      sign(&open_with(leaf, ANOTHER, &card, FakeCard::PIN).unwrap()).unwrap();
    }
    sign(&first).unwrap();
    assert_eq!(card.card().wrong_tries, 0);
  }
}

#[test]
fn all_keys_with_one_pin_share_its_guesses_and_other_pins_have_their_own() {
  let card = FakeCard::new();
  let second = card.with_another_key();
  sign(&ready(&card)).unwrap();
  let answer = refused(USER, &second, "guess");
  refused(USER, &card, "guess");
  refused(USER, &second, "guess");
  assert_eq!(refused(USER, &second, FakeCard::PIN), answer);
  assert_eq!(refused(USER, &card, FakeCard::PIN), answer);

  // Another PIN of this card, which that key has.
  let third = card.with_another_key();
  if let Some(names) = &mut third.card().names {
    names.id += 1;
  }
  third.card().pin = "the PIN for signatures".into();
  sign(&open(&third, "the PIN for signatures").unwrap()).unwrap();
}

/// Else such a moment would be good for new guesses.
#[test]
fn a_card_that_does_not_always_name_its_pin_keeps_the_guesses() {
  for named_first in [true, false] {
    let card = FakeCard::new();
    let names = card.card().names.clone();
    let name = |named: bool| card.card().names = names.clone().filter(|_| named);
    name(named_first);
    sign(&ready(&card)).unwrap();
    for named in [!named_first, named_first, !named_first] {
      name(named);
      refused(USER, &card, "guess");
    }
    refused(USER, &card, FakeCard::PIN);
  }
}

/// Such as when both wait for the card. Windows has the wrong PIN then.
#[test]
fn a_pin_that_came_before_a_refusal_does_not_go_to_the_card_after_it() {
  /// Before it opens the key, the other one signs.
  struct Behind(FakeCard, CardKey<FakeCard>);

  impl Calls for Behind {
    type Key = <FakeCard as Calls>::Key;

    fn open(&self) -> Result<Self::Key, Code> {
      let digest = Hash::Sha256.digest(b"handshake").unwrap();
      assert!(self.1.0.run(Some((SCHEME, &digest))).is_err());
      self.0.open()
    }

    fn pin_cache(&self, key: &Self::Key) -> Option<PinCache> {
      self.0.pin_cache(key)
    }

    fn card_pin(&self, key: &Self::Key) -> Option<CardPin> {
      self.0.card_pin(key)
    }

    fn give_pin(&self, key: &Self::Key, pin: &str) -> Result<(), Code> {
      self.0.give_pin(key, pin)
    }

    fn sign(&self, key: &Self::Key, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
      self.0.sign(key, scheme, digest)
    }
  }

  let card = FakeCard::new();
  let behind = Behind(card.clone(), open(&card, "wrong").unwrap());
  let error = CardKey::open(behind, &card.chain()[0], "wrong", USER)
    .map(|_| ())
    .unwrap_err();
  assert_eq!(error.kind, TokenErrorKind::PinIncorrect);
  let tries = |card: &Card| (card.pins_given, card.wrong_tries);
  assert_eq!(tries(&card.card()), (1, 1));
  sign(&ready(&card)).unwrap();
}

#[test]
fn a_signature_sets_the_guesses_of_its_user_back() {
  let card = FakeCard::new();
  sign(&ready(&card)).unwrap();
  let guess = |times| (0..times).for_each(|_| drop(refused(USER, &card, "guess")));
  for _ in 0..4 {
    guess(2);
    sign(&ready(&card)).unwrap();
  }
  // To open the key is no signature, and that of another user is none of this one.
  guess(2);
  drop(ready(&card));
  sign(&open_for(ANOTHER, &card, FakeCard::PIN).unwrap()).unwrap();
  guess(1);
  refused(USER, &card, FakeCard::PIN);
}

#[test]
fn guesses_at_the_same_time_count_as_those_one_after_another() {
  for _ in 0..50 {
    let card = FakeCard::new();
    sign(&ready(&card)).unwrap();
    let (start, answered) = (Barrier::new(8), AtomicUsize::new(0));
    thread::scope(|scope| {
      for _ in 0..8 {
        scope.spawn(|| {
          start.wait();
          assert!(open(&card, "guess").is_err());
          let before = answered.fetch_add(1, Ordering::SeqCst) + 1;
          let right = open(&card, FakeCard::PIN);
          assert!(before < 3 || right.is_err(), "{before} guesses were answered by then");
        });
      }
    });
    refused(USER, &card, FakeCard::PIN);
  }
}

/// Windows could sign for it with the PIN that it has by then. That one would be
/// taken for the right one from then on.
#[test]
fn a_guess_from_before_the_first_signature_does_not_go_on_after_it() {
  let card = FakeCard::new();
  let guesses = ["guess-1", "guess-2"].map(|pin| open(&card, pin).unwrap());
  let first = ready(&card);
  sign(&first).unwrap();
  let answer = refused(ANOTHER, &card, "guess");
  for guess in guesses.iter().cycle().take(6) {
    assert_eq!(sign(guess).unwrap_err(), answer);
  }
  assert_eq!(card.card().pins_given, 1);
  sign(&ready(&card)).unwrap();
}

/// Windows has the guess, and the card refused only that way to sign. After the
/// first signature Windows would sign for it with the other PIN.
#[test]
fn a_guess_that_no_signature_came_of_does_not_go_on_after_one() {
  let card = FakeCard::new();
  card.card().late = true;
  card.card().sign_gives = [Code::UNSUPPORTED_FEATURE].into();
  let guess = open(&card, "guess").unwrap();
  assert!(sign(&guess).unwrap_err().unsupported_algorithm().is_some());

  sign(&ready(&card)).unwrap();
  let answer = refused(ANOTHER, &card, "another guess");
  assert_eq!(sign(&guess).unwrap_err(), answer);
  sign(&ready(&card)).unwrap();
  assert_eq!(card.card().wrong_tries, 0);
}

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
    if says != Code::CANCELLED_BY_USER {
      assert_eq!(kinds[5], TokenErrorKind::PinRejected, "{says}");
    }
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
      (Code::CANCELLED_BY_USER, Some(K::TokenError), 1, false),
      (Code::SILENT_CONTEXT, Some(K::PinRejected), 1, false),
      (Code::NOT_AUTHENTICATED, Some(K::PinRejected), 1, false),
      (Code::PIN_CACHE_EXPIRED, Some(K::PinRejected), 1, false),
      (Code::UNSUPPORTED_FEATURE, Some(K::PinRejected), 1, false),
      (Code::SECURITY_VIOLATION, Some(K::PinRejected), 1, false),
      (Code(0x1234), Some(K::PinRejected), 1, false),
      (Code::REMOVED_CARD, Some(K::PinRejected), 1, false),
      (Code::RESET_CARD, Some(K::PinRejected), 1, false),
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
      (Code::CANCELLED_BY_USER, Some(K::TokenError), 1, false),
      (Code::UNSUPPORTED_FEATURE, Some(K::TokenError), 1, true),
      (Code::NOT_SUPPORTED, Some(K::TokenError), 1, true),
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
  card.card().cache = Some(PinCache::None);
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

#[test]
fn an_unknown_code_for_a_later_pin_is_a_refusal_too() {
  let card = FakeCard::new();
  card.card().cache = Some(PinCache::None);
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
  card.card().cache = Some(PinCache::AlwaysPrompt);
  let error = open(&card, FakeCard::PIN).err().unwrap();
  assert_eq!(error.kind, TokenErrorKind::TokenError);
  assert!(error.to_string().contains("in a window of its own"), "{error}");
  assert_eq!(card.card().pins_given, 0);
}

#[test]
fn a_pulled_card_is_missed_and_signs_again_when_it_is_back() {
  let card = FakeCard::new();
  let key = ready(&card);
  sign(&key).unwrap();
  card.pull();
  assert!(!card_present(card.clone()));
  for _ in 0..3 {
    assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::TokenRemoved);
  }
  assert_eq!(card.card().pins_given, 1);
  card.card().present = true;
  assert!(card_present(card.clone()));
  sign(&key).unwrap();
  assert_eq!(card.card().pins_given, 2);
  // Another card has no key by that name.
  card.card().sign_gives.push_back(Code::REMOVED_CARD);
  card.card().open_gives.push_back(Code::BAD_KEYSET);
  assert_eq!(sign(&key).unwrap_err().kind, TokenErrorKind::TokenRemoved);
  assert_eq!(card.card().pins_given, 2);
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
    (Code::BAD_PUBLIC_KEY, TokenErrorKind::TokenError),
    (Code(0x1234), TokenErrorKind::TokenError),
  ] {
    let card = FakeCard::new();
    card.card().open_gives.push_back(code);
    let error = open(&card, FakeCard::PIN).err().unwrap();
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

#[test]
fn every_call_is_made_one_at_a_time_on_one_thread() {
  let card = FakeCard::new();
  let keys = [ready(&card), ready(&card)];
  thread::scope(|scope| {
    for key in keys.iter().cycle().take(8) {
      scope.spawn(|| (0..5).for_each(|_| sign(key).unwrap()));
    }
  });
  // To close a key is a call too. Nobody waits for it, but the next call does.
  drop(keys);
  assert!(card_present(card.clone()));
  let card = card.card();
  assert_eq!(
    (card.signed_for.len(), card.most_at_once, card.threads.len()),
    (40, 1, 1)
  );
  assert_eq!((card.opened, card.closed), (3, 3));
  assert!(!card.threads.contains(&thread::current().id()));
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
  card.card().cache = Some(PinCache::None);
  let config = client_config(resolver(&card).unwrap(), true).unwrap();
  sign_in_with(config, &card.ca, |_| {}).unwrap();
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
  // The lines of the thread of the card are not caught, so this runs it here.
  let (shown, lines) = logged(|| {
    let resolver = resolver(&card).unwrap();
    let mut shown = vec![format!("{resolver:?}")];
    let certified = resolver.resolve(&[], &[SCHEME]).unwrap();
    let signer = certified.key.choose_scheme(&[SCHEME]).unwrap();
    shown.push(format!("{:?} {signer:?}", certified.key));
    let key = ready(&card);
    let others = [(); 4].map(|()| open(&card, "another-pin").unwrap());
    sign(&key).unwrap();
    for other in others {
      shown.push(format!("{:?}", other.0.run(None).unwrap_err()));
    }
    for code in [Code::NOT_AUTHENTICATED, Code::SILENT_CONTEXT, Code::WRONG_CHV] {
      card.card().sign_gives.push_back(code);
      let digest = Hash::Sha256.digest(b"handshake").unwrap();
      if let Err(error) = key.0.run(Some((SCHEME, &digest))) {
        shown.push(format!("{error} {error:?}"));
      }
    }
    shown
  });
  assert!(
    lines.iter().any(|line| line.contains("SCARD_W_CARD_NOT_AUTHENTICATED")),
    "{lines:?}"
  );
  assert!(lines.iter().any(|line| line.contains("3 other PINs")), "{lines:?}");
  for text in shown.iter().chain(&lines) {
    for secret in [FakeCard::PIN, "another-pin", &USER.to_string()] {
      assert!(!text.contains(secret), "{text}");
    }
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
      let key = CardKey::open(key, &certificate.to_der().unwrap(), "any", USER).unwrap();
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
      let resolver = client_cert_resolver(key, vec![der.clone().into()], "any", USER).unwrap();
      for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
        let config = client_config(Arc::clone(&resolver), true).unwrap();
        let seen = sign_in_with(config, &ca, only(version))
          .unwrap_or_else(|error| panic!("{algorithm:?}, {version:?}: {error}"));
        assert_eq!((seen.version, &seen.certificates[..]), (version, &[der.clone()][..]));
      }
    }
  }
}
