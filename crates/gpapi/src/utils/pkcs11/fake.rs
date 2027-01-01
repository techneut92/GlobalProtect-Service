//! A token in memory that does what a PKCS#11 module does for the signer, in
//! software, and keeps count of it.

use std::{
  cell::{Cell, RefCell},
  collections::VecDeque,
  ffi::c_ulong,
  mem,
  sync::{Arc, Mutex, MutexGuard, PoisonError},
  thread,
  time::{Duration, Instant},
};

use cryptoki::{
  context::Function,
  error::{Error, Result as Pkcs11Result, RvError},
  mechanism::{Mechanism, MechanismType, rsa::PkcsPssParams},
  object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle},
  session::UserType,
  slot::Slot,
  types::AuthPin,
};
use openssl::{
  ec::{EcGroup, EcKey},
  ecdsa::EcdsaSig,
  hash::MessageDigest,
  md::Md,
  nid::Nid,
  pkey::{Id, PKey, Private},
  pkey_ctx::PkeyCtx,
  rsa::{Padding, Rsa},
  sign::{RsaPssSaltlen, Signer},
  x509::X509Ref,
};
use secrecy::ExposeSecret;

use super::{
  TokenError, TokenId, parse_pkcs11_uri,
  signer::Mechanisms,
  token::{OpenToken, Reader, TokenSession},
};
use crate::testing::issue;

pub(super) struct Object {
  class: ObjectClass,
  attributes: Vec<Attribute>,
  key: Option<PKey<Private>>,
}

impl Object {
  pub(super) fn certificate(certificate: &X509Ref, id: &[u8], label: &str) -> Self {
    Self {
      class: ObjectClass::CERTIFICATE,
      attributes: vec![
        Attribute::Id(id.to_vec()),
        Attribute::Label(label.into()),
        Attribute::Subject(certificate.subject_name().to_der().unwrap()),
        Attribute::Value(certificate.to_der().unwrap()),
      ],
      key: None,
    }
  }

  pub(super) fn key(key: &PKey<Private>, id: &[u8], label: &str) -> Self {
    let key_type = match key.id() {
      Id::RSA => KeyType::RSA,
      Id::EC => KeyType::EC,
      _ => KeyType::EC_EDWARDS,
    };
    let mut attributes = vec![
      Attribute::Id(id.to_vec()),
      Attribute::Label(label.into()),
      Attribute::KeyType(key_type),
    ];
    if let Ok(rsa) = key.rsa() {
      // With the zero in front that some tokens put there.
      attributes.push(Attribute::Modulus([vec![0], rsa.n().to_vec()].concat()));
    }
    Self {
      class: ObjectClass::PRIVATE_KEY,
      attributes,
      key: Some(key.clone()),
    }
  }

  pub(super) fn with(mut self, attribute: Attribute) -> Self {
    self.without(attribute.attribute_type());
    self.attributes.push(attribute);
    self
  }

  pub(super) fn without(&mut self, attribute: AttributeType) {
    self.attributes.retain(|own| own.attribute_type() != attribute);
  }

  /// Whether it is seen only after a login.
  fn is_private(&self) -> bool {
    self.key.is_some() || self.attributes.contains(&Attribute::Private(true))
  }

  fn always_authenticates(&self) -> bool {
    self.attributes.contains(&Attribute::AlwaysAuthenticate(true))
  }
}

pub(super) struct Card {
  pub(super) id: TokenId,
  /// Without one the token needs no login.
  pub(super) pin: Option<String>,
  pub(super) mechanisms: Vec<MechanismType>,
  /// The ones it says it has, when those are not the ones it has.
  pub(super) says: Option<Vec<MechanismType>>,
  pub(super) objects: Vec<Object>,
  /// What a new session on it gives, when it gives none.
  pub(super) open_gives: Option<RvError>,
  /// What a login for one signature gives, when it is not the PIN's answer.
  pub(super) context_login_gives: Option<RvError>,
  /// What every signature gives, when it is none.
  pub(super) sign_gives: Option<RvError>,
  /// What a session of an earlier insertion gives.
  lost_gives: RvError,
  /// Whether it takes a message in parts, as C_SignUpdate gives it.
  pub(super) multi_part: bool,
  present: bool,
  /// The sessions of an earlier insertion are gone.
  insertion: u32,
  pub(super) logged_in: bool,
  /// Every login it was asked for, one that it had already included.
  logins: usize,
  /// Every PIN that was tried, and whether for one signature.
  pub(super) pins_tried: Vec<(String, bool)>,
  pub(super) signed_with: Vec<MechanismType>,
  signing: usize,
  pub(super) most_at_once: usize,
}

/// The readers, each with a card in it.
#[derive(Clone)]
pub(super) struct FakeReader {
  cards: Vec<Arc<Mutex<Card>>>,
  pub(super) view: Arc<Mutex<View>>,
}

/// What the module shows of the readers. The time goes on only while a look waits, and no test waits
/// for that.
pub(super) struct View {
  start: Instant,
  pub(super) waited: Duration,
  /// How long the next lists of the tokens take, one after the other. All others take no time.
  pub(super) lists_take: VecDeque<Duration>,
  /// What every list of the tokens gives, when it is none.
  pub(super) lists_give: Option<RvError>,
  /// Its card service went away, so it shows no card until it begins anew.
  is_over: bool,
  /// It shows no card before then.
  shows_at: Duration,
  /// How long the card service takes to start.
  starts_in: Duration,
  pub(super) renewals: usize,
}

impl Default for View {
  fn default() -> Self {
    Self {
      start: Instant::now(),
      waited: Duration::ZERO,
      lists_take: VecDeque::new(),
      lists_give: None,
      is_over: false,
      shows_at: Duration::ZERO,
      starts_in: Duration::ZERO,
      renewals: 0,
    }
  }
}

/// Every mechanism the signer knows, where the token hashes.
pub(super) const HASHING: [MechanismType; 10] = [
  MechanismType::SHA256_RSA_PKCS_PSS,
  MechanismType::SHA384_RSA_PKCS_PSS,
  MechanismType::SHA512_RSA_PKCS_PSS,
  MechanismType::SHA256_RSA_PKCS,
  MechanismType::SHA384_RSA_PKCS,
  MechanismType::SHA512_RSA_PKCS,
  MechanismType::ECDSA_SHA256,
  MechanismType::ECDSA_SHA384,
  MechanismType::ECDSA_SHA512,
  MechanismType::EDDSA,
];
/// The same signatures from a token that gets a digest.
pub(super) const DIGESTS: [MechanismType; 4] = [
  MechanismType::RSA_PKCS_PSS,
  MechanismType::RSA_PKCS,
  MechanismType::ECDSA,
  MechanismType::EDDSA,
];
pub(super) const PIN: &str = "S3cr3t-PIN-4711";

impl FakeReader {
  /// A card with `objects`, [`PIN`] and every mechanism.
  pub(super) fn new(objects: Vec<Object>) -> Self {
    let mut serial = [0; 8];
    openssl::rand::rand_bytes(&mut serial).unwrap();
    let serial = u64::from_be_bytes(serial).to_string();
    let card = Card {
      id: TokenId(["test", "fake", &serial, "PIV"].map(str::to_string)),
      pin: Some(PIN.to_string()),
      mechanisms: [&HASHING[..], &DIGESTS[..]].concat(),
      says: None,
      objects,
      open_gives: None,
      context_login_gives: None,
      sign_gives: None,
      lost_gives: RvError::SessionHandleInvalid,
      multi_part: true,
      present: true,
      insertion: 0,
      logged_in: false,
      logins: 0,
      pins_tried: Vec::new(),
      signed_with: Vec::new(),
      signing: 0,
      most_at_once: 0,
    };
    Self {
      cards: vec![Arc::new(Mutex::new(card))],
      view: Arc::default(),
    }
  }

  /// These readers and then those of `others`.
  pub(super) fn beside(&self, others: &Self) -> Self {
    Self {
      cards: [&self.cards[..], &others.cards].concat(),
      view: Arc::default(),
    }
  }

  /// The card in the first reader.
  pub(super) fn card(&self) -> MutexGuard<'_, Card> {
    self.cards[0].lock().unwrap()
  }

  pub(super) fn view(&self) -> MutexGuard<'_, View> {
    self.view.lock().unwrap()
  }

  /// Pull the card, which ends its sessions and its login.
  pub(super) fn pull(&self) {
    let mut card = self.card();
    card.present = false;
    card.end();
  }

  pub(super) fn put_back(&self) {
    self.card().present = true;
  }

  /// The module shows the cards only after `time`.
  pub(super) fn shows_after(&self, time: Duration) {
    let mut view = self.view();
    view.shows_at = view.waited + time;
  }

  /// The tokens that the module shows now.
  fn shown(&self) -> Vec<(Slot, TokenId)> {
    let shows = {
      let view = self.view();
      !view.is_over && view.waited >= view.shows_at
    };
    let mut tokens = Vec::new();
    for (slot, card) in self.cards.iter().enumerate() {
      let mut card = card.lock().unwrap();
      card.lost_gives = RvError::SessionHandleInvalid;
      if shows && card.present {
        tokens.push((Slot::try_from(slot as u64).unwrap(), card.id.clone()));
      }
    }
    tokens
  }

  /// The card service goes away and takes `starts_in` when it is needed again. Until the module looks
  /// for the cards, a session of before gives `gives`.
  pub(super) fn service_ends(&self, starts_in: Duration, gives: RvError) {
    for card in &self.cards {
      let mut card = card.lock().unwrap();
      card.end();
      card.lost_gives = gives;
    }
    let mut view = self.view();
    view.is_over = true;
    view.starts_in = starts_in;
  }
}

impl Card {
  /// The end of its sessions and its login.
  fn end(&mut self) {
    self.logged_in = false;
    self.insertion += 1;
  }
}

/// Every card a test of this process inserted, also those taken out again: a
/// late use of their URIs must not reach the module either.
static TEST_CARDS: Mutex<Vec<FakeReader>> = Mutex::new(Vec::new());

/// The reader of the test's card with the serial number in `uri`. It goes
/// before the module, which a test must not load: it could reach a real card.
pub(super) fn reader_of(uri: &str) -> Option<FakeReader> {
  let [_, _, serial, _] = parse_pkcs11_uri(uri).ok()?.token.0;
  let serial = serial?;
  let cards = TEST_CARDS.lock().unwrap_or_else(PoisonError::into_inner);
  cards.iter().find(|card| card.card().id.0[2] == serial).cloned()
}

/// A smart card in memory with a client certificate, for tests of all that
/// signs in with one: its URI opens it everywhere in this process, in the
/// place of the PKCS#11 module. A drop takes it out of the reader.
pub struct TestCard(FakeReader);

impl TestCard {
  /// What it takes until [`change_pin`](Self::change_pin).
  pub const PIN: &str = PIN;

  pub fn insert() -> Self {
    let client = issue("client", (-1, 1), None, false);
    let reader = FakeReader::new(vec![
      Object::certificate(&client.cert, &[1], "client"),
      Object::key(&client.key, &[1], "client"),
    ]);
    let mut cards = TEST_CARDS.lock().unwrap_or_else(PoisonError::into_inner);
    cards.push(reader.clone());
    Self(reader)
  }

  pub fn uri(&self) -> String {
    format!("pkcs11:serial={};object=client", self.0.card().id.0[2])
  }

  /// Refuse [`PIN`](Self::PIN) from now on, and end the login made with it.
  pub fn change_pin(&self) {
    let mut card = self.0.card();
    card.pin = Some("another".to_string());
    card.logged_in = false;
  }

  /// Take it out of its reader.
  pub fn pull(&self) {
    self.0.pull();
  }

  /// The card service of the system goes away, and starts when it is needed again. The module does not
  /// see the card any more until it begins anew.
  pub fn service_ends(&self) {
    self.0.service_ends(Duration::from_millis(500), RvError::GeneralError);
  }

  /// How long all looks for it waited together. In a test nobody waits for that.
  pub fn waited(&self) -> Duration {
    self.0.view().waited
  }

  /// How often it was asked for a login, one that it had already included.
  pub fn logins(&self) -> usize {
    self.0.card().logins
  }

  /// How often it was given a PIN: once for each login that it did not have.
  pub fn pins_given(&self) -> usize {
    self.0.card().pins_tried.len()
  }
}

impl Drop for TestCard {
  fn drop(&mut self) {
    self.0.pull();
  }
}

impl Reader for FakeReader {
  type Session = FakeSession;

  fn tokens(&self) -> Result<Vec<(Slot, TokenId)>, TokenError> {
    {
      let mut view = self.view();
      let takes = view.lists_take.pop_front().unwrap_or_default();
      view.waited += takes;
      if let Some(rv) = view.lists_give {
        return refused(rv, Function::GetSlotList).map_err(TokenError::from);
      }
    }
    Ok(self.shown())
  }

  fn renew(&self) -> Result<bool, TokenError> {
    if !self.shown().is_empty() {
      return Ok(false);
    }
    for card in &self.cards {
      card.lock().unwrap().end();
    }
    let mut view = self.view();
    view.renewals += 1;
    if mem::take(&mut view.is_over) {
      view.shows_at = view.waited + view.starts_in;
    }
    Ok(true)
  }

  fn now(&self) -> Instant {
    let view = self.view();
    view.start + view.waited
  }

  fn sleep(&self, time: Duration) {
    self.view().waited += time;
  }

  fn open(&self, slot: Slot) -> Result<OpenToken<FakeSession>, TokenError> {
    let shared = &self.cards[slot.id() as usize];
    let card = shared.lock().unwrap();
    let absent = (!card.present).then_some(RvError::TokenNotPresent);
    if let Some(rv) = absent.or(card.open_gives) {
      return refused(rv, Function::OpenSession).map_err(TokenError::from);
    }
    let says = card.says.as_ref().unwrap_or(&card.mechanisms);
    Ok(OpenToken {
      session: FakeSession {
        card: Arc::clone(shared),
        insertion: card.insertion,
        operation: RefCell::new(None),
        logged_in_for_one: Cell::new(false),
      },
      id: card.id.clone(),
      login_required: card.pin.is_some(),
      mechanisms: Mechanisms::ask(|mechanism| says.contains(&mechanism).then_some(true)),
    })
  }
}

struct Operation {
  key: ObjectHandle,
  mechanism: MechanismType,
  pss: Option<PkcsPssParams>,
  data: Vec<u8>,
}

pub(super) struct FakeSession {
  card: Arc<Mutex<Card>>,
  insertion: u32,
  operation: RefCell<Option<Operation>>,
  logged_in_for_one: Cell<bool>,
}

fn refused<T>(rv: RvError, function: Function) -> Pkcs11Result<T> {
  Err(Error::Pkcs11(rv, function))
}

impl FakeSession {
  /// The card, while this session is open on it.
  fn card(&self, function: Function) -> Pkcs11Result<MutexGuard<'_, Card>> {
    let card = self.card.lock().unwrap();
    if !card.present || card.insertion != self.insertion {
      return refused(card.lost_gives, function);
    }
    Ok(card)
  }
}

fn handle(index: usize) -> ObjectHandle {
  // SAFETY: a handle of this fake, which only gives it back to the fake.
  unsafe { ObjectHandle::new_from_raw(index as c_ulong + 1) }
}

fn index(object: ObjectHandle) -> usize {
  object.handle() as usize - 1
}

impl TokenSession for FakeSession {
  fn login(&self, user: UserType, pin: &AuthPin) -> Pkcs11Result<()> {
    let mut card = self.card(Function::Login)?;
    card.logins += 1;
    let for_one = matches!(user, UserType::ContextSpecific);
    if for_one && let Some(rv) = card.context_login_gives {
      return refused(rv, Function::Login);
    }
    if for_one && self.operation.borrow().is_none() {
      return refused(RvError::OperationNotInitialized, Function::Login);
    }
    if !for_one && card.logged_in {
      return refused(RvError::UserAlreadyLoggedIn, Function::Login);
    }
    card.pins_tried.push((pin.expose_secret().to_string(), for_one));
    if card.pin.as_deref() != Some(pin.expose_secret()) {
      return refused(RvError::PinIncorrect, Function::Login);
    }
    if for_one {
      self.logged_in_for_one.set(true);
    } else {
      card.logged_in = true;
    }
    Ok(())
  }

  fn find_objects(&self, template: &[Attribute]) -> Pkcs11Result<Vec<ObjectHandle>> {
    let card = self.card(Function::FindObjects)?;
    let visible = card.logged_in || card.pin.is_none();
    let found = card.objects.iter().enumerate().filter(|(_, object)| {
      template.iter().all(|wanted| match wanted {
        Attribute::Class(class) => *class == object.class,
        wanted => object.attributes.contains(wanted),
      }) && (visible || !object.is_private())
    });
    Ok(found.map(|(index, _)| handle(index)).collect())
  }

  fn get_attributes(&self, object: ObjectHandle, types: &[AttributeType]) -> Pkcs11Result<Vec<Attribute>> {
    let card = self.card(Function::GetAttributeValue)?;
    let attributes = &card.objects[index(object)].attributes;
    Ok(
      types
        .iter()
        .filter_map(|wanted| attributes.iter().find(|own| own.attribute_type() == *wanted))
        .cloned()
        .collect(),
    )
  }

  fn sign(&self, mechanism: &Mechanism, key: ObjectHandle, data: &[u8]) -> Pkcs11Result<Vec<u8>> {
    self.sign_init(mechanism, key)?;
    if let Some(operation) = &mut *self.operation.borrow_mut() {
      operation.data = data.to_vec();
    }
    self.sign_final()
  }

  fn sign_init(&self, mechanism: &Mechanism, key: ObjectHandle) -> Pkcs11Result<()> {
    let card = self.card(Function::SignInit)?;
    if self.operation.borrow().is_some() {
      return refused(RvError::OperationActive, Function::SignInit);
    }
    if !card.mechanisms.contains(&mechanism.mechanism_type()) {
      return refused(RvError::MechanismInvalid, Function::SignInit);
    }
    let pss = match mechanism {
      Mechanism::RsaPkcsPss(pss)
      | Mechanism::Sha256RsaPkcsPss(pss)
      | Mechanism::Sha384RsaPkcsPss(pss)
      | Mechanism::Sha512RsaPkcsPss(pss) => Some(*pss),
      _ => None,
    };
    self.operation.replace(Some(Operation {
      key,
      mechanism: mechanism.mechanism_type(),
      pss,
      data: Vec::new(),
    }));
    Ok(())
  }

  fn sign_update(&self, data: &[u8]) -> Pkcs11Result<()> {
    if !self.card(Function::SignUpdate)?.multi_part {
      return refused(RvError::FunctionNotSupported, Function::SignUpdate);
    }
    match &mut *self.operation.borrow_mut() {
      Some(operation) => operation.data.extend(data),
      None => return refused(RvError::OperationNotInitialized, Function::SignUpdate),
    }
    Ok(())
  }

  fn sign_final(&self) -> Pkcs11Result<Vec<u8>> {
    let Some(operation) = self.operation.take() else {
      return refused(RvError::OperationNotInitialized, Function::SignFinal);
    };
    {
      let mut card = self.card(Function::SignFinal)?;
      let object = &card.objects[index(operation.key)];
      let enforced = object.always_authenticates() && card.context_login_gives.is_none();
      if (enforced && !self.logged_in_for_one.take()) || !(card.logged_in || card.pin.is_none()) {
        return refused(RvError::UserNotLoggedIn, Function::SignFinal);
      }
      if let Some(rv) = card.sign_gives {
        return refused(rv, Function::SignFinal);
      }
      card.signing += 1;
      card.most_at_once = card.most_at_once.max(card.signing);
    }
    thread::yield_now();
    let mut card = self.card.lock().unwrap();
    card.signing -= 1;
    card.signed_with.push(operation.mechanism);
    let key = card.objects[index(operation.key)].key.as_ref().unwrap();
    match signature(key, &operation) {
      Some(signature) => Ok(signature),
      None => refused(RvError::KeyTypeInconsistent, Function::SignFinal),
    }
  }
}

/// What the token gives for `operation`, or nothing for a key of another kind.
fn signature(key: &PKey<Private>, operation: &Operation) -> Option<Vec<u8>> {
  use MechanismType as M;
  let data = &operation.data;
  let digest = match operation.mechanism {
    M::SHA256_RSA_PKCS_PSS | M::SHA256_RSA_PKCS | M::ECDSA_SHA256 => Some(MessageDigest::sha256()),
    M::SHA384_RSA_PKCS_PSS | M::SHA384_RSA_PKCS | M::ECDSA_SHA384 => Some(MessageDigest::sha384()),
    M::SHA512_RSA_PKCS_PSS | M::SHA512_RSA_PKCS | M::ECDSA_SHA512 => Some(MessageDigest::sha512()),
    _ => None,
  };
  let input = match digest {
    Some(digest) => openssl::hash::hash(digest, data).unwrap().to_vec(),
    None => data.clone(),
  };
  match (key.id(), operation.mechanism) {
    (Id::RSA, M::SHA256_RSA_PKCS_PSS | M::SHA384_RSA_PKCS_PSS | M::SHA512_RSA_PKCS_PSS | M::RSA_PKCS_PSS) => {
      // The hash is the one the parameters name, as in a module.
      let pss = operation.pss?;
      let hash = if pss.hash_alg == M::SHA256 {
        Md::sha256()
      } else if pss.hash_alg == M::SHA384 {
        Md::sha384()
      } else {
        Md::sha512()
      };
      let mut signer = PkeyCtx::new(key).unwrap();
      signer.sign_init().unwrap();
      signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
      signer.set_signature_md(hash).unwrap();
      signer.set_rsa_mgf1_md(hash).unwrap();
      let salt = usize::from(pss.s_len) as i32;
      signer.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt)).unwrap();
      let mut signature = Vec::new();
      signer.sign_to_vec(&input, &mut signature).unwrap();
      Some(signature)
    }
    (Id::RSA, M::RSA_PKCS) => {
      let rsa = key.rsa().unwrap();
      let mut signature = vec![0; rsa.size() as usize];
      rsa.private_encrypt(data, &mut signature, Padding::PKCS1).unwrap();
      Some(signature)
    }
    (Id::RSA, M::SHA256_RSA_PKCS | M::SHA384_RSA_PKCS | M::SHA512_RSA_PKCS) => {
      let mut signer = Signer::new(digest?, key).unwrap();
      Some(signer.sign_oneshot_to_vec(data).unwrap())
    }
    (Id::EC, M::ECDSA | M::ECDSA_SHA256 | M::ECDSA_SHA384 | M::ECDSA_SHA512) => {
      let ec = key.ec_key().unwrap();
      let length = ec.group().degree().div_ceil(8) as i32;
      if digest.is_none() && data.len() > length as usize {
        return None;
      }
      let signature = EcdsaSig::sign(&input, &ec).unwrap();
      let mut raw = signature.r().to_vec_padded(length).unwrap();
      raw.extend(signature.s().to_vec_padded(length).unwrap());
      Some(raw)
    }
    (Id::ED25519, M::EDDSA) => {
      let mut signer = Signer::new_without_digest(key).unwrap();
      Some(signer.sign_oneshot_to_vec(data).unwrap())
    }
    _ => None,
  }
}

pub(super) fn rsa() -> PKey<Private> {
  PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

pub(super) fn ec(curve: Nid) -> PKey<Private> {
  let group = EcGroup::from_curve_name(curve).unwrap();
  PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}
