//! What the service and the process for its card say to each other. The PIN is
//! in it, so each message has one buffer that is wiped.
//!
//! A message is its length, its number and what it is about. The answer has the
//! number of its question. What does not fit in every byte is no message.

use std::io::{self, ErrorKind, Read};

use rustls::SignatureScheme;
use secrecy::zeroize::Zeroizing;

use super::{Call, Code, Failure, PinCache, PinPolicy};

/// Of what follows the length. The certificate is the longest thing in it.
const LONGEST: usize = 80 * 1024;
/// The number, and what kind of message it is.
const HEAD: usize = 5;

pub(super) type Message = Zeroizing<Vec<u8>>;

/// Of the service. A key has the number of the message that opened it. Outside of
/// tests it has no `Debug`, which would show the PIN.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) enum Question<'a> {
  /// The key that all the others are about. It is the first message, and only
  /// that, and has no answer.
  Card {
    container: &'a str,
    leaf: &'a [u8],
  },
  Open,
  GivePin {
    key: u32,
    pin: &'a str,
  },
  Sign {
    key: u32,
    scheme: SignatureScheme,
    digest: &'a [u8],
  },
  /// It has no answer.
  Close {
    key: u32,
  },
}

impl<'a> Question<'a> {
  /// Nothing when it is too long.
  pub(super) fn write(&self, number: u32) -> Option<Message> {
    match self {
      Self::Card { container, leaf } => {
        let length = u32::try_from(container.len()).ok()?;
        message(number, 0, &[&length.to_le_bytes(), container.as_bytes(), leaf])
      }
      Self::Open => message(number, 1, &[]),
      Self::GivePin { key, pin } => message(number, 2, &[&key.to_le_bytes(), pin.as_bytes()]),
      Self::Sign { key, scheme, digest } => {
        let scheme = u16::from(*scheme).to_le_bytes();
        message(number, 3, &[&key.to_le_bytes(), &scheme, digest])
      }
      Self::Close { key } => message(number, 4, &[&key.to_le_bytes()]),
    }
  }

  /// With its number.
  pub(super) fn read(message: &'a [u8]) -> Option<(u32, Self)> {
    let (number, kind, body) = parts(message)?;
    let question = match kind {
      0 => {
        let (length, body) = number_in(body)?;
        let (container, leaf) = body.split_at_checked(usize::try_from(length).ok()?)?;
        let container = str::from_utf8(container).ok()?;
        Self::Card { container, leaf }
      }
      1 if body.is_empty() => Self::Open,
      2 => {
        let (key, pin) = number_in(body)?;
        let pin = str::from_utf8(pin).ok()?;
        Self::GivePin { key, pin }
      }
      3 => {
        let (key, body) = number_in(body)?;
        let (scheme, digest) = body.split_first_chunk()?;
        let scheme = u16::from_le_bytes(*scheme).into();
        Self::Sign { key, scheme, digest }
      }
      4 => match number_in(body)? {
        (key, []) => Self::Close { key },
        _ => return None,
      },
      _ => return None,
    };
    Some((number, question))
  }
}

/// A failure has the place of its call in this.
const CALLS: [Call; 7] = [
  Call::Open,
  Call::Provider,
  Call::OpenKey,
  Call::ExportKey,
  Call::PinCache,
  Call::GivePin,
  Call::Sign,
];

/// The answer to the question `number`: what the call gave, or how it failed.
pub(super) fn answer(number: u32, result: Result<&[u8], Failure>) -> Option<Message> {
  match result {
    Ok(given) => message(number, 0, &[given]),
    Err(Failure { call, code }) => {
      let call = CALLS.iter().position(|known| *known == call)?;
      message(number, 1, &[&[u8::try_from(call).ok()?], &code.0.to_le_bytes()])
    }
  }
}

/// Nothing when it is no answer to the question `number`.
pub(super) fn read_answer(message: &[u8], number: u32) -> Option<Result<&[u8], Failure>> {
  match parts(message)? {
    (of, 0, given) if of == number => Some(Ok(given)),
    (of, 1, failure) if of == number => {
      let (call, code) = failure.split_first()?;
      let code = Code(i32::from_le_bytes(code.try_into().ok()?));
      Some(Err(CALLS.get(usize::from(*call))?.failed(code)))
    }
    _ => None,
  }
}

/// How long Windows keeps the PIN, or why that is not known, in the answer to
/// [`Question::Open`].
pub(super) fn cache(cache: PinPolicy) -> [u8; 5] {
  let (kind, number) = match cache {
    Err(code) => (0, code.0.cast_unsigned()),
    Ok(PinCache::Normal) => (1, 0),
    Ok(PinCache::Timed(seconds)) => (2, seconds),
    Ok(PinCache::None) => (3, 0),
    Ok(PinCache::AlwaysPrompt) => (4, 0),
  };
  let [a, b, c, d] = u32::to_le_bytes(number);
  [kind, a, b, c, d]
}

pub(super) fn read_cache(body: &[u8]) -> Option<PinPolicy> {
  let (kind, number) = body.split_first()?;
  match (kind, number_in(number)?) {
    (0, (code, [])) => Some(Err(Code(code.cast_signed()))),
    (1, (0, [])) => Some(Ok(PinCache::Normal)),
    (2, (seconds, [])) => Some(Ok(PinCache::Timed(seconds))),
    (3, (0, [])) => Some(Ok(PinCache::None)),
    (4, (0, [])) => Some(Ok(PinCache::AlwaysPrompt)),
    _ => None,
  }
}

/// The next message, without its length, or nothing at the end of `from`. `from`
/// may keep nothing of what it reads.
pub(super) fn read(from: &mut impl Read) -> io::Result<Option<Message>> {
  let mut length = [0; 4];
  loop {
    match from.read(&mut length[..1]) {
      Ok(0) => return Ok(None),
      Ok(_) => break,
      Err(error) if error.kind() == ErrorKind::Interrupted => {}
      Err(error) => return Err(error),
    }
  }
  from.read_exact(&mut length[1..])?;
  let length = u32::from_le_bytes(length) as usize;
  if !(HEAD..=LONGEST).contains(&length) {
    return Err(io::Error::new(ErrorKind::InvalidData, "no message has that length"));
  }
  let mut message = Zeroizing::new(vec![0; length]);
  from.read_exact(&mut message)?;
  Ok(Some(message))
}

fn message(number: u32, kind: u8, body: &[&[u8]]) -> Option<Message> {
  let length = HEAD + body.iter().map(|part| part.len()).sum::<usize>();
  let count = u32::try_from(length).ok().filter(|_| length <= LONGEST)?;
  // With all the room that it needs it never moves, so no copy stays.
  let mut message = Zeroizing::new(Vec::with_capacity(4 + length));
  message.extend_from_slice(&count.to_le_bytes());
  message.extend_from_slice(&number.to_le_bytes());
  message.push(kind);
  body.iter().for_each(|part| message.extend_from_slice(part));
  Some(message)
}

/// The number, the kind and the rest of a message.
fn parts(message: &[u8]) -> Option<(u32, u8, &[u8])> {
  let (number, rest) = number_in(message)?;
  let (kind, body) = rest.split_first()?;
  Some((number, *kind, body))
}

/// The number that `bytes` begin with, and the rest.
fn number_in(bytes: &[u8]) -> Option<(u32, &[u8])> {
  let (number, rest) = bytes.split_first_chunk()?;
  Some((u32::from_le_bytes(*number), rest))
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The message as it is read at the other end.
  fn sent(message: &Message) -> Message {
    let mut from = &message[..];
    let read = read(&mut from).unwrap().unwrap();
    assert!(from.is_empty());
    read
  }

  #[test]
  fn what_is_written_is_read_again_and_every_shorter_or_longer_form_is_refused() {
    let questions = [
      Question::Card {
        container: "a key",
        leaf: b"certificate",
      },
      Question::Open,
      Question::GivePin {
        key: 7,
        pin: "geh\u{e9}im",
      },
      Question::Sign {
        key: 8,
        scheme: SignatureScheme::RSA_PSS_SHA384,
        digest: &[9; 48],
      },
      Question::Close { key: u32::MAX },
    ];
    for question in &questions {
      let message = sent(&question.write(3).unwrap());
      let (number, read) = Question::read(&message).unwrap();
      assert_eq!((number, &read), (3, question));
    }
    for exact in [Question::Open, Question::Close { key: 1 }] {
      let message = sent(&exact.write(3).unwrap());
      assert_eq!(Question::read(&message[..message.len() - 1]), None, "{exact:?}");
      assert_eq!(Question::read(&[&message[..], &[0]].concat()), None, "{exact:?}");
    }
    let cut = sent(&questions[0].write(0).unwrap());
    assert_eq!(Question::read(&cut[..HEAD + 6]), None, "a container without its end");
    assert_eq!(Question::read(&[0, 0, 0, 0, 5]), None, "a kind that there is not");
    assert_eq!(
      Question::read(&[0, 0, 0, 0, 2, 0, 0, 0, 0, 0xff]),
      None,
      "a PIN that is no text"
    );
  }

  #[test]
  fn an_answer_is_one_only_to_its_own_question() {
    let given = sent(&answer(5, Ok(b"signature")).unwrap());
    assert_eq!(read_answer(&given, 5), Some(Ok(&b"signature"[..])));
    assert_eq!(read_answer(&given, 6), None);
    for call in CALLS {
      let failure = call.failed(Code::WRONG_CHV);
      let failed = sent(&answer(5, Err(failure)).unwrap());
      assert_eq!(read_answer(&failed, 5), Some(Err(failure)));
      assert_eq!(read_answer(&failed[..failed.len() - 1], 5), None);
      assert_eq!(read_answer(&failed[..HEAD], 5), None);
      assert_eq!(read_answer(&[&failed[..HEAD], &[7, 0, 0, 0, 0]].concat(), 5), None);
    }
    assert_eq!(read_answer(&[5, 0, 0, 0, 2], 5), None);
    for length in 0..HEAD {
      assert_eq!(read_answer(&given[..length], 5), None);
    }
  }

  #[test]
  fn every_policy_of_a_pin_is_read_as_it_was_written() {
    for policy in [
      Err(Code::BAD_FLAGS),
      Ok(PinCache::Normal),
      Ok(PinCache::Timed(0)),
      Ok(PinCache::Timed(u32::MAX)),
      Ok(PinCache::None),
      Ok(PinCache::AlwaysPrompt),
    ] {
      let written = cache(policy);
      assert_eq!(read_cache(&written), Some(policy));
      assert_eq!(read_cache(&written[..4]), None);
      assert_eq!(read_cache(&[&written[..], &[0]].concat()), None);
    }
    for wrong in [[5, 0, 0, 0, 0], [1, 1, 0, 0, 0]] {
      assert_eq!(read_cache(&wrong), None);
    }
  }

  #[test]
  fn a_message_of_a_wrong_length_is_neither_read_nor_written() {
    for length in [0, HEAD as u32 - 1, LONGEST as u32 + 1, u32::MAX] {
      let bytes = [&length.to_le_bytes()[..], &[0; 16]].concat();
      let error = read(&mut &bytes[..]).unwrap_err();
      assert_eq!(error.kind(), ErrorKind::InvalidData, "{length}");
    }
    let long = "x".repeat(LONGEST);
    assert!(Question::GivePin { key: 0, pin: &long }.write(0).is_none());

    assert!(read(&mut &[][..]).unwrap().is_none(), "the end");
    let whole = Question::Open.write(0).unwrap();
    for length in 1..whole.len() {
      let error = read(&mut &whole[..length]).unwrap_err();
      assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{length} bytes");
    }
  }
}
