//! The calls for a key on a card, made by a process of their own, see
//! [`super::serve`]. It starts at the first call and ends with the last key.
//! When it fails, so does the call, and the next key opens in a new one. So it does
//! when the smart card service of Windows did not run.

use std::{
  io::{self, PipeReader, PipeWriter},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
    mpsc::{self, RecvTimeoutError},
  },
  thread,
  time::Duration,
};

use log::{debug, warn};
use rustls::SignatureScheme;

use super::{
  Call, Calls, Code, Failure, PinPolicy, lock,
  process::{Process, Started},
  wire::{self, Message, Question},
};

/// For one call, with a touch on the card in it. A driver that hangs does not hold
/// up the service for ever.
const LONGEST_CALL: Duration = Duration::from_secs(120);

pub struct Remote {
  start: Box<dyn Fn() -> io::Result<Started> + Send + Sync>,
  limit: Duration,
  container: String,
  leaf: Vec<u8>,
  /// The last one that was started.
  child: Mutex<Option<Arc<Child>>>,
}

impl Remote {
  /// The key of the certificate `leaf`, in DER, in `container`. Its process is this
  /// program with `word` as its only argument, which has to call [`super::serve`].
  pub fn of_this_program(word: &'static str, container: &str, leaf: &[u8]) -> Self {
    let start = move || Started::this_program(word);
    Self::new(start, LONGEST_CALL, container, leaf)
  }

  pub(super) fn new(
    start: impl Fn() -> io::Result<Started> + Send + Sync + 'static,
    limit: Duration,
    container: &str,
    leaf: &[u8],
  ) -> Self {
    Self {
      start: Box::new(start),
      limit,
      container: container.into(),
      leaf: leaf.into(),
      child: Mutex::default(),
    }
  }

  fn child(&self) -> Result<Arc<Child>, Code> {
    let last = &mut *lock(&self.child);
    if let Some(child) = last.as_ref().filter(|child| !child.failed.load(Ordering::Relaxed)) {
      return Ok(Arc::clone(child));
    }
    match self.start() {
      Ok(child) => Ok(Arc::clone(last.insert(Arc::new(child)))),
      Err(error) => {
        warn!("The process for the smart card does not start: {error}");
        Err(Code::PROCESS_NOT_STARTED)
      }
    }
  }

  fn start(&self) -> io::Result<Child> {
    let (container, leaf) = (&self.container, &self.leaf);
    let first = Question::Card { container, leaf }.write(0);
    let first = first.ok_or_else(|| io::Error::other("the certificate is too long"))?;
    let started = (self.start)()?;
    let (questions, asked) = mpsc::channel();
    let child = Child {
      questions,
      process: started.process,
      limit: self.limit,
      number: AtomicU32::new(1),
      failed: AtomicBool::new(false),
    };
    let talk = move || talk(started.to, started.from, asked);
    thread::Builder::new().name("smart-card".into()).spawn(talk)?;
    let _ = child.questions.send((first, None));
    debug!("Started a process for the smart card");
    Ok(child)
  }
}

/// Where the answer to a question goes, when it has one.
type Answer = Option<mpsc::Sender<io::Result<Option<Message>>>>;

struct Child {
  /// Without it the thread at the pipes ends, and the process with that. So it goes
  /// before `process`, which then waits for the end.
  questions: mpsc::Sender<(Message, Answer)>,
  process: Option<Process>,
  limit: Duration,
  /// Of the next question.
  number: AtomicU32,
  /// It gets no question any more.
  failed: AtomicBool,
}

/// The thread at the pipes of a process. Another one waits for the answer, for as
/// long as it likes: these reads end when the process does.
fn talk(mut to: PipeWriter, mut from: PipeReader, asked: mpsc::Receiver<(Message, Answer)>) {
  use std::io::Write as _;

  for (question, answer) in asked {
    let sent = to.write_all(&question);
    drop(question);
    let failed = sent.is_err();
    if let Some(answer) = answer {
      let _ = answer.send(sent.and_then(|()| wire::read(&mut from)));
    }
    if failed {
      return;
    }
  }
}

impl Child {
  /// The answer to `question` as `read` takes it, and the number of the question. It
  /// is about `call`.
  fn ask<T>(
    &self,
    call: Call,
    question: &Question,
    read: impl FnOnce(&[u8]) -> Option<T>,
  ) -> Result<(u32, T), Failure> {
    let number = self.number.fetch_add(1, Ordering::Relaxed);
    let question = question.write(number);
    let question = question.ok_or_else(|| call.failed(Code::INVALID_PARAMETER))?;
    let (sender, answer) = mpsc::channel();
    // When this fails the sender goes with it, and there is no answer below.
    let _ = self.questions.send((question, Some(sender)));
    let fits = |answer: &[u8]| match wire::read_answer(answer, number)? {
      Ok(given) => read(given).map(|given| Ok((number, given))),
      Err(failure) => Some(Err(failure)),
    };
    let code = match answer.recv_timeout(self.limit) {
      Ok(Ok(Some(answer))) => match fits(&answer) {
        Some(answer) => return answer,
        None => Code::PROCESS_BAD_ANSWER,
      },
      Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => Code::PROCESS_BAD_ANSWER,
      Ok(_) | Err(RecvTimeoutError::Disconnected) => Code::PROCESS_ENDED,
      Err(RecvTimeoutError::Timeout) => Code::PROCESS_NO_ANSWER,
    };
    self.failed.store(true, Ordering::Relaxed);
    if let Some(process) = &self.process {
      process.kill();
    }
    Err(call.failed(code))
  }
}

/// It keeps its process, also when the next key has another one.
pub struct RemoteKey {
  child: Arc<Child>,
  number: u32,
  cache: PinPolicy,
}

impl Drop for RemoteKey {
  /// It waits for nothing.
  fn drop(&mut self) {
    if let Some(close) = (Question::Close { key: self.number }).write(0) {
      let _ = self.child.questions.send((close, None));
    }
  }
}

impl Calls for Remote {
  type Key = RemoteKey;

  fn open(&self) -> Result<RemoteKey, Failure> {
    let child = self.child().map_err(|code| Call::Open.failed(code))?;
    let opened = child.ask(Call::Open, &Question::Open, wire::read_cache);
    if opened.as_ref().is_err_and(|failure| failure.code.is_without_service()) {
      // Windows ends the service with the last reader. A process that used it then can
      // go on to hear that when it runs again.
      child.failed.store(true, Ordering::Relaxed);
    }
    let (number, cache) = opened?;
    Ok(RemoteKey { child, number, cache })
  }

  fn pin_cache(&self, key: &RemoteKey) -> PinPolicy {
    key.cache
  }

  fn give_pin(&self, key: &RemoteKey, pin: &str) -> Result<(), Code> {
    let question = Question::GivePin { key: key.number, pin };
    let nothing = |given: &[u8]| given.is_empty().then_some(());
    key.child.ask(Call::GivePin, &question, nothing)?;
    Ok(())
  }

  fn sign(&self, key: &RemoteKey, scheme: SignatureScheme, digest: &[u8]) -> Result<Vec<u8>, Code> {
    let RemoteKey { child, number, .. } = key;
    let key = *number;
    let signature = |given: &[u8]| (!given.is_empty()).then(|| given.to_vec());
    let (_, signature) = child.ask(Call::Sign, &Question::Sign { key, scheme, digest }, signature)?;
    Ok(signature)
  }
}
