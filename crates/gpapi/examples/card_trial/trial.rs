//! The commands, and the trial from its start to its end.

use std::{
  collections::BTreeMap,
  ffi::OsString,
  path::PathBuf,
  process::{Child, Command, ExitCode, Stdio, exit},
  thread,
  time::Duration,
};

use gpapi::utils::cng::{
  Algorithm, Calls, Failure, PinCache, PinPolicy, Remote, SmartCard, look_at, serve,
  store::{Certificate, Store, Unfit},
};
use openssl::{nid::Nid, x509::X509};
use secrecy::zeroize::Zeroizing;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};

use crate::{
  console::ask,
  memory::Masked,
  part::{
    DryCard, Fault, Log, PAUSE, Part, Recorded, Step, Work, most_pins, schemes, sign_all, sign_without_a_pin, within,
  },
  pipe::{self, Request},
  report::Report,
  service,
};

const USAGE: &str = "\
card_trial list                         the certificates on a smart card, each with its number
card_trial try <number> --out <file>    the trial with one of them, as administrator
card_trial try --dry --out <file>       the same without a card and without a service
           [--fault <refuse|hang>-<user|service>]
card_trial undo                         removes the test service, if it is still there";

/// What the trial calls itself with.
const WITHOUT_PIN: &str = "without-pin";
const DRY_WITHOUT_PIN: &str = "dry-without-pin";

/// How long each step may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
  answer: Duration,
  user: Duration,
  pub connect: Duration,
  pub service: Duration,
}

impl Limits {
  pub fn real() -> Self {
    Self {
      answer: Duration::from_secs(180),
      user: Duration::from_secs(90),
      connect: Duration::from_secs(30),
      service: Duration::from_secs(100),
    }
  }

  fn dry() -> Self {
    Self {
      answer: Duration::from_secs(60),
      user: service::SIGNS_DRY,
      connect: Duration::from_secs(10),
      service: service::SIGNS_DRY + Duration::from_secs(10),
    }
  }
}

#[derive(Debug, PartialEq, Eq)]
enum Task {
  List,
  Try {
    /// None in a dry run.
    number: Option<usize>,
    out: PathBuf,
    user: Option<Fault>,
    service: Option<Fault>,
  },
  Undo,
  /// The second process of the user, which gets no PIN.
  WithoutPin,
  DryWithoutPin,
  Service(OsString),
  DryService(String, Option<Fault>),
  Watchdog(u32, bool),
}

fn parse(given: &[OsString]) -> Option<Task> {
  let words: Vec<_> = given.iter().map(|word| word.to_str()).collect::<Option<_>>()?;
  Some(match words[..] {
    ["list"] => Task::List,
    ["undo"] => Task::Undo,
    [WITHOUT_PIN] => Task::WithoutPin,
    [DRY_WITHOUT_PIN] => Task::DryWithoutPin,
    ["service", pipe] => Task::Service(pipe.into()),
    ["dry-service", pipe, fault] => Task::DryService(pipe.into(), fault_of(fault)?),
    ["watchdog", process, what] => Task::Watchdog(process.parse().ok()?, what == "nothing"),
    ["try", which, "--out", out] => Task::Try {
      number: match which {
        "--dry" => None,
        number => Some(number.parse().ok().filter(|number| *number > 0)?),
      },
      out: out.into(),
      user: None,
      service: None,
    },
    ["try", "--dry", "--out", out, "--fault", fault] => {
      let (fault, whose) = fault.split_once('-')?;
      let fault = Some(fault_of(fault)??);
      Task::Try {
        number: None,
        out: out.into(),
        user: fault.filter(|_| whose == "user"),
        service: fault.filter(|_| whose == "service"),
      }
    }
    _ => return None,
  })
}

/// The name of a fault, for the command line of the second process.
fn fault_name(fault: Option<Fault>) -> &'static str {
  match fault {
    Some(Fault::Refuse) => "refuse",
    Some(Fault::Hang) => "hang",
    None => "none",
  }
}

fn fault_of(name: &str) -> Option<Option<Fault>> {
  [None, Some(Fault::Refuse), Some(Fault::Hang)]
    .into_iter()
    .find(|fault| fault_name(*fault) == name)
}

pub fn main() -> ExitCode {
  let given: Vec<_> = std::env::args_os().skip(1).collect();
  let Some(command) = parse(&given) else {
    eprintln!("{USAGE}");
    return ExitCode::from(2);
  };
  let result = match command {
    Task::List => list(),
    Task::Undo => undo(),
    // It writes its answers where the others write for the user.
    Task::WithoutPin => {
      serve(|container, leaf| SmartCard::new(container, leaf).ok()).map_err(|error| error.to_string())
    }
    Task::DryWithoutPin => serve(|_, _| {
      let card = DryCard::new(Algorithm::Rsa, None);
      card.ok().map(|(card, _)| card)
    })
    .map_err(|error| error.to_string()),
    Task::Service(pipe) => service::run(pipe),
    Task::DryService(pipe, fault) => service::serve_dry(&pipe, fault),
    Task::Watchdog(trial, dry) => service::watchdog(trial, dry),
    Task::Try {
      number,
      out,
      user,
      service,
    } => {
      // Each step has a limit of its own. This one is for a mistake in them.
      thread::spawn(|| {
        thread::sleep(Duration::from_secs(1200));
        eprintln!("It hangs. The watchdog removes the test service.");
        exit(3);
      });
      match number {
        Some(number) => real(number, out),
        None => dry(out, user, service),
      }
    }
  };
  match result {
    Ok(()) => ExitCode::SUCCESS,
    Err(error) => {
      eprintln!("\n{error}");
      ExitCode::FAILURE
    }
  }
}

/// The certificates that can sign in, in the order of the store, and why the
/// others cannot.
fn certificates() -> Result<(Vec<Certificate>, BTreeMap<Unfit, usize>), String> {
  let store = Store::of_user("MY").map_err(|error| format!("your certificates cannot be read: {error}"))?;
  let (mut fit, mut unfit) = (Vec::new(), BTreeMap::new());
  for certificate in store.certificates() {
    match certificate.fit() {
      Ok(()) => fit.push(certificate),
      Err(why) => *unfit.entry(why).or_default() += 1,
    }
  }
  Ok((fit, unfit))
}

/// For the screen only.
fn subject(certificate: &X509) -> String {
  let entries = certificate.subject_name().entries().map(|entry| {
    let kind = entry.object().nid().short_name().unwrap_or("?");
    // A certificate can have anything in its name.
    let text = entry.data().to_string().unwrap_or_default();
    let text: String = text.chars().filter(|char| !char.is_control()).collect();
    format!("{kind}={text}")
  });
  entries.collect::<Vec<_>>().join(", ")
}

fn list() -> Result<(), String> {
  let (fit, unfit) = certificates()?;
  println!("Your certificates that can sign in from a smart card:\n");
  for (index, certificate) in fit.iter().enumerate() {
    let Ok(parsed) = X509::from_der(&certificate.der) else {
      continue;
    };
    println!("  {}. {}", index + 1, subject(&parsed));
    println!("     {}, valid until {}", key_of(&parsed), parsed.not_after());
  }
  if fit.is_empty() {
    println!("  none");
  }
  if !unfit.is_empty() {
    println!("\nLeft out:");
  }
  for (why, count) in unfit {
    let why = match why {
      Unfit::NoKey => "without a key".to_owned(),
      Unfit::NotOnACard(provider) => format!("with a key that is not on a smart card, but at: {provider}"),
      Unfit::NotValidNow => "on a smart card, and not valid today".to_owned(),
      Unfit::NotForClients => "on a smart card, and not meant to sign in with".to_owned(),
    };
    println!("  {count} {why}");
  }
  println!("\nNo key was opened. Next: card_trial try <number> --out <file>");
  Ok(())
}

fn key_of(certificate: &X509) -> String {
  let Ok(key) = certificate.public_key() else {
    return "an unknown key".into();
  };
  let curve = key.ec_key().ok().and_then(|key| key.group().curve_name());
  match (key.rsa(), curve) {
    (Ok(_), _) => format!("RSA {}", key.bits()),
    (_, Some(Nid::X9_62_PRIME256V1)) => "ECDSA P-256".into(),
    (_, Some(Nid::SECP384R1)) => "ECDSA P-384".into(),
    (_, Some(Nid::SECP521R1)) => "ECDSA P-521".into(),
    _ => "an unknown key".into(),
  }
}

fn undo() -> Result<(), String> {
  if !service::is_there() {
    println!("There is no service {}. Nothing is left.", service::NAME);
    return Ok(());
  }
  service::remove()?;
  println!("The service {} is removed.", service::NAME);
  Ok(())
}

fn real(number: usize, out: PathBuf) -> Result<(), String> {
  if !service::is_administrator() {
    return Err("Run this in a PowerShell window as administrator. The card was not used.".into());
  }
  if service::is_there() {
    return Err("The test service of an earlier trial is still there. Run: card_trial undo".into());
  }
  let (certificates, _) = certificates()?;
  let certificate = certificates
    .get(number - 1)
    .ok_or("There is no certificate with that number. Run: card_trial list")?;
  let container = certificate
    .key
    .as_ref()
    .map(|key| key.container.clone())
    .unwrap_or_default();
  let parsed = X509::from_der(&certificate.der).map_err(|error| error.to_string())?;
  println!("The certificate: {}\n", subject(&parsed));
  let leaf = certificate.der.clone();
  let card = {
    let (container, leaf) = (container.clone(), leaf.clone());
    move || SmartCard::new(&container, &leaf).map_err(|error| error.to_string())
  };
  let provider = certificate.key.as_ref().map(|key| key.provider.clone());
  let report = Report {
    key: format!("{}, {}", key_of(&parsed), provider.unwrap_or_default()),
    remote: is_remote(),
    ..Report::default()
  };
  let trial = Trial {
    report,
    out,
    limits: Limits::real(),
    container,
    leaf,
    fault: None,
  };
  trial.run(card)
}

#[expect(unsafe_code, reason = "asks Windows for the kind of the session")]
fn is_remote() -> bool {
  // SAFETY: it takes a number and gives one.
  unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

fn dry(out: PathBuf, user: Option<Fault>, service: Option<Fault>) -> Result<(), String> {
  println!("DRY RUN: no card and no service are used.\n");
  let (card, leaf) = DryCard::new(Algorithm::Rsa, user)?;
  let parsed = X509::from_der(&leaf).map_err(|error| error.to_string())?;
  let trial = Trial {
    report: Report {
      dry: true,
      key: key_of(&parsed),
      ..Report::default()
    },
    out,
    limits: Limits::dry(),
    container: "dry run".into(),
    leaf,
    fault: service,
  };
  trial.run(|| Ok(card.clone()))
}

struct Trial {
  report: Report,
  out: PathBuf,
  limits: Limits,
  container: String,
  leaf: Vec<u8>,
  /// Of the second process of a dry run.
  fault: Option<Fault>,
}

impl Trial {
  /// The file as far as it is known.
  fn save(&self) -> Result<(), String> {
    let file = self.out.display();
    self
      .report
      .write(&self.out)
      .map_err(|error| format!("{file} cannot be written: {error}"))
  }

  fn end(self) -> Result<(), String> {
    self.save()?;
    println!("\n----------------------------------------------------------------\n");
    print!("{}", self.report.text());
    println!("\nThis is also in {}", self.out.display());
    Ok(())
  }

  /// Opens the key and closes it again, without a PIN.
  fn look(&self, card: impl Calls) -> (Vec<Step>, Option<Result<PinPolicy, Failure>>) {
    let log = Log::new(true);
    let look = Recorded {
      calls: card,
      log: log.clone(),
      most_pins: 0,
    };
    let looked = within(self.limits.user, move || look_at(&look));
    (log.part(looked.is_some()).steps, looked)
  }

  /// `card` gives the same key each time.
  fn run<C: Calls>(mut self, card: impl Fn() -> Result<C, String>) -> Result<(), String> {
    // Before the card is used, so that no result is lost.
    self.save()?;

    println!("1. The key is opened, without a PIN.");
    let (opened, looked) = self.look(card()?);
    self.report.opened = opened;
    let cache = match looked {
      Some(Ok(cache)) => cache,
      Some(Err(failure)) => {
        self.report.user = Some(Part::failed(format!("the key cannot be opened: {failure}")));
        return self.end();
      }
      None => {
        self.report.user = Some(Part::failed("Windows did not answer in time when the key was opened"));
        return self.end();
      }
    };
    self.report.cache = Some(cache);
    if cache == Ok(PinCache::AlwaysPrompt) {
      self.report.user = Some(Part::failed(
        "this card takes its PIN only in a window of Windows, so no program can give it; it was not asked for",
      ));
      return self.end();
    }

    let parsed = X509::from_der(&self.leaf).map_err(|error| error.to_string())?;
    let most = most_pins(cache, &schemes(&parsed));
    self.announce(cache, most);
    let Some(pin) = self.pin()? else {
      println!("The PIN was not sent to the card.");
      return self.end();
    };
    let masked = self.report.dry.then(|| Masked::new(&pin));

    println!(
      "\n2. You sign, with a pause of {} s in it. If the key blinks, touch it.",
      PAUSE.as_secs()
    );
    let work = Work {
      leaf: self.leaf.clone(),
      pin: pin.clone(),
      most_pins: most,
    };
    let part = sign_all(card()?, work, self.limits.user, true);
    let (worked, hung) = (part.worked(), part.hung);
    self.report.user = Some(part);
    self.save()?;
    if !worked {
      drop(pin);
      self.look_for_the_pin(masked.as_ref().filter(|_| !hung));
      println!("\nIt ends here. The PIN goes to the card no more, and no service is made.");
      self.end()?;
      // A call that hangs would keep the process.
      exit(1);
    }

    println!("\n3. Another process of you opens the key and signs without a PIN. It should fail.");
    println!("   If Windows asks for the PIN in a window, close that window and send the file.");
    let word = if self.report.dry { DRY_WITHOUT_PIN } else { WITHOUT_PIN };
    let remote = Remote::of_this_program(word, &self.container, &self.leaf);
    self.report.other = Some(sign_without_a_pin(remote, &self.leaf, self.limits.user, true));
    self.save()?;

    println!(
      "\n4. The same as a service. This makes the test service {},",
      service::NAME
    );
    println!("   which runs as LocalSystem, gets the PIN over a pipe, signs and is removed.");
    let yes = ask("   Go on? Type yes and Enter: ", true, self.limits.answer).map_err(|error| error.to_string())?;
    if yes.is_none_or(|answer| answer.trim() != "yes") {
      println!("   No service was made.");
      return self.end();
    }
    let request = Request {
      container: self.container.clone(),
      work: Work {
        leaf: self.leaf.clone(),
        pin,
        most_pins: most,
      },
    };
    println!("   It has the same pause. If the key blinks, touch it.");
    let (part, removed) = self.second(request);
    if part.signatures == 0 && part.code.is_some() {
      println!("   Is the card still there? You open the key once more, without a PIN.");
      let (after, looked) = self.look(card()?);
      self.report.after = after;
      self.report.still_there = matches!(looked, Some(Ok(_)));
    }
    self.report.service = Some(part);
    self.look_for_the_pin(masked.as_ref());
    self.end()?;
    removed
  }

  fn announce(&self, cache: PinPolicy, most: u32) {
    let once = cache == Ok(PinCache::Normal);
    println!("\nYour PIN is asked for once. This is how often it goes to the card:");
    if once {
      println!("  now 1 time, and 1 time from the service.");
      println!(
        "  If Windows loses it in between, once more in each of the two, so {} times at most.",
        2 * most
      );
    } else {
      println!("  before each signature: now {most} times at most, and as often from the service.");
    }
    println!("At the first refusal everything ends, so a wrong PIN costs 1 try.");
    println!("If a wrong PIN was given to this card lately, press Esc and first use the right one elsewhere.");
    if self.report.dry {
      println!("DRY RUN: do not type your PIN. Any 6 to 8 letters will do.");
    }
    if self.report.remote {
      println!("THIS IS A REMOTE DESKTOP SESSION, and a service does not see its card.");
      println!("Press Esc, and run this at the machine itself.");
    }
    println!();
  }

  fn pin(&self) -> Result<Option<Zeroizing<String>>, String> {
    let pin = ask("PIN (it is not shown): ", false, self.limits.answer).map_err(|error| error.to_string())?;
    // What cannot be the PIN of a PIV card is a mistake that need not cost a try.
    let possible =
      |pin: &Zeroizing<String>| (6..=8).contains(&pin.len()) && pin.chars().all(|char| char.is_ascii_graphic());
    match &pin {
      Some(typed) if !possible(typed) => {
        println!("That is not a PIN: it has 6 to 8 characters.");
        Ok(None)
      }
      _ => Ok(pin),
    }
  }

  fn look_for_the_pin(&mut self, masked: Option<&Masked>) {
    if let (Some(masked), Some(part)) = (masked, self.report.user.as_mut()) {
      part.left = Some(masked.found());
    }
  }

  /// The service, or the second process of a dry run, from its start to its end.
  /// The second answer says whether it is gone.
  fn second(&self, request: Request) -> (Part, Result<(), String>) {
    let part = service::start_watchdog(self.report.dry).and_then(|_watchdog| self.ask_second(request));
    let part = part.unwrap_or_else(Part::failed);
    if self.report.dry {
      return (part, Ok(()));
    }
    let removed = service::remove();
    match &removed {
      Ok(_) => println!("   The test service is removed."),
      Err(error) => println!("   {error}. Run: card_trial undo"),
    }
    (part, removed.map(|_| ()))
  }

  fn ask_second(&self, request: Request) -> Result<Part, String> {
    let text = |error: std::io::Error| error.to_string();
    let name = pipe::name()?;
    let access = if self.report.dry {
      pipe::FOR_A_DRY_RUN
    } else {
      pipe::FOR_THE_SERVICE
    };
    let own = pipe::listen(&name, access).map_err(text)?;
    let mut child = None;
    let process = if self.report.dry {
      let started = start_dry(&name, self.fault).map_err(text)?;
      child.insert(started).0.id()
    } else {
      service::start(&name)?
    };
    let waiting = own.try_clone().map_err(text)?;
    let client = within(self.limits.connect, move || pipe::accept(&waiting))
      .ok_or("the service did not come to the pipe")?
      .map_err(text)?;
    if client != process {
      return Err("another program came to the pipe, and it got nothing".into());
    }
    pipe::send_request(&own, &request).map_err(text)?;
    drop(request);
    println!("   The service has the PIN and signs.");
    within(self.limits.service, move || pipe::read_answer(&own))
      .ok_or("the service did not answer in time")?
      .map_err(|error| format!("the service gave no answer: {error}"))
  }
}

/// The second process of a dry run, which ends with this value.
struct DryService(Child);

impl Drop for DryService {
  fn drop(&mut self) {
    let _ = self.0.kill();
    let _ = self.0.wait();
  }
}

fn start_dry(pipe: &str, fault: Option<Fault>) -> std::io::Result<DryService> {
  let child = Command::new(std::env::current_exe()?)
    .args(["dry-service", pipe, fault_name(fault)])
    .stdin(Stdio::null())
    .spawn()?;
  Ok(DryService(child))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn parsed(text: &str) -> Option<Task> {
    parse(&text.split_whitespace().map(OsString::from).collect::<Vec<_>>())
  }

  #[test]
  fn the_commands_are_read() {
    let run = |number, user, service| Task::Try {
      number,
      out: "file.txt".into(),
      user,
      service,
    };
    for (text, command) in [
      ("list", Task::List),
      ("undo", Task::Undo),
      ("try 2 --out file.txt", run(Some(2), None, None)),
      ("try --dry --out file.txt", run(None, None, None)),
      (
        "try --dry --out file.txt --fault refuse-user",
        run(None, Some(Fault::Refuse), None),
      ),
      (
        "try --dry --out file.txt --fault hang-service",
        run(None, None, Some(Fault::Hang)),
      ),
      ("without-pin", Task::WithoutPin),
      ("dry-without-pin", Task::DryWithoutPin),
      ("dry-service name none", Task::DryService("name".into(), None)),
      ("watchdog 12 service", Task::Watchdog(12, false)),
    ] {
      assert_eq!(parsed(text), Some(command), "{text}");
    }
    for wrong in [
      "",
      "try",
      "try 1",
      "try 0 --out file.txt",
      "try -1 --out file.txt",
      "try 1 --out file.txt --fault refuse-user",
      "try --dry --out file.txt --fault none-user",
      "list 1",
      "without-pin 1",
    ] {
      assert_eq!(parsed(wrong), None, "{wrong}");
    }
  }
}
