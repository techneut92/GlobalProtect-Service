//! The report of this Windows machine, read from Windows itself.

mod read;
mod updates;

use std::{
  collections::{BTreeSet, HashMap},
  fmt,
  sync::{
    Mutex, MutexGuard, PoisonError,
    mpsc::{Receiver, RecvTimeoutError, channel},
  },
  thread,
  time::{Duration, Instant, SystemTime},
};

use clap::{Args, Parser};
use log::warn;

pub use self::updates::search as search_updates;
use crate::document::{Facts, document};

/// How long a source gets. They are asked side by side, and one report waits
/// for another, so this stays well below the 60 s of a gateway's check.
const LIMIT: Duration = Duration::from_secs(20);

/// What the report repeats of the session. The tunnel hands it over, and
/// without it the report leaves it out.
#[derive(Args)]
pub struct HipArgs {
  #[arg(long, help = "The GP client version, e.g., 6.2.4-49")]
  client_version: Option<String>,

  #[arg(long, help = "Not used: the report is about the system of this machine")]
  client_os: Option<String>,

  #[arg(long, help = "Not used: the report is about the system of this machine")]
  os_version: Option<String>,

  #[arg(long, help = "The host ID the sign-in sent, which the report repeats")]
  pub host_id: Option<String>,

  #[arg(long, help = "The authentication cookie")]
  cookie: Option<String>,

  #[arg(long, help = "The client IPv4 address")]
  client_ip: Option<String>,

  #[arg(long, help = "The client IPv6 address")]
  client_ipv6: Option<String>,

  #[arg(long, help = "The MD5 digest to encode into the HIP report")]
  md5: Option<String>,
}

/// The report for a tunnel, which gives the options of `gpclient hip`.
pub fn report_for(options: &[String]) -> anyhow::Result<String> {
  #[derive(Parser)]
  #[command(no_binary_name = true)]
  struct Options {
    #[command(flatten)]
    args: HipArgs,
  }
  // The error of clap repeats what it was given.
  let options = Options::try_parse_from(options).map_err(|_| anyhow::anyhow!("the options are not understood"))?;
  report(&options.args)
}

/// The report about this machine. It takes a moment, or some of the 60 s when
/// Windows does not answer.
///
/// Which updates are missing is in it after [`search_updates`] alone.
pub fn report(args: &HipArgs) -> anyhow::Result<String> {
  static ONE: Mutex<()> = Mutex::new(());
  let _one = lock(&ONE);
  Ok(document(&facts(args))?)
}

fn facts(args: &HipArgs) -> Facts {
  let system = ask("the name and version of Windows", read::system);
  let domain = ask("the domain", read::domain);
  let adapters = ask("the network adapters", read::adapters);
  let products = ask("the antivirus products of the Security Center", read::antivirus);
  let defender = ask("Microsoft Defender", read::defender);
  let firewalls = ask("the firewalls of the Security Center", read::firewalls);
  let profiles = ask("the firewall of Windows", read::firewall_profiles);
  let volumes = ask("BitLocker", read::volumes);
  let until = Instant::now() + LIMIT;

  let cookie: HashMap<String, String> = args
    .cookie
    .as_deref()
    .and_then(|cookie| serde_urlencoded::from_str(cookie).ok())
    .unwrap_or_default();
  let updates = updates::latest(SystemTime::now());
  if updates.is_none() {
    warn!("The HIP report leaves out the missing updates: no search for them is recent enough");
  }
  let system = system.answer(until);
  let name = system.as_ref().and_then(|system| system.caption.as_deref());
  Facts {
    now: jiff::ZonedDateTime::now().datetime(),
    md5: args.md5.clone(),
    user_name: cookie.get("user").cloned(),
    client_version: args.client_version.clone(),
    host_id: args.host_id.clone(),
    host_name: whoami::devicename().or_else(|_| whoami::hostname()).ok(),
    domain: domain.answer(until),
    // This program runs on no other. The space is in the name of a sign-in too.
    os: name.map(|name| format!("{} , 64-bit", name.trim_end())),
    windows_version: system.and_then(|system| system.version),
    adapters: adapters
      .answer(until)
      .map(|adapters| read::with_default(adapters, args.client_ip.as_deref(), args.client_ipv6.as_deref())),
    products: products.answer(until),
    defender: defender.answer(until),
    firewalls: firewalls.answer(until),
    profiles: profiles.answer(until),
    volumes: volumes.answer(until),
    update_agent_version: updates.as_ref().and_then(|updates| updates.agent_version.clone()),
    automatic_updates: updates.as_ref().and_then(|updates| updates.automatic),
    missing_updates: updates.map(|updates| updates.missing),
  }
}

/// Why a source says nothing. It repeats no value of this machine.
struct Failure(String);

impl fmt::Display for Failure {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl From<&str> for Failure {
  fn from(text: &str) -> Failure {
    Failure(text.to_owned())
  }
}

impl From<windows::core::Error> for Failure {
  fn from(error: windows::core::Error) -> Failure {
    Failure(error.to_string())
  }
}

impl From<wmi::WMIError> for Failure {
  fn from(error: wmi::WMIError) -> Failure {
    match error {
      wmi::WMIError::HResultError { hres } => Failure(format!("WMI answered {hres:#010x}")),
      wmi::WMIError::ResultEmpty => "WMI knows nothing of it".into(),
      // These can repeat the value.
      _ => "WMI gave an answer of another form".into(),
    }
  }
}

/// The sources that are being read, each on a thread of its own: Windows can
/// leave a caller waiting for ever, and then the next report must not add
/// another thread.
static READING: Mutex<BTreeSet<&str>> = Mutex::new(BTreeSet::new());

struct Asked<T> {
  source: &'static str,
  answer: Option<Receiver<Result<T, Failure>>>,
}

fn ask<T: Send + 'static>(
  source: &'static str,
  read: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Asked<T> {
  struct Reading(&'static str);
  impl Drop for Reading {
    fn drop(&mut self) {
      lock(&READING).remove(self.0);
    }
  }

  if !lock(&READING).insert(source) {
    return Asked { source, answer: None };
  }
  let reading = Reading(source);
  let (tell, answer) = channel();
  thread::spawn(move || {
    let result = read();
    drop(reading);
    let _ = tell.send(result);
  });
  Asked {
    source,
    answer: Some(answer),
  }
}

impl<T> Asked<T> {
  /// What the source said before `until`, or a line in the log.
  fn answer(self, until: Instant) -> Option<T> {
    let answer = match &self.answer {
      Some(answer) => answer.recv_timeout(until.saturating_duration_since(Instant::now())),
      None => Err(RecvTimeoutError::Timeout),
    };
    let why = match answer {
      Ok(Ok(value)) => return Some(value),
      Ok(Err(failure)) => failure,
      Err(RecvTimeoutError::Timeout) => "it does not answer in time".into(),
      Err(RecvTimeoutError::Disconnected) => "reading it failed".into(),
    };
    warn!("The HIP report leaves out {}: {why}", self.source);
    None
  }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
