//! The updates that this machine misses. To look for them takes minutes and
//! starts a service of Windows, so it is done ahead and never for a report.

use std::{
  sync::Mutex,
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use windows::{
  Win32::{
    Foundation::VARIANT_FALSE,
    System::{
      Com::{CLSCTX_INPROC_SERVER, CoCreateInstance},
      UpdateAgent::{
        AutomaticUpdates, AutomaticUpdatesNotificationLevel, IAutomaticUpdates2, IUpdate, IUpdateSession,
        IWindowsUpdateAgentInfo, UpdateSession, WindowsUpdateAgentInfo, aunlDisabled, aunlNotConfigured, orcSucceeded,
      },
      Variant::{VARIANT, VT_DATE},
    },
  },
  core::BSTR,
};

use super::{Failure, lock, read::com};
use crate::document::Update;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// What Windows knows without the network is worth nothing when its own last
/// look is older.
const KNOWN: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Clone)]
pub(super) struct Updates {
  /// When [`search`] ran.
  searched: SystemTime,
  /// When Windows itself last looked for updates. A search knows none that came
  /// after it.
  looked: SystemTime,
  pub agent_version: Option<String>,
  pub automatic: Option<bool>,
  pub missing: Vec<Update>,
}

impl Updates {
  fn is_known(&self, now: SystemTime) -> bool {
    is_recent(self.searched, now, 2 * DAY) && is_recent(self.looked, now, KNOWN)
  }
}

static LATEST: Mutex<Option<Updates>> = Mutex::new(None);

/// What the last search found, when it still counts at `now`.
pub(super) fn latest(now: SystemTime) -> Option<Updates> {
  lock(&LATEST).clone().filter(|updates| updates.is_known(now))
}

/// Looks for missing updates in what Windows knows, without the network, and
/// whether updates come by themselves. The reports of this process say it for
/// two days then, or until the last look of Windows itself is a week old. So a
/// service calls this at its start and once a day. It can take minutes.
pub fn search() -> anyhow::Result<()> {
  let found = find();
  // What cannot be renewed is not known any more.
  *lock(&LATEST) = found.as_ref().ok().cloned();
  match found {
    Ok(_) => Ok(()),
    Err(failure) => anyhow::bail!("The search for missing updates failed: {failure}"),
  }
}

#[expect(unsafe_code, reason = "calls of COM")]
fn find() -> Result<Updates, Failure> {
  com();
  // SAFETY: the classes have these interfaces, and no call takes a pointer.
  unsafe {
    let settings: IAutomaticUpdates2 = CoCreateInstance(&AutomaticUpdates, None, CLSCTX_INPROC_SERVER)?;
    let looked = time(&settings.Results()?.LastSearchSuccessDate()?);
    let now = SystemTime::now();
    let looked = looked
      .filter(|looked| is_recent(*looked, now, KNOWN))
      .ok_or("Windows has not looked for updates in the last week")?;
    let session: IUpdateSession = CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER)?;
    let searcher = session.CreateUpdateSearcher()?;
    searcher.SetOnline(VARIANT_FALSE)?;
    // Those that somebody hid are missing too.
    let result = searcher.Search(&BSTR::from("IsInstalled=0"))?;
    if result.ResultCode()? != orcSucceeded {
      return Err("the search did not succeed".into());
    }
    let found = result.Updates()?;
    let missing = (0..found.Count()?).map(|index| update(&found.get_Item(index)?));
    Ok(Updates {
      searched: now,
      looked,
      agent_version: agent_version().ok(),
      automatic: automatic(
        settings.ServiceEnabled().ok().map(|enabled| enabled.as_bool()),
        settings
          .Settings()
          .and_then(|settings| settings.NotificationLevel())
          .ok(),
      ),
      missing: missing.collect::<Result<_, Failure>>()?,
    })
  }
}

#[expect(unsafe_code, reason = "calls of COM")]
fn update(update: &IUpdate) -> Result<Update, Failure> {
  // SAFETY: no call takes a pointer.
  unsafe {
    let articles = update.KBArticleIDs()?;
    let article = if articles.Count()? > 0 {
      Some(articles.get_Item(0)?)
    } else {
      None
    };
    Ok(Update {
      title: update.Title()?.to_string(),
      article: article.map(|article| article.to_string()),
      severity: severity(&update.MsrcSeverity().unwrap_or_default().to_string()),
    })
  }
}

#[expect(unsafe_code, reason = "calls of COM")]
fn agent_version() -> windows::core::Result<String> {
  // SAFETY: the class has this interface, and the name is one that it knows.
  let version = unsafe {
    let info: IWindowsUpdateAgentInfo = CoCreateInstance(&WindowsUpdateAgentInfo, None, CLSCTX_INPROC_SERVER)?;
    info.GetInfo(&VARIANT::from("ProductVersionString"))?
  };
  Ok(BSTR::try_from(&version)?.to_string())
}

/// Whether updates come by themselves, or at least are offered.
pub(super) fn automatic(works: Option<bool>, level: Option<AutomaticUpdatesNotificationLevel>) -> Option<bool> {
  if works == Some(false) || level == Some(aunlDisabled) {
    return Some(false);
  }
  (works? && level? != aunlNotConfigured).then_some(true)
}

/// The number that a gateway has for the word of Microsoft.
pub(super) fn severity(word: &str) -> Option<u8> {
  match word {
    "Low" => Some(0),
    "Moderate" => Some(1),
    "Important" => Some(2),
    "Critical" => Some(3),
    _ => None,
  }
}

/// The time of `date`, a date of OLE in UTC. It is no date when Windows never
/// looked.
#[expect(unsafe_code, reason = "reads a union")]
fn time(date: &VARIANT) -> Option<SystemTime> {
  /// From the first day of OLE to that of Unix.
  const DAYS: f64 = 25_569.0;
  if date.vt() != VT_DATE {
    return None;
  }
  // SAFETY: the type says that it holds a date.
  let days = unsafe { date.Anonymous.Anonymous.Anonymous.date };
  let since = Duration::try_from_secs_f64((days - DAYS) * DAY.as_secs_f64()).ok()?;
  UNIX_EPOCH.checked_add(since)
}

/// Whether `time` is less than `limit` before `now`, and not after it.
fn is_recent(time: SystemTime, now: SystemTime, limit: Duration) -> bool {
  now.duration_since(time).is_ok_and(|ago| ago < limit)
}

#[cfg(test)]
mod tests {
  use std::mem::ManuallyDrop;

  use windows::Win32::System::{
    UpdateAgent::{aunlNotifyBeforeDownload, aunlScheduledInstallation},
    Variant::{VARIANT_0, VARIANT_0_0, VARIANT_0_0_0},
  };

  use super::*;

  #[test]
  fn a_severity_that_is_not_there_is_not_low() {
    let numbers = ["Low", "Moderate", "Important", "Critical", "", "Unspecified"].map(severity);
    assert_eq!(numbers, [Some(0), Some(1), Some(2), Some(3), None, None]);
  }

  #[test]
  fn automatic_updates_are_on_when_both_answers_say_so() {
    for (works, level, expected) in [
      (Some(true), Some(aunlScheduledInstallation), Some(true)),
      (Some(true), Some(aunlNotifyBeforeDownload), Some(true)),
      (Some(true), Some(aunlDisabled), Some(false)),
      (Some(false), Some(aunlScheduledInstallation), Some(false)),
      (None, Some(aunlDisabled), Some(false)),
      (Some(true), Some(aunlNotConfigured), None),
      (Some(true), None, None),
      (None, Some(aunlScheduledInstallation), None),
    ] {
      assert_eq!(automatic(works, level), expected, "{works:?} {level:?}");
    }
  }

  /// As the update agent gives a time.
  fn ole(days: f64) -> VARIANT {
    VARIANT {
      Anonymous: VARIANT_0 {
        Anonymous: ManuallyDrop::new(VARIANT_0_0 {
          vt: VT_DATE,
          Anonymous: VARIANT_0_0_0 { date: days },
          ..VARIANT_0_0::default()
        }),
      },
    }
  }

  #[test]
  fn a_date_of_ole_is_a_time_in_utc() {
    // 2026-01-30 12:00 UTC.
    let expected = UNIX_EPOCH + Duration::from_secs(1_769_774_400);
    assert_eq!(time(&ole(46_052.5)), Some(expected));
    assert_eq!(time(&ole(0.0)), None, "the first day of OLE");
    assert_eq!(time(&VARIANT::default()), None, "never");
  }

  #[test]
  fn what_windows_knew_long_ago_is_not_known() {
    let now = UNIX_EPOCH + 1000 * DAY;
    // In tenths of a day before `now`.
    let known = |searched: u32, looked: u32| {
      let ago = |tenths| now - DAY * tenths / 10;
      let updates = Updates {
        searched: ago(searched),
        looked: ago(looked),
        agent_version: None,
        automatic: None,
        missing: Vec::new(),
      };
      updates.is_known(now)
    };
    assert!(known(0, 0) && known(19, 69));
    assert!(!known(21, 21), "an old search");
    assert!(!known(0, 71), "an old look");
    assert!(!known(19, 88), "a look that was recent for the search alone");
    assert!(!is_recent(now + DAY, now, DAY), "tomorrow");
  }

  #[test]
  #[ignore = "starts the Windows Update service"]
  fn the_search_works_on_this_machine() {
    let start = SystemTime::now();
    search().unwrap();
    let updates = latest(SystemTime::now()).unwrap();
    let known = updates.missing.iter().filter(|update| update.severity.is_some());
    println!(
      "{} missing, {} with a severity, automatic {:?}, a version {}, after {:?}",
      updates.missing.len(),
      known.count(),
      updates.automatic,
      updates.agent_version.is_some(),
      start.elapsed().unwrap()
    );
  }
}
