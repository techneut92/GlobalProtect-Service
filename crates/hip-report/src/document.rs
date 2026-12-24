//! The report of a Windows machine, from what was read of it.

use askama::Template;
use jiff::civil::DateTime;

const MICROSOFT: &str = "Microsoft Corporation";
const TIME: &str = "%m/%d/%Y %H:%M:%S";

/// What was read of this machine, and what the report repeats of the session.
/// `None` is not known, and the report leaves it out.
#[derive(Default)]
pub(crate) struct Facts {
  pub now: DateTime,
  pub md5: Option<String>,
  pub user_name: Option<String>,
  pub client_version: Option<String>,
  pub host_id: Option<String>,
  pub host_name: Option<String>,
  /// Empty for a machine that is in no domain.
  pub domain: Option<String>,
  pub os: Option<String>,
  /// Of the parts of Windows that have no version of their own.
  pub windows_version: Option<String>,
  pub adapters: Option<Vec<Adapter>>,
  /// The products against malware that the Security Center knows.
  pub products: Option<Vec<Product>>,
  pub defender: Option<Defender>,
  /// The firewalls that the Security Center knows, mostly that of Windows too.
  pub firewalls: Option<Vec<Product>>,
  /// Whether the firewall of Windows is on, for each of its profiles.
  pub profiles: Option<Vec<Option<bool>>>,
  pub volumes: Option<Vec<Volume>>,
  pub update_agent_version: Option<String>,
  pub automatic_updates: Option<bool>,
  pub missing_updates: Option<Vec<Update>>,
}

#[derive(Default)]
pub(crate) struct Adapter {
  pub name: String,
  pub description: Option<String>,
  pub mac: Option<String>,
  pub ipv4: Vec<String>,
  pub ipv6: Vec<String>,
  /// The traffic of this machine leaves by it, beside the tunnel.
  pub default: bool,
}

/// A product as the Security Center has it, which knows no version.
pub(crate) struct Product {
  pub name: String,
  pub id: Option<String>,
  pub on: Option<bool>,
}

impl Product {
  /// Not by a part of the name: that of another product can have it too.
  fn is_defender(&self) -> bool {
    const ID: &str = "{D68DDC3A-831F-4FAE-9E44-DA132C1ACF46}";
    match &self.id {
      Some(id) => id.eq_ignore_ascii_case(ID),
      None => [DEFENDER, "Windows Defender"].contains(&self.name.as_str()),
    }
  }

  /// Another product has an id in braces, and this one the word NULL.
  fn is_windows_firewall(&self) -> bool {
    match &self.id {
      Some(id) => !id.starts_with('{') && self.name.contains("Windows"),
      None => self.name == WINDOWS_FIREWALL,
    }
  }
}

// As the Security Center names them.
const DEFENDER: &str = "Microsoft Defender Antivirus";
const WINDOWS_FIREWALL: &str = "Windows Firewall";

/// What Defender says of itself.
#[derive(Default)]
pub(crate) struct Defender {
  pub version: Option<String>,
  pub engine: Option<String>,
  pub definitions: Option<String>,
  pub definitions_date: Option<DateTime>,
  pub enabled: Option<bool>,
  pub real_time: Option<bool>,
  /// Not beside another product, where it only looks on.
  pub active: Option<bool>,
  pub full_scan: Option<FullScan>,
}

#[derive(Clone, Copy)]
pub(crate) enum FullScan {
  Never,
  At(DateTime),
}

/// A volume of a disk that stays in the machine.
pub(crate) struct Volume {
  /// The path of its root, `C:\` or that of a volume without a letter.
  pub drive: String,
  pub encryption: Option<Encryption>,
  pub protected: Option<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encryption {
  None,
  Partial,
  Full,
}

impl Volume {
  /// The key of a volume without protection lies beside the data, so nothing
  /// is kept from anybody.
  ///
  /// A volume that is known, with a state that is not, stays in the list: the
  /// other volumes would speak for it.
  fn state(&self) -> &'static str {
    match (self.encryption, self.protected) {
      (Some(Encryption::None), _) | (_, Some(false)) => "unencrypted",
      (Some(Encryption::Partial), Some(true)) => "partial",
      (Some(Encryption::Full), Some(true)) => "encrypted",
      (None, _) | (_, None) => "unknown",
    }
  }
}

#[derive(Clone)]
pub(crate) struct Update {
  pub title: String,
  /// The number of its article in the knowledge base of Microsoft, without
  /// letters. The maker of an update that has none is not known.
  pub article: Option<String>,
  /// From 0, low, to 3, critical.
  pub severity: Option<u8>,
}

/// The report about `facts`.
pub(crate) fn document(facts: &Facts) -> askama::Result<String> {
  let default = facts.adapters.iter().flatten().find(|adapter| adapter.default);
  let mut report = Report {
    ipv4: default.and_then(|adapter| adapter.ipv4.first()),
    ipv6: default.and_then(|adapter| adapter.ipv6.first()),
    anti_malware: anti_malware(facts),
    firewalls: firewalls(facts),
    facts,
  }
  .render()?;
  // The names come from others, and XML has no form at all for these.
  report.retain(|c| !(c.is_control() && c != '\n') && !matches!(c, '\u{fffe}' | '\u{ffff}'));
  Ok(report)
}

#[derive(Template)]
#[template(path = "windows.xml")]
struct Report<'a> {
  facts: &'a Facts,
  ipv4: Option<&'a String>,
  ipv6: Option<&'a String>,
  anti_malware: Option<Vec<AntiMalware<'a>>>,
  firewalls: Option<Vec<Firewall<'a>>>,
}

#[derive(Default)]
struct AntiMalware<'a> {
  name: &'a str,
  defender: bool,
  version: Option<&'a str>,
  engine: Option<&'a str>,
  definitions: Option<&'a str>,
  date: Option<DateTime>,
  real_time: Option<bool>,
  full_scan: Option<FullScan>,
}

fn anti_malware(facts: &Facts) -> Option<Vec<AntiMalware<'_>>> {
  if facts.products.is_none() && facts.defender.is_none() {
    return None;
  }
  let listed = facts.products.iter().flatten();
  let (defender, others): (Vec<_>, Vec<_>) = listed.partition(|product| product.is_defender());
  let mut all: Vec<_> = others
    .into_iter()
    .map(|product| AntiMalware {
      name: &product.name,
      real_time: product.on,
      ..AntiMalware::default()
    })
    .collect();
  let listed = defender.first();
  if let Some(own) = &facts.defender {
    all.push(AntiMalware {
      name: listed.map_or(DEFENDER, |product| &product.name),
      defender: true,
      version: own.version.as_deref(),
      engine: own.engine.as_deref(),
      definitions: own.definitions.as_deref(),
      date: own.definitions_date,
      real_time: real_time(own, listed.and_then(|product| product.on)),
      full_scan: own.full_scan,
    });
  } else if let Some(listed) = listed {
    all.push(AntiMalware {
      name: &listed.name,
      defender: true,
      real_time: listed.on,
      ..AntiMalware::default()
    });
  }
  Some(all)
}

/// Each source that says no is right.
fn real_time(own: &Defender, listed: Option<bool>) -> Option<bool> {
  let known = [own.enabled, own.real_time, own.active, listed];
  if known.contains(&Some(false)) {
    return Some(false);
  }
  own.real_time.or(listed)
}

struct Firewall<'a> {
  name: &'a str,
  windows: bool,
  version: Option<&'a str>,
  on: Option<bool>,
}

fn firewalls(facts: &Facts) -> Option<Vec<Firewall<'_>>> {
  if facts.firewalls.is_none() && facts.profiles.is_none() {
    return None;
  }
  let listed = facts.firewalls.iter().flatten();
  let (own, others): (Vec<_>, Vec<_>) = listed.partition(|product| product.is_windows_firewall());
  let mut all: Vec<_> = others
    .into_iter()
    .map(|product| Firewall {
      name: &product.name,
      windows: false,
      version: None,
      on: product.on,
    })
    .collect();
  let own = own.first();
  if own.is_some() || facts.profiles.is_some() {
    // Another firewall can take its place, and the profiles do not tell that.
    // A list without any firewall is not the whole list.
    let in_charge = match own {
      Some(own) => own.on,
      None => (!all.is_empty() && all.iter().all(|other| other.on == Some(false))).then_some(true),
    };
    let profiles = facts.profiles.as_deref().and_then(every);
    all.push(Firewall {
      name: own.map_or(WINDOWS_FIREWALL, |own| &own.name),
      windows: true,
      version: facts.windows_version.as_deref(),
      on: every(&[profiles, in_charge]),
    });
  }
  Some(all)
}

/// Whether all are on. One that is off is enough for a no.
fn every(states: &[Option<bool>]) -> Option<bool> {
  if states.contains(&Some(false)) {
    return Some(false);
  }
  (!states.is_empty() && !states.contains(&None)).then_some(true)
}

mod filters {
  #[askama::filter_fn]
  pub(super) fn yes_no(on: &bool, _: &dyn askama::Values) -> askama::Result<&'static str> {
    Ok(if *on { "yes" } else { "no" })
  }
}

#[cfg(test)]
mod tests;
