//! The table for the choice, on the screen and in the file.

use std::{fmt::Write as _, fs, io, path::Path};

use gpapi::utils::cng::PinCache;
use rustls::SignatureScheme;

use crate::part::{Part, Step};

/// What is known by now. The file is written again after each part, so it is
/// there also when a later one ends the program.
#[derive(Default)]
pub struct Report {
  pub dry: bool,
  /// The kind of the key and the provider that the certificate names.
  pub key: String,
  pub cache: Option<PinCache>,
  /// The key opened without a PIN.
  pub opened: Vec<Step>,
  pub user: Option<Part>,
  pub service: Option<Part>,
}

pub fn scheme(scheme: SignatureScheme) -> &'static str {
  use SignatureScheme as S;
  match scheme {
    S::RSA_PKCS1_SHA256 => "RSA PKCS#1",
    S::RSA_PSS_SHA256 => "RSA PSS",
    S::ECDSA_NISTP256_SHA256 => "ECDSA P-256",
    S::ECDSA_NISTP384_SHA384 => "ECDSA P-384",
    S::ECDSA_NISTP521_SHA512 => "ECDSA P-521",
    _ => "another way",
  }
}

pub fn line(step: &Step) -> String {
  let sign = if step.ok { "ok  " } else { "FAIL" };
  let result = if step.result == "ok" { "" } else { &step.result };
  let line = format!("{:<22} {sign} {:>6} ms  {result}", step.what, step.ms);
  line.trim_end().to_owned()
}

fn cache(cache: Option<PinCache>) -> String {
  match cache {
    Some(PinCache::Normal) => "Windows keeps it for the process".into(),
    Some(PinCache::Timed(seconds)) => format!("Windows keeps it for {seconds} s"),
    Some(PinCache::None) => "Windows does not keep it: each signature needs it".into(),
    Some(PinCache::AlwaysPrompt) => "only a window of Windows can ask for it".into(),
    None => "the driver does not say".into(),
  }
}

/// What the result means for the choice between the two designs. Only a service
/// that ran and could not use the key speaks for B.
pub fn conclusion(user: Option<&Part>, service: Option<&Part>) -> &'static str {
  match (user, service) {
    (Some(user), _) if !user.worked() => {
      "NOT KNOWN. The user could not sign either, so this says nothing about a service."
    }
    (Some(_), Some(service)) if service.worked() => {
      "DESIGN A WORKS. A service signs with the card of the user, without a window."
    }
    (Some(_), Some(service)) if service.steps.is_empty() => {
      "NOT KNOWN. The user can sign, and the service did not come as far as the card."
    }
    (Some(_), Some(_)) => {
      "DESIGN B, if the card was in its reader all the time and got its touch.\n\
       The user can sign and the service cannot: a program of the user has to do it."
    }
    _ => "NOT KNOWN. The trial ended before both had their turn.",
  }
}

impl Report {
  pub fn text(&self) -> String {
    let mut text = String::new();
    let mut add = |line: &str| {
      let _ = writeln!(text, "{line}");
    };
    add("GP Client: trial of a smart card on Windows");
    if self.dry {
      add("DRY RUN: a key in software, a second process in place of the service");
    }
    add(&format!("Version {}, {}", env!("CARGO_PKG_VERSION"), os()));
    add(&format!("Key: {}", self.key));
    add(&format!("PIN: {}", cache(self.cache)));
    if !self.opened.is_empty() {
      add("\nWithout a PIN");
      self.opened.iter().for_each(|step| add(&format!("  {}", line(step))));
    }
    let service = if self.dry {
      "The second process"
    } else {
      "The service, as LocalSystem"
    };
    for (name, part) in [("The user", &self.user), (service, &self.service)] {
      let Some(part) = part else {
        add(&format!("\n{name}: not run"));
        continue;
      };
      add(&format!("\n{name}"));
      part.steps.iter().for_each(|step| add(&format!("  {}", line(step))));
      if !part.steps.is_empty() {
        add(&format!("  Session of Windows: {}", part.session));
        add(&format!("  PINs given to the card: {}", part.pins));
        add(&format!("  Right signatures: {}", part.signatures));
      }
      if let Some(left) = part.left {
        add(&format!("  Copies of the PIN left in memory: {left}"));
      }
      if let Some(why) = &part.stopped {
        add(&format!("  STOPPED: {why}"));
      }
      if part.unproven() {
        add("  The card got the PIN and no signature came of it, so the PIN can be wrong.");
        add("  DO NOT RUN THIS AGAIN before the PIN worked elsewhere: the card locks.");
      }
    }
    add(&format!("\n{}", conclusion(self.user.as_ref(), self.service.as_ref())));
    text
  }

  pub fn write(&self, file: &Path) -> io::Result<()> {
    fs::write(file, self.text())
  }
}

fn os() -> &'static str {
  gpapi::utils::host_utils::get_windows_os_string()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn part(steps: usize, signatures: u32, stopped: Option<&str>) -> Part {
    let step = Step {
      what: "open the key".into(),
      ok: true,
      result: "ok".into(),
      ms: 12,
    };
    Part {
      steps: vec![step; steps],
      signatures,
      stopped: stopped.map(str::to_owned),
      ..Part::default()
    }
  }

  #[test]
  fn only_a_service_that_came_to_the_card_decides() {
    let works = part(3, 2, None);
    let refused = part(1, 0, Some("no"));
    let never_ran = part(0, 0, Some("no answer"));
    for (user, service, start) in [
      (Some(&works), Some(&works), "DESIGN A"),
      (Some(&works), Some(&refused), "DESIGN B"),
      (Some(&works), Some(&never_ran), "NOT KNOWN"),
      (Some(&works), None, "NOT KNOWN"),
      (Some(&refused), None, "NOT KNOWN"),
      (None, None, "NOT KNOWN"),
    ] {
      assert!(conclusion(user, service).starts_with(start), "{user:?}, {service:?}");
    }
  }

  #[test]
  fn the_table_says_what_was_done() {
    let report = Report {
      dry: true,
      key: "RSA 2048".into(),
      cache: Some(PinCache::Normal),
      user: Some(part(1, 2, None)),
      service: Some(part(1, 0, Some("0x8010001D"))),
      ..Report::default()
    };
    let text = report.text();
    for wanted in [
      "DRY RUN",
      "open the key           ok       12 ms",
      "STOPPED: 0x8010001D",
      "DESIGN B",
    ] {
      assert!(text.contains(wanted), "{wanted}: {text}");
    }
  }
}
