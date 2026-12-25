//! The table for the choice, on the screen and in the file.

use std::{fmt::Write as _, fs, io, path::Path};

use gpapi::utils::cng::{Code, PinCache, PinPolicy};
use rustls::SignatureScheme;

use crate::part::{Part, Step};

/// What is known by now. The file is written again after each part, so it is
/// there also when a later one ends the program.
#[derive(Default)]
pub struct Report {
  pub dry: bool,
  /// The kind of the key and the provider that the certificate names.
  pub key: String,
  /// None while the key did not open.
  pub cache: Option<PinPolicy>,
  /// The user sits at another machine, and so does the card.
  pub remote: bool,
  /// The key opened without a PIN.
  pub opened: Vec<Step>,
  pub user: Option<Part>,
  /// Another process of the user, which signs without a PIN.
  pub other: Option<Part>,
  pub service: Option<Part>,
  /// The same as `opened` by the user, after the service failed.
  pub after: Vec<Step>,
  pub still_there: bool,
}

/// What a service can run into and a program of the user not: it does not see
/// the card, may not use the key, or cannot give the PIN without a window. Other
/// codes come of a passing failure too.
const OF_A_SERVICE: [Code; 14] = [
  Code::NO_SMARTCARD,
  Code::NO_READERS,
  Code::READER_UNAVAILABLE,
  Code::UNKNOWN_READER,
  Code::UNKNOWN_CARD,
  Code::NO_SERVICE,
  Code::BAD_KEYSET,
  Code::NO_KEY,
  Code::NOT_FOUND,
  Code::NO_KEY_CONTAINER,
  Code::PERM,
  Code::NO_ACCESS,
  Code::SECURITY_VIOLATION,
  Code::SILENT_CONTEXT,
];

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

fn cache(cache: Option<PinPolicy>) -> String {
  match cache {
    Some(Ok(PinCache::Normal)) => "Windows keeps it for the process".into(),
    Some(Ok(PinCache::Timed(seconds))) => format!("Windows keeps it for {seconds} s"),
    Some(Ok(PinCache::None)) => "Windows does not keep it: each signature needs it".into(),
    Some(Ok(PinCache::AlwaysPrompt)) => "only a window of Windows can ask for it".into(),
    Some(Err(code)) => format!("the driver does not say whether Windows keeps it: {code}"),
    None => "nobody asked whether Windows keeps it".into(),
  }
}

impl Report {
  /// What the result means for the choice between the two designs. B is much
  /// more work, so only what speaks of a service itself speaks for it.
  pub fn conclusion(&self) -> String {
    let unknown = |why: &str| format!("NOT KNOWN. {why}");
    let Some(user) = &self.user else {
      return unknown("The trial ended before anybody signed.");
    };
    if user.signatures == 0 {
      return unknown("The user could not sign either, so this says nothing about a service.");
    }
    let Some(service) = &self.service else {
      return unknown("The user signed, and the service had no turn.");
    };
    if service.worked() {
      let pin = if service.pins > 1 {
        "Windows lost its PIN on the way: it has to give it again at a later connection."
      } else {
        "Windows kept its PIN through the pause."
      };
      return format!("DESIGN A WORKS. A service signs with the card of the user, without a window.\n{pin}");
    }
    if service.signatures > 0 {
      return "DESIGN A WORKS IN PART. A service signed with the card of the user, and failed later.\n\
              Send the file: the last step says at what."
        .into();
    }
    let Some(code) = service.code.map(Code) else {
      return unknown("The user signed, and the service stopped before the card gave it an answer.");
    };
    let why = if !OF_A_SERVICE.contains(&code) {
      "That can happen to anybody, so it does not speak against a service."
    } else if self.remote {
      "It has to in a Remote Desktop session, whose card is at the other machine.\nRun this at the machine itself."
    } else if !self.still_there {
      "The user could not open the key any more either. Was the card taken out?"
    } else {
      return format!(
        "DESIGN B. The service failed with {code}, while the card was there and\n\
         the user signs with it. A program of the user has to sign."
      );
    };
    unknown(&format!("The service failed with {code}.\n{why}"))
  }

  /// Whether another process of the user can go by the PIN that the first one gave.
  pub fn pin_of_a_process(&self) -> String {
    let unknown = |why: &str| format!("NOT KNOWN whether the PIN is of one process. {why}");
    let Some(other) = &self.other else {
      return unknown("No other process tried to sign without it.");
    };
    if other.signatures > 0 {
      return format!(
        "THE PIN IS NOT OF ONE PROCESS. Another one signed {} of 2 times without a PIN.\n\
         GP Client counts on the opposite: send the file.",
        other.signatures
      );
    }
    match other.code.map(Code) {
      Some(code @ (Code::SILENT_CONTEXT | Code::NOT_AUTHENTICATED | Code::NO_PIN_CACHE)) => format!(
        "THE PIN IS OF ONE PROCESS. Another one got {code}: Windows wanted to ask for the PIN.\n\
         So GP Client is rid of a PIN when its process for the card ends."
      ),
      Some(code) => unknown(&format!("The other process failed with {code}.")),
      None => unknown("The other process came to no answer of the card."),
    }
  }

  pub fn text(&self) -> String {
    let mut text = String::new();
    let mut add = |line: &str| {
      let _ = writeln!(text, "{line}");
    };
    add("GP Client: trial of a smart card on Windows");
    if self.dry {
      add("DRY RUN: a key in software, and a process in place of the service");
    }
    add(&format!("Version {}, {}", common::constants::VERSION, os()));
    add(&format!("Key: {}", self.key));
    add(&format!("PIN: {}", cache(self.cache)));
    add(if self.remote {
      "User: in a Remote Desktop session"
    } else {
      "User: at the machine itself"
    });
    if !self.opened.is_empty() {
      add("\nWithout a PIN");
      self.opened.iter().for_each(|step| add(&format!("  {}", line(step))));
    }
    let service = if self.dry {
      "The process in place of the service"
    } else {
      "The service, as LocalSystem"
    };
    for (name, part) in [
      ("The user", &self.user),
      ("The user in another process, without a PIN", &self.other),
      (service, &self.service),
    ] {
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
    if !self.after.is_empty() {
      add("\nThe user again, after the service and without a PIN");
      self.after.iter().for_each(|step| add(&format!("  {}", line(step))));
    }
    add(&format!("\n{}", self.pin_of_a_process()));
    add(&format!("\n{}", self.conclusion()));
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
    let failed = part(1, 0, Some("no"));
    let sees_no_card = Part {
      code: Some(Code::NO_READERS.0),
      ..failed.clone()
    };
    let never_ran = part(0, 0, Some("no answer"));
    for (user, service, start) in [
      (Some(&works), Some(&works), "DESIGN A WORKS."),
      (Some(&works), Some(&sees_no_card), "DESIGN B"),
      (Some(&works), Some(&failed), "NOT KNOWN"),
      (Some(&works), Some(&never_ran), "NOT KNOWN"),
      (Some(&works), None, "NOT KNOWN"),
      (Some(&failed), None, "NOT KNOWN"),
      (None, None, "NOT KNOWN"),
    ] {
      let report = |remote, still_there| Report {
        user: user.cloned(),
        service: service.cloned(),
        remote,
        still_there,
        ..Report::default()
      };
      let conclusion = report(false, true).conclusion();
      assert!(conclusion.starts_with(start), "{user:?}, {service:?}: {conclusion}");
      // A card that is not at this machine, or was taken out, says nothing.
      for (remote, still_there) in [(true, true), (false, false)] {
        let conclusion = report(remote, still_there).conclusion();
        assert!(!conclusion.starts_with("DESIGN B"), "{conclusion}");
      }
    }
  }

  #[test]
  fn the_table_says_what_was_done() {
    let report = Report {
      dry: true,
      key: "RSA 2048".into(),
      cache: Some(Err(Code::BAD_FLAGS)),
      user: Some(part(1, 2, None)),
      service: Some(part(1, 0, Some("0x8010001D"))),
      after: part(1, 0, None).steps,
      ..Report::default()
    };
    let text = report.text();
    for wanted in [
      "DRY RUN",
      "PIN: the driver does not say whether Windows keeps it: 0x80090009 (NTE_BAD_FLAGS)",
      "User: at the machine itself",
      "open the key           ok       12 ms",
      "STOPPED: 0x8010001D",
      "in another process, without a PIN: not run",
      "after the service and without a PIN",
      "NOT KNOWN",
    ] {
      assert!(text.contains(wanted), "{wanted}: {text}");
    }
  }
}
