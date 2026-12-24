//! What the watch script (design §6.5) reports of a client's log: the lines
//! its two patterns match, at the levels that reach the journal.

use std::sync::LazyLock;

use regex::Regex;

use crate::run::Run;

/// The events of the script.
const EVENT: &str = r"HIP check (due|done)|HIP report submitted|rekey due|ESP tunnel connected|Attempt \d+ (started|ended)|Tunnel re-established|mainloop returned 0|remaining timeout|ESP carried the tunnel|Since few packets|Few ESP packets|until the next (login|reconnect)|trying again in|ESP keys .* retired|tunnel engine|rekey policy|fetching new keys|Resuming after a pause";
/// The problems, which go before the events, without the two that only gpservice
/// logs.
const PROBLEM: &str = r"dead peer|loses most packets|using HTTPS instead|HIP check (or report )?failed|Reconnect failed|connect failed|Failed select|Logout failed|Failed to (re)?connect|no longer valid|panicked|did not answer .* within|cannot serve this gateway|ESP receive error|Rejecting the server certificate|NLB tunnel.control (failed|did not complete)|The proxy .* (refused|asks for|did not connect)";

/// What the reference engine has no line for (§6.4).
const NEW: [&str; 4] = [
  r"^ESP keys .* retired",
  "rekey policy",
  "fetching new keys",
  "until the next reconnect",
];
/// Lines of the reference engine, the engine's words for them (§6.5), and the
/// name that stands for both.
const REWORDED: [(&str, &str, &str); 2] = [
  ("mainloop returned 0", "Resuming after a pause", "resumed after a pause"),
  ("Failed select", r"did not answer .* within", "no answer in time"),
];

struct Patterns {
  event: Regex,
  problem: Regex,
  new: Vec<Regex>,
  reworded: Vec<(Regex, &'static str)>,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
  let regex = |pattern: &str| Regex::new(pattern).expect("a pattern");
  Patterns {
    event: regex(EVENT),
    problem: regex(PROBLEM),
    new: NEW.iter().map(|new| regex(new)).collect(),
    reworded: REWORDED
      .iter()
      .map(|(theirs, ours, both)| (regex(&format!("{theirs}|{ours}")), *both))
      .collect(),
  }
});

/// What the script reports of a line: all the words that matched, with the
/// name that a recorded run has for them, or nothing. `None` also for what the
/// reference engine has no line for.
pub fn reported(line: &str) -> Option<String> {
  let patterns = &*PATTERNS;
  let words = |pattern: &Regex| pattern.find_iter(line).map(|found| found.as_str()).collect::<Vec<_>>();
  let (kind, matched) = match words(&patterns.problem) {
    problem if problem.is_empty() => ("event", words(&patterns.event)),
    problem => ("PROBLEM", problem),
  };
  if matched.is_empty() || patterns.new.iter().any(|new| new.is_match(line)) {
    return None;
  }
  let reworded = patterns.reworded.iter().find(|(words, _)| words.is_match(line));
  let words = reworded.map_or_else(|| matched.join(", "), |(_, both)| (*both).to_owned());
  Some(format!("{kind} {words}"))
}

/// What the script reports of a run, in order, with its times and with names
/// for the ports of a proxy.
pub fn events(run: &Run) -> Vec<(f64, String)> {
  let lines = run.log.iter().filter_map(|line| {
    let (at, line) = line.trim_start().split_once(' ')?;
    let (level, text) = line.split_once(' ')?;
    let shown = matches!(level, "ERROR" | "WARN" | "INFO");
    let event = reported(&run.without_ports(text.trim_start())).filter(|_| shown)?;
    Some((at.parse().ok()?, event))
  });
  lines.collect()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::run::tests::empty;

  /// Lines of each engine, as the journal has them.
  #[test]
  fn the_lines_of_both_engines_have_one_name() {
    for (theirs, ours, name) in [
      (
        "openconnect_mainloop returned 0, reconnecting",
        "Resuming after a pause; reconnecting",
        "event resumed after a pause",
      ),
      (
        "Failed select() for socket recv: Connection timed out",
        "The gateway did not answer the HIP check within 30 s",
        "PROBLEM no answer in time",
      ),
      (
        "GlobalProtect HIP check due; doing it beside the tunnel",
        "GlobalProtect HIP check due; doing it beside the tunnel",
        "event HIP check due",
      ),
      (
        "Failed to connect ESP tunnel; using HTTPS instead.",
        "Failed to connect ESP tunnel; using HTTPS instead.",
        "PROBLEM Failed to connect, using HTTPS instead",
      ),
      ("ESP detected dead peer", "ESP detected dead peer", "PROBLEM dead peer"),
      (
        "ESP loses most packets",
        "ESP loses most packets",
        "PROBLEM loses most packets",
      ),
    ] {
      assert_eq!(reported(theirs).as_deref(), Some(name), "{theirs}");
      assert_eq!(reported(ours).as_deref(), Some(name), "{ours}");
    }
  }

  #[test]
  fn other_lines_and_the_engines_own_are_nothing() {
    for line in [
      "Send ESP probes for DPD",
      "Connected to 192.0.2.1:443",
      "ESP keys 0x00001001/0x00002001 retired after 3 s (pause): in 1, out 4",
      "ESP was lost; fetching new keys in 120 seconds",
      "ESP was lost, and two tries to bring it back were in vain; using HTTPS until the next reconnect",
    ] {
      assert_eq!(reported(line), None, "{line}");
    }
  }

  #[test]
  fn events_come_in_order_without_the_lines_the_journal_does_not_get() {
    let mut run = empty("a_run");
    run.log = [
      "    1.250 INFO  GlobalProtect rekey due; preparing it beside the tunnel",
      "    1.500 DEBUG GlobalProtect rekey due",
      "    2.000 WARN  ESP detected dead peer",
      "not a line of the log",
    ]
    .map(str::to_owned)
    .to_vec();
    let expected = [(1.25, "event rekey due"), (2.0, "PROBLEM dead peer")];
    assert_eq!(events(&run), expected.map(|(at, event)| (at, event.to_owned())));
  }
}
