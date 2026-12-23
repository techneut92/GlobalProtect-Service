//! The rules of design §8.6: whether a run of the engine is at least as good
//! as openconnect's, by the numbers of both on the line of [`Run::summary`].
//!
//! [`Run::summary`]: crate::run::Run::summary

use std::{fs, path::Path};

/// How much longer than openconnect's a gap may be: a share of it, and
/// seconds.
const GAP: (f64, f64) = (1.10, 0.25);
/// The least share of openconnect's answers.
const ANSWERS: f64 = 0.95;
/// How much later than openconnect the engine may do a thing (§3.1).
const LATER: f64 = 1.0;
const MORE_SWITCHES: u64 = 1;

const LOAD: [&str; 5] = ["connections", "getconfigs", "HIP checks", "HIP reports", "logouts"];

/// The numbers of a run, in seconds.
#[derive(Debug, Clone, PartialEq)]
pub struct Numbers {
  pub scenario: String,
  pub seed: u64,
  pub gap_rtt: Option<f64>,
  pub gap_up: Option<f64>,
  pub first_answer: Option<f64>,
  pub time_to_tls: Option<f64>,
  pub time_back_to_esp: Option<f64>,
  pub lost: u64,
  pub lost_outside: u64,
  pub answers: u64,
  pub switches: u64,
  /// How the client ended within the run, and when.
  pub end: Option<(String, f64)>,
  /// What the client cost the gateway, as [`LOAD`] names it.
  pub load: [u64; 5],
}

fn seconds(text: &str) -> Option<Option<f64>> {
  match text {
    "-" => Some(None),
    _ => Some(Some(text.strip_suffix(" s")?.parse().ok()?)),
  }
}

impl Numbers {
  /// Reads a line of a baseline; `None` for another line.
  pub fn parse(line: &str) -> Option<Numbers> {
    let (scenario, rest) = line.split_once(" seed ")?;
    let (seed, rest) = rest.split_once(": ")?;
    let fields: Vec<&str> = rest.split(", ").collect();
    let [
      gap_rtt,
      gap_up,
      first,
      to_tls,
      back,
      lost,
      answers,
      _,
      _,
      switches,
      end,
      load,
    ] = fields[..]
    else {
      return None;
    };
    let time = |field: &str, name: &str| seconds(field.strip_prefix(name)?);
    let lost = lost.strip_prefix("lost ")?.strip_suffix(" outside the window)")?;
    let (lost, lost_outside) = lost.split_once(" (")?;
    let end = match end.strip_prefix("end ")? {
      "running" => None,
      end => {
        let (code, at) = end.split_once(" at ")?;
        Some((code.to_owned(), seconds(at)??))
      }
    };
    let counts: Vec<u64> = load.split(' ').filter_map(|word| word.parse().ok()).collect();
    Some(Numbers {
      scenario: scenario.to_owned(),
      seed: seed.parse().ok()?,
      gap_rtt: time(gap_rtt, "gap_rtt ")?,
      gap_up: time(gap_up, "gap_up ")?,
      first_answer: time(first, "first_answer ")?,
      time_to_tls: time(to_tls, "time_to_tls ")?,
      time_back_to_esp: time(back, "time_back_to_esp ")?,
      lost: lost.parse().ok()?,
      lost_outside: lost_outside.parse().ok()?,
      answers: answers.strip_prefix("answers ")?.parse().ok()?,
      switches: switches.strip_prefix("switches ")?.parse().ok()?,
      end,
      load: counts.try_into().ok()?,
    })
  }

  /// The runs of the baseline of `row`, in `dir`.
  pub fn baseline(dir: &Path, row: &str) -> Vec<Numbers> {
    let path = dir.join(format!("{row}.txt"));
    let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    text.lines().filter_map(Numbers::parse).collect()
  }
}

/// What the rules have to know of a scenario.
#[derive(Debug, Clone, Copy)]
pub struct Terms {
  /// How long it runs, in seconds.
  pub duration: f64,
  /// The client is paused before its tunnel is up, which ends openconnect with
  /// -EIO or -EINTR by the stage and the engine with -EINTR (§3.13).
  pub paused_early: bool,
}

/// Whether both ends are of one class (§3.13).
fn same_end(theirs: &str, ours: &str, paused_early: bool) -> bool {
  let interrupted = format!("Exited({})", -libc::EINTR);
  let io = format!("Exited({})", -libc::EIO);
  theirs == ours || (paused_early && ours == interrupted && theirs == io)
}

/// `None` is a thing that did not happen, which is later than any.
fn at_most(broken: &mut Vec<String>, what: &str, ours: Option<f64>, theirs: Option<f64>, limit: impl Fn(f64) -> f64) {
  let Some(theirs) = theirs else { return };
  let limit = limit(theirs);
  // The numbers have two decimals.
  if ours.is_none_or(|ours| ours > limit + 0.005) {
    let ours = ours.map_or_else(|| "never".to_owned(), |ours| format!("{ours:.2} s"));
    broken.push(format!(
      "{what}: {ours}, openconnect {theirs:.2} s, at most {limit:.2} s"
    ));
  }
}

/// The rules that `ours`, a run of the engine, breaks beside `theirs`,
/// openconnect's run of the same scenario and seed.
pub fn broken(theirs: &Numbers, ours: &Numbers, terms: Terms) -> Vec<String> {
  let mut broken = Vec::new();
  match (&theirs.end, &ours.end) {
    (None, Some((end, at))) => broken.push(format!("end: {end} at {at:.2} s, which openconnect survived")),
    (Some((theirs, their_time)), Some((ours, at))) => {
      if !same_end(theirs, ours, terms.paused_early) {
        broken.push(format!("end: {ours}, openconnect {theirs}"));
      }
      if (at - their_time).abs() > LATER {
        broken.push(format!("end: at {at:.2} s, openconnect at {their_time:.2} s"));
      }
    }
    (_, None) => {}
  }
  let gap = |theirs: f64| theirs * GAP.0 + GAP.1;
  let later = |theirs: f64| theirs + LATER;
  at_most(&mut broken, "gap_rtt", ours.gap_rtt, theirs.gap_rtt, gap);
  at_most(&mut broken, "gap_up", ours.gap_up, theirs.gap_up, gap);
  at_most(
    &mut broken,
    "first_answer",
    ours.first_answer,
    theirs.first_answer,
    later,
  );
  at_most(&mut broken, "time_to_tls", ours.time_to_tls, theirs.time_to_tls, later);
  at_most(
    &mut broken,
    "time_back_to_esp",
    ours.time_back_to_esp,
    theirs.time_back_to_esp,
    later,
  );
  if (ours.answers as f64) < theirs.answers as f64 * ANSWERS {
    broken.push(format!("answers: {}, openconnect {}", ours.answers, theirs.answers));
  }
  if ours.lost_outside > 0 {
    broken.push(format!("lost outside the window: {}", ours.lost_outside));
  }
  if ours.switches > theirs.switches + MORE_SWITCHES {
    broken.push(format!("switches: {}, openconnect {}", ours.switches, theirs.switches));
  }
  let ran = |numbers: &Numbers| {
    let end = numbers.end.as_ref().map_or(terms.duration, |(_, at)| *at);
    end.clamp(0.01, terms.duration)
  };
  for (what, (theirs_count, ours_count)) in LOAD.into_iter().zip(theirs.load.into_iter().zip(ours.load)) {
    let per_minute = |count: u64, numbers: &Numbers| count as f64 * 60.0 / ran(numbers);
    if ours_count > theirs_count && per_minute(ours_count, ours) > per_minute(theirs_count, theirs) {
      broken.push(format!("{what}: {ours_count}, openconnect {theirs_count}"));
    }
  }
  broken
}

/// Which of the seeds of a loss scenario is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rank {
  Worst,
  Median,
}

/// Each number by itself as the `rank` of `runs` has it.
fn ranked(runs: &[Numbers], rank: Rank) -> Numbers {
  let place = match rank {
    Rank::Worst => runs.len() - 1,
    Rank::Median => runs.len() / 2,
  };
  let time = |of: fn(&Numbers) -> Option<f64>| {
    let mut times: Vec<f64> = runs.iter().map(|run| of(run).unwrap_or(f64::INFINITY)).collect();
    times.sort_by(f64::total_cmp);
    Some(times[place]).filter(|time| time.is_finite())
  };
  let count = |of: &dyn Fn(&Numbers) -> u64| {
    let mut counts: Vec<u64> = runs.iter().map(of).collect();
    counts.sort_unstable();
    counts[place]
  };
  let most = runs.iter().map(|run| run.answers).max().unwrap_or(0);
  // The first end: a session that ended is worse than one that did not.
  let mut ends: Vec<_> = runs.iter().map(|run| run.end.clone()).collect();
  ends.sort_by_key(|end| end.is_some());
  Numbers {
    scenario: runs[0].scenario.clone(),
    seed: runs[0].seed,
    gap_rtt: time(|run| run.gap_rtt),
    gap_up: time(|run| run.gap_up),
    first_answer: time(|run| run.first_answer),
    time_to_tls: time(|run| run.time_to_tls),
    time_back_to_esp: time(|run| run.time_back_to_esp),
    lost: count(&|run| run.lost),
    lost_outside: count(&|run| run.lost_outside),
    answers: most - count(&|run| most - run.answers),
    switches: count(&|run| run.switches),
    end: ends[place].clone(),
    load: std::array::from_fn(|index| count(&|run| run.load[index])),
  }
}

/// [`broken`] for all seeds of a scenario: of one seed for itself, of several
/// for the worst and the median of each number.
pub fn broken_by_seeds(theirs: &[Numbers], ours: &[Numbers], terms: Terms) -> Vec<String> {
  let seeds = |runs: &[Numbers]| runs.iter().map(|run| run.seed).collect::<Vec<_>>();
  assert_eq!(seeds(theirs), seeds(ours), "other seeds");
  if let ([theirs], [ours]) = (theirs, ours) {
    return broken(theirs, ours, terms);
  }
  let ranks = [Rank::Worst, Rank::Median];
  let broken = ranks.into_iter().flat_map(|rank| {
    let broken = broken(&ranked(theirs, rank), &ranked(ours, rank), terms);
    broken.into_iter().map(move |rule| format!("{rank:?}: {rule}"))
  });
  broken.collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  const TERMS: Terms = Terms {
    duration: 40.0,
    paused_early: false,
  };

  fn numbers() -> Numbers {
    let line = "outage_18_s seed 7: gap_rtt 18.33 s, gap_up 18.30 s, first_answer 0.10 s, time_to_tls 9.00 s, \
                time_back_to_esp 0.31 s, lost 124 (0 outside the window), answers 674, rtt_p50 0.00 s, rtt_p99 0.01 s, \
                switches 1, end running, load 3 connections 2 getconfig 3 hip checks 0 hip reports 1 logouts";
    Numbers::parse(line).unwrap()
  }

  fn changed(change: impl FnOnce(&mut Numbers)) -> Numbers {
    let mut numbers = numbers();
    change(&mut numbers);
    numbers
  }

  fn ended(code: &str, at: f64) -> Option<(String, f64)> {
    Some((code.to_owned(), at))
  }

  #[test]
  fn a_line_of_a_baseline_gives_its_numbers() {
    let numbers = numbers();
    assert_eq!((numbers.scenario.as_str(), numbers.seed), ("outage_18_s", 7));
    assert_eq!((numbers.gap_rtt, numbers.gap_up), (Some(18.33), Some(18.3)));
    assert_eq!((numbers.time_to_tls, numbers.time_back_to_esp), (Some(9.0), Some(0.31)));
    assert_eq!((numbers.lost, numbers.lost_outside, numbers.answers), (124, 0, 674));
    assert_eq!((numbers.switches, numbers.load), (1, [3, 2, 3, 0, 1]));
    assert_eq!(numbers.end, None);
    let line = "no_listener seed 7: gap_rtt -, gap_up -, first_answer -, time_to_tls -, time_back_to_esp -, lost 0 (0 \
                outside the window), answers 0, rtt_p50 -, rtt_p99 -, switches 0, end Exited(-5) at 0.02 s, load 0 \
                connections 0 getconfig 0 hip checks 0 hip reports 0 logouts";
    let numbers = Numbers::parse(line).unwrap();
    assert_eq!((numbers.gap_rtt, numbers.end), (None, ended("Exited(-5)", 0.02)));
    for other in ["# build: tree", "  control requests -; 110 lines -", ""] {
      assert_eq!(Numbers::parse(other), None, "{other}");
    }
  }

  /// Each rule, at its limit and beyond it.
  #[test]
  fn each_rule_holds_up_to_its_limit() {
    let theirs = numbers();
    assert_eq!(broken(&theirs, &theirs, TERMS), [""; 0]);
    type Change = fn(&mut Numbers);
    let cases: [(&str, Change, Change); 13] = [
      ("gap_rtt", |n| n.gap_rtt = Some(20.41), |n| n.gap_rtt = Some(20.43)),
      ("gap_rtt", |_| (), |n| n.gap_rtt = None),
      ("gap_up", |n| n.gap_up = Some(20.38), |n| n.gap_up = Some(20.39)),
      (
        "first_answer",
        |n| n.first_answer = Some(1.1),
        |n| n.first_answer = Some(1.11),
      ),
      (
        "time_to_tls",
        |n| n.time_to_tls = Some(10.0),
        |n| n.time_to_tls = Some(10.01),
      ),
      ("time_to_tls", |_| (), |n| n.time_to_tls = None),
      (
        "time_back_to_esp",
        |n| n.time_back_to_esp = Some(1.31),
        |n| n.time_back_to_esp = None,
      ),
      ("answers", |n| n.answers = 641, |n| n.answers = 640),
      ("lost outside", |n| n.lost = 400, |n| n.lost_outside = 1),
      ("switches", |n| n.switches = 2, |n| n.switches = 3),
      ("connections", |n| n.load[0] = 2, |n| n.load[0] = 4),
      ("logouts", |n| n.load[4] = 0, |n| n.load[4] = 2),
      ("end", |_| (), |n| n.end = ended("Exited(-5)", 39.0)),
    ];
    for (rule, within, beyond) in cases {
      assert_eq!(broken(&theirs, &changed(within), TERMS), [""; 0], "{rule}");
      let found = broken(&theirs, &changed(beyond), TERMS);
      assert!(found.iter().any(|broken| broken.starts_with(rule)), "{rule}: {found:?}");
    }
  }

  #[test]
  fn what_openconnect_did_not_do_is_no_limit() {
    let theirs = changed(|n| (n.gap_rtt, n.time_to_tls, n.time_back_to_esp) = (None, None, None));
    assert_eq!(broken(&theirs, &numbers(), TERMS), [""; 0]);
  }

  #[test]
  fn both_ends_are_the_same_at_the_same_time() {
    let theirs = changed(|n| n.end = ended("Exited(-5)", 30.0));
    let found = |code, at, terms| broken(&theirs, &changed(|n| n.end = ended(code, at)), terms).len();
    assert_eq!(found("Exited(-5)", 30.9, TERMS), 0);
    assert_eq!(
      found("Exited(-5)", 28.9, TERMS),
      1,
      "sooner, which openconnect survived"
    );
    assert_eq!(found("Exited(-5)", 31.1, TERMS), 1);
    assert_eq!(found("Exited(-1)", 30.0, TERMS), 1);
    assert_eq!(broken(&theirs, &numbers(), TERMS), [""; 0], "openconnect alone ended");
    // The class of a pause before the first up.
    let paused = Terms {
      paused_early: true,
      ..TERMS
    };
    assert_eq!(found("Exited(-4)", 30.0, TERMS), 1);
    assert_eq!(found("Exited(-4)", 30.0, paused), 0);
    assert_eq!(found("Exited(-1)", 30.0, paused), 1);
  }

  /// An engine that goes on where openconnect ended costs more, per minute no
  /// more.
  #[test]
  fn the_load_counts_per_minute() {
    let theirs = changed(|n| {
      n.end = ended("Exited(-1)", 10.0);
      n.load = [2, 2, 2, 0, 1];
    });
    let ours = |connections| changed(|n| n.load = [connections, 2, 2, 0, 1]);
    assert_eq!(broken(&theirs, &ours(8), TERMS), [""; 0]);
    assert_eq!(broken(&theirs, &ours(9), TERMS).len(), 1);
  }

  #[test]
  fn several_seeds_are_judged_by_the_worst_and_the_median() {
    let runs = |gaps: [f64; 3]| -> Vec<Numbers> {
      let runs = gaps.into_iter().enumerate();
      let run = |(seed, gap)| {
        changed(|n| {
          n.seed = seed as u64;
          n.gap_rtt = Some(gap);
        })
      };
      runs.map(run).collect()
    };
    let theirs = runs([1.0, 5.0, 2.0]);
    assert_eq!(broken_by_seeds(&theirs, &runs([5.0, 1.0, 2.0]), TERMS), [""; 0]);
    let median = broken_by_seeds(&theirs, &runs([1.0, 5.0, 5.0]), TERMS);
    assert!(
      median.len() == 1 && median[0].starts_with("Median: gap_rtt"),
      "{median:?}"
    );
    let worst = broken_by_seeds(&theirs, &runs([1.0, 5.8, 2.0]), TERMS);
    assert!(worst.len() == 1 && worst[0].starts_with("Worst: gap_rtt"), "{worst:?}");

    let one_ended = |mut runs: Vec<Numbers>| {
      runs[0].end = ended("Exited(-5)", 20.0);
      runs
    };
    assert_eq!(broken_by_seeds(&theirs, &one_ended(runs([1.0; 3])), TERMS).len(), 1);
    let mut fewer = runs([1.0; 3]);
    fewer[2].answers = 600;
    let found = broken_by_seeds(&theirs, &fewer, TERMS);
    assert_eq!(found, ["Worst: answers: 600, openconnect 674"]);
  }
}
