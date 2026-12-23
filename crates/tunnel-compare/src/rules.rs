//! The rules of design §8.6: whether a run of the engine is at least as good
//! as openconnect's, by the numbers of both on the line of [`Run::summary`].
//!
//! [`Run::summary`]: crate::run::Run::summary

use std::{fmt, fs, path::Path};

/// How much longer than openconnect's a gap may be: a share of it, and
/// seconds.
const GAP: (f64, f64) = (1.10, 0.25);
/// The same for a round trip. That of a ping that waits for the end of an
/// outage is a part of the gap.
const ROUND_TRIP: (f64, f64) = (1.10, 0.05);
/// The least share of openconnect's answers.
const ANSWERS: f64 = 0.95;
/// How much later than openconnect the engine may do a thing: openconnect's
/// timers can be a second early.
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
  pub rtt_p50: Option<f64>,
  pub rtt_p99: Option<f64>,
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
      rtt_p50,
      rtt_p99,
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
      rtt_p50: time(rtt_p50, "rtt_p50 ")?,
      rtt_p99: time(rtt_p99, "rtt_p99 ")?,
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

/// Whether both ends count as the same (design §8.6).
fn same_end(theirs: &str, ours: &str, paused_early: bool) -> bool {
  let interrupted = format!("Exited({})", -libc::EINTR);
  let io = format!("Exited({})", -libc::EIO);
  theirs == ours || (paused_early && ours == interrupted && theirs == io)
}

/// A rule that a run of the engine breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
  /// The number it is about, as [`Run::summary`] or [`LOAD`] names it.
  ///
  /// [`Run::summary`]: crate::run::Run::summary
  pub what: &'static str,
  pub theirs: String,
  pub ours: String,
  /// The most it may be, where that is not openconnect's own number.
  limit: Option<String>,
  /// The rank or the seed it is about, of several.
  of: Option<String>,
}

impl Broken {
  fn new(what: &'static str, theirs: impl fmt::Display, ours: impl fmt::Display) -> Broken {
    Broken {
      what,
      theirs: theirs.to_string(),
      ours: ours.to_string(),
      limit: None,
      of: None,
    }
  }

  fn of(self, of: impl Into<String>) -> Broken {
    Broken {
      of: Some(of.into()),
      ..self
    }
  }
}

impl fmt::Display for Broken {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if let Some(of) = &self.of {
      write!(f, "{of}: ")?;
    }
    write!(f, "{}: {}, openconnect {}", self.what, self.ours, self.theirs)?;
    self
      .limit
      .as_ref()
      .map_or(Ok(()), |limit| write!(f, ", at most {limit}"))
  }
}

/// `None` is a thing that did not happen, which is later than any.
fn at_most(what: &'static str, theirs: Option<f64>, ours: Option<f64>, limit: impl Fn(f64) -> f64) -> Option<Broken> {
  let theirs = theirs?;
  let limit = limit(theirs);
  // The numbers have two decimals.
  if ours.is_some_and(|ours| ours <= limit + 0.005) {
    return None;
  }
  let ours = ours.map_or_else(|| "never".to_owned(), |ours| format!("{ours:.2} s"));
  Some(Broken {
    limit: Some(format!("{limit:.2} s")),
    ..Broken::new(what, format!("{theirs:.2} s"), ours)
  })
}

/// The moves between ESP and TLS that come too late.
fn late_moves(theirs: &Numbers, ours: &Numbers) -> impl Iterator<Item = Broken> {
  let late = |theirs: f64| theirs + LATER;
  let to_tls = at_most("time_to_tls", theirs.time_to_tls, ours.time_to_tls, late);
  let back = at_most("time_back_to_esp", theirs.time_back_to_esp, ours.time_back_to_esp, late);
  to_tls.into_iter().chain(back)
}

/// The rules that `ours`, a run of the engine, breaks beside `theirs`,
/// openconnect's run of the same scenario and seed.
pub fn broken(theirs: &Numbers, ours: &Numbers, terms: Terms) -> Vec<Broken> {
  let mut broken = Vec::new();
  if let Some((our_end, our_time)) = &ours.end {
    let same = theirs.end.as_ref().is_some_and(|(their_end, their_time)| {
      same_end(their_end, our_end, terms.paused_early) && (our_time - their_time).abs() <= LATER
    });
    if !same {
      let shown = |end: &Option<(String, f64)>| match end {
        Some((end, at)) => format!("{end} at {at:.2} s"),
        None => "running".to_owned(),
      };
      broken.push(Broken::new("end", shown(&theirs.end), shown(&ours.end)));
    }
  }
  let share = |(share, more): (f64, f64)| move |theirs: f64| theirs * share + more;
  broken.extend(at_most("gap_rtt", theirs.gap_rtt, ours.gap_rtt, share(GAP)));
  broken.extend(at_most("gap_up", theirs.gap_up, ours.gap_up, share(GAP)));
  let first_answer = |theirs: f64| theirs + LATER;
  broken.extend(at_most(
    "first_answer",
    theirs.first_answer,
    ours.first_answer,
    first_answer,
  ));
  broken.extend(late_moves(theirs, ours));
  // Of a session that went on for longer, other pings count.
  if theirs.end.is_some() == ours.end.is_some() {
    broken.extend(at_most("rtt_p50", theirs.rtt_p50, ours.rtt_p50, share(ROUND_TRIP)));
    broken.extend(at_most("rtt_p99", theirs.rtt_p99, ours.rtt_p99, share(ROUND_TRIP)));
  }
  if (ours.answers as f64) < theirs.answers as f64 * ANSWERS {
    broken.push(Broken::new("answers", theirs.answers, ours.answers));
  }
  if ours.lost_outside > 0 {
    broken.push(Broken::new(
      "lost outside the window",
      theirs.lost_outside,
      ours.lost_outside,
    ));
  }
  if ours.switches > theirs.switches + MORE_SWITCHES {
    broken.push(Broken::new("switches", theirs.switches, ours.switches));
  }
  let ran = |numbers: &Numbers| {
    let end = numbers.end.as_ref().map_or(terms.duration, |(_, at)| *at);
    end.clamp(0.01, terms.duration)
  };
  for (what, (theirs_count, ours_count)) in LOAD.into_iter().zip(theirs.load.into_iter().zip(ours.load)) {
    let per_minute = |count: u64, numbers: &Numbers| count as f64 * 60.0 / ran(numbers);
    if ours_count > theirs_count && per_minute(ours_count, ours) > per_minute(theirs_count, theirs) {
      broken.push(Broken::new(what, theirs_count, ours_count));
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
    rtt_p50: time(|run| run.rtt_p50),
    rtt_p99: time(|run| run.rtt_p99),
    switches: count(&|run| run.switches),
    end: ends[place].clone(),
    load: std::array::from_fn(|index| count(&|run| run.load[index])),
  }
}

/// [`broken`] for all seeds of a scenario: of one seed for itself, of several
/// for the worst and the median of each number. Where openconnect left ESP or
/// came back to it in too few seeds for a rank to have the time, only the seed
/// itself tells whether the engine was in time.
pub fn broken_by_seeds(theirs: &[Numbers], ours: &[Numbers], terms: Terms) -> Vec<Broken> {
  let seeds = |runs: &[Numbers]| runs.iter().map(|run| run.seed).collect::<Vec<_>>();
  assert_eq!(seeds(theirs), seeds(ours), "other seeds");
  if let ([theirs], [ours]) = (theirs, ours) {
    return broken(theirs, ours, terms);
  }
  let ranks = [Rank::Worst, Rank::Median].into_iter().flat_map(|rank| {
    let broken = broken(&ranked(theirs, rank), &ranked(ours, rank), terms);
    broken.into_iter().map(move |rule| rule.of(format!("{rank:?}")))
  });
  let each = theirs.iter().zip(ours).flat_map(|(theirs, ours)| {
    let late = late_moves(theirs, ours);
    late.map(|rule| rule.of(format!("Seed {}", theirs.seed)))
  });
  ranks.chain(each).collect()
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
    assert_eq!((numbers.rtt_p50, numbers.rtt_p99), (Some(0.0), Some(0.01)));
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
    assert_eq!(broken(&theirs, &theirs, TERMS), []);
    type Change = fn(&mut Numbers);
    let cases: [(&str, Change, Change); 16] = [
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
      ("lost outside the window", |n| n.lost = 400, |n| n.lost_outside = 1),
      ("rtt_p50", |n| n.rtt_p50 = Some(0.05), |n| n.rtt_p50 = Some(0.06)),
      ("rtt_p99", |n| n.rtt_p99 = Some(0.06), |n| n.rtt_p99 = Some(0.07)),
      ("rtt_p99", |_| (), |n| n.rtt_p99 = None),
      ("switches", |n| n.switches = 2, |n| n.switches = 3),
      ("connections", |n| n.load[0] = 2, |n| n.load[0] = 4),
      ("logouts", |n| n.load[4] = 0, |n| n.load[4] = 2),
      ("end", |_| (), |n| n.end = ended("Exited(-5)", 39.0)),
    ];
    for (rule, within, beyond) in cases {
      assert_eq!(broken(&theirs, &changed(within), TERMS), [], "{rule}");
      let found = broken(&theirs, &changed(beyond), TERMS);
      assert!(found.iter().any(|broken| broken.what == rule), "{rule}: {found:?}");
    }
  }

  #[test]
  fn what_openconnect_did_not_do_is_no_limit() {
    let theirs = changed(|n| (n.gap_rtt, n.time_to_tls, n.time_back_to_esp) = (None, None, None));
    assert_eq!(broken(&theirs, &numbers(), TERMS), []);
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
    assert_eq!(broken(&theirs, &numbers(), TERMS), [], "openconnect alone ended");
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
    assert_eq!(broken(&theirs, &ours(8), TERMS), []);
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
    assert_eq!(broken_by_seeds(&theirs, &runs([5.0, 1.0, 2.0]), TERMS), []);
    let median = broken_by_seeds(&theirs, &runs([1.0, 5.0, 5.0]), TERMS);
    assert!(
      median.len() == 1 && median[0].to_string().starts_with("Median: gap_rtt: 5.00 s"),
      "{median:?}"
    );
    let worst = broken_by_seeds(&theirs, &runs([1.0, 5.8, 2.0]), TERMS);
    assert_eq!(worst.len(), 1, "{worst:?}");
    assert_eq!(
      worst[0].to_string(),
      "Worst: gap_rtt: 5.80 s, openconnect 5.00 s, at most 5.75 s"
    );

    let one_ended = |mut runs: Vec<Numbers>| {
      runs[0].end = ended("Exited(-5)", 20.0);
      runs
    };
    assert_eq!(broken_by_seeds(&theirs, &one_ended(runs([1.0; 3])), TERMS).len(), 1);
    let mut fewer = runs([1.0; 3]);
    fewer[2].answers = 600;
    let found = broken_by_seeds(&theirs, &fewer, TERMS);
    let found: Vec<String> = found.iter().map(Broken::to_string).collect();
    assert_eq!(found, ["Worst: answers: 600, openconnect 674"]);
  }

  /// One verdict in three seeds, as openconnect has in two loss rows: neither
  /// its worst nor its median time is one.
  #[test]
  fn a_time_that_one_seed_has_binds_the_same_seed() {
    type Time = fn(&mut Numbers) -> &mut Option<f64>;
    let times: [(&str, Time); 2] = [
      ("time_to_tls", |n| &mut n.time_to_tls),
      ("time_back_to_esp", |n| &mut n.time_back_to_esp),
    ];
    for (what, time) in times {
      let runs = |times: [Option<f64>; 3]| -> Vec<Numbers> {
        let runs = times.into_iter().enumerate();
        let run = |(index, seconds)| {
          changed(|n| {
            n.seed = index as u64 + 1;
            *time(n) = seconds;
          })
        };
        runs.map(run).collect()
      };
      let theirs = runs([None, None, Some(10.05)]);
      for in_time in [Some(10.05), Some(11.05), Some(2.0)] {
        assert_eq!(broken_by_seeds(&theirs, &runs([None, None, in_time]), TERMS), []);
      }
      // Where openconnect has none, the engine's is no fault.
      assert_eq!(broken_by_seeds(&theirs, &runs([Some(20.0); 3]), TERMS).len(), 1);
      for (late, shown) in [(Some(20.05), "20.05 s"), (Some(11.06), "11.06 s"), (None, "never")] {
        let found = broken_by_seeds(&theirs, &runs([None, None, late]), TERMS);
        let found: Vec<String> = found.iter().map(Broken::to_string).collect();
        let expected = format!("Seed 3: {what}: {shown}, openconnect 10.05 s, at most 11.05 s");
        assert_eq!(found, [expected]);
      }
    }
  }

  /// The round trips of a session that went on for longer say nothing.
  #[test]
  fn round_trips_count_where_both_ran_as_long() {
    let slow = |end: Option<(String, f64)>| {
      changed(|n| {
        n.rtt_p99 = Some(9.0);
        n.end = end;
      })
    };
    let ended_too = changed(|n| n.end = ended("Exited(-5)", 30.0));
    assert_eq!(broken(&ended_too, &slow(None), TERMS), []);
    for theirs in [numbers(), ended_too] {
      let found = broken(&theirs, &slow(theirs.end.clone()), TERMS);
      assert_eq!(found.len(), 1, "{found:?}");
      assert_eq!(found[0].what, "rtt_p99");
    }
  }
}
