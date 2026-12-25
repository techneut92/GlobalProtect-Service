//! The runs in `reference/`, which the engine is held to. They are of the
//! reference engine, the one that 1.8.0 had beside this one, and were recorded
//! before 1.9.0. Nothing here can record them again.
//!
//! The text is that of the golden vectors: `#` comments, blocks separated by
//! blank lines, and lines of a name, a space and a value. A block for each run
//! has the notes of its recorder and then the lines of [`Observed`]. The blocks
//! after them have the bytes of the requests, escaped, each `text` once.

use std::{
  collections::BTreeMap,
  ffi::OsString,
  fmt::Write as _,
  fs,
  path::{Path, PathBuf},
};

use crate::{
  build_id::root,
  observed::Observed,
  rules::Numbers,
  vectors::{Block, blocks, escape, unescape, value},
};

/// A run as its file has it.
#[derive(Debug, Clone)]
pub struct Recorded {
  pub notes: Block,
  pub run: Observed,
}

impl Recorded {
  /// The numbers of a run of the matrix.
  pub fn numbers(&self) -> Numbers {
    let line = value(&self.notes, "numbers").unwrap_or_default();
    Numbers::parse(line).unwrap_or_else(|| panic!("{}: no numbers", self.run.scenario))
  }
}

/// The files of the matrix are `matrix/<row>.txt`.
pub fn dir() -> PathBuf {
  root().join("crates/tunnel-compare/reference")
}

/// The file with the runs of `row`.
pub fn row(row: &str) -> PathBuf {
  dir().join(format!("matrix/{row}.txt"))
}

/// The file of `runs`, each with its notes, whole lines of a name and a value,
/// after the comments of `head`.
pub fn text(head: &str, runs: &[(String, Observed)]) -> String {
  let mut requests: Vec<String> = Vec::new();
  let mut file = head.to_owned();
  for (notes, run) in runs {
    let lines = run.lines(|request| {
      let known = requests.iter().position(|text| text == request);
      let index = known.unwrap_or_else(|| {
        requests.push(request.to_owned());
        requests.len() - 1
      });
      index + 1
    });
    let _ = write!(file, "\n{notes}{lines}");
  }
  for (index, request) in requests.iter().enumerate() {
    let request = escape(request.as_bytes());
    let _ = writeln!(file, "\ntext {}\n{}", index + 1, request.trim_end_matches('\n'));
  }
  file
}

/// The runs of a file, in their order.
pub fn parse(file: &str) -> Vec<Recorded> {
  let mut requests = BTreeMap::new();
  let mut runs = Vec::new();
  for part in file.split("\n\n").filter(|part| !part.starts_with('#')) {
    let Some(request) = part.strip_prefix("text ") else {
      runs.extend(blocks(part));
      continue;
    };
    let (number, request) = request.split_once('\n').expect("a text without its number");
    let request = unescape(request).and_then(|request| String::from_utf8(request).ok());
    let number: usize = number.parse().expect("the number of a text");
    requests.insert(
      number,
      request.unwrap_or_else(|| panic!("text {number} is not escaped")),
    );
  }
  let request = |number: usize| requests.get(&number).expect("a request without its text").clone();
  let runs = runs.into_iter().map(|block| {
    let run = Observed::read(&block, request);
    let notes = block.into_iter().take_while(|(name, _)| name != "run").collect();
    Recorded { notes, run }
  });
  runs.collect()
}

/// The runs of a file in `reference/`, with the `GP_DNS_DOMAINS` that is in
/// none of them. Every tun program got it empty, but the process that recorded
/// the runs had it as well, and [`given`](crate::observed::given) leaves out what
/// comes from there.
pub fn read(path: &Path) -> Vec<Recorded> {
  let file = fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
  let mut runs = parse(&file);
  for environment in runs.iter_mut().filter_map(|recorded| recorded.run.environment.as_mut()) {
    let recorded = environment.insert("GP_DNS_DOMAINS".to_owned(), OsString::new());
    assert_eq!(recorded, None, "{}", path.display());
  }
  runs
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use tunnel_types::{ConnectEnd, InterfaceAddress, VpnSessionWarning};

  use super::*;
  use crate::{compare::tests::a_run, run::tests::empty, vectors::files};

  #[test]
  fn a_run_comes_back_whole() {
    let mut full = a_run(4001);
    let configuration = full.configuration.as_mut().unwrap();
    configuration.ipv4 = Some(InterfaceAddress {
      address: "10.0.0.2".to_owned(),
      prefix_length: 32,
    });
    configuration.search_domains = ["m\u{fc}nchen.example", "two words", " spaces ", ""]
      .map(str::to_owned)
      .to_vec();
    configuration.included_routes = vec!["10.1.0.0/16".to_owned()];
    configuration.truncated = true;
    let session = full.session.as_mut().unwrap();
    session.lifetime_warning = Some(VpnSessionWarning {
      prior_secs: 600,
      message: "two\nlines ".to_owned(),
    });
    session.ipv4 = Some("10.0.0.2".to_owned());
    let environment = full.environment.as_mut().unwrap();
    environment.push(("CISCO_CSTP_OPTIONS".into(), "a=b\nc=\"d\" ".into()));
    environment.push(("EMPTY".into(), "".into()));
    full.last_error_line = Some("Bad: \"\n x\"".to_owned());
    let mut ended = a_run(4001);
    ended.measures.end = Some(("Exited(-5)".to_owned(), Duration::from_micros(9_510_001)));
    ended.end_after_run = None;
    let mut stopped = a_run(4001);
    stopped.end_after_run = Some((ConnectEnd::PeerCertRejected, Duration::from_secs(11)));
    let runs = [full, ended, stopped, empty("nothing_of_it")];
    let runs = runs.map(|run| ("note of it\nother\n".to_owned(), Observed::of(&run)));
    let file = text("# Some runs.\n", &runs);
    assert!(!file.lines().any(|line| line.ends_with(' ')), "{file}");
    assert_eq!(file.matches("\ntext ").count(), 1, "each request once: {file}");
    let back = parse(&file);
    assert_eq!(back.len(), runs.len());
    for (back, (_, run)) in back.iter().zip(&runs) {
      assert_eq!(back.run, *run);
      let notes = [("note", "of it"), ("other", "")];
      assert_eq!(
        back.notes,
        notes.map(|(name, value)| (name.to_owned(), value.to_owned()))
      );
    }
  }

  /// Nothing of a committed file goes unread: written again, it is the same.
  #[test]
  fn the_recorded_files_are_read_whole() {
    let paths = [dir(), dir().join("matrix")].map(|dir| files(&dir, "txt")).concat();
    assert!(paths.len() > 50, "{paths:?}");
    for path in paths {
      let file = fs::read_to_string(&path).unwrap();
      let head = file.split_inclusive('\n').take_while(|line| line.starts_with('#'));
      let runs = parse(&file).into_iter().map(|Recorded { notes, run }| {
        let notes = notes.iter().map(|(name, value)| format!("{name} {value}\n"));
        (notes.collect(), run)
      });
      let again = text(&head.collect::<String>(), &runs.collect::<Vec<_>>());
      let differs = again.lines().zip(file.lines()).position(|(again, line)| again != line);
      assert!(again == file, "{}: line {differs:?}", path.display());
    }
  }

  #[test]
  #[should_panic(expected = "a line that nothing reads")]
  fn a_line_without_a_meaning_is_refused() {
    let file = text("# A run.\n", &[(String::new(), Observed::of(&a_run(4001)))]);
    parse(&file.replace("\nuntil ", "\nuntill "));
  }
}
