//! The checks the default `cargo test` runs on the committed golden
//! vectors of `crates/gpst-core/tests/vectors/`, which `tests/capture.rs`
//! captured from openconnect.

use std::{
  fs,
  path::{Path, PathBuf},
};

use gp_testgw::{
  RequestKind, Suite,
  esp::{EspCodec, OpensslEsp, Sa},
  frame,
};
use tunnel_compare::{
  build_id::{is_from_this_openconnect, openconnect_id},
  compare, matrix, reference,
  vectors::{self, ESP_PACKETS, USER_MTU, blocks, corpus, frame_packets, stem, suite_name, unescape, unhex, value},
};

/// Those of `recordings` that openconnect gave before its commit or patches
/// changed.
fn stale(recordings: Vec<PathBuf>) -> Vec<PathBuf> {
  let current = |path: &Path| is_from_this_openconnect(&fs::read_to_string(path).unwrap());
  recordings.into_iter().filter(|path| !current(path)).collect()
}

/// The engine is held to the vectors, so they have to come from the
/// openconnect that ships.
#[test]
fn every_vector_is_from_the_openconnect_of_this_tree() {
  let mut recordings = ["frames.txt", "mtu.txt", "routes.txt"]
    .map(|file| vectors::dir().join(file))
    .to_vec();
  for kind in ["esp", "requests", "env", "nlb"] {
    recordings.extend(vectors::files(&vectors::dir().join(kind), "txt"));
  }
  let stale = stale(recordings);
  assert!(
    stale.is_empty(),
    "not from {}: {stale:#?}\ncapture them again: CAPTURE_VECTORS=1 cargo test -p tunnel-compare --test capture -- \
     --ignored",
    openconnect_id()
  );
}

/// The same for the recorded runs, which take the whole matrix to record.
#[test]
#[ignore = "fails after a change to openconnect, until the matrix is recorded again"]
fn every_recorded_run_is_from_the_openconnect_of_this_tree() {
  let mut recordings = vectors::files(&reference::dir(), "txt");
  assert_eq!(recordings.len(), 2, "documents.txt and an_eventful_run.txt");
  recordings.extend(matrix::ROWS.iter().map(|row| reference::row(row)));
  let stale = stale(recordings);
  assert!(
    stale.is_empty(),
    "not from {}: {stale:#?}\nrecord them again: RECORD_REFERENCE=1 cargo test -p tunnel-compare --test matrix -- \
     --ignored openconnect_, and --test parity -- --ignored record_",
    openconnect_id()
  );
}

/// Each row has its recorded runs, one for each scenario and seed in the order
/// of the matrix, and the numbers of each are of the same run.
#[test]
fn every_row_has_its_recorded_runs() {
  let files = vectors::files(&reference::dir().join("matrix"), "txt");
  assert_eq!(files.len(), matrix::ROWS.len());
  for row in matrix::ROWS {
    let runs = reference::read(&reference::row(row));
    let recorded: Vec<_> = runs
      .iter()
      .map(|run| (run.run.scenario.clone(), run.run.seed))
      .collect();
    let scenarios = matrix::scenarios(row).into_iter();
    let expected = scenarios.flat_map(|scenario| {
      scenario
        .seeds
        .into_iter()
        .map(move |seed| (scenario.name.clone(), seed))
    });
    assert_eq!(recorded, expected.collect::<Vec<_>>(), "{row}");
    for recorded in &runs {
      let (numbers, run) = (recorded.numbers(), &recorded.run);
      assert_eq!((&numbers.scenario, numbers.seed), (&run.scenario, run.seed));
      let end = |end: &Option<(String, f64)>| end.as_ref().map(|(code, _)| code.clone());
      assert_eq!(end(&numbers.end), run.end.as_ref().map(|end| end.code.clone()), "{row}");
      let requests = |kind| {
        let requests = run.connections.iter().flat_map(|connection| &connection.requests);
        requests.filter(|request| request.kind == kind).count() as u64
      };
      let kinds = [
        RequestKind::Getconfig,
        RequestKind::HipCheck,
        RequestKind::HipReport,
        RequestKind::Logout,
      ];
      assert_eq!(kinds.map(requests), numbers.load[1..], "{row}");
      // Whatever a run is compared in, it equals itself.
      assert_eq!(compare::differences(run, run), [], "{row}");
    }
  }
}

/// Every committed ESP vector opens, with gp-testgw's independent ESP, to
/// the packet it records, under the sequence numbers 1, 2 and so on.
#[test]
fn every_esp_vector_opens_to_its_inner_packet() {
  let files = vectors::files(&vectors::dir().join("esp"), "txt");
  assert_eq!(files.len(), Suite::ALL.len(), "{files:?}");
  for suite in Suite::ALL {
    let path = vectors::dir().join(format!("esp/{}.txt", suite_name(suite)));
    let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let blocks = blocks(&text);
    let sa_block = &blocks[0];
    let field = |name| unhex(value(sa_block, name).unwrap()).unwrap();
    let spi = value(sa_block, "spi").unwrap();
    let sa = Sa {
      spi: u32::from_str_radix(spi.trim_start_matches("0x"), 16).unwrap(),
      suite,
      enc_key: field("enc-key"),
      mac_key: field("mac-key"),
    };
    assert_eq!(blocks.len(), ESP_PACKETS + 1, "{}", path.display());
    for (number, block) in blocks[1..].iter().enumerate() {
      let wire = unhex(value(block, "wire").unwrap()).unwrap();
      let opened = OpensslEsp.open(&sa, &wire).unwrap();
      assert_eq!(opened.seq as usize, number + 1, "{}", path.display());
      assert_eq!(Some(opened.seq.to_string().as_str()), value(block, "seq"));
      assert_eq!(opened.inner, unhex(value(block, "inner").unwrap()).unwrap());
      assert_eq!(opened.next_header.to_string(), value(block, "next-header").unwrap());
    }
  }
}

/// The committed frames carry the packets written into the tun, and end
/// with dead peer detection.
#[test]
fn the_frame_vectors_carry_the_packets_written() {
  let text = fs::read_to_string(vectors::dir().join("frames.txt")).unwrap();
  let frames: Vec<(Vec<u8>, Vec<u8>)> = blocks(&text)
    .iter()
    .map(|block| {
      let field = |name| unhex(value(block, name).unwrap_or_default()).unwrap();
      (field("header"), field("packet"))
    })
    .collect();
  let packets: Vec<Vec<u8>> = frames
    .iter()
    .map(|(_, packet)| packet.clone())
    .filter(|packet| !packet.is_empty())
    .collect();
  assert_eq!(packets, frame_packets());
  for (head, packet) in &frames {
    assert_eq!(head.len(), frame::HEADER);
    assert_eq!(head[..4], frame::MAGIC);
    assert_eq!(usize::from(u16::from_be_bytes([head[6], head[7]])), packet.len());
  }
  assert!(
    frames.last().unwrap().1.is_empty(),
    "no dead peer detection frame at the end"
  );
}

/// The committed vectors of openconnect's functions are what they give now.
#[test]
fn the_vectors_of_functions_are_openconnects() {
  for (file, current) in [
    ("mtu", vectors::mtu_and_routes::mtu_blocks()),
    ("routes", vectors::mtu_and_routes::route_blocks()),
    ("nlb/requests", vectors::nlb::request_blocks()),
    ("nlb/responses", vectors::nlb::response_blocks()),
    ("nlb/answers", vectors::nlb::answer_blocks()),
  ] {
    let text = fs::read_to_string(vectors::dir().join(format!("{file}.txt"))).unwrap();
    assert_eq!(blocks(&text), blocks(&current), "{file}");
  }
}

/// openconnect puts `install=yes` and the client's addresses behind the
/// cookie of each tunnel GET, encoded: first those of the getconfig, and
/// after a `110 ` line its VIPs.
#[test]
fn the_nlb_client_asks_for_its_addresses() {
  let text = fs::read_to_string(vectors::dir().join("nlb/client.txt")).unwrap();
  let gets: Vec<&str> = text.lines().filter(|line| line.starts_with("GET ")).collect();
  let get = |ip: &str, ipv6: &str| {
    let cookie = "authcookie=0123456789abcdef0123456789abcdef&user=jdoe";
    let query = format!("{cookie}&install=yes&preferred-ip={ip}&preferred-ipv6={ipv6}");
    format!("GET /ssl-tunnel-connect.sslvpn?{query} HTTP/1.1\\r\\n")
  };
  let first = get("10.0.0.2", "fd00%3a%3a2");
  let later = get("10.107.0.108", "fd00%3a107%3a%3a108");
  assert_eq!(gets[..2], [first, later]);
}

/// Every committed request file names its cookie, and every request in it
/// reads back as one HTTP request; the logout carries the cookie as it is.
#[test]
fn the_request_vectors_are_whole_requests() {
  let mut files = vectors::files(&vectors::dir().join("requests"), "txt");
  assert_eq!(files.len(), 4, "{files:?}");
  files.push(vectors::dir().join("nlb/client.txt"));
  for path in files {
    let text = fs::read_to_string(&path).unwrap();
    let body: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    let mut blocks = body.split(|line| line.is_empty()).filter(|block| !block.is_empty());
    let cookie = match blocks.next() {
      Some([line]) => line
        .strip_prefix("cookie ")
        .unwrap_or_else(|| panic!("{}: {line}", path.display())),
      other => panic!("{}: no cookie block but {other:?}", path.display()),
    };
    let requests: Vec<&[&str]> = blocks.collect();
    assert!(!requests.is_empty(), "{}", path.display());
    for block in requests {
      let escaped = block[1..].join("\n");
      let raw = unescape(&escaped).unwrap_or_else(|| panic!("{}: {escaped}", path.display()));
      let (request, used) = gp_testgw::http::parse(&raw).unwrap().unwrap();
      assert_eq!(used, raw.len(), "{}", path.display());
      if request.method == "POST" {
        assert_eq!(request.header("Host"), Some("{gateway}"), "{}", block[0]);
      }
      let kind = RequestKind::of(&request);
      assert_eq!(format!("{kind:?}"), block[0].rsplit(' ').next().unwrap());
      if kind == RequestKind::Logout {
        assert_eq!(request.body, cookie.as_bytes(), "{}", path.display());
      }
    }
  }
}

/// Every document of the corpus has its capture, and none depends on the
/// loopback connection: each has a non-zero `<mtu>` or a user MTU.
#[test]
fn every_corpus_document_has_its_environment() {
  let corpus = corpus();
  assert!(corpus.len() >= 10, "{corpus:?}");
  for path in corpus {
    let name = stem(&path);
    let document = fs::read_to_string(&path).unwrap();
    let mtu_is_zero = document.contains("<mtu>0</mtu>") || !document.contains("<mtu>");
    let has_user_mtu = USER_MTU.iter().any(|(doc, _)| *doc == name);
    assert_eq!(mtu_is_zero, has_user_mtu, "{name}");
    let captured = vectors::dir().join(format!("env/{name}.txt"));
    let text = fs::read_to_string(&captured).unwrap_or_else(|error| panic!("{}: {error}", captured.display()));
    assert!(text.contains("\nmtu "), "{name}");
    assert!(text.contains("\nenv "), "{name}");
  }
}
