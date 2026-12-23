//! For the tests of the programs that choose an engine.

use crate::Engine;

/// A way to end on an engine, on Linux, with what an attempt then has to say.
pub struct Way {
  /// The text of `tunnel.conf`, if there is one.
  pub file: Option<String>,
  /// What the app or `--engine` asks for.
  pub asked: Option<Engine>,
  pub engine: Engine,
  /// The warnings about it that gpservice logs.
  pub in_gpservice: Vec<String>,
  /// The same for gpclient.
  pub in_gpclient: Vec<String>,
  /// The engine that the state advises to a client.
  pub advised: Option<Engine>,
  /// With what gpservice refuses a proxy of the app, and gpclient one of its
  /// command line; None when the engine can use it.
  pub proxy_refused: Option<[String; 2]>,
}

/// Every way to end on an engine, for the gateway `host`.
pub fn ways(host: &str) -> Vec<Way> {
  use Engine::{Native, Openconnect};

  const IN_THE_APP: &str = "choose it in the app";
  const IN_THE_APP_AND_OFF: &str = "choose it in the app and remove native = off from /etc/gpservice/tunnel.conf";
  const OPTION: &str = "leave out --engine openconnect";
  const OPTION_AND_LINE: &str =
    "leave out --engine openconnect and remove engine = openconnect from /etc/gpservice/tunnel.conf";
  const OPTION_AND_OFF: &str = "leave out --engine openconnect and remove native = off from /etc/gpservice/tunnel.conf";
  const OPTION_AND_BOTH_LINES: &str = "leave out --engine openconnect and remove native = off and engine = \
                                       openconnect from /etc/gpservice/tunnel.conf";
  const LINE: &str = "remove engine = openconnect from /etc/gpservice/tunnel.conf";
  const OFF: &str = "remove native = off from /etc/gpservice/tunnel.conf";
  const BOTH_LINES: &str = "remove native = off and engine = openconnect from /etc/gpservice/tunnel.conf";

  let nothing = (Native, None, None);
  let asked = (Openconnect, Some([IN_THE_APP, OPTION]), Some(Native));
  let asked_twice = (Openconnect, Some([IN_THE_APP, OPTION_AND_LINE]), Some(Native));
  let in_the_file = (Openconnect, Some([LINE, LINE]), Some(Native));
  let off = (Openconnect, Some([OFF, OFF]), None);
  let off_and_asked = (Openconnect, Some([IN_THE_APP_AND_OFF, OPTION_AND_OFF]), None);
  let off_and_asked_twice = (Openconnect, Some([IN_THE_APP_AND_OFF, OPTION_AND_BOTH_LINES]), None);
  let off_and_in_the_file = (Openconnect, Some([BOTH_LINES, BOTH_LINES]), None);
  let ways = [
    (None, None, nothing),
    (None, Some(Native), nothing),
    (None, Some(Openconnect), asked),
    (Some("engine = native"), None, nothing),
    (Some("engine = native"), Some(Openconnect), asked),
    (Some("engine = openconnect"), None, in_the_file),
    (Some("engine = openconnect"), Some(Native), nothing),
    (Some("engine = openconnect"), Some(Openconnect), asked_twice),
    (Some("engine = openconnect\ngateways = HOST"), None, in_the_file),
    (
      Some("engine = openconnect\ngateways = HOST"),
      Some(Openconnect),
      asked_twice,
    ),
    (
      Some("engine = openconnect\ngateways = other.example.com"),
      None,
      nothing,
    ),
    (
      Some("engine = openconnect\ngateways = other.example.com"),
      Some(Openconnect),
      asked,
    ),
    (Some("engine = openconnect\ngateways ="), None, nothing),
    (Some("engine = native\ngateways = other.example.com"), None, nothing),
    (Some("engine = quantum"), None, nothing),
    (Some("native = off"), None, off),
    (Some("native = off"), Some(Native), off),
    (Some("native = off"), Some(Openconnect), off_and_asked),
    (Some("engine = native\nnative = off"), None, off),
    (Some("engine = openconnect\nnative = off"), None, off_and_in_the_file),
    (Some("engine = openconnect\nnative = off"), Some(Native), off),
    (
      Some("engine = openconnect\nnative = off"),
      Some(Openconnect),
      off_and_asked_twice,
    ),
    (
      Some("engine = openconnect\ngateways = other.example.com\nnative = off"),
      None,
      off,
    ),
  ];
  let warnings = |step: Option<&str>| {
    let warning = step.map(|step| {
      format!(
        "openconnect will be removed soon as a tunnel engine. To change to the native engine, {step}. If the native \
         engine does not work, report it at https://github.com/techneut92/GlobalProtect-Service/issues"
      )
    });
    Vec::from_iter(warning)
  };
  let refused = |steps: [&str; 2], advised: Option<Engine>| {
    let whose = if advised.is_none() {
      ", which is up to the administrator"
    } else {
      ""
    };
    let ways_out = ["take it out in the app", "leave out --proxy"];
    [0, 1].map(|program| {
      format!(
        "A proxy needs the native tunnel engine, and this connection would use openconnect. To change to the native \
         engine, {}{whose}. To connect without a proxy, {}",
        steps[program], ways_out[program]
      )
    })
  };
  let ways = ways.into_iter().map(|(file, asked, (engine, steps, advised))| Way {
    file: file.map(|text: &str| text.replace("HOST", host)),
    asked,
    engine,
    in_gpservice: warnings(steps.map(|[step, _]| step)),
    in_gpclient: warnings(steps.map(|[_, step]| step)),
    advised,
    proxy_refused: steps.map(|steps| refused(steps, advised)),
  });
  ways.collect()
}
