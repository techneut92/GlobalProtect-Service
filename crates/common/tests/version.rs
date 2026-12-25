//! The version that the programs say, which `build.rs` puts together.

#[path = "../build.rs"]
#[allow(dead_code, reason = "the build script runs the rest")]
mod build;

#[test]
fn a_release_candidate_stands_behind_the_version() {
  for (prerelease, version) in [
    ("", Some("1.9.0")),
    ("rc.1", Some("1.9.0-rc.1")),
    ("rc.12", Some("1.9.0-rc.12")),
    ("rc.0", None),
    ("rc.01", None),
    ("rc.", None),
    ("rc", None),
    ("rc1", None),
    ("rc.1.2", None),
    ("rc.1+a", None),
    ("rc.1 ", None),
    ("rc.+1", None),
    ("-rc.1", None),
    ("RC.1", None),
    ("1", None),
    ("beta.1", None),
    ("v1.9.0-rc.1", None),
  ] {
    assert_eq!(
      build::version("1.9.0", prerelease).as_deref(),
      version,
      "{prerelease:?}"
    );
  }
}

#[test]
fn the_programs_say_the_release_candidate_that_they_are_built_as() {
  let version = match option_env!("GP_PRERELEASE") {
    None | Some("") => env!("CARGO_PKG_VERSION").to_owned(),
    Some(prerelease) => format!("{}-{prerelease}", env!("CARGO_PKG_VERSION")),
  };
  assert_eq!(common::constants::VERSION, version);
}
