//! Builds the C oracles against openconnect's patched tree, which the
//! openconnect crate's build script hands over through its `links` metadata.

use std::{
  collections::HashMap,
  env, fs,
  path::{Path, PathBuf},
};

fn main() {
  let src = PathBuf::from(env::var("DEP_OPENCONNECT_SRC").expect("the openconnect crate gives its sources"));
  let build =
    PathBuf::from(env::var("DEP_OPENCONNECT_BUILD").expect("the openconnect crate gives its build directory"));
  println!("cargo:rerun-if-env-changed=DEP_OPENCONNECT_SRC");
  println!("cargo:rerun-if-env-changed=DEP_OPENCONNECT_BUILD");
  println!("cargo:rerun-if-changed=csrc");

  for (file, library) in [("seqno", "tc_seqno_oracle"), ("lzo1x", "tc_lzo_oracle")] {
    cc::Build::new()
      .file(format!("csrc/{file}.c"))
      .include(&build)
      .include(&src)
      .warnings(false)
      .compile(library);
  }

  let flags = library_cppflags(&build);
  for (file, library) in [("mtu", "tc_mtu_oracle"), ("nlb", "tc_nlb_oracle")] {
    let mut oracle = cc::Build::new();
    oracle.file(format!("csrc/{file}.c")).include(&build).include(&src);
    for flag in &flags {
      oracle.flag(flag);
    }
    oracle.warnings(false).compile(library);
  }
}

/// The `-I` and `-D` flags libopenconnect was compiled with, from the
/// variables of its generated Makefile, so that an oracle sees
/// `struct openconnect_info` as the library does.
fn library_cppflags(build: &Path) -> Vec<String> {
  let makefile = fs::read_to_string(build.join("Makefile")).expect("openconnect's generated Makefile");
  let mut variables = HashMap::new();
  let mut logical = String::new();
  for line in makefile.lines() {
    if let Some(continued) = line.strip_suffix('\\') {
      logical.push_str(continued);
      logical.push(' ');
      continue;
    }
    logical.push_str(line);
    let line = std::mem::take(&mut logical);
    if let Some((name, value)) = line.split_once(" = ")
      && !name.is_empty()
      && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
      variables.insert(name.to_owned(), value.trim().to_owned());
    }
  }
  let line = expand("$(DEFS) $(DEFAULT_INCLUDES) $(libopenconnect_la_CFLAGS)", &variables, 0);
  line
    .split_whitespace()
    .filter(|flag| (flag.starts_with("-I") || flag.starts_with("-D")) && !flag.contains('"'))
    .map(|flag| match flag {
      "-I." => format!("-I{}", build.display()),
      _ => flag.to_owned(),
    })
    .collect()
}

/// `text` with every `$(NAME)` replaced by the variable's value, expanded in
/// turn; an unknown variable is empty, as for make.
fn expand(text: &str, variables: &HashMap<String, String>, depth: usize) -> String {
  assert!(depth < 32, "the Makefile's variables refer to each other in a loop");
  let mut out = String::new();
  let mut rest = text;
  while let Some(start) = rest.find("$(") {
    out.push_str(&rest[..start]);
    let Some(end) = rest[start..].find(')') else {
      break;
    };
    let name = &rest[start + 2..start + end];
    if let Some(value) = variables.get(name) {
      out.push_str(&expand(value, variables, depth + 1));
    }
    rest = &rest[start + end + 1..];
  }
  out.push_str(rest);
  out
}
