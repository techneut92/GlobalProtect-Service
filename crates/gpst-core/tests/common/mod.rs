//! Reading the captured vectors of `tests/vectors/`.

// Each test uses a part of these.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// The vector files of one directory, sorted.
pub fn files(directory: &str, extension: &str) -> Vec<PathBuf> {
  let path = Path::new(env!("CARGO_MANIFEST_DIR"))
    .join("tests/vectors")
    .join(directory);
  let mut files: Vec<PathBuf> = std::fs::read_dir(&path)
    .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    .map(|entry| entry.unwrap().path())
    .filter(|file| file.extension().is_some_and(|have| have == extension))
    .collect();
  files.sort();
  assert!(!files.is_empty(), "no vectors in {}", path.display());
  files
}

pub fn read(path: &Path) -> String {
  std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The bytes of escaped text, as tunnel-compare writes it: line breaks are
/// layout, and `\r \n \t \\ \' \" \xHH` are escapes.
pub fn unescape(text: &str) -> Vec<u8> {
  let mut bytes = Vec::new();
  let mut chars = text.chars().filter(|c| *c != '\n');
  while let Some(c) = chars.next() {
    if c != '\\' {
      assert!(c.is_ascii(), "{c:?} in an escaped vector");
      bytes.push(c as u8);
      continue;
    }
    match chars.next() {
      Some('n') => bytes.push(b'\n'),
      Some('r') => bytes.push(b'\r'),
      Some('t') => bytes.push(b'\t'),
      Some('\\') => bytes.push(b'\\'),
      Some('\'') => bytes.push(b'\''),
      Some('"') => bytes.push(b'"'),
      Some('x') => {
        let digits: String = chars.by_ref().take(2).collect();
        bytes.push(u8::from_str_radix(&digits, 16).unwrap());
      }
      other => panic!("bad escape {other:?}"),
    }
  }
  bytes
}

/// The blocks of a vector file without its comments: runs of lines between
/// blank lines.
pub fn blocks(text: &str) -> Vec<Vec<&str>> {
  let mut blocks = Vec::new();
  let mut block = Vec::new();
  for line in text.lines().filter(|line| !line.starts_with('#')) {
    if line.trim().is_empty() {
      if !block.is_empty() {
        blocks.push(std::mem::take(&mut block));
      }
      continue;
    }
    block.push(line);
  }
  if !block.is_empty() {
    blocks.push(block);
  }
  blocks
}

/// The value of the line of `block` that starts with `name`, empty for the
/// name alone.
pub fn field<'a>(block: &[&'a str], name: &str) -> &'a str {
  block
    .iter()
    .find_map(|line| match line.strip_prefix(name)? {
      "" => Some(""),
      rest => rest.strip_prefix(' '),
    })
    .unwrap_or_else(|| panic!("no {name} in {block:?}"))
}

pub fn hex(text: &str) -> Vec<u8> {
  assert!(text.len().is_multiple_of(2), "half a byte in {text}");
  (0..text.len())
    .step_by(2)
    .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
    .collect()
}
