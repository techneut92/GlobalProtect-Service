#!/bin/sh
# Compares the shared libraries that built programs link to with the lists in
# packaging/tests/needed, so that no change adds a library to the packages'
# requirements unnoticed. The names go without version, which differs between
# distributions, and without the loader, which only some architectures name.
# Usage: packaging/tests/needed.sh <path to gpservice or gpclient>...
set -eu

[ $# -gt 0 ] || {
  echo "usage: needed.sh <path to gpservice or gpclient>..." >&2
  exit 2
}

lists=$(dirname "$0")/needed
failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

for bin in "$@"; do
  name=$(basename "$bin")
  list=$(grep -v '^#' "$lists/$name")
  dynamic=$(LC_ALL=C readelf -d "$bin")
  needed=$(echo "$dynamic" | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p' |
    sed -e '/^ld-/d' -e 's/\.so.*//' -e 's/^libc\.musl-.*/libc/' | sort -u)
  [ -n "$needed" ] || fail "$bin names no library"
  for library in $needed; do
    echo "$list" | grep -q "^$library\( \|\$\)" ||
      fail "$bin links to $library, which packaging/tests/needed/$name does not have"
  done
  for library in $(echo "$list" | sed -n '/ optional/!p'); do
    echo "$needed" | grep -qx "$library" ||
      fail "$bin does not link to $library, which packaging/tests/needed/$name has"
  done
done

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "the libraries of $# program(s): all as listed"
