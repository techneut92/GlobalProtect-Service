#!/bin/sh
# Refuses to build a release tag while a crate comes from a git repository: a
# release builds from crates.io only. A release candidate (vX.Y.Z-rc.N) may
# still have one.
# Usage: scripts/release-sources.sh <tag> [directory of Cargo.toml and Cargo.lock]
set -eu

tag=${1:?usage: release-sources.sh <tag> [directory]}
directory=${2:-$(dirname "$0")/..}
for file in Cargo.toml Cargo.lock; do
  [ -f "$directory/$file" ] || {
    echo "release-sources.sh: no $file in $directory" >&2
    exit 1
  }
done

sources=$(
  grep -nE '^[^#]*[[:space:]{,.]git[[:space:]]*=|^git[[:space:]]*=' "$directory/Cargo.toml" || :
  grep -nE '^source = "git\+' "$directory/Cargo.lock" || :
)
[ -n "$sources" ] || exit 0
case $tag in
*-rc.*) exit 0 ;;
esac
{
  echo "release-sources.sh: $tag cannot be released with a crate from git; publish it to crates.io first:"
  echo "$sources"
} >&2
exit 1
