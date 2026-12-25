#!/bin/sh
# Checks the versions `make` gives the packages of a release and of a release
# candidate, and the programs built from their tarballs, that a release
# candidate sorts between the previous release and its own where dpkg or rpm is
# installed, and that scripts/release-sources.sh refuses a release with a crate
# from git.
# Usage: packaging/tests/versions.sh
set -eu

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
expect() {
  [ "$2" = "$3" ] || fail "$1: '$2', expected '$3'"
}

version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n 1)
packages() {
  make -s --no-print-directory package-versions "PRERELEASE=$1" | tr '\n' ' '
}

expect "release" "$(make -s --no-print-directory version PRERELEASE=)" "$version"
expect "release packages" "$(packages '')" "rpm $version deb $version arch $version apk $version "
expect "release candidate" "$(make -s --no-print-directory version PRERELEASE=rc.2)" "$version-rc.2"
expect "release candidate packages" "$(packages rc.2)" \
  "rpm $version~rc.2 deb $version~rc.2 arch ${version}rc2 apk ${version}_rc2 "

# What the build of the programs gets from the tarball that `make` packs.
mkdir "$work/source"
cp Makefile Cargo.toml "$work/source"
echo rc.9 >"$work/source/PRERELEASE"
for prerelease in '' rc.2; do
  name=globalprotect-openconnect-dw-$version${prerelease:+-$prerelease}
  make -s --no-print-directory -C "$work/source" tarball "PRERELEASE=$prerelease" >"$work/message"
  tar -xzf "$work/source/.build/tarball/$name.tar.gz" -C "$work"
  told=$(make -s --no-print-directory -C "$work/$name" build CARGO='printenv GP_PRERELEASE; :')
  expect "GP_PRERELEASE of the build in $name" "$told" "$prerelease"
done

if command -v dpkg >/dev/null; then
  dpkg --compare-versions "$version~rc.2-1" lt "$version-1" || fail "dpkg sorts $version~rc.2 above $version"
  dpkg --compare-versions "$version~rc.2-1" gt "1.6.1-1" || fail "dpkg sorts $version~rc.2 below 1.6.1"
fi
if command -v rpm >/dev/null; then
  rpmcmp() {
    rpm --eval "%{lua: print(rpm.vercmp('$1', '$2'))}"
  }
  expect "rpm $version~rc.2 against $version" "$(rpmcmp "$version~rc.2" "$version")" -1
  expect "rpm $version~rc.2 against 1.6.1" "$(rpmcmp "$version~rc.2" 1.6.1)" 1
fi

# sources <released or refused> <tag> <line of Cargo.toml> <source in Cargo.lock>
registry="registry+https://github.com/rust-lang/crates.io-index"
sources() {
  printf '[workspace.dependencies]\n%s\n' "$3" >"$work/Cargo.toml"
  printf '[[package]]\nname = "wire"\nsource = "%s"\n' "$4" >"$work/Cargo.lock"
  result=released
  scripts/release-sources.sh "$2" "$work" 2>"$work/message" || result=refused
  expect "$2 with '$3' and '$4'" "$result" "$1"
  [ "$result" = released ] || grep -q "$2 cannot be released" "$work/message" || fail "$2 is refused without the reason"
}
git="git+https://example.com/wire?rev=1#1"
sources released v1.2.3 'wire = "=1.0.0"' "$registry"
sources released v1.2.3 '# wire = { git = "https://example.com/wire" }' "$registry"
sources released v1.2.3 'digit = "1"' "$registry"
sources refused v1.2.3 'wire = { git = "https://example.com/wire", rev = "1" }' "$registry"
sources refused v1.2.3 'wire = {git="https://example.com/wire"}' "$registry"
sources refused v1.2.3 'git = "https://example.com/wire"' "$registry"
sources refused v1.2.3 'wire = "=1.0.0"' "$git"
sources released v1.2.3-rc.1 'wire = { git = "https://example.com/wire", rev = "1" }' "$git"
rm "$work/Cargo.lock"
if scripts/release-sources.sh v1.2.3 "$work" 2>/dev/null; then
  fail "release-sources.sh passes without a Cargo.lock"
fi
grep -q '^ *scripts/release-sources.sh "$GITHUB_REF_NAME"$' .github/workflows/build.yaml ||
  fail "build.yaml does not run release-sources.sh on a tag"

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "package versions and sources: all checks passed"
