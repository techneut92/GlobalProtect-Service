#!/bin/bash

# Usage: ./scripts/gh-release.sh <tag>

set -e

REPO="techneut92/GlobalProtect-Service"
TAG=$1

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

RELEASE_NOTES="Release $TAG"

if [ -z "$TAG" ]; then
  echo "Usage: ./scripts/gh-release.sh <tag>"
  exit 1
fi

# A release candidate (vX.Y.Z-rc.N) is a prerelease that never becomes the
# latest release, with the notes of [Unreleased].
NOTES_VERSION=${TAG#v}
PRERELEASE_FLAGS=()
if [[ $TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+-rc\.[0-9]+$ ]]; then
  NOTES_VERSION=Unreleased
  PRERELEASE_FLAGS=(--prerelease --latest=false)
fi

# Use this version's changelog.md section as the release notes (falls back to
# "Release <tag>" if the section is missing or empty). RELEASE_CHANGELOG names
# another changelog, for the tests.
CHANGELOG="${RELEASE_CHANGELOG:-$PROJECT_DIR/changelog.md}"
if [ -f "$CHANGELOG" ]; then
  NOTES="$("$SCRIPT_DIR/release-notes.sh" "$NOTES_VERSION" "$CHANGELOG")"
  [ -n "$NOTES" ] && RELEASE_NOTES="$NOTES"
fi

# RELEASE_ARTIFACTS names another folder, for the tests.
ARTIFACTS="${RELEASE_ARTIFACTS:-$PROJECT_DIR/.build/artifacts}"

# For snapshot release, we don't create a release, just clear the existing assets and upload new ones.
# This is to avoid notification spam.
release_snapshot() {
  RELEASE_NOTES='**!!! DO NOT USE THIS RELEASE IN PRODUCTION !!!**'

  # Get the existing assets
  gh -R "$REPO" release view "$TAG" --json assets --jq '.assets[].name' \
    | xargs -I {} gh -R "$REPO" release delete-asset "$TAG" {} --yes

  echo "Uploading new assets..."
  # Upload all artifacts for snapshot release because we don't need to guarantee stability.
  gh -R "$REPO" release upload "$TAG" \
    "$ARTIFACTS"/artifact-*/*
}

release_tag() {
  # GP Client on Windows updates the service with this file, and only when it has
  # the checksum that is listed.
  WINDOWS="gpservice-${TAG#v}-x64.exe"
  if ! (cd "$ARTIFACTS/artifact-gp-windows-amd64" &&
    grep -F "  $WINDOWS" ../artifact-gp-sha256sums/SHA256SUMS | sha256sum --check --strict); then
    echo "$TAG cannot be released: no $WINDOWS with its checksum in SHA256SUMS" >&2
    exit 1
  fi

  # The tag stays: a release made again must not move it to the default branch.
  echo "Removing existing release..."
  gh -R "$REPO" release delete "$TAG" --yes || true

  echo "Creating release..."
  # Upload the source tarballs, all native packages (deb/rpm/apk/pkg/binary)
  # built by the build-gp matrix, and gpservice for Windows. This repo is
  # backend-only; the graphical client (gp-client) is released from its own project.
  gh -R "$REPO" release create "$TAG" \
    --verify-tag \
    --title "$TAG" \
    --notes "$RELEASE_NOTES" \
    "${PRERELEASE_FLAGS[@]}" \
    "$ARTIFACTS"/artifact-source*/* \
    "$ARTIFACTS"/artifact-gp-*/*
}

if [[ $TAG == *"snapshot" ]]; then
  release_snapshot
else
  release_tag
fi
