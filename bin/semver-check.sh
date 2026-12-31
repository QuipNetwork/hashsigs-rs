#!/usr/bin/env bash
# Copyright (C) 2026 quip.network
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Run cargo-semver-checks against the newest stable release on crates.io, using
# only dependency versions that a committed Cargo.lock pins.
#
# cargo-semver-checks deletes the lock file of the placeholder project it
# builds and resolves again on every run, and it has no --locked option. So
# this script controls what cargo can see instead. `cargo vendor --locked`
# copies the packages from two locks, this repository's and the one inside the
# published crate, into a directory, and that directory replaces crates.io for
# the run. Any version neither lock pins cannot be found, and the run fails.
#
# Usage: bin/semver-check.sh [cargo-semver-checks feature flags]
set -euo pipefail

CRATE=hashsigs-rs
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The newest stable release that is not yanked, with the checksum the crates.io
# index records for it.
curl -fsSL "https://index.crates.io/ha/sh/${CRATE}" -o "$work/index"
read -r version checksum < <(python3 - "$work/index" <<'PY'
import json
import sys

releases = [json.loads(line) for line in open(sys.argv[1])]
# Build metadata (+...) does not affect precedence; a hyphen marks a prerelease.
stable = [
    r for r in releases if not r["yanked"] and "-" not in r["vers"].split("+")[0]
]
newest = max(
    stable, key=lambda r: [int(n) for n in r["vers"].split("+")[0].split(".")]
)
print(newest["vers"], newest["cksum"])
PY
)
curl -fsSL "https://static.crates.io/crates/${CRATE}/${CRATE}-${version}.crate" \
  -o "$work/baseline.crate"
echo "${checksum}  $work/baseline.crate" | sha256sum -c - >/dev/null
tar -xzf "$work/baseline.crate" -C "$work"
baseline="$work/${CRATE}-${version}"

# A CARGO_HOME that holds nothing but the source replacement, so no registry
# cache or index can supply another version.
mkdir "$work/cargo-home"
# Not --quiet: it also silences the source replacement config on stdout, and
# cargo would then use crates.io as usual.
cargo vendor --locked --versioned-dirs --sync "$baseline/Cargo.toml" \
  "$work/vendor" >"$work/cargo-home/config.toml" 2>"$work/vendor.log" || {
  cat "$work/vendor.log" >&2
  exit 1
}
grep -q '^replace-with' "$work/cargo-home/config.toml" || {
  echo "cargo vendor printed no source replacement; refusing to run unlocked" >&2
  exit 1
}

echo "baseline: ${CRATE} ${version}, $(find "$work/vendor" -mindepth 1 -maxdepth 1 | wc -l) locked packages available"
CARGO_HOME="$work/cargo-home" cargo semver-checks check-release \
  --baseline-root "$baseline" "$@"
