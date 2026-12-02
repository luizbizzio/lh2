#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Checks install.sh's version_ge against the SemVer ordering used by the
# Go updater (internal/release CompareVersions) and install.ps1 (R2-01,
# R2-02). Runs with any POSIX sh and awk (dash, bash, BusyBox, macOS).
set -eu
INSTALLER=${1:-$(dirname "$0")/../../install.sh}
fn=$(sed -n '/^version_ge() {$/,/^}$/p' "$INSTALLER")
[ -n "$fn" ] || { echo "version_ge not found in $INSTALLER" >&2; exit 1; }
eval "$fn"

fails=0
# expect A B RESULT: RESULT is ge (A >= B) or lt (A < B).
expect() {
  if version_ge "$1" "$2"; then got=ge; else got=lt; fi
  if [ "$got" != "$3" ]; then
    echo "FAIL: $1 vs $2: got $got, want $3"
    fails=$((fails + 1))
  fi
}
expect 2.0.0 2.0.0 ge
expect 2.0.1 2.0.0 ge
expect 2.0.0 2.0.1 lt
expect 2.10.0 2.9.0 ge
expect 1.9.9 2.0.0-0 lt
expect 2.0.0 2.0.0-0 ge
expect 2.0.0-beta.1 2.0.0-0 ge
expect 2.0.0-0 2.0.0 lt
expect 2.0.0-beta.1 2.0.0 lt
expect 2.0.0 2.0.0-beta.1 ge
expect 2.0.0-beta.10 2.0.0-beta.2 ge
expect 2.0.0-beta.2 2.0.0-beta.10 lt
expect 2.0.0-beta.9 2.0.0-beta.10 lt
expect 2.0.0-beta.10 2.0.0-beta.10 ge
expect 2.0.0-1 2.0.0-alpha lt
expect 2.0.0-alpha 2.0.0-1 ge
expect 2.0.0-alpha 2.0.0-alpha.1 lt
expect 2.0.0-alpha.1 2.0.0-alpha ge
expect 2.0.0-alpha.1 2.0.0-alpha.beta lt
expect 2.0.0-beta.11 2.0.0-rc.1 lt
expect 2.0.0-rc.1 2.0.0-beta.11 ge
expect 1.1 2.0.0 lt
expect 2.0.0 1.1 lt
expect 2.x.0 2.0.0 lt
[ "$fails" = 0 ] || exit 1
echo "PASS: version ordering ($(command -v awk))"
