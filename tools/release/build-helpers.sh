#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Reproducible build of the lh-verify helpers (versioned separately from
# Local HTTPS; their SHA-256 values are pinned in install.sh).
#
#   tools/release/build-helpers.sh OUTDIR
set -euo pipefail
OUT=${1:?output directory}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
cd "$REPO"
mkdir -p "$OUT"
# The helpers are built with this exact Go version, independent of the
# project's toolchain, so their pinned SHA-256 values (install.sh) change
# only when cmd/lh-verify changes or this line does. Change it, publish a
# new lh-verify-vN release and update the pins only for a reason, such as
# a Go security fix in crypto/ecdsa, crypto/x509 or encoding/pem.
LH_VERIFY_GO=go1.27.4
export GOTOOLCHAIN=$LH_VERIFY_GO CGO_ENABLED=0 GOFLAGS=-buildvcs=false
[ "$(go env GOVERSION)" = "$LH_VERIFY_GO" ] || { echo "lh-verify must be built with $LH_VERIFY_GO" >&2; exit 2; }
for p in linux/amd64 linux/arm64 linux/armv7 linux/armv6 darwin/amd64 darwin/arm64 freebsd/amd64 freebsd/arm64; do
  os=${p%/*}; arch=${p#*/}; goarch=$arch; goarm=""
  case "$arch" in armv6) goarch=arm; goarm=6 ;; armv7) goarch=arm; goarm=7 ;; esac
  GOOS=$os GOARCH=$goarch GOARM=$goarm go build -trimpath -ldflags "-s -w" -o "$OUT/lh-verify-$os-$arch" ./cmd/lh-verify
done
(cd "$OUT" && sha256sum lh-verify-* | sed 's/ [*]/  /' > SHA256SUMS && cat SHA256SUMS)
