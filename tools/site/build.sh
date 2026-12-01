#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Builds the static website into OUTDIR: the files in website/, the /connect
# parser (internal/connect compiled to WebAssembly) and Go's wasm_exec.js
# from the pinned toolchain. Deploying it needs the maintainer's approval.
#
#   tools/site/build.sh OUTDIR
set -euo pipefail
OUT=${1:?output directory}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
cd "$REPO"
rm -rf "$OUT"
mkdir -p "$OUT"
cp -R website/. "$OUT/"
CGO_ENABLED=0 GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$OUT/connect/connect.wasm" ./cmd/connect-wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$OUT/connect/wasm_exec.js"
wasm=$(wc -c <"$OUT/connect/connect.wasm" | tr -d ' ')
gz=$(gzip -9 -c "$OUT/connect/connect.wasm" | wc -c | tr -d ' ')
echo "connect.wasm: $wasm bytes ($gz gzip)"
# Budget: 2.5 MB compressed on the wire.
[ "$gz" -le 2621440 ] || { echo "connect.wasm is over the 2.5 MB compressed budget" >&2; exit 1; }
# No external URLs may be loaded by the site (links to the repository are
# fine; src/href of scripts, styles, images and fetch targets are not).
if grep -rhoE '(src|href)="https?://[^"]+"' "$OUT" --include='*.html' | grep -vE 'href="https://github.com/luizbizzio/' ; then
  echo "the site references external resources" >&2; exit 1
fi
if grep -rnE "fetch\(['\"]https?:|import\(|new Worker|sendBeacon|XMLHttpRequest|WebSocket|EventSource" "$OUT" --include='*.js' | grep -v wasm_exec.js; then
  echo "the site's scripts contain a network API other than the parser fetch" >&2; exit 1
fi
echo "site built in $OUT"
