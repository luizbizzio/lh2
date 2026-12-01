#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# /connect in Playwright Chromium, Firefox and WebKit: builds the site
# (tools/site/build.sh), serves it on loopback with the real _headers
# (tools/sitepreview) and runs connect.mjs in each engine. Trusts nothing
# and changes no system setting. The browsers' system packages must be
# installed first (npx playwright install-deps chromium firefox webkit; the
# CI job does that in its own step).
#
#   tests/browser/connect.sh [RESULTS_DIR]
set -euo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$REPO}
WORK=$(mktemp -d)
cd "$REPO"

bash tools/site/build.sh "$WORK/site"
go build -trimpath -o "$WORK/sitepreview" ./tools/sitepreview
"$WORK/sitepreview" -fixture "$WORK/fix"
"$WORK/sitepreview" -dir "$WORK/site" -addr 127.0.0.1:8090 >"$WORK/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for _ in $(seq 50); do
  curl -fsS -o /dev/null http://127.0.0.1:8090/connect/ && break
  sleep 0.2
done

cd tests/browser
npm ci --no-audit --no-fund
npx playwright install chromium firefox webkit >/dev/null
status=0
for engine in chromium firefox webkit; do
  timeout 360 node connect.mjs "$engine" http://127.0.0.1:8090 "$WORK/fix" | tee -a "$OUT/connect-results.jsonl" || status=1
done
[ "$status" = 0 ] || { echo "::error::/connect did not behave as expected (see the JSON lines above)" >&2; exit 1; }
echo "PASS: /connect in Chromium, Firefox and WebKit"
