#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Real-browser name-constraint matrix on Linux: Playwright Chromium,
# Firefox and WebKit. The throwaway test root is trusted only on this
# disposable VM (NSS database for Chromium, a Firefox profile, the system
# store for WebKit).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
NCTEST=${1:?path to the nctest server binary}
WORK=$(mktemp -d)

step "Names and addresses"
echo "127.0.0.1 pi.hole bank.example.com" | sudo tee -a /etc/hosts >/dev/null
sudo ip addr add 192.168.250.1/32 dev lo
sudo ip addr add 127.0.0.2/8 dev lo 2>/dev/null || true

step "Start the test server"
"$NCTEST" -out "$WORK" > "$WORK/server.log" 2>&1 &
wait_for test -f "$WORK/ready" || { cat "$WORK/server.log"; fail "nctest did not start"; }
cat "$WORK/server.log"

step "Trust the test root (this VM only)"
sudo apt-get install -y --no-install-recommends libnss3-tools >/dev/null
mkdir -p "$HOME/.pki/nssdb"
certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password 2>/dev/null || true
certutil -d "sql:$HOME/.pki/nssdb" -A -t "C,," -n local-https-nc-test -i "$WORK/root.pem"
FFPROFILE="$WORK/firefox-profile"
mkdir -p "$FFPROFILE"
certutil -d "sql:$FFPROFILE" -N --empty-password
certutil -d "sql:$FFPROFILE" -A -t "C,," -n local-https-nc-test -i "$WORK/root.pem"
sudo cp "$WORK/root.pem" /usr/local/share/ca-certificates/local-https-nc-test.crt
sudo update-ca-certificates >/dev/null

step "Run browsers"
cd "$(dirname "$0")/../browser"
npm ci --no-audit --no-fund
npx playwright install --with-deps chromium firefox webkit >/dev/null
status=0
node nc.mjs chromium | tee -a "$WORK/results.jsonl" || status=1
node nc.mjs firefox --profile "$FFPROFILE" | tee -a "$WORK/results.jsonl" || status=1
node nc.mjs webkit | tee -a "$WORK/results.jsonl" || status=1
cp "$WORK/results.jsonl" "${RESULTS_OUT:-/tmp}/browser-results-linux.jsonl"
[ "$status" = 0 ] || fail "a browser did not behave as expected (see JSON lines above)"
echo "PASS: Linux browsers"
