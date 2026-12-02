#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Real-browser name-constraint matrix on Linux: Playwright Chromium,
# Firefox and WebKit. The throwaway test root is trusted only on this
# disposable VM (NSS database for Chromium, a Firefox profile, the system
# store for WebKit).
#
# The browsers run in the official Playwright image (pinned by digest), which
# ships their system packages: installing those with apt on the runner took
# from 3 to more than 25 minutes, depending on the Ubuntu mirror. The VM still
# provides the names, addresses, trust stores and the test server.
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
bound_apt
timed_root 300 "libnss3-tools (apt)" env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libnss3-tools >/dev/null
mkdir -p "$HOME/.pki/nssdb"
certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password 2>/dev/null || true
certutil -d "sql:$HOME/.pki/nssdb" -A -t "C,," -n local-https-nc-test -i "$WORK/root.pem"
FFPROFILE="$WORK/firefox-profile"
mkdir -p "$FFPROFILE"
certutil -d "sql:$FFPROFILE" -N --empty-password
certutil -d "sql:$FFPROFILE" -A -t "C,," -n local-https-nc-test -i "$WORK/root.pem"
sudo cp "$WORK/root.pem" /usr/local/share/ca-certificates/local-https-nc-test.crt
sudo update-ca-certificates >/dev/null

step "Browsers from the official Playwright image (no apt)"
REPO=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579
timed 600 "docker pull (Playwright image)" docker pull -q "$IMAGE"
# Host network (the test server, 192.168.250.1 on lo), the VM's /etc/hosts,
# and the VM's NSS database for Chromium. WebKit uses the container's system
# store, so the test root is added there too, inside the throwaway container.
# shellcheck disable=SC2016 # $0 and $@ are expanded by the container's sh
run_args=(run --rm --network host --ipc=host -e HOME=/root
  -v /etc/hosts:/etc/hosts:ro -v "$HOME/.pki:/root/.pki"
  -v "$REPO:$REPO" -v "$WORK:$WORK" -w "$REPO/tests/browser" "$IMAGE"
  sh -c 'cp "$0" /usr/local/share/ca-certificates/local-https-nc-test.crt && update-ca-certificates >/dev/null && exec "$@"'
  "$WORK/root.pem")
timed 300 "npm ci (in the image)" docker "${run_args[@]}" npm ci --no-audit --no-fund

step "Run browsers"
status=0
timed 300 "chromium" docker "${run_args[@]}" node nc.mjs chromium | tee -a "$WORK/results.jsonl" || status=1
timed 300 "firefox" docker "${run_args[@]}" node nc.mjs firefox --profile "$FFPROFILE" | tee -a "$WORK/results.jsonl" || status=1
timed 300 "webkit" docker "${run_args[@]}" node nc.mjs webkit | tee -a "$WORK/results.jsonl" || status=1
cp "$WORK/results.jsonl" "${RESULTS_OUT:-/tmp}/browser-results-linux.jsonl"
[ "$status" = 0 ] || fail "a browser did not behave as expected (see JSON lines above)"
echo "PASS: Linux browsers"
