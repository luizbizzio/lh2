#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Pi-hole FTL and name-constraint criticality. FTL's web server
# (civetweb with mbedTLS) loads the certificate chain from one PEM file.
# This loads a leaf + intermediate + key bundle whose intermediate has
# CRITICAL name constraints, then one with NON-CRITICAL name constraints,
# and records which one FTL serves. The results decide how Local HTTPS
# marks the extension (docs/compatibility/name-constraints.md).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
NCTEST=${1:?path to the nctest binary}
OUT=${RESULTS_OUT:-/tmp}/pihole-nc-results.jsonl
WORK=$(mktemp -d)

FTL_BRANCH=${FTL_BRANCH:-stable}

step "Install Pi-hole"
install_pihole
if [ "$FTL_BRANCH" != stable ]; then
  # Pi-hole FTL's development branch moved from mbed TLS to OpenSSL 3
  # (pi-hole/FTL#2941). pihole checkout asks for confirmation.
  step "Switch FTL to the $FTL_BRANCH branch"
  printf 'y\n' | sudo pihole checkout ftl "$FTL_BRANCH"
  sudo systemctl restart pihole-FTL
  wait_for served_fp 127.0.0.1:443 pi.hole || { pihole_diagnostics; fail "FTL $FTL_BRANCH does not serve HTTPS by itself"; }
fi
ftl_version=$(pihole-FTL --version)
sudo pihole-FTL -vv | head -40 || true

step "Generate the test chains"
"$NCTEST" -out "$WORK" > "$WORK/server.log" 2>&1 &
wait_for test -f "$WORK/ready" || { cat "$WORK/server.log"; fail "nctest did not start"; }

status=0
for v in critical noncritical; do
  step "FTL with $v name constraints"
  dst=/etc/pihole/nc-$v.pem
  sudo install -o root -g pihole -m 0640 "$WORK/ftl-$v.pem" "$dst"
  want=$(openssl x509 -in "$WORK/ftl-$v.pem" -noout -fingerprint -sha256 | cut -d= -f2)
  mark=$(sudo cat /var/log/pihole/webserver.log | wc -l)
  sudo pihole-FTL --config webserver.tls.cert "$dst" >/dev/null
  sudo systemctl restart pihole-FTL
  served=""
  for _ in $(seq 1 30); do
    served=$(served_fp 127.0.0.1:443 pi.hole || true)
    [ "$served" = "$want" ] && break
    sleep 2
  done
  sslerr=$(sudo tail -n +"$((mark + 1))" /var/log/pihole/webserver.log | grep -c "Error initializing SSL context" || true)
  chain_ok=false
  if [ "$served" = "$want" ] && verify_served 127.0.0.1:443 pi.hole "$WORK/root.pem" >/dev/null; then chain_ok=true; fi
  result=$([ "$served" = "$want" ] && echo served || echo not-served)
  echo "{\"branch\":\"$FTL_BRANCH\",\"ftl\":\"$ftl_version\",\"variant\":\"$v\",\"result\":\"$result\",\"chain_verified\":$chain_ok,\"ssl_init_errors\":$sslerr}" | tee -a "$OUT"
  sudo tail -n +"$((mark + 1))" /var/log/pihole/webserver.log || true
  if [ "$v" = noncritical ] && [ "$chain_ok" != true ]; then status=1; fi
done
[ "$status" = 0 ] || fail "FTL does not serve a chain with non-critical name constraints"
echo "PASS: FTL criticality results recorded in $OUT"
