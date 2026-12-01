#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Real migration: install Local HTTPS v1.1.2 (pinned commit) with Pi-hole 6,
# replace the binary with 2.0 (what the updater does), let v1's own timer
# service run it, and check that nothing changed. Then interrupt a
# deployment with a crash-test build, recover, renew, and compare every
# v1 file, mode and owner with what v1 produces.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}
CRASH=${2:?path to the crashtest build}
V1=3bbc39e01517c0b551e2516c8ec06bfb697f7c43
RAW=https://raw.githubusercontent.com/luizbizzio/local-https/$V1
DIR=/etc/ssl/servercerts

step "Install Pi-hole"
install_pihole

step "Install Local HTTPS v1.1.2 from the pinned commit"
curl -fsSL "$RAW/install.sh" -o /tmp/v1-install.sh
# v1's install.sh installs the script, then execs it with /dev/tty
# redirections. On machines without a controlling terminal (CI, some
# automation) /dev/tty exists but cannot be opened, so that final exec
# fails (a v1 limitation, see docs/audit/v1-baseline.md). Install with
# LOCAL_HTTPS_UPDATE_ONLY=1, then run the exact command v1 would exec,
# without the redirection.
sudo LOCAL_HTTPS_SOURCE_URL="$RAW/local-https.sh" LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_UPDATE_ONLY=1 bash /tmp/v1-install.sh
sudo env LOCAL_HTTPS_BOOTSTRAP=1 LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_PIHOLE=1 LOCAL_HTTPS_DOMAIN=pi.hole \
  /usr/local/sbin/local-https --install < /dev/null
/usr/local/sbin/local-https --version | grep -q "local-https 1.1.2" || fail "v1 not installed"
[ "$(sudo pihole-FTL --config webserver.tls.cert)" = "$DIR/server.pem" ] || fail "v1 did not configure FTL"
systemctl is-enabled --quiet local-https-renew.timer || fail "v1 timer missing"
ROOT_FP=$(file_fp "$DIR/rootCA.crt")
sudo sha256sum "$DIR"/rootCA.crt "$DIR"/rootCA.key "$DIR"/server.crt "$DIR"/server.key "$DIR"/server.pem "$DIR"/server.pfx "$DIR"/.pfx-pass > /tmp/v1-files.sha
# The glob must expand as root: the directory is 0750 root:certs.
sudo sh -c "stat -c '%n %a %U:%G' '$DIR' '$DIR'/* '$DIR'/.pfx-pass" > /tmp/v1-modes.txt
cat /tmp/v1-modes.txt
# v1 restarts FTL right after FTL restarted itself on the setting change;
# that stop can take about a minute, so wait for HTTPS before reading it.
wait_for served_fp 127.0.0.1:443 pi.hole || { pihole_diagnostics; fail "FTL does not serve v1's certificate"; }
FTL_FP=$(served_fp 127.0.0.1:443 pi.hole)
FTL_PID=$(mainpid pihole-FTL)

step "Replace the binary with 2.0 and run v1's own timer service"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
sudo systemctl start local-https-renew.service
sudo journalctl -u local-https-renew.service --no-pager -n 40
sudo test -f /etc/local-https/config.json || fail "installation was not adopted"
sudo grep -q '"profile": "legacy-v1"' /etc/local-https/config.json || fail "wrong profile"
sudo sha256sum -c /tmp/v1-files.sha || fail "v1 files changed during adoption"
[ "$(mainpid pihole-FTL)" = "$FTL_PID" ] || fail "FTL restarted during adoption"
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$FTL_FP" ] || fail "served certificate changed during adoption"
sudo grep -q "cert_renewed='0'" /var/lib/local-https/state.env || fail "state.env not maintained"
sudo local-https --check
sudo local-https --status
sudo local-https --print-ca | openssl x509 -noout -fingerprint -sha256 | grep -q "$ROOT_FP" || fail "--print-ca changed"

step "Second run is a no-op"
sudo systemctl start local-https-renew.service
sudo sha256sum -c /tmp/v1-files.sha >/dev/null || fail "v1 files changed on a no-op run"

step "Interrupted deployment (crash-test build exits abruptly after installing files)"
set +e
sudo LOCAL_HTTPS_CRASH_AT=after-install "$CRASH" --renew --force-renew
code=$?
set -e
[ "$code" = "99" ] || fail "crash-test build should exit 99, got $code"
sudo grep -q '"journal"' /var/lib/local-https/state.json || fail "journal missing after the crash"
step "Recovery on the next run"
sudo local-https --renew | tee /tmp/recover.txt
grep -qi "interrupted deployment" /tmp/recover.txt || fail "recovery not reported"
sudo grep -q '"journal"' /var/lib/local-https/state.json && fail "journal still present after recovery"
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$(file_fp $DIR/server.crt)" ] || fail "FTL does not serve server.crt after recovery"
[ "$(file_fp $DIR/rootCA.crt)" = "$ROOT_FP" ] || fail "root changed"

step "Forced renewal with v1 layout"
sudo local-https --renew --force-renew | tee /tmp/force.txt
NEW_FP=$(file_fp "$DIR/server.crt")
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$NEW_FP" ] || fail "FTL does not serve the renewed certificate"
verify_served 127.0.0.1:443 pi.hole "$DIR/rootCA.crt" || fail "renewed certificate does not verify against the v1 root"
[ "$(file_fp $DIR/rootCA.crt)" = "$ROOT_FP" ] || fail "root changed"
sudo grep -q "cert_renewed='1'" /var/lib/local-https/state.env || fail "state.env not updated"
days=$(cert_days "$DIR/server.crt")
[ "$days" -ge 39 ] && [ "$days" -le 40 ] || fail "legacy 40-day policy not kept ($days days)"
sudo openssl pkcs12 -in "$DIR/server.pfx" -passin "file:$DIR/.pfx-pass" -nokeys -noout || fail "PFX does not open with v1's password"
for f in rootCA.crt rootCA.key server.crt server.key server.pem server.pfx .pfx-pass; do
  want=$(grep "^$DIR/$f " /tmp/v1-modes.txt | awk '{print $2" "$3}' || true)
  [ -z "$want" ] || expect_mode "$DIR/$f" "$want"
done
systemctl is-enabled --quiet local-https-renew.timer || fail "v1 timer must be kept"
sudo local-https --renew | grep -q "No renewal needed" || fail "no-op renewal expected"
echo "PASS: v1.1.2 migration"

step "Move to the new hierarchy (Pi-hole FTL needs compatibility mode)"
sudo local-https --new-hierarchy
NEWCA=/etc/local-https/rootCA.crt
if sudo local-https --new-hierarchy activate --yes; then fail "activation must stop without approving compatibility mode for FTL"; fi
sudo grep -q '"profile": "legacy-v1"' /etc/local-https/config.json || fail "a stopped activation must change nothing"
sudo local-https --new-hierarchy activate --yes --compatibility-mode | tee /tmp/activate.txt
[ "$(sudo pihole-FTL --config webserver.tls.cert)" = "/etc/local-https/deploy/pihole/tls.pem" ] || fail "FTL must get its own certificate"
verify_served 127.0.0.1:443 pi.hole "$NEWCA" || fail "FTL must serve a chain to the new root"
served_intermediate 127.0.0.1:443 pi.hole > /tmp/inter.pem
openssl x509 -in /tmp/inter.pem -noout -subject | grep -q "Compatibility" || fail "FTL must use the compatibility intermediate"
strict=$(sudo sh -c 'ls /etc/local-https/ca/intermediate-*.crt' | head -1)
sudo openssl x509 -in "$strict" -noout -text | grep -q "X509v3 Name Constraints: critical" || fail "the strict intermediate must stay critical"
sudo test ! -e "$DIR/rootCA.key" || fail "the v1 root key must be deleted"
sudo openssl pkcs12 -in "$DIR/server.pfx" -passin "file:$DIR/.pfx-pass" -nokeys -noout || fail "server.pfx must still open with v1's password"
sudo local-https --doctor || fail "doctor reports a problem after the move"
echo "PASS: move to the new hierarchy with Pi-hole FTL"
