#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Real migration on Pi-hole 5's web server: install Local HTTPS v1.1.2
# (pinned commit) on the Lighttpd layout, replace the binary with 2.0, let
# v1's own timer service run it, and check that nothing changed. A forced
# renewal must then serve a new certificate from the v1 root while leaving
# v1's lighttpd.conf block byte for byte as v1 wrote it.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}
V1=3bbc39e01517c0b551e2516c8ec06bfb697f7c43
RAW=https://raw.githubusercontent.com/luizbizzio/local-https/$V1
DIR=/etc/ssl/servercerts
CONF=/etc/lighttpd/lighttpd.conf

step "Pi-hole 5 layout with the distribution's Lighttpd"
install_pihole5_fixture

step "Install Local HTTPS v1.1.2 from the pinned commit"
curl -fsSL "$RAW/install.sh" -o /tmp/v1-install.sh
# See migration-v1.sh: v1's installer cannot open /dev/tty without a
# terminal, so install with UPDATE_ONLY and run the command it would exec.
sudo LOCAL_HTTPS_SOURCE_URL="$RAW/local-https.sh" LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_UPDATE_ONLY=1 bash /tmp/v1-install.sh
sudo env LOCAL_HTTPS_BOOTSTRAP=1 LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_PIHOLE=1 LOCAL_HTTPS_DOMAIN=pi.hole \
  /usr/local/sbin/local-https --install < /dev/null
/usr/local/sbin/local-https --version | grep -q "local-https 1.1.2" || fail "v1 not installed"
sudo grep -q "# BEGIN local-https" "$CONF" || fail "v1 did not configure Lighttpd"
ROOT_FP=$(file_fp "$DIR/rootCA.crt")
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$(file_fp "$DIR/server.crt")" ] || fail "Lighttpd does not serve v1's certificate"
sudo sha256sum "$CONF" "$DIR"/rootCA.crt "$DIR"/rootCA.key "$DIR"/server.crt "$DIR"/server.key "$DIR"/server.pem "$DIR"/server.pfx "$DIR"/.pfx-pass > /tmp/v1-files.sha
sudo sh -c "stat -c '%n %a %U:%G' '$DIR' '$DIR'/* '$DIR'/.pfx-pass" > /tmp/v1-modes.txt
sudo awk '/# BEGIN local-https/,/# END local-https/' "$CONF" > /tmp/v1-block.txt
cat /tmp/v1-block.txt
PID=$(mainpid lighttpd)

step "Replace the binary with 2.0 and run v1's own timer service"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
sudo systemctl start local-https-renew.service
sudo journalctl -u local-https-renew.service --no-pager -n 40
sudo grep -q '"profile": "legacy-v1"' /etc/local-https/config.json || fail "installation was not adopted"
sudo grep -q '"pihole-lighttpd"' /etc/local-https/config.json || fail "Lighttpd was not adopted as a service"
sudo sha256sum -c /tmp/v1-files.sha || fail "files changed during adoption"
[ "$(mainpid lighttpd)" = "$PID" ] || fail "Lighttpd restarted during adoption"
sudo local-https --check
sudo local-https --doctor || fail "doctor reports a problem after adoption"

step "Second run is a no-op"
sudo systemctl start local-https-renew.service
sudo sha256sum -c /tmp/v1-files.sha >/dev/null || fail "files changed on a no-op run"
[ "$(mainpid lighttpd)" = "$PID" ] || fail "Lighttpd restarted on a no-op run"

step "Forced renewal with the v1 layout"
sudo local-https --renew --force-renew
NEW_FP=$(file_fp "$DIR/server.crt")
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$NEW_FP" ] || fail "Lighttpd does not serve the renewed certificate"
verify_served 127.0.0.1:443 pi.hole "$DIR/rootCA.crt" || fail "renewed certificate does not verify against the v1 root"
[ "$(file_fp "$DIR/rootCA.crt")" = "$ROOT_FP" ] || fail "root changed"
sudo awk '/# BEGIN local-https/,/# END local-https/' "$CONF" | diff -u /tmp/v1-block.txt - || fail "2.0 rewrote v1's Lighttpd block"
grep " $CONF\$" /tmp/v1-files.sha | sudo sha256sum -c - || fail "lighttpd.conf changed"
for f in rootCA.crt rootCA.key server.crt server.key server.pem server.pfx .pfx-pass; do
  want=$(grep "^$DIR/$f " /tmp/v1-modes.txt | awk '{print $2" "$3}' || true)
  [ -z "$want" ] || expect_mode "$DIR/$f" "$want"
done
sudo local-https --renew | grep -q "No renewal needed" || fail "no-op renewal expected"
echo "PASS: v1.1.2 to 2.0 migration on Lighttpd"

step "Move to the new hierarchy: prepare changes nothing that is served"
fp=$(served_fp 127.0.0.1:443 pi.hole)
sudo local-https --new-hierarchy
NEWCA=/etc/local-https/rootCA.crt
sudo test -f "$NEWCA" || fail "the new root was not written"
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$fp" ] || fail "prepare must not change the served certificate"
sudo local-https --status | grep -q "new hierarchy prepared" || fail "status must show the prepared move"

step "Activate: strict chain to the new root, same Lighttpd block"
sudo local-https --new-hierarchy activate --yes
verify_served 127.0.0.1:443 pi.hole "$NEWCA" || fail "Lighttpd must serve a chain to the new root"
served_intermediate 127.0.0.1:443 pi.hole > /tmp/inter.pem
openssl x509 -in /tmp/inter.pem -noout -text | grep -q "X509v3 Name Constraints: critical" || fail "the v1 file set must use the strict intermediate"
sudo test ! -e "$DIR/rootCA.key" || fail "the v1 root key must be deleted"
sudo awk '/# BEGIN local-https/,/# END local-https/' "$CONF" | diff -u /tmp/v1-block.txt - || fail "the Lighttpd block changed"
systemctl cat local-https-renew.timer | grep -q "03,15:00" || fail "the twice-daily timer must replace v1's"
sudo local-https --doctor || fail "doctor reports a problem after the move"
sudo local-https --renew | grep -q "No renewal needed" || fail "no-op renewal expected after the move"
echo "PASS: move to the new hierarchy on Lighttpd"
