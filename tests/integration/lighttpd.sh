#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# New installation on Pi-hole 5's web server (Lighttpd with mod_openssl,
# see install_pihole5_fixture). Lighttpd uses OpenSSL, so strict mode works
# and compatibility mode must not be offered. Covers the v1 configuration
# block, lighttpd -tt, the /admin redirect, a failed restart (port 443 taken)
# rolled back to the original configuration, no-op and forced renewals,
# and purge.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}
CONF=/etc/lighttpd/lighttpd.conf

step "Pi-hole 5 layout with the distribution's Lighttpd"
install_pihole5_fixture
lighttpd -v

step "Port 443 is taken: the deployment fails and is rolled back"
sudo python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 443)); s.listen(); time.sleep(3600)' &
blocker=$!
wait_for sh -c 'ss -ltn | grep -q ":443 "' || fail "could not occupy port 443"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
set +e
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_PIHOLE=1 local-https --install --domain pi.hole --yes | tee /tmp/install.txt
code=${PIPESTATUS[0]}
set -e
[ "$code" != 0 ] || fail "the deployment must fail while port 443 is taken"
grep -q "Pi-hole detected (lighttpd)" /tmp/install.txt || fail "Pi-hole 5 (Lighttpd) not detected"
grep -qi "compatibility mode" /tmp/install.txt && fail "Lighttpd (OpenSSL) must not need compatibility mode"
sudo cmp "$CONF" /tmp/lighttpd.conf.orig || fail "lighttpd.conf was not restored after the failed restart"
systemctl is-active --quiet lighttpd || fail "Lighttpd must be running again after the rollback"
sudo kill "$blocker" 2>/dev/null || true
wait_for sh -c '! ss -ltn | grep -q ":443 "' || fail "port 443 still taken"

step "Deployment once the port is free"
sudo local-https --renew | tee /tmp/renew.txt
PEM=/etc/local-https/deploy/pihole/server.pem
CA=/etc/local-https/rootCA.crt
expect_mode "$PEM" "640 root:www-data"
expect_mode /etc/local-https/deploy/pihole "750 root:www-data"
sudo grep -q "# BEGIN local-https" "$CONF" || fail "configuration block missing"
sudo grep -q '"mod_openssl"' "$CONF" || fail "mod_openssl not enabled"
sudo grep -q "ssl.pemfile = \"$PEM\"" "$CONF" || fail "ssl.pemfile does not point at $PEM"
sudo lighttpd -tt -f "$CONF" || fail "lighttpd -tt"
verify_served 127.0.0.1:443 pi.hole "$CA" || fail "Lighttpd does not serve a valid certificate for pi.hole"
served_intermediate 127.0.0.1:443 pi.hole > /tmp/inter.pem
openssl x509 -in /tmp/inter.pem -noout -text | grep -q "X509v3 Name Constraints: critical" || fail "Lighttpd must serve the strict (critical) intermediate"
loc=$(curl -sI http://127.0.0.1/admin/ | tr -d '\r' | awk -F': ' 'tolower($1)=="location"{print $2}')
[ "$loc" = "https://pi.hole/admin/" ] || fail "the /admin redirect is '$loc'"
sudo local-https --doctor || fail "doctor reports a problem"

step "No-op renewal must not restart Lighttpd"
pid=$(mainpid lighttpd)
conf_sum=$(sudo sha256sum "$CONF")
sudo local-https --renew
[ "$(mainpid lighttpd)" = "$pid" ] || fail "Lighttpd restarted on a no-op renewal"
[ "$(sudo sha256sum "$CONF")" = "$conf_sum" ] || fail "lighttpd.conf changed on a no-op renewal"

step "Forced renewal"
fp1=$(served_fp 127.0.0.1:443 pi.hole)
sudo local-https --renew --force-renew
fp2=$(served_fp 127.0.0.1:443 pi.hole)
[ "$fp1" != "$fp2" ] || fail "Lighttpd still serves the old certificate"
verify_served 127.0.0.1:443 pi.hole "$CA" || fail "new certificate does not verify"
[ "$(sudo sha256sum "$CONF")" = "$conf_sum" ] || fail "lighttpd.conf must not change when only the certificate changes"

step "Purge removes the block"
sudo local-https --uninstall --yes --purge-certs
sudo grep -q "local-https" "$CONF" && fail "the local-https block is still present"
sudo lighttpd -tt -f "$CONF" || fail "lighttpd -tt after purge"
systemctl is-active --quiet lighttpd || fail "Lighttpd not running after purge"
[ ! -e /etc/local-https ] || fail "/etc/local-https not purged"
echo "PASS: Lighttpd (Pi-hole 5 layout)"
