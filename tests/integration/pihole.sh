#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# New installation on a real Pi-hole 6 (FTL web server): deployment, health
# check, no restart when nothing changed, measured DNS gap, failure
# injection with rollback, scheduler, and purge.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}

step "Install Pi-hole"
install_pihole

step "Install local-https"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_PIHOLE=1 local-https --install --domain pi.hole --yes || { pihole_diagnostics; fail "install failed"; }
PEM=/etc/local-https/deploy/pihole/tls.pem
CA=/etc/local-https/rootCA.crt
[ "$(sudo pihole-FTL --config webserver.tls.cert)" = "$PEM" ] || fail "FTL does not point at $PEM"
[ "$(sudo pihole-FTL --config webserver.tls.validity)" = "0" ] || fail "FTL validity must be 0"
expect_mode "$PEM" "640 root:pihole"
expect_mode /etc/local-https/deploy/pihole "750 root:pihole"
expect_mode /etc/local-https/ca/root.key "600 root:root"
verify_served 127.0.0.1:443 pi.hole "$CA" || fail "FTL does not serve a valid certificate for pi.hole"
systemctl is-active --quiet local-https-renew.timer || fail "renewal timer not active"

step "No-op renewal must not restart FTL"
pid=$(mainpid pihole-FTL)
sudo local-https --renew
[ "$(mainpid pihole-FTL)" = "$pid" ] || fail "FTL restarted on a no-op renewal"

step "Forced renewal: new certificate, DNS gap measured"
fp1=$(served_fp 127.0.0.1:443 pi.hole)
sudo local-https --renew --force-renew | tee /tmp/renew.txt
grep -q "DNS unavailable for at most" /tmp/renew.txt || fail "DNS gap not measured"
fp2=$(served_fp 127.0.0.1:443 pi.hole)
[ "$fp1" != "$fp2" ] || fail "FTL still serves the old certificate"
verify_served 127.0.0.1:443 pi.hole "$CA" || fail "new certificate does not verify"

step "Failure injection: FTL cannot read the new file -> no restart, old certificate kept"
pid=$(mainpid pihole-FTL)
sudo chmod 0700 /etc/local-https/deploy/pihole
if sudo local-https --renew --force-renew; then fail "deployment should have failed"; fi
[ "$(mainpid pihole-FTL)" = "$pid" ] || fail "FTL was restarted although the deployment stopped before it"
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$fp2" ] || fail "served certificate changed after a failed deployment"
sudo chmod 0750 /etc/local-https/deploy/pihole
sudo local-https --status
sudo local-https --renew --force-renew
verify_served 127.0.0.1:443 pi.hole "$CA" || fail "recovery renewal failed"
sudo local-https --check

step "Purge reverts FTL to its own certificate"
sudo local-https --uninstall --yes --purge-certs
[ "$(sudo pihole-FTL --config webserver.tls.cert)" = "/etc/pihole/tls.pem" ] || fail "FTL still points at a deleted file"
[ ! -e /etc/local-https ] || fail "/etc/local-https not purged"
wait_for dig +time=1 +tries=1 @127.0.0.1 pi.hole || fail "DNS not answering after purge"
echo "PASS: Pi-hole FTL integration"
