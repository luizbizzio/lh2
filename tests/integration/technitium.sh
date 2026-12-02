#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# New installation on a real Technitium DNS Server (official installer,
# non-root dns-server account, systemd sandbox): API configuration,
# per-service file access, and renewal WITHOUT restarting Technitium (its
# 60 s certificate reloader picks up the new PFX), i.e. no DNS gap.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}

step "Install Technitium DNS Server"
free_port_53
# Both steps download from Technitium's servers, which have been slow at
# times: bounded and timed so a stall is visible in the log.
timed 120 "download the Technitium installer" curl -fsSL --retry 2 --max-time 60 https://download.technitium.com/dns/install.sh -o /tmp/technitium-install.sh
timed_root 900 "Technitium installer (downloads .NET and the server)" bash /tmp/technitium-install.sh
wait_for curl -fsS http://127.0.0.1:5380/ || fail "Technitium web service did not start"
systemctl show -p User,ExecStart dns.service
login=$(curl -fsS -X POST http://127.0.0.1:5380/api/user/login -d 'user=admin&pass=admin&includeInfo=false')
echo "$login" | grep -q '"status":"ok"' || fail "default admin login failed: $login"

step "Install local-https and configure Technitium"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_TECH_PASS=admin local-https --install --domain dns.home.arpa --yes
PFX=/etc/local-https/deploy/technitium/server.pfx
CA=/etc/local-https/rootCA.crt
expect_mode "$PFX" "640 root:dns-server"
expect_mode /etc/local-https/deploy/technitium "750 root:dns-server"
grep -qx "ReadOnlyPaths=/etc/local-https/deploy/technitium" /etc/systemd/system/dns.service.d/local-https.conf || fail "drop-in missing"
wait_for verify_served 127.0.0.1:53443 dns.home.arpa "$CA" || fail "Technitium does not serve the Local HTTPS certificate"

step "Renewal without restarting Technitium"
pid=$(mainpid dns.service)
fp1=$(served_fp 127.0.0.1:53443 dns.home.arpa)
sudo local-https --renew --force-renew | tee /tmp/renew.txt
fp2=$(served_fp 127.0.0.1:53443 dns.home.arpa)
[ "$fp1" != "$fp2" ] || fail "Technitium still serves the old certificate"
[ "$(mainpid dns.service)" = "$pid" ] || fail "Technitium was restarted (DNS interruption) although it reloads certificates by itself"
verify_served 127.0.0.1:53443 dns.home.arpa "$CA" || fail "new certificate does not verify"

step "No-op renewal"
sudo local-https --renew
[ "$(mainpid dns.service)" = "$pid" ] || fail "Technitium restarted on a no-op renewal"

step "PFX password rotation updates Technitium"
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_TECH_PASS=admin local-https --rotate-pfx-pass
wait_for verify_served 127.0.0.1:53443 dns.home.arpa "$CA" || fail "Technitium lost TLS after password rotation"
echo "PASS: Technitium integration"
