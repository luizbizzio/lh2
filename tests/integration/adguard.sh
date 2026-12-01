#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# New installation on a real AdGuard Home (official release, installed as a
# systemd service the way its install script does): configuration through
# its API, then renewals WITHOUT restarting AdGuard Home (it watches the
# certificate files), i.e. no DNS gap. Two renewals in a row show that the
# file watcher survives files replaced by rename.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}
VERSION=v1.0.0
# GitHub's SHA-256 of the release asset (gh api .../releases/tags/v1.0.0).
SHA256=19e023d98eb42eb1cdbfd6e4b6ebc937dade59e969506c62eafb3a3d6d2c1e4f
PASS='local-https-CI-only-9f3c'
NAME=dns.home.arpa
PORT=8443

step "Install AdGuard Home $VERSION"
free_port_53
curl -fsSL -o /tmp/agh.tar.gz "https://github.com/AdguardTeam/AdGuardHome/releases/download/$VERSION/AdGuardHome_linux_amd64.tar.gz"
echo "$SHA256  /tmp/agh.tar.gz" | sha256sum -c -
sudo tar -C /opt -xzf /tmp/agh.tar.gz
sudo /opt/AdGuardHome/AdGuardHome -s install
wait_for curl -fsS http://127.0.0.1:3000/ || fail "AdGuard Home setup wizard did not start"
curl -fsS -X POST http://127.0.0.1:3000/control/install/configure -H 'Content-Type: application/json' \
  -d "{\"web\":{\"ip\":\"0.0.0.0\",\"port\":3000},\"dns\":{\"ip\":\"0.0.0.0\",\"port\":53},\"username\":\"admin\",\"password\":\"$PASS\"}"
wait_for curl -fsS -u "admin:$PASS" http://127.0.0.1:3000/control/status || fail "AdGuard Home did not finish its setup"
systemctl show -p User,ExecStart AdGuardHome.service

step "Install local-https and configure AdGuard Home"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
printf '%s' "$PASS" > /tmp/agh-pass
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_ADGUARD=1 LOCAL_HTTPS_ADGUARD_USER=admin \
  LOCAL_HTTPS_ADGUARD_PASS_FILE=/tmp/agh-pass LOCAL_HTTPS_ADGUARD_HTTPS_PORT=$PORT \
  local-https --install --domain "$NAME" --yes | tee /tmp/install.txt
rm -f /tmp/agh-pass
CA=/etc/local-https/rootCA.crt
expect_mode /etc/local-https/deploy/adguard "750 root:root"
expect_mode /etc/local-https/deploy/adguard/key.pem "600 root:root"
sudo grep -q "certificate_path: /etc/local-https/deploy/adguard/fullchain.pem" /opt/AdGuardHome/AdGuardHome.yaml || fail "AdGuard Home does not use our certificate"
wait_for verify_served 127.0.0.1:$PORT "$NAME" "$CA" || fail "AdGuard Home does not serve the Local HTTPS certificate"
grep -E "DNS (unavailable|answered)" /tmp/install.txt || true
sudo grep -q 'password' /etc/local-https/config.json && fail "a password was stored in the configuration"

step "Two renewals without restarting AdGuard Home"
pid=$(mainpid AdGuardHome.service)
for n in 1 2; do
  fp1=$(served_fp 127.0.0.1:$PORT "$NAME")
  sudo local-https --renew --force-renew | tee /tmp/renew.txt
  fp2=$(served_fp 127.0.0.1:$PORT "$NAME")
  [ "$fp1" != "$fp2" ] || fail "renewal $n: AdGuard Home still serves the old certificate"
  ! grep -q "restarting it once" /tmp/renew.txt || fail "renewal $n: the file watcher did not reload the certificate"
  [ "$(mainpid AdGuardHome.service)" = "$pid" ] || fail "renewal $n: AdGuard Home was restarted (DNS interruption)"
  verify_served 127.0.0.1:$PORT "$NAME" "$CA" || fail "renewal $n: new certificate does not verify"
done

step "No-op renewal and doctor"
sudo local-https --renew
[ "$(mainpid AdGuardHome.service)" = "$pid" ] || fail "AdGuard Home restarted on a no-op renewal"
sudo local-https --doctor | tee /tmp/doctor.txt
grep -q "AdGuard Home" /tmp/doctor.txt || fail "doctor does not check AdGuard Home"

step "Purge warns that AdGuard Home still points at the deleted files"
sudo LOCAL_HTTPS_NONINTERACTIVE=1 local-https --uninstall --yes --purge-certs 2>&1 | tee /tmp/uninstall.txt
grep -q "AdGuard Home still points at the deleted certificate" /tmp/uninstall.txt || fail "no AdGuard Home warning on purge"
echo "PASS: AdGuard Home integration"
