#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# New installation on a real Pi-hole 6 (FTL web server, mbed TLS). FTL
# cannot load chains with critical name constraints, so (ADR 0012):
# - without explicit approval Pi-hole keeps its own certificate;
# - --compatibility-mode gives it a certificate from a separate, narrow,
#   non-critical intermediate while the strict intermediate stays critical;
# - --strict-mode is refused by FTL and rolled back (real rollback test).
# Also: health check, no restart when nothing changed, measured DNS gap,
# failure injection, scheduler, and purge.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}

step "Install Pi-hole"
install_pihole

step "FTL build information"
sudo pihole-FTL -vv | head -40 || true

step "Install local-https without approving compatibility mode"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_PIHOLE=1 local-https --install --domain pi.hole --yes | tee /tmp/install.txt || { pihole_diagnostics; fail "install failed"; }
grep -q -- "--compatibility-mode" /tmp/install.txt || fail "install must explain how to enable compatibility mode"
[ "$(sudo pihole-FTL --config webserver.tls.cert)" = "/etc/pihole/tls.pem" ] || fail "FTL was reconfigured without approval"
served_fp 127.0.0.1:443 pi.hole >/dev/null || fail "FTL must keep serving its own certificate"
sudo test ! -e /etc/local-https/ca/compat-intermediate.json || fail "compatibility intermediate created without approval"

step "Approve compatibility mode for Pi-hole FTL"
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_PIHOLE=1 local-https --configure --compatibility-mode | tee /tmp/configure.txt || { pihole_diagnostics; fail "configure failed"; }
# FTL restarts itself when webserver.tls.cert changes; no service restart
# (measured at about 60 s of DNS downtime) may follow.
grep -Eq "while FTL restarted itself|DNS answered throughout" /tmp/configure.txt || fail "FTL's own restart was not used"
PEM=/etc/local-https/deploy/pihole/tls.pem
CA=/etc/local-https/rootCA.crt
[ "$(sudo pihole-FTL --config webserver.tls.cert)" = "$PEM" ] || fail "FTL does not point at $PEM"
[ "$(sudo pihole-FTL --config webserver.tls.validity)" = "0" ] || fail "FTL validity must be 0"
expect_mode "$PEM" "640 root:pihole"
expect_mode /etc/local-https/deploy/pihole "750 root:pihole"
expect_mode /etc/local-https/ca/root.key "600 root:root"
verify_served 127.0.0.1:443 pi.hole "$CA" || fail "FTL does not serve a valid certificate for pi.hole"
systemctl is-active --quiet local-https-renew.timer || fail "renewal timer not active"
# The served intermediate is the compatibility one (non-critical); the
# strict intermediate on disk stays critical.
echo | openssl s_client -connect 127.0.0.1:443 -servername pi.hole -showcerts 2>/dev/null |
  awk '/BEGIN CERT/{n++} n==2' | sed -n '/BEGIN CERT/,/END CERT/p' > /tmp/served-inter.pem
openssl x509 -in /tmp/served-inter.pem -noout -subject | grep -q "Compatibility" || fail "FTL must serve the compatibility intermediate"
nc=$(openssl x509 -in /tmp/served-inter.pem -noout -text | grep "X509v3 Name Constraints")
if [ -z "$nc" ] || echo "$nc" | grep -q critical; then fail "compatibility constraints must be present and non-critical: $nc"; fi
strict=$(sudo sh -c 'ls /etc/local-https/ca/intermediate-*.crt' | head -1)
sudo openssl x509 -in "$strict" -noout -text | grep -q "X509v3 Name Constraints: critical" || fail "the strict intermediate must stay critical"
sudo local-https --status | tee /tmp/status.txt
grep -q "compatibility mode (non-critical name constraints) for: pihole" /tmp/status.txt || fail "status must show the active mode"
sudo local-https --doctor || fail "doctor reports a problem"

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

step "Strict mode is refused by FTL (mbed TLS) and rolled back"
fp=$(served_fp 127.0.0.1:443 pi.hole)
if sudo local-https --configure --strict-mode | tee /tmp/strict.txt; then fail "FTL cannot load strict chains; the switch must report failure"; fi
grep -q "stays in compatibility mode" /tmp/strict.txt || fail "the rollback must be reported"
wait_for served_fp 127.0.0.1:443 pi.hole || fail "FTL does not serve HTTPS after the rollback"
[ "$(served_fp 127.0.0.1:443 pi.hole)" = "$fp" ] || fail "FTL must serve the previous certificate after the rollback"
sudo grep -q '"constraints": "compatibility"' /etc/local-https/config.json || fail "the certificate must stay in compatibility mode"
verify_served 127.0.0.1:443 pi.hole "$CA" || fail "chain broken after the rollback"

step "Local DNS record: added once, other records kept, no FTL restart"
sudo pihole-FTL --config dns.hosts '["10.9.8.7 other.home.arpa"]' >/dev/null
pid=$(mainpid pihole-FTL)
sudo local-https --dns-record --name nas.home.arpa --ip 192.168.77.10 --yes | tee /tmp/dns.txt
grep -q "nas.home.arpa resolves to 192.168.77.10 through Pi-hole" /tmp/dns.txt || fail "the record does not resolve"
[ "$(dig +short @127.0.0.1 nas.home.arpa A)" = "192.168.77.10" ] || fail "dig does not see the record"
[ "$(dig +short @127.0.0.1 other.home.arpa A)" = "10.9.8.7" ] || fail "an existing record was lost"
[ "$(mainpid pihole-FTL)" = "$pid" ] || fail "FTL restarted for a DNS record"
sudo local-https --dns-record --name nas.home.arpa --ip 192.168.77.10 --yes > /tmp/dns1.txt
grep -q "already has this record" /tmp/dns1.txt || { cat /tmp/dns1.txt; fail "the record must not be added twice"; }
if sudo local-https --dns-record --name nas.home.arpa --ip 192.168.77.11 --yes > /tmp/dns2.txt 2>&1; then
  cat /tmp/dns2.txt; fail "a different address for an existing name must be refused"
fi
[ "$(dig +short @127.0.0.1 nas.home.arpa A)" = "192.168.77.10" ] || fail "the user's record was changed"
sudo pihole-FTL --config dns.hosts
# Without --ip: the runner's real address, never the docker0 bridge.
sudo local-https --dns-record --name auto.home.arpa --dry-run > /tmp/dns3.txt 2>&1 || true
cat /tmp/dns3.txt
if grep -q "172\.17\." /tmp/dns3.txt; then fail "a Docker bridge address was chosen"; fi
grep -qE "auto.home.arpa -> |several addresses" /tmp/dns3.txt || fail "no address chosen and no explanation"

step "Purge reverts FTL to its own certificate"
sudo local-https --uninstall --yes --purge-certs
[ "$(sudo pihole-FTL --config webserver.tls.cert)" = "/etc/pihole/tls.pem" ] || fail "FTL still points at a deleted file"
[ ! -e /etc/local-https ] || fail "/etc/local-https not purged"
wait_for dig +time=1 +tries=1 @127.0.0.1 pi.hole || fail "DNS not answering after purge"
echo "PASS: Pi-hole FTL integration"
