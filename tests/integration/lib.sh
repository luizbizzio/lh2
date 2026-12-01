#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Helpers for integration tests. These scripts change the machine (install
# services, write /etc, restart daemons) and must run only on disposable CI
# virtual machines.
set -euo pipefail

if [ "${LOCAL_HTTPS_DISPOSABLE_VM:-}" != "1" ]; then
  echo "refusing to run: set LOCAL_HTTPS_DISPOSABLE_VM=1 (disposable CI machines only)" >&2
  exit 2
fi

fail() { echo "::error::$*" >&2; exit 1; }
step() { echo; echo "=== $*"; }

# served_fp ADDR NAME: SHA-256 fingerprint of the certificate served at ADDR.
served_fp() {
  local fp
  fp=$(echo | timeout 10 openssl s_client -connect "$1" -servername "$2" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
  [ -n "$fp" ] || return 1
  echo "$fp"
}

# file_fp FILE: SHA-256 fingerprint of a PEM certificate file. Read as root:
# v1 keeps certificates in a 0750 root:certs directory.
file_fp() { sudo cat "$1" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2; }

# cert_days FILE: whole days until the certificate in FILE expires.
cert_days() {
  local end
  end=$(sudo cat "$1" | openssl x509 -noout -enddate | cut -d= -f2)
  echo $(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
}

# verify_served ADDR NAME CAFILE: full chain and host name verification.
verify_served() {
  local out ca
  ca=$(mktemp)
  sudo cat "$3" > "$ca"
  out=$(echo | openssl s_client -connect "$1" -servername "$2" -CAfile "$ca" -verify_return_error -verify_hostname "$2" 2>&1) || true
  rm -f "$ca"
  echo "$out" | grep -q "Verify return code: 0 (ok)" || { echo "$out" | tail -20; return 1; }
}

mainpid() { systemctl show -p MainPID --value "$1"; }

# wait_for CMD...: retry for up to 120 s.
wait_for() {
  for _ in $(seq 1 60); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  return 1
}

# free_port_53: stop systemd-resolved's stub listener so a DNS server can bind :53.
free_port_53() {
  sudo mkdir -p /etc/systemd/resolved.conf.d
  printf '[Resolve]\nDNSStubListener=no\nDNS=1.1.1.1 9.9.9.9\n' | sudo tee /etc/systemd/resolved.conf.d/no-stub.conf >/dev/null
  sudo systemctl restart systemd-resolved
  sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
  grep -q "$(hostname)" /etc/hosts || echo "127.0.1.1 $(hostname)" | sudo tee -a /etc/hosts >/dev/null
}

install_pihole() {
  free_port_53
  local iface
  iface=$(ip route show default | awk '{print $5; exit}')
  sudo mkdir -p /etc/pihole
  sudo tee /etc/pihole/pihole.toml >/dev/null <<EOF
[dns]
  upstreams = ["1.1.1.1", "9.9.9.9"]
  interface = "$iface"
[webserver]
  port = "80o,443os,[::]:80o,[::]:443os"
EOF
  curl -fsSL --retry 3 https://install.pi-hole.net -o /tmp/basic-install.sh
  # The installer downloads FTL from GitHub releases, which occasionally
  # fails transiently on CI runners; retry the whole installer.
  local ok=0
  for attempt in 1 2 3; do
    if sudo PIHOLE_SKIP_OS_CHECK=true bash /tmp/basic-install.sh --unattended; then ok=1; break; fi
    echo "Pi-hole installer failed (attempt $attempt); retrying in 20 s"
    sleep 20
  done
  [ "$ok" = 1 ] || fail "Pi-hole installer failed three times"
  pihole-FTL --version
  wait_for dig +time=1 +tries=1 @127.0.0.1 pi.hole || fail "Pi-hole DNS did not start"
  # Baseline: FTL must serve HTTPS with its own certificate before Local
  # HTTPS touches anything, so a failure later is ours, not the runner's.
  wait_for served_fp 127.0.0.1:443 pi.hole || { pihole_diagnostics; fail "Pi-hole FTL does not serve HTTPS on :443 by itself"; }
  [ -n "$(served_fp 127.0.0.1:443 pi.hole)" ] || { pihole_diagnostics; fail "Pi-hole FTL does not serve HTTPS on :443 by itself"; }
}

pihole_diagnostics() {
  echo "--- FTL diagnostics"
  sudo pihole-FTL --config webserver.port || true
  sudo pihole-FTL --config webserver.tls.cert || true
  sudo ss -ltnp | grep -E 'pihole|:443|:80 ' || true
  sudo tail -n 60 /var/log/pihole/FTL.log || true
  sudo tail -n 30 /var/log/pihole/webserver.log || true
  sudo journalctl -u pihole-FTL --no-pager -n 40 || true
}

# expect_mode PATH "MODE USER:GROUP"
expect_mode() {
  local got
  got=$(sudo stat -c '%a %U:%G' "$1")
  [ "$got" = "$2" ] || fail "$1 is '$got', expected '$2'"
}
