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
step() { echo; echo "=== [$(date -u +%H:%M:%S)] $*"; }

# timed SECONDS WHAT COMMAND...: run COMMAND with a hard time limit and log
# when it starts, when it ends, its exit code and how long it took, so a
# stalled step shows up in the log instead of silently using the job's time.
timed() {
  local limit=$1 what=$2 start rc=0
  shift 2
  start=$(date +%s)
  echo "[$(date -u +%H:%M:%S)] start: $what (limit ${limit}s)" >&2
  timeout -k 30 "$limit" "$@" || rc=$?
  echo "[$(date -u +%H:%M:%S)] end: $what: exit $rc after $(($(date +%s) - start))s" >&2
  [ "$rc" != 124 ] || echo "::error::$what did not finish within ${limit}s" >&2
  return "$rc"
}

# timed_root SECONDS WHAT COMMAND...: the same as root. timeout itself runs
# as root, so on expiry it also stops what the command started (apt-get
# under a Playwright install, which otherwise kept the dpkg lock).
timed_root() {
  local limit=$1 what=$2 start rc=0
  shift 2
  start=$(date +%s)
  echo "[$(date -u +%H:%M:%S)] start: $what (limit ${limit}s, as root)" >&2
  sudo env "PATH=$PATH" timeout -k 30 "$limit" "$@" || rc=$?
  echo "[$(date -u +%H:%M:%S)] end: $what: exit $rc after $(($(date +%s) - start))s" >&2
  [ "$rc" != 124 ] || echo "::error::$what did not finish within ${limit}s" >&2
  return "$rc"
}

# bound_apt: apt waits for slow mirrors and for the dpkg lock without
# limits by default; bound both on this disposable machine.
bound_apt() {
  printf '%s\n' 'Acquire::http::Timeout "30";' 'Acquire::https::Timeout "30";' 'Acquire::Retries "2";' 'DPkg::Lock::Timeout "300";' |
    sudo tee /etc/apt/apt.conf.d/99-local-https-ci >/dev/null
}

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
  if ! wait_for dig +time=1 +tries=1 @127.0.0.1 pi.hole; then
    # Seen twice in about ten runs: the installer finishes and FTL does not
    # answer within two minutes, with nothing of ours involved yet. Record
    # what FTL and port 53 look like, then restart FTL once. The run still
    # fails if the restart does not help, and the log says which case it was.
    echo "::warning::Pi-hole DNS did not answer after the installer; diagnostics follow, then one restart of pihole-FTL"
    pihole_diagnostics
    sudo ss -lunp | grep -E ':53 ' || echo "(nothing listens on UDP 53)"
    sudo systemctl restart pihole-FTL
    wait_for dig +time=1 +tries=1 @127.0.0.1 pi.hole || { pihole_diagnostics; fail "Pi-hole DNS did not start (not even after a restart of pihole-FTL)"; }
    echo "::warning::Pi-hole DNS started only after a restart of pihole-FTL (see the diagnostics above)"
  fi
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

# fetch_debs PKG...: download the candidate .deb of each package from the
# Ubuntu archive mirrors (not the security host) and install them locally;
# apt still resolves the other dependencies.
fetch_debs() {
  local dir f p m
  dir=$(mktemp -d)
  bound_apt
  timed_root 300 "apt-get update" apt-get update -qq || true
  for p in "$@"; do
    f=$(apt-cache show --no-all-versions "$p" | awk '/^Filename:/{print $2; exit}')
    [ -n "$f" ] || return 1
    for m in http://azure.archive.ubuntu.com/ubuntu http://archive.ubuntu.com/ubuntu http://ports.ubuntu.com/ubuntu-ports; do
      curl -fsSL --retry 2 -o "$dir/$(basename "$f")" "$m/$f" && break
    done
    [ -s "$dir/$(basename "$f")" ] || return 1
  done
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$dir"/*.deb >/dev/null
}

# install_pihole5_fixture: Pi-hole 5's web server side, reproduced with the
# distribution's real Lighttpd and mod_openssl: the conf-enabled marker that
# v1 and 2.0 detect, and stub `pihole` and `pihole-FTL` commands that report
# FTL v5 (no built-in web server). Pi-hole 5 itself is end of life and its
# installer now installs v6, so the stubs stand in for it; everything Local
# HTTPS changes (lighttpd.conf, the PEM, the service) is real.
install_pihole5_fixture() {
  # security.ubuntu.com repeatedly answered 503 for the newest Lighttpd
  # build on CI runners, and apt kept choosing it. On retry, fetch the same
  # .deb files (same pool path) from the archive mirrors and install them.
  local ok=0
  for attempt in 1 2 3; do
    if [ "$attempt" = 1 ]; then
      sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends lighttpd lighttpd-mod-openssl >/dev/null && { ok=1; break; }
    else
      fetch_debs lighttpd lighttpd-mod-openssl && { ok=1; break; }
    fi
    echo "Lighttpd install failed (attempt $attempt); retrying in 20 s from the archive mirrors"
    sleep 20
  done
  [ "$ok" = 1 ] || fail "could not install Lighttpd"
  printf '# Pi-hole 5 admin interface (test fixture)\n' | sudo tee /etc/lighttpd/conf-available/15-pihole-admin.conf >/dev/null
  sudo ln -sf ../conf-available/15-pihole-admin.conf /etc/lighttpd/conf-enabled/15-pihole-admin.conf
  sudo mkdir -p /var/www/html/admin
  echo "pi-hole admin fixture" | sudo tee /var/www/html/admin/index.html >/dev/null
  sudo tee /usr/local/bin/pihole >/dev/null <<'STUB'
#!/bin/sh
# Test fixture: stands in for the Pi-hole 5 command.
case "$1" in
  -v|version) echo "Pi-hole version is v5.18.4 (Latest: v5.18.4)" ;;
esac
exit 0
STUB
  sudo tee /usr/local/bin/pihole-FTL >/dev/null <<'STUB'
#!/bin/sh
# Test fixture: FTL v5 has no web server and no --config.
case "$1" in
  --version|-v|version) echo "v5.25.2"; exit 0 ;;
esac
exit 1
STUB
  sudo chmod 0755 /usr/local/bin/pihole /usr/local/bin/pihole-FTL
  echo "127.0.0.1 pi.hole" | sudo tee -a /etc/hosts >/dev/null
  sudo systemctl enable --now lighttpd
  sudo systemctl restart lighttpd
  wait_for curl -fsS -o /dev/null http://127.0.0.1/admin/ || fail "Lighttpd did not start"
  sudo cp /etc/lighttpd/lighttpd.conf /tmp/lighttpd.conf.orig
}

# served_intermediate ADDR NAME: the second certificate the server sends.
served_intermediate() {
  echo | openssl s_client -connect "$1" -servername "$2" -showcerts 2>/dev/null |
    awk '/BEGIN CERT/{n++} n==2' | sed -n '/BEGIN CERT/,/END CERT/p'
}
