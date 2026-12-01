#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Resource budgets: peak RSS of --install and a forced renewal (native
# linux/amd64, budget 50 MB), and the linux/armv6 build (Raspberry Pi
# Zero and 1) running under QEMU user-mode emulation as a functional smoke
# test. Container mode keeps everything in a temporary directory.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BUDGET_KB=51200
W=$(mktemp -d)

step "Build"
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$W/lh-amd64" ./cmd/local-https
CGO_ENABLED=0 GOARCH=arm GOARM=6 go build -trimpath -ldflags "-s -w" -o "$W/lh-armv6" ./cmd/local-https
ls -l "$W"/lh-*

peak() { # peak BINARY DATADIR ARGS... -> prints max RSS in kB
  local bin=$1 dir=$2
  shift 2
  env LOCAL_HTTPS_DATA_DIR="$dir" LOCAL_HTTPS_NONINTERACTIVE=1 /usr/bin/time -v "$bin" "$@" >"$W/out" 2>"$W/time" || { cat "$W/out" "$W/time"; fail "$* failed"; }
  awk -F: '/Maximum resident set size/ {gsub(/ /, "", $2); print $2}' "$W/time"
}

step "Peak RSS (native linux/amd64)"
mkdir -p "$W/data" && chmod 750 "$W/data"
i=$(peak "$W/lh-amd64" "$W/data" --install --domain home.lan --yes)
mkdir -p "$W/data/exports"
a=$(peak "$W/lh-amd64" "$W/data" --add-cert web --name web.home.lan --no-host-identity --out "bundle:$W/data/exports/web.pem")
r=$(peak "$W/lh-amd64" "$W/data" --renew --force-renew)
echo "install ${i} kB, add-cert ${a} kB, forced renewal ${r} kB (budget ${BUDGET_KB} kB)"
for v in "$i" "$a" "$r"; do [ "$v" -le "$BUDGET_KB" ] || fail "peak RSS $v kB is over the budget"; done

step "linux/armv6 under QEMU (functional)"
sudo apt-get install -y -qq qemu-user-static >/dev/null
mkdir -p "$W/arm" && chmod 750 "$W/arm"
[ "$(qemu-arm-static "$W/lh-armv6" --version | awk '{print $1}')" = local-https ] || fail "armv6 --version"
env LOCAL_HTTPS_DATA_DIR="$W/arm" LOCAL_HTTPS_NONINTERACTIVE=1 qemu-arm-static "$W/lh-armv6" --install --domain pi.hole --yes >/dev/null || fail "armv6 --install"
# Capture first: grep -q exits at the first match, and with pipefail the
# writer's SIGPIPE would fail the pipeline.
status=$(env LOCAL_HTTPS_DATA_DIR="$W/arm" LOCAL_HTTPS_NONINTERACTIVE=1 qemu-arm-static "$W/lh-armv6" --status) || fail "armv6 --status"
case "$status" in
  *pi.hole*) ;;
  *) printf '%s\n' "$status"; fail "armv6 --status does not show the installation" ;;
esac
echo "PASS: resources"
