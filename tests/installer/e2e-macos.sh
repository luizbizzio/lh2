#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# install.sh on a disposable macOS runner: the LibreSSL path, and the
# lh-verify path with a PATH that offers every tool except openssl.
set -euo pipefail
[ "${LOCAL_HTTPS_DISPOSABLE_VM:-}" = 1 ] || { echo "refusing to run outside a disposable CI VM" >&2; exit 2; }
FIX=${1:?fixture directory}
PORT=8767
URL=http://127.0.0.1:$PORT
fail() { echo "::error::$*" >&2; exit 1; }
step() { echo; echo "=== $*"; }

python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$FIX" >/tmp/http.log 2>&1 &
trap 'kill $! 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -fsS -o /dev/null "$URL/good/manifest.json" && break; sleep 0.5; done

step "LibreSSL path (the system /usr/bin/openssl; Homebrew's OpenSSL is not on this PATH)"
SYS=/usr/bin:/bin:/usr/sbin:/sbin
sudo env PATH="$SYS" LOCAL_HTTPS_RELEASE_BASE="$URL/good" LOCAL_HTTPS_HELPER_BASE="$URL/helpers" LOCAL_HTTPS_UPDATE_ONLY=1 sh "$FIX/install.sh" | tee /tmp/out
grep -q "verified with LibreSSL" /tmp/out || fail "LibreSSL was not used"
[ "$(/usr/local/bin/local-https --version | awk '{print $NF}')" = 2.0.0 ] || fail "wrong version"
if sudo env PATH="$SYS" LOCAL_HTTPS_RELEASE_BASE="$URL/badsig" LOCAL_HTTPS_UPDATE_ONLY=1 sh "$FIX/install.sh" >/tmp/out 2>&1; then fail "bad signature accepted"; fi
grep -q "signature is NOT valid" /tmp/out || { cat /tmp/out; fail "wrong refusal"; }

step "lh-verify path (no openssl on PATH)"
NOSSL=$(mktemp -d)
for t in sh uname sysctl curl mktemp awk sed grep wc tr chmod rm cp mv mkdir id shasum; do
  ln -s "$(command -v "$t")" "$NOSSL/$t"
done
sudo env PATH="$NOSSL" LOCAL_HTTPS_RELEASE_BASE="$URL/newer" LOCAL_HTTPS_HELPER_BASE="$URL/helpers" LOCAL_HTTPS_UPDATE_ONLY=1 \
  "$NOSSL/sh" "$FIX/install.sh" | tee /tmp/out
grep -q "verified with lh-verify" /tmp/out || fail "lh-verify was not used"
[ "$(/usr/local/bin/local-https --version | awk '{print $NF}')" = 2.0.1 ] || fail "2.0.1 not installed"
[ "$(/usr/local/bin/local-https.bak --version | awk '{print $NF}')" = 2.0.0 ] || fail "the previous binary must be kept as local-https.bak"
if sudo env PATH="$SYS" LOCAL_HTTPS_RELEASE_BASE="$URL/broken" LOCAL_HTTPS_UPDATE_ONLY=1 sh "$FIX/install.sh" >/tmp/out 2>&1; then fail "a binary that does not run was installed"; fi
grep -q "does not run on this system" /tmp/out || { cat /tmp/out; fail "wrong refusal"; }
[ "$(/usr/local/bin/local-https --version | awk '{print $NF}')" = 2.0.1 ] || fail "a refused binary replaced 2.0.1"
if sudo env PATH="$NOSSL" LOCAL_HTTPS_RELEASE_BASE="$URL/newer" LOCAL_HTTPS_HELPER_BASE="$URL/badhelpers" LOCAL_HTTPS_UPDATE_ONLY=1 \
  "$NOSSL/sh" "$FIX/install.sh" >/tmp/out 2>&1; then fail "tampered helper accepted"; fi
grep -q "does not match its pinned SHA-256" /tmp/out || { cat /tmp/out; fail "wrong refusal"; }
sh "$(dirname "$0")/version-order.sh" "$FIX/install.sh"
echo "PASS: install.sh on macOS"
