#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# install.sh end to end on a disposable Ubuntu runner against fixture
# releases served on loopback: the OpenSSL path (dash and bash), the
# lh-verify path in Alpine containers (no OpenSSL), and every refusal:
# bad signature, tampered binary, tampered helper, no SHA-256 tool, too
# old, downgrade, non-https URL, installer without keys. It ends with a
# full non-interactive installation.
set -euo pipefail
[ "${LOCAL_HTTPS_DISPOSABLE_VM:-}" = 1 ] || { echo "refusing to run outside a disposable CI VM" >&2; exit 2; }
FIX=${1:?fixture directory from make-fixture.sh}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
PORT=8765
URL=http://127.0.0.1:$PORT
ALPINE=alpine:3.22

fail() { echo "::error::$*" >&2; exit 1; }
step() { echo; echo "=== $*"; }

python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$FIX" >/tmp/http.log 2>&1 &
trap 'kill $! 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -fsS -o /dev/null "$URL/good/manifest.json" && break; sleep 0.5; done

# run_sh SHELL BASE [HELPERS] -- expect success; output in /tmp/out
inst() {
  local shell=$1 base=$2 helpers=${3:-helpers}
  sudo env LOCAL_HTTPS_RELEASE_BASE="$URL/$base" LOCAL_HTTPS_HELPER_BASE="$URL/$helpers" LOCAL_HTTPS_UPDATE_ONLY=1 \
    "$shell" "$FIX/install.sh" >/tmp/out 2>&1
}
expect_fail() { # expect_fail "message" command...
  local msg=$1
  shift
  if "$@"; then cat /tmp/out; fail "expected failure: $msg"; fi
  grep -q "$msg" /tmp/out || { cat /tmp/out; fail "expected '$msg'"; }
}
installed() { /usr/local/sbin/local-https --version | awk '{print $NF}'; }
out() { "$@" >/tmp/out 2>&1; }
# instv VERSION SHELL BASE: like inst, with LOCAL_HTTPS_VERSION=VERSION.
instv() {
  sudo env LOCAL_HTTPS_VERSION="$1" LOCAL_HTTPS_RELEASE_BASE="$URL/$3" LOCAL_HTTPS_HELPER_BASE="$URL/helpers" LOCAL_HTTPS_UPDATE_ONLY=1     "$2" "$FIX/install.sh" >/tmp/out 2>&1
}

step "Pre-releases only when chosen explicitly; beta.10 is newer than beta.2 (R2-01, R2-02, R20-01)"
expect_fail "is a pre-release" inst sh beta2
[ ! -e /usr/local/sbin/local-https ] || fail "a refused pre-release was installed"
expect_fail "not the requested 2.0.0-beta.3" instv 2.0.0-beta.3 sh beta2
instv 2.0.0-beta.2 sh beta2 || { cat /tmp/out; fail "explicit beta.2 failed"; }
[ "$(installed)" = 2.0.0-beta.2 ] || fail "beta.2 not installed"
instv v2.0.0-beta.10 sh beta10 || { cat /tmp/out; fail "beta.10 must be accepted over beta.2"; }
[ "$(installed)" = 2.0.0-beta.10 ] || fail "beta.10 not installed"
expect_fail "Downgrades are refused" instv 2.0.0-beta.2 sh beta2
[ "$(installed)" = 2.0.0-beta.10 ] || fail "downgraded to beta.2"

step "OpenSSL path with dash (/bin/sh)"
inst sh good || { cat /tmp/out; fail "install failed"; }
cat /tmp/out
grep -q "verified with OpenSSL" /tmp/out || fail "OpenSSL was not used"
[ "$(installed)" = 2.0.0 ] || fail "wrong version installed"

step "bash (v1's --update runs the installer with bash)"
inst bash good || { cat /tmp/out; fail "install with bash failed"; }

step "Refusals with OpenSSL"
before=$(sha256sum /usr/local/sbin/local-https)
expect_fail "signature is NOT valid" inst sh badsig
expect_fail "signature is NOT valid" inst sh badmanifest
expect_fail "signature is NOT valid" inst sh badsigfile
expect_fail "does not match the SHA-256 in the signed manifest" inst sh badbin
expect_fail "older than 2.0.0" inst sh old
expect_fail "does not run on this system" inst sh broken
[ ! -e /usr/local/sbin/local-https.new ] || fail "a refused binary was left behind"
[ "$(sha256sum /usr/local/sbin/local-https)" = "$before" ] || fail "a refused installation changed the binary"
expect_fail "must use https" out sudo env LOCAL_HTTPS_RELEASE_BASE=http://example.com LOCAL_HTTPS_UPDATE_ONLY=1 sh "$FIX/install.sh"
expect_fail "no trusted release keys" out sudo env LOCAL_HTTPS_RELEASE_BASE="$URL/good" LOCAL_HTTPS_UPDATE_ONLY=1 sh "$FIX/install.nokeys.sh"
# The repository's copy (real release keys, or none yet) never accepts a
# release signed with the throwaway test key.
expect_fail 'no trusted release keys\|signature is NOT valid' out sudo env LOCAL_HTTPS_RELEASE_BASE="$URL/good" LOCAL_HTTPS_UPDATE_ONLY=1 sh "$REPO/install.sh"

step "No downgrade of an installed newer version"
inst sh newer || { cat /tmp/out; fail "install 2.0.1 failed"; }
[ "$(installed)" = 2.0.1 ] || fail "2.0.1 not installed"
[ "$(/usr/local/sbin/local-https.bak --version | awk '{print $NF}')" = 2.0.0 ] || fail "the previous binary must be kept as local-https.bak"
expect_fail "Downgrades are refused" inst sh good
[ "$(installed)" = 2.0.1 ] || fail "downgraded"

step "Primary key compromised: recovery release signed with the backup key"
inst sh recovery || { cat /tmp/out; fail "a release signed with the backup key must install"; }
[ "$(installed)" = 2.0.2 ] || fail "recovery release not installed"
# Installers from the recovery release no longer trust the primary key.
expect_fail "signature is NOT valid" out sudo env LOCAL_HTTPS_RELEASE_BASE="$URL/newer" LOCAL_HTTPS_HELPER_BASE="$URL/helpers"   LOCAL_HTTPS_UPDATE_ONLY=1 sh "$FIX/install.rotated.sh"
[ "$(installed)" = 2.0.2 ] || fail "a release signed with the revoked key changed the installation"

step "lh-verify path in Alpine (no OpenSSL; BusyBox sh, wget and sha256sum)"
docker pull -q "$ALPINE" >/dev/null
alpine() { # alpine BASE HELPERS [extra shell before the installer] [installer]
  docker run --rm --network host -v "$FIX:/fix:ro" -e LOCAL_HTTPS_RELEASE_BASE="$URL/$1" -e LOCAL_HTTPS_HELPER_BASE="$URL/$2" \
    -e LOCAL_HTTPS_UPDATE_ONLY=1 "$ALPINE" sh -c "${3:-true}; command -v openssl && exit 9; sh /fix/${4:-install.sh} && /usr/local/sbin/local-https --version" >/tmp/out 2>&1
}
alpine good helpers || { cat /tmp/out; fail "Alpine install failed"; }
cat /tmp/out
grep -q "verified with lh-verify" /tmp/out || fail "lh-verify was not used"
grep -q "local-https 2.0.0" /tmp/out || fail "the installed binary does not run on Alpine"
docker run --rm -v "$REPO:/repo:ro" "$ALPINE" sh /repo/tests/installer/version-order.sh /repo/install.sh || fail "version ordering with BusyBox awk"
expect_fail "does not match its pinned SHA-256" alpine good badhelpers
expect_fail "signature is NOT valid (checked with lh-verify)" alpine badsig helpers
expect_fail "signature is NOT valid (checked with lh-verify)" alpine badmanifest helpers
expect_fail "does not match the SHA-256 in the signed manifest" alpine badbin helpers
expect_fail "nor a SHA-256 tool" alpine good helpers "rm -f /usr/bin/sha256sum /bin/sha256sum"
expect_fail "no pinned lh-verify helper" alpine good helpers true install.nopins.sh

step "--update (test build trusting the fixture key)"
sudo rm -f /usr/local/sbin/local-https
inst sh good || { cat /tmp/out; fail "reinstall 2.0.0 failed"; }
upd() {
  sudo env LOCAL_HTTPS_TEST_RELEASE_KEY="$FIX/test.pub.pem" LOCAL_HTTPS_RELEASE_BASE="$URL/$1" \
    /usr/local/sbin/local-https --update "${@:2}" </dev/null >/tmp/out 2>&1
}
before=$(sha256sum /usr/local/sbin/local-https)
expect_fail "signature is not valid" upd badsig --yes
expect_fail "does not match the signed manifest" upd badnewer --yes
expect_fail "signature is not valid" upd badmanifest --yes
expect_fail "signature is not valid" upd badsigfile --yes
expect_fail "needs confirmation" upd newer
upd old --yes || { cat /tmp/out; fail "an older release must be reported, not installed"; }
grep -q "up to date" /tmp/out || { cat /tmp/out; fail "an older release must not be offered"; }
# Without the test key, the binary trusts only its built-in keys (the real
# release keys, or none yet): the test-signed release is refused.
expect_fail 'no trusted release keys\|not valid for any trusted key' out sudo env LOCAL_HTTPS_RELEASE_BASE="$URL/newer" /usr/local/sbin/local-https --update --yes
[ "$(sha256sum /usr/local/sbin/local-https)" = "$before" ] || fail "a refused update changed the binary"
upd newer --yes || { cat /tmp/out; fail "update to 2.0.1 failed"; }
cat /tmp/out
[ "$(installed)" = 2.0.1 ] || fail "2.0.1 not installed by --update"
[ -f /usr/local/sbin/local-https.bak ] || fail "the previous binary must be kept until the next run"
upd newer --yes || fail "second --update failed"
grep -q "up to date" /tmp/out || { cat /tmp/out; fail "expected up to date"; }
upd newer --check || fail "--update --check failed"
# R17-06: kept until a successful renewal, not removed by --update or --check.
[ -e /usr/local/sbin/local-https.bak ] || fail "the backup must be kept until a successful renewal"

step "Full installation (non-interactive, arguments passed to --install)"
sudo env LOCAL_HTTPS_RELEASE_BASE="$URL/newer" LOCAL_HTTPS_NONINTERACTIVE=1 sh "$FIX/install.sh" --domain test.home.arpa --yes </dev/null >/tmp/out 2>&1 || { cat /tmp/out; fail "full installation failed"; }
grep -q '"domain": "test.home.arpa"' /etc/local-https/config.json 2>/dev/null || sudo grep -q '"domain": "test.home.arpa"' /etc/local-https/config.json || fail "--install did not run with the arguments"
[ -e /usr/local/sbin/local-https.bak ] || fail "the installer must keep the previous binary"
sudo /usr/local/sbin/local-https --renew </dev/null >/tmp/out 2>&1 || { cat /tmp/out; fail "renewal after installation failed"; }
[ ! -e /usr/local/sbin/local-https.bak ] || fail "a successful renewal must remove the previous binary"
echo "PASS: install.sh"
