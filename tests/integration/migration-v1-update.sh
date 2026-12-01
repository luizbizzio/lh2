#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# The path every existing user takes: Local HTTPS v1.1.2 (pinned commit)
# runs its OWN "local-https --update", which reads VERSION from this
# repository's local-https.sh, runs this repository's install.sh, and
# that installs a signed 2.0.0 release. Everything is served over HTTPS
# from this machine (v1 only accepts https), with a throwaway CA trusted
# on this disposable VM only and a fixture release signed with a test key.
# Then v1's timer runs 2.0, which adopts the installation with the same
# Root CA.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
REPO=$(cd "$(dirname "$0")/../.." && pwd)
V1=3bbc39e01517c0b551e2516c8ec06bfb697f7c43
RAW=https://raw.githubusercontent.com/luizbizzio/local-https/$V1
WORK=$(mktemp -d)
URL=https://127.0.0.1:8443
DIR=/etc/ssl/servercerts

step "Install Local HTTPS v1.1.2 from the pinned commit"
curl -fsSL "$RAW/install.sh" -o "$WORK/v1-install.sh"
# See migration-v1.sh for why v1's installer runs with UPDATE_ONLY here.
sudo LOCAL_HTTPS_SOURCE_URL="$RAW/local-https.sh" LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_UPDATE_ONLY=1 bash "$WORK/v1-install.sh"
sudo env LOCAL_HTTPS_BOOTSTRAP=1 LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_DOMAIN=nas.home.arpa \
  /usr/local/sbin/local-https --install < /dev/null
[ "$(/usr/local/sbin/local-https --version)" = "local-https 1.1.2" ] || fail "v1 not installed"
ROOT_FP=$(file_fp "$DIR/rootCA.crt")

step "Serve local-https.sh, install.sh and a signed 2.0.0 release over HTTPS"
bash "$REPO/tests/installer/make-fixture.sh" "$WORK/fix" linux/amd64 >/dev/null
mkdir -p "$WORK/www/raw"
cp -R "$WORK/fix/good" "$WORK/fix/helpers" "$WORK/www/"
cp "$REPO/local-https.sh" "$WORK/www/raw/local-https.sh"
cp "$WORK/fix/install.sh" "$WORK/www/raw/install.sh" # this repository's install.sh, trusting the test key
cd "$WORK"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=Local HTTPS CI throwaway CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" -keyout srv.key -out srv.csr 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > srv.ext
openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile srv.ext -out srv.crt 2>/dev/null
sudo cp ca.crt /usr/local/share/ca-certificates/local-https-ci-throwaway.crt
sudo update-ca-certificates >/dev/null
python3 - "$WORK/www" "$WORK/srv.crt" "$WORK/srv.key" > "$WORK/https.log" 2>&1 <<'EOF' &
import functools, http.server, ssl, sys
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[2], sys.argv[3])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
EOF
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
wait_for curl -fsS -o /dev/null "$URL/raw/local-https.sh" || { cat "$WORK/https.log"; fail "HTTPS test server did not start"; }

step "v1.1.2 runs its own --update"
sudo env LOCAL_HTTPS_SOURCE_URL="$URL/raw/local-https.sh" LOCAL_HTTPS_INSTALLER_URL="$URL/raw/install.sh" \
  LOCAL_HTTPS_RELEASE_BASE="$URL/good" LOCAL_HTTPS_HELPER_BASE="$URL/helpers" \
  /usr/local/sbin/local-https --update --yes < /dev/null > "$WORK/update.txt" 2>&1 || { cat "$WORK/update.txt"; fail "v1 --update failed"; }
cat "$WORK/update.txt"
grep -q "Update completed" "$WORK/update.txt" || fail "v1 did not report success"
[ "$(/usr/local/sbin/local-https --version)" = "local-https 2.0.0" ] || fail "2.0.0 not installed"
grep -q "Release manifest signature verified" "$WORK/update.txt" || fail "the installer did not report the signature check"

step "v1's timer runs 2.0, which adopts the installation"
sudo systemctl start local-https-renew.service
sudo journalctl -u local-https-renew.service --no-pager -n 30
sudo grep -q '"profile": "legacy-v1"' /etc/local-https/config.json || fail "installation not adopted"
[ "$(file_fp "$DIR/rootCA.crt")" = "$ROOT_FP" ] || fail "the Root CA changed"
sudo local-https --check
sudo local-https --print-ca | openssl x509 -noout -fingerprint -sha256 | grep -q "$ROOT_FP" || fail "--print-ca changed"

step "2.0's own updater sees the same signed release as current"
sudo env LOCAL_HTTPS_TEST_RELEASE_KEY="$WORK/fix/test.pub.pem" LOCAL_HTTPS_RELEASE_BASE="$URL/good" \
  local-https --update --check > "$WORK/check.txt" 2>&1 || true
cat "$WORK/check.txt"
grep -q "is up to date" "$WORK/check.txt" || fail "2.0 --update --check"
echo "PASS: v1.1.2 --update to 2.0.0"
