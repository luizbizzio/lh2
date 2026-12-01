#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# New installation with a real Nginx (Ubuntu package): certificate and
# snippet, a server block that includes it, graceful reloads on renewal
# (same master process), the rollback when "nginx -t" fails, and the purge
# refusal while the snippet is still included.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
BIN=${1:?path to local-https binary}
NAME=web.home.arpa
CA=/etc/local-https/rootCA.crt
SNIPPET=/etc/nginx/snippets/local-https.conf

step "Install Nginx"
command -v nginx >/dev/null || fetch_debs nginx nginx-common
sudo systemctl enable --now nginx
nginx -v

step "Install local-https: certificate and snippet, no server block changed"
sudo install -m 0755 "$BIN" /usr/local/sbin/local-https
before=$(sudo nginx -T 2>/dev/null | sha256sum)
sudo LOCAL_HTTPS_NONINTERACTIVE=1 LOCAL_HTTPS_AUTO_NGINX=1 local-https --install --domain "$NAME" --yes | tee /tmp/install.txt
grep -q "include $SNIPPET;" /tmp/install.txt || fail "no include instruction"
[ "$(sudo nginx -T 2>/dev/null | sha256sum)" = "$before" ] || fail "the installation changed the loaded Nginx configuration"
expect_mode /etc/local-https/deploy/nginx/key.pem "600 root:root"
sudo grep -qx "ssl_certificate /etc/local-https/deploy/nginx/fullchain.pem;" "$SNIPPET" || fail "snippet content"

step "A server block includes the snippet; --configure enables the health check"
sudo tee /etc/nginx/sites-enabled/lh-test >/dev/null <<EOF
server {
    listen 443 ssl;
    server_name $NAME;
    include $SNIPPET;
    location / { return 200 "ok\n"; }
}
EOF
sudo nginx -t && sudo systemctl reload nginx
sudo local-https --configure | tee /tmp/configure.txt
grep -q "Nginx serves the Local HTTPS certificate on 127.0.0.1:443" /tmp/configure.txt || fail "health check not enabled"
wait_for verify_served 127.0.0.1:443 "$NAME" "$CA" || fail "Nginx does not serve the Local HTTPS certificate"

step "Renewal reloads Nginx gracefully"
pid=$(mainpid nginx.service)
fp1=$(served_fp 127.0.0.1:443 "$NAME")
sudo local-https --renew --force-renew | tee /tmp/renew.txt
fp2=$(served_fp 127.0.0.1:443 "$NAME")
[ "$fp1" != "$fp2" ] || fail "Nginx still serves the old certificate"
[ "$(mainpid nginx.service)" = "$pid" ] || fail "Nginx was restarted instead of reloaded"
verify_served 127.0.0.1:443 "$NAME" "$CA" || fail "new certificate does not verify"

step "A broken Nginx configuration: renewal rolls back, Nginx keeps serving"
echo "bogus_directive on;" | sudo tee /etc/nginx/conf.d/zz-broken.conf >/dev/null
if sudo local-https --renew --force-renew > /tmp/broken.txt 2>&1; then
  cat /tmp/broken.txt; fail "renewal must fail when nginx -t fails"
fi
cat /tmp/broken.txt
grep -q "nginx -t failed" /tmp/broken.txt || fail "the nginx -t error is not reported"
[ "$(served_fp 127.0.0.1:443 "$NAME")" = "$fp2" ] || fail "Nginx must keep serving the previous certificate"
[ "$(sudo openssl x509 -in /etc/local-https/deploy/nginx/fullchain.pem -noout -fingerprint -sha256 | cut -d= -f2)" = "$fp2" ] || fail "the previous files must be restored"
sudo rm /etc/nginx/conf.d/zz-broken.conf
sudo local-https --renew --force-renew
verify_served 127.0.0.1:443 "$NAME" "$CA" || fail "renewal after the fix"

step "Doctor, and purge refused while the snippet is included"
sudo local-https --doctor | tee /tmp/doctor.txt
grep -q "(Nginx)" /tmp/doctor.txt || fail "doctor does not check Nginx"
if sudo local-https --uninstall --yes --purge-certs > /tmp/purge.txt 2>&1; then
  cat /tmp/purge.txt; fail "purge must be refused while Nginx includes the snippet"
fi
grep -q "Nothing was changed" /tmp/purge.txt || fail "no purge refusal message"
test -x /usr/local/sbin/local-https || fail "the refused uninstall removed the binary"
sudo rm /etc/nginx/sites-enabled/lh-test
sudo nginx -t && sudo systemctl reload nginx
sudo local-https --uninstall --yes --purge-certs
test ! -e "$SNIPPET" || fail "the snippet must be removed on purge"
sudo nginx -t || fail "Nginx configuration broken after purge"
echo "PASS: Nginx integration"
