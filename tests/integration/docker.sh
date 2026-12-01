#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Docker image: build, non-root user, install into a volume, add a
# certificate exported for other containers, the renewal loop and a clean
# stop on SIGTERM, --update disabled, size budget. Nothing is pushed.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
IMG=local-https:ci
VOL=lh-ci-data

step "Build"
docker build -t "$IMG" --build-arg VERSION=2.0.0-ci .
size=$(docker image inspect --format '{{.Size}}' "$IMG")
echo "image size: $size bytes"
[ "$size" -le 20971520 ] || fail "the image is over the 20 MiB budget"
[ "$(docker image inspect --format '{{.Config.User}}' "$IMG")" = "65532:65532" ] || fail "the image must run as 65532:65532"
docker run --rm "$IMG" --version | grep -q "local-https 2.0.0-ci" || fail "--version"

step "Install into a volume and add an exported certificate"
docker volume rm -f "$VOL" >/dev/null 2>&1 || true
docker run --rm -v "$VOL:/data" "$IMG" --install --domain home.lan --yes | tee /tmp/install.txt
grep -q "Container mode" /tmp/install.txt || fail "container mode was not used"
docker run --rm -v "$VOL:/data" "$IMG" --add-cert web --name web.home.lan --no-host-identity --out bundle:/data/exports/web.pem
docker run --rm -v "$VOL:/data" alpine:3.22 sh -c '
  set -e
  stat -c "%a %u" /data/config/ca/root.key | grep -qx "600 65532"
  openssl_ok=$(grep -c "BEGIN CERTIFICATE" /data/exports/web.pem)
  [ "$openssl_ok" -ge 2 ]
' || fail "files in the volume have the wrong owner, mode or content"
docker run --rm -v "$VOL:/data" "$IMG" --print-ca > /tmp/ca.pem
docker run --rm -v "$VOL:/data" alpine:3.22 cat /data/exports/web.pem > /tmp/web.pem
openssl verify -CAfile /tmp/ca.pem -untrusted /tmp/web.pem /tmp/web.pem || fail "the exported chain does not verify"

step "Renewal loop and clean stop"
docker rm -f lh-ci >/dev/null 2>&1 || true
docker run -d --name lh-ci -v "$VOL:/data" "$IMG"
wait_for sh -c 'docker logs lh-ci 2>&1 | grep -q "Next renewal check"' || { docker logs lh-ci; fail "the loop did not run"; }
docker stop -t 20 lh-ci >/dev/null
[ "$(docker inspect --format '{{.State.ExitCode}}' lh-ci)" = 0 ] || { docker logs lh-ci; fail "the loop did not stop cleanly"; }
docker logs lh-ci 2>&1 | grep -q "Stopping the renewal loop" || fail "SIGTERM was not handled"
docker rm lh-ci >/dev/null

step "--update is disabled"
if docker run --rm -v "$VOL:/data" "$IMG" --update --yes >/tmp/out 2>&1; then fail "--update must be refused"; fi
grep -q "pull a newer image" /tmp/out || fail "wrong refusal"
docker run --rm -v "$VOL:/data" "$IMG" --doctor || fail "doctor reports a problem"
docker volume rm "$VOL" >/dev/null
echo "PASS: Docker image"
