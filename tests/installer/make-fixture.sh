#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Builds throwaway signed fixture releases for the installer and updater
# end-to-end tests. Everything is signed with a test key generated here,
# in OUT, and installers trusting only that key are written to OUT. Real
# release keys are never involved.
#
#   make-fixture.sh OUT "linux/amd64 darwin/arm64 windows/amd64"
#
# OUT/good       2.0.0, correctly signed
# OUT/newer      2.0.1, correctly signed
# OUT/old        1.9.9, correctly signed (below the installers' minimum)
# OUT/badsig     2.0.0, signed by a different (untrusted) key
# OUT/badbin     2.0.0, binary modified after signing
# OUT/badnewer   2.0.1, binary modified after signing (for --update)
# OUT/recovery   2.0.2, signed by the backup key (after a primary compromise)
# OUT/badmanifest 2.0.1 with its manifest changed after signing (version 2.0.9)
# OUT/badsigfile 2.0.1 with random bytes as signatures
# OUT/beta2, OUT/beta10  2.0.0-beta.2 and 2.0.0-beta.10, correctly signed
# OUT/broken     2.0.3, correctly signed, but its binaries do not run
# OUT/helpers    lh-verify builds (pinned in OUT/install.sh)
# OUT/badhelpers lh-verify builds with one byte appended
# OUT/install.sh, OUT/install.ps1  installers trusting the test (primary) and backup keys
# OUT/install.rotated.sh, .ps1     installers trusting only the backup key (primary revoked)
# OUT/install.nokeys.sh, .ps1      installers trusting no key
# OUT/install.nopins.sh            install.sh without lh-verify pins
# OUT/test.pub.pem, OUT/backup/test.pub.pem
set -euo pipefail
OUT=${1:?output directory}
PLATFORMS=${2:-linux/amd64}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
RS=(go run "$REPO/tools/releasesign")

build() { # build VERSION DIR
  local v=$1 dir=$2 p os arch goarch goarm ext
  mkdir -p "$dir"
  for p in $PLATFORMS; do
    os=${p%/*}; arch=${p#*/}; goarch=$arch; goarm=""; ext=""
    case "$arch" in armv6) goarch=arm; goarm=6 ;; armv7) goarch=arm; goarm=7 ;; esac
    [ "$os" = windows ] && ext=.exe
    (cd "$REPO" && CGO_ENABLED=0 GOOS=$os GOARCH=$goarch GOARM=$goarm go build -trimpath -tags releasetest \
      -ldflags "-s -w -X github.com/luizbizzio/local-https/internal/buildinfo.Version=$v" \
      -o "$dir/local-https-$os-$arch$ext" ./cmd/local-https)
  done
}

sign() { # sign VERSION DIR KEY
  (cd "$REPO" && "${RS[@]}" manifest -version "$1" -dir "$2" -date 2026-12-01T00:00:00Z >/dev/null)
  (cd "$REPO" && "${RS[@]}" sign -test -key "$3" -in "$2/manifest.json" >/dev/null)
}

(cd "$REPO" && "${RS[@]}" testkey -out "$OUT")
mkdir -p "$OUT/other" "$OUT/backup"
(cd "$REPO" && "${RS[@]}" testkey -out "$OUT/other")
# The test key plays the primary release key; this one the backup key.
(cd "$REPO" && "${RS[@]}" testkey -out "$OUT/backup")

build 2.0.0 "$OUT/good" && sign 2.0.0 "$OUT/good" "$OUT/test.key.pem"
build 2.0.1 "$OUT/newer" && sign 2.0.1 "$OUT/newer" "$OUT/test.key.pem"
build 1.9.9 "$OUT/old" && sign 1.9.9 "$OUT/old" "$OUT/test.key.pem"
# Pre-releases: installed only when chosen explicitly; beta.10 > beta.2.
build 2.0.0-beta.2 "$OUT/beta2" && sign 2.0.0-beta.2 "$OUT/beta2" "$OUT/test.key.pem"
build 2.0.0-beta.10 "$OUT/beta10" && sign 2.0.0-beta.10 "$OUT/beta10" "$OUT/test.key.pem"
# Signed correctly, but the binaries are random bytes: the installers must
# notice before replacing a working installation.
mkdir -p "$OUT/broken"
for p in $PLATFORMS; do
  os=${p%/*}; arch=${p#*/}; ext=""
  [ "$os" = windows ] && ext=.exe
  head -c 4096 /dev/urandom >"$OUT/broken/local-https-$os-$arch$ext"
done
sign 2.0.3 "$OUT/broken" "$OUT/test.key.pem"
mkdir -p "$OUT/badsig" "$OUT/badbin" "$OUT/badnewer"
cp "$OUT/good"/* "$OUT/badsig/" && sign 2.0.0 "$OUT/badsig" "$OUT/other/test.key.pem"
cp "$OUT/good"/* "$OUT/badbin/"
cp "$OUT/newer"/* "$OUT/badnewer/"
# Recovery after a primary key compromise: signed with the backup key.
build 2.0.2 "$OUT/recovery" && sign 2.0.2 "$OUT/recovery" "$OUT/backup/test.key.pem"
# Manifest changed after signing (version raised to beat the downgrade
# check), and signatures replaced with garbage.
mkdir -p "$OUT/badmanifest" "$OUT/badsigfile"
cp "$OUT/newer"/* "$OUT/badmanifest/"
sed -i.orig 's/^"version": "2.0.1",$/"version": "2.0.9",/' "$OUT/badmanifest/manifest.json" && rm -f "$OUT/badmanifest/manifest.json.orig"
grep -q '"version": "2.0.9"' "$OUT/badmanifest/manifest.json" || { echo "make-fixture: could not alter badmanifest/manifest.json" >&2; exit 1; }
cp "$OUT/newer"/* "$OUT/badsigfile/"
head -c 72 /dev/urandom >"$OUT/badsigfile/manifest.json.sig"
head -c 64 /dev/urandom >"$OUT/badsigfile/manifest.json.sig.p1363"
# Overwrite the last byte in place: same size as the manifest says, so only
# the SHA-256 check can catch it.
for f in "$OUT/badbin"/local-https-* "$OUT/badnewer"/local-https-*; do
  printf 'Z' | dd of="$f" bs=1 seek=$(($(wc -c <"$f") - 1)) conv=notrunc 2>/dev/null
done

mkdir -p "$OUT/helpers" "$OUT/badhelpers"
for p in $PLATFORMS; do
  os=${p%/*}; arch=${p#*/}
  [ "$os" = windows ] && continue
  goarch=$arch; goarm=""
  case "$arch" in armv6) goarch=arm; goarm=6 ;; armv7) goarch=arm; goarm=7 ;; esac
  (cd "$REPO" && CGO_ENABLED=0 GOOS=$os GOARCH=$goarch GOARM=$goarm go build -trimpath -ldflags "-s -w" -o "$OUT/helpers/lh-verify-$os-$arch" ./cmd/lh-verify)
  cp "$OUT/helpers/lh-verify-$os-$arch" "$OUT/badhelpers/" && printf 'x' >>"$OUT/badhelpers/lh-verify-$os-$arch"
done

# Installers that trust the test (primary) and backup keys and pin the
# fixture helpers.
T=$(mktemp -d)
mkdir -p "$T/internal/release/keys"
cp "$OUT/test.pub.pem" "$T/internal/release/keys/test.pem"
cp "$OUT/backup/test.pub.pem" "$T/internal/release/keys/backup.pem"
cp "$REPO/install.sh" "$REPO/install.ps1" "$T/"
(cd "$REPO" && "${RS[@]}" embed -root "$T" >/dev/null)
(cd "$REPO" && "${RS[@]}" pins -dir "$OUT/helpers" -write "$T/install.sh" >/dev/null)
cp "$T/install.sh" "$T/install.ps1" "$OUT/"
# The same installer without lh-verify pins: hosts without OpenSSL must stop.
sed 's/^\(LH_VERIFY_SHA256_[a-z0-9_]*\)=.*/\1=/' "$T/install.sh" >"$OUT/install.nopins.sh"
# (Which platforms have pins depends on PLATFORMS; none may keep a value.)
if grep -q '^LH_VERIFY_SHA256_[a-z0-9_]*=[0-9a-f]' "$OUT/install.nopins.sh"; then
  echo "make-fixture: install.nopins.sh still has lh-verify pins" >&2; exit 1
fi
# After the recovery release: the primary key is no longer trusted.
rm -f "$T/internal/release/keys/test.pem"
cp "$REPO/install.sh" "$REPO/install.ps1" "$T/"
(cd "$REPO" && "${RS[@]}" embed -root "$T" >/dev/null)
(cd "$REPO" && "${RS[@]}" pins -dir "$OUT/helpers" -write "$T/install.sh" >/dev/null)
cp "$T/install.sh" "$OUT/install.rotated.sh"
cp "$T/install.ps1" "$OUT/install.rotated.ps1"
# Installers that trust no key at all (the repository's copies may hold the
# real release keys).
rm -f "$T/internal/release/keys"/*.pem
cp "$REPO/install.sh" "$REPO/install.ps1" "$T/"
(cd "$REPO" && "${RS[@]}" embed -root "$T" >/dev/null)
cp "$T/install.sh" "$OUT/install.nokeys.sh"
cp "$T/install.ps1" "$OUT/install.nokeys.ps1"
rm -rf "$T"
echo "fixture ready in $OUT"
