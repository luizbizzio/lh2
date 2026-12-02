#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Reproducible release build, shared by the release workflow and the
# maintainer's local rebuild (docs/release/signing.md). Same commit, same
# Go version and same VERSION give byte-identical binaries, so the
# maintainer can compare SHA256SUMS before signing.
#
#   tools/release/build.sh VERSION OUTDIR
#
# OUTDIR receives the ten binaries, install.sh, install.ps1, an unsigned
# manifest.json, SHA256SUMS and buildinfo.txt (go version -m of each
# binary). Nothing is signed or published here.
set -euo pipefail
VERSION=${1:?version, e.g. 2.0.0}
OUT=${2:?output directory}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
cd "$REPO"

[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]] || { echo "invalid version $VERSION" >&2; exit 2; }
# 1.x installations learn about a stable release from local-https.sh's
# VERSION line (local-https --update in 1.x), so it must match.
if [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  shim=$(awk -F'"' '/^[[:space:]]*VERSION="[0-9]+\.[0-9]+\.[0-9]+"/ { print $2; exit }' "$(dirname "$0")/../../local-https.sh")
  [ "$shim" = "$VERSION" ] || { echo "local-https.sh says VERSION=\"$shim\"; set it to $VERSION for 1.x updaters" >&2; exit 2; }
fi
want_go=$(sed -n 's/^toolchain go//p' go.mod)
have_go=$(go env GOVERSION | sed 's/^go//')
[ "$want_go" = "$have_go" ] || { echo "Go $want_go is required for a reproducible build (have $have_go)" >&2; exit 2; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "the working tree has uncommitted changes" >&2; exit 2; }
[ -z "$(git ls-files --others --exclude-standard -- '*.go' 'go.mod' 'go.sum')" ] || { echo "untracked Go files would change the build" >&2; exit 2; }
# Files that git ignores are still compiled by Go (R67-01): none may be there.
[ -z "$(git ls-files --others --ignored --exclude-standard -- cmd internal tools ':(glob)*.go' go.mod go.sum go.work | grep -E '(\.go|go\.mod|go\.sum|go\.work)$' || true)" ] || { echo "ignored Go files would change the build" >&2; exit 2; }
[ ! -e go.work ] || { echo "go.work would change the build" >&2; exit 2; }

COMMIT=$(git rev-parse HEAD)
DATE=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
export CGO_ENABLED=0 GOFLAGS=-buildvcs=false GOWORK=off
LDFLAGS="-s -w -X github.com/luizbizzio/local-https/internal/buildinfo.Version=$VERSION -X github.com/luizbizzio/local-https/internal/buildinfo.Commit=$COMMIT -X github.com/luizbizzio/local-https/internal/buildinfo.BuildDate=$DATE"

for p in linux/amd64 linux/arm64 linux/armv7 linux/armv6 darwin/amd64 darwin/arm64 freebsd/amd64 freebsd/arm64 windows/amd64 windows/arm64; do
  os=${p%/*}; arch=${p#*/}; goarch=$arch; goarm=""; ext=""
  case "$arch" in armv6) goarch=arm; goarm=6 ;; armv7) goarch=arm; goarm=7 ;; esac
  [ "$os" = windows ] && ext=.exe
  GOOS=$os GOARCH=$goarch GOARM=$goarm go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/local-https-$os-$arch$ext" ./cmd/local-https
done

# A release binary must never carry the test-only key hook.
if go version -m "$OUT"/local-https-* | grep -E -- '-tags=.*releasetest'; then
  echo "a release binary was built with the releasetest tag" >&2; exit 1
fi

cp install.sh install.ps1 "$OUT/"
go run ./tools/releasesign manifest -all -version "$VERSION" -dir "$OUT" -date "$DATE" >/dev/null
go version -m "$OUT"/local-https-* > "$OUT/buildinfo.txt"
# Same format on every host (sha256sum on Windows marks binary mode with *).
(cd "$OUT" && sha256sum local-https-* install.sh install.ps1 manifest.json | sed 's/ [*]/  /' > SHA256SUMS)
cat "$OUT/SHA256SUMS"
