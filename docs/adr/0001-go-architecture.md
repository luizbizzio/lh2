# ADR 0001: Native Go binary, module layout and toolchain

- Status: accepted (2026-11-30)

## Context
v1 is a Bash script that requires OpenSSL, curl, jq and apt-get. 2.0 must run on
Linux (amd64, arm64, armv7, armv6), Windows, macOS and FreeBSD without a runtime
installation or external tools.

## Decision
- A single static Go binary per platform, `CGO_ENABLED=0`, built from `cmd/local-https`.
- Go **1.27** (`go 1.27.0`, `toolchain go1.27.4`), pinned in `go.mod` and CI. macOS builds therefore require macOS 13+.
- Standard library first: `crypto/x509`, `crypto/tls`, `crypto/ecdsa`, `crypto/rsa`, `crypto/rand`, `encoding/pem`, `net`, `net/netip`, `encoding/json`.
- Third-party code is limited to `docs/dependencies.md`. Each new dependency needs a license and maintenance review.
- Packages live under `internal/`. The core (pki, keystore, config, state, renewal, deploy, integrations) never imports `internal/cli` or the website.
- Interfaces exist only where implementations really differ (issuer, integration, service manager, scheduler, key backend) or where tests need a seam (clock, filesystem root, command runner).
- **Module path `github.com/luizbizzio/local-https`**, not the temporary `lh2`. The binary is not a library, and using the final repository path now means the eventual move to the original repository needs no import rewrite. The distribution repository and website base URL are build-time values in `internal/buildinfo` (ldflags), so lh2 builds point at lh2 and final builds point at the original repository.

## Consequences
- No OpenSSL at runtime. OpenSSL is used only in tests, as an independent relying party and to generate v1-format fixtures.
- `go install github.com/luizbizzio/local-https/...` will only work once the code lives in that repository; it is not a supported install method anyway.
