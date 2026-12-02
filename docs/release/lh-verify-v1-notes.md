lh-verify checks the signature of Local HTTPS releases on systems without
OpenSSL or LibreSSL (Alpine, BusyBox, minimal containers). You do not run it
yourself: `install.sh` downloads the build for your system, checks it against
the SHA-256 written in the installer, and uses it only to verify the signed
release manifest.

- Built reproducibly from `cmd/lh-verify` (Go standard library only) with Go
  1.27.4: `tools/release/build-helpers.sh`.
- Platforms: Linux amd64, arm64, ARMv7, ARMv6; macOS amd64, arm64; FreeBSD
  amd64, arm64.
- `SHA256SUMS` lists every file. The same values are pinned in `install.sh`.
- Build provenance: `gh attestation verify lh-verify-<os>-<arch> --repo luizbizzio/lh2`.

How the pieces fit together: docs/release/lh-verify.md in the repository.
