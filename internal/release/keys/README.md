# Trusted release keys

Public keys (ECDSA P-256, `PUBLIC KEY` PEM, one per `.pem` file) that verify
`manifest.json.sig`. They are compiled into `local-https` (`--update`) and
copied into `install.sh` and `install.ps1` by
`go run ./tools/releasesign embed`.

The maintainer generated them offline with `go run ./tools/releasesign keygen`
(ADR 0007, docs/release/signing.md) on 2026-12-02; only the `.pub.pem` files
are here. Private keys never enter this repository, CI or GitHub.

| File | Key ID |
|---|---|
| `primary.pub.pem` | `47d699dbd433a704` (signs releases) |
| `backup.pub.pem` | `c5cb32e00128b9a6` (only to replace the primary) |
