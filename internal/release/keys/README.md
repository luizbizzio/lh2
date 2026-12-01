# Trusted release keys

Public keys (ECDSA P-256, `PUBLIC KEY` PEM, one per `.pem` file) that verify
`manifest.json.sig`. They are compiled into `local-https` (`--update`) and
copied into `install.sh` and `install.ps1` by
`go run ./tools/releasesign embed`.

There are none yet: the maintainer generates them offline with
`go run ./tools/releasesign keygen` (ADR 0007, docs/release/signing.md) and
commits only the `.pub.pem` files here. Private keys never enter this
repository, CI or GitHub.
