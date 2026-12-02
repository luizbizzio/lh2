# lh-verify: bootstrap trust chain and release

`lh-verify` is a small program that checks the release signature on hosts
that have neither OpenSSL nor LibreSSL (Alpine, BusyBox, minimal
containers). macOS always has LibreSSL and Windows uses .NET, so neither needs
it. This page reviews how far it can be trusted and how its `lh-verify-v1`
release is published.

## The trust chain

```
install.sh  (fetched over HTTPS from GitHub, or downloaded and read first)
 ├─ release public keys (primary 47d699dbd433a704, backup c5cb32e00128b9a6)
 └─ SHA-256 pin of lh-verify for each OS and CPU
      │
      ▼
lh-verify-<os>-<arch>  (from the lh-verify-v1 release)
 └─ its SHA-256 must equal the pin, checked with sha256sum, shasum or sha256
      │
      ▼
manifest.json + manifest.json.sig  (from the Local HTTPS release)
 └─ lh-verify checks the signature against each release key
      │
      ▼
local-https binary
 └─ size and SHA-256 must match the signed manifest
```

**`install.sh` is the root of trust, as with any `curl | sh` installation.**
Everything after it is authenticated without relying on HTTPS:
- the helper by its pinned hash;
- the manifest by its signature;
- the binary by the manifest.

Someone who can replace files on the release page, or intercept a download
(for example on a system whose `wget` does not check certificates), can only
make the installation stop. They cannot make it install something else.

## Review (2026-12-02)

| Property | Result |
|---|---|
| Uses only Go's standard library (`crypto/ecdsa`, `crypto/x509`, `encoding/pem`); about 120 lines | **OK.** CI checks that it imports nothing else |
| Accepts only one `PUBLIC KEY` PEM block, P-256 only, files of at most 1 MiB | **OK** |
| A changed manifest or signature is refused | **OK.** Tested on Alpine with a tampered signature and a manifest changed after signing |
| A changed helper binary is refused before it runs | **OK.** Tested with one byte appended |
| No pin for the platform, or no SHA-256 tool: the installation stops | **OK.** Tested |
| A failed OpenSSL check never falls back to `lh-verify` | **OK** |
| The installer passes each key path as a separate argument | **Fixed in this review.** Before, a list of paths was word-split, which a temporary directory with spaces would have broken (it failed closed) |
| The pins can be checked by anyone: the build is reproducible | **OK.** `tools/release/build-helpers.sh` uses `-trimpath`, no cgo and a pinned Go version (`go1.27.4`). CI rebuilds on every push and checks the pins (`releasesign pins -check`) |
| The pins do not change with every Go update | **Fixed in this review.** The helper's Go version is pinned separately from the project's toolchain |
| Build provenance | **Added.** GitHub Artifact Attestations for the published helpers (optional, public) |

Remaining risks:
- **The bootstrap itself.** If `install.sh` is fetched from a compromised
  GitHub account or over broken TLS, an attacker controls the keys and the
  pins in it. To check by hand:
  - compare the key IDs with the README of the repository;
  - compare the pins with your own reproducible build;
  - follow [verify.md](verify.md).
- **A Go security fix** in `crypto/ecdsa`, `crypto/x509` or `encoding/pem` needs
  a new `lh-verify-v2` release and new pins. govulncheck runs in CI on every
  push.

## Publishing lh-verify-v1

The helpers are not signed with the release key: their trust comes from the
pins in `install.sh`, which are already committed. Publishing needs no private
key. Each step that publishes something needs your approval.

1. **Check CI.** The latest run on main must be green, including "lh-verify
   (standard library only; install.sh pins match a reproducible build)".
2. **Build with attestations.** In GitHub, open Actions, then "lh-verify
   helpers build". Run the workflow on `main` with **attest** checked. This
   publishes build attestations (public, logged in Sigstore).
3. **Download and compare.** Download the artifact, rebuild locally and
   compare:
   ```
   gh run download <run-id> --repo luizbizzio/lh2 --name lh-verify-helpers --dir lh-verify-v1
   bash tools/release/build-helpers.sh /tmp/helpers-local
   diff lh-verify-v1/SHA256SUMS /tmp/helpers-local/SHA256SUMS
   go run ./tools/releasesign pins -dir lh-verify-v1 -check install.sh
   gh attestation verify lh-verify-v1/lh-verify-linux-amd64 --repo luizbizzio/lh2
   ```
4. **Publish** the release. It must not become the "latest" release:
   ```
   gh release create lh-verify-v1 --repo luizbizzio/lh2 --latest=false \
     --title "lh-verify v1" --notes-file docs/release/lh-verify-v1-notes.md \
     lh-verify-v1/lh-verify-* lh-verify-v1/SHA256SUMS
   ```
5. **Check what was published** by downloading it again:
   ```
   gh release download lh-verify-v1 --repo luizbizzio/lh2 --dir /tmp/check
   cd /tmp/check && sha256sum -c SHA256SUMS
   ```

At the final integration, publish the same files under the same tag in
`luizbizzio/local-https`. The pins depend only on the files, so they stay
valid.
