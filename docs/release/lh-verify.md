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

## Published: lh-verify-v1 (2026-12-02)

https://github.com/luizbizzio/lh2/releases/tag/lh-verify-v1. Tag at commit
`715fc3d65016b1834cf629e0ac86ab53534fd857`, built by
[run 46792254867](https://github.com/luizbizzio/lh2/actions/runs/46792254867)
with attestations. Checks before publishing:
- all eight binaries are byte-identical to a clean local rebuild (Windows,
  empty Go cache);
- each one matches its pin in `install.sh`;
- each attestation verifies (signer `lh-verify.yml@refs/heads/main`, commit
  `715fc3d`, manual run, repository `luizbizzio/lh2`), and a copy with one
  changed byte fails it.

After publishing, the files were downloaded again from the release URLs and
matched `SHA256SUMS`, the pins and the staged copy.

| File | SHA-256 |
|---|---|
| lh-verify-linux-amd64 | `74f3b15ad26d21bcdf04050df5ab486e23be42943db2565d8db828d81d96bb8d` |
| lh-verify-linux-arm64 | `af37667cbb2239c223351e12ffa2df6283474afb0171c88620f83d0cd2d1d1b0` |
| lh-verify-linux-armv7 | `67470a6dc1c46fe36e68fc0693717b70bc43dabf73e79f30bc9d9b502e055c2a` |
| lh-verify-linux-armv6 | `0c43543d8a987dd51783709284ffca43edc4a11c14809f3b9a6727400ee2ca98` |
| lh-verify-darwin-amd64 | `0fe4bbf84c37e9ce6a8f1a87d0ca16be7241d2315206aa0dca6095f2285409e8` |
| lh-verify-darwin-arm64 | `4c1e810c4876ccd553e7d03af8f89a6495109938e85034197c5996d38a983bed` |
| lh-verify-freebsd-amd64 | `b05a5019d332a6422ed5aa901c813504b83fb80893356aa3549d003da9b4acfc` |
| lh-verify-freebsd-arm64 | `0cfefa55a39ede0d9814e8b63b5a4179b487845754d6baa11a7738373853a47c` |

**"Latest" release.** GitHub's `releases/latest` points to the most recent
release that is not a pre-release, even one created with `--latest=false`
when no other exists. Until a Local HTTPS release takes that place:
- `install.sh` and `install.ps1` without `LOCAL_HTTPS_VERSION`, and
  `--update`, find `lh-verify-v1`. It has no `manifest.json`, so they stop
  without installing anything.
- A Local HTTPS pre-release (beta) is never "latest": testers set
  `LOCAL_HTTPS_VERSION=2.0.0-beta.1`.

## How lh-verify-v1 was published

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
