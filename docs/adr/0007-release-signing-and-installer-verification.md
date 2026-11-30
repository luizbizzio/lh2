# ADR 0007: Release signing and installer verification

- Status: accepted for design (2026-11-30); signing key custody needs maintainer approval in Phase 3

## Context
v1's installer pins the SHA-256 of a script fetched from the same origin, which
gives integrity but not authentication. 2.0 must verify an authenticated signature
before a privileged install, on Unix hosts without OpenSSL too, and on Windows
PowerShell 5.1, never skipping verification silently.

## Decision
- Every release publishes `manifest.json`, which lists the version, minimum installer version, and for each asset its OS, architecture, file name, size and SHA-256. It is signed with **ECDSA P-256 / SHA-256**:
  - `manifest.json.sig` (ASN.1 DER, for OpenSSL/LibreSSL and Go);
  - `manifest.json.sig.p1363` (r‖s, for .NET).
- ECDSA P-256 (not Ed25519) because LibreSSL on macOS, OpenSSL, .NET Framework's `ECDsaCng` (PowerShell 5.1) and Go's standard library can all verify it with no extra tools.
- Trusted public keys are embedded in the binary (`internal/updater`) and in `install.sh` and `install.ps1`.
- **Unix installer verification paths (mandatory, no override flag):**
  1. `openssl dgst -sha256 -verify <embedded key> -signature manifest.json.sig manifest.json` when OpenSSL or LibreSSL exists.
  2. Otherwise:
     - download `lh-verify-<os>-<arch>`, a static helper built from `cmd/lh-verify` using only Go's standard library;
     - check its SHA-256, **pinned per OS and architecture in `install.sh`**, with any available SHA-256 tool (`sha256sum` from coreutils or BusyBox, `shasum -a 256`, FreeBSD `sha256`);
     - run it to verify the signature.
     - The helper changes rarely, so the pins do not need per-release edits.
  3. If neither path is possible, stop with manual-verification instructions.
  - The installer prints which method verified the download.
- Windows: `install.ps1` verifies with `System.Security.Cryptography.ECDsaCng` (key imported as an `EccPublicBlob`).
- After the signature: asset SHA-256 and size must match the manifest, the architecture must match, and the version must not be lower than the embedded minimum (no downgrade).
- `--update` (binary): the same verification with the embedded keys, refusal of downgrades, explicit confirmation (or `--yes`), and a transactional replace with rollback. Windows renames the running executable before replacing it. No automatic updates.
- `install.sh` keeps the literal `EXPECTED_SHA256_DEFAULT=` (used as an optional manifest pin) and stays `bash -n`-clean, because v1's `--update` requires both (baseline audit section 10).
- **Key custody (recommended, pending approval):**
  - the maintainer holds the signing key offline, age-encrypted, never in GitHub secrets;
  - CI builds reproducibly (`-trimpath`, pinned toolchain, no VCS stamping variance) and produces an unsigned manifest;
  - the maintainer verifies the hashes (optionally by rebuilding) and signs locally with `tools/releasesign`.
  - Rotation: a release signed by the current key adds the next key to the embedded list; removing a key requires a release.

## Consequences
Bootstrap trust is the installer script fetched over HTTPS from GitHub; documented. A safer manual path (download, inspect, verify against a published key fingerprint, run) is documented. Nothing is published without maintainer approval.
