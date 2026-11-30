# Local HTTPS 2.0: implementation progress

This file is the running record of the work, so it survives context loss. Update
it in the same commit as the work it describes. Only record tests that were
actually executed, with where they ran.

- Approved plan: maintainer-approved on 2026-11-30 (phases 0-5, acceptance gates).
- v1 baseline: `luizbizzio/local-https@3bbc39e01517c0b551e2516c8ec06bfb697f7c43` (v1.1.2). See [`docs/audit/v1-baseline.md`](../audit/v1-baseline.md).
- Boundaries: push to `luizbizzio/lh2` freely. **Never** modify the original repo. No releases, tags, container image pushes or website deploys without approval. No secrets in git.

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 0 | Audit, threat model, ADRs, dependency review, CI skeleton | done (CI gate pending first push) |
| 1 | Core: buildinfo, keystore, PKI, formats, config, state, discovery, lock, CLI basics, manual targets | implemented; gate = CI green on Linux/macOS/Windows |
| 2 | Migration, Pi-hole/Lighttpd/Technitium/Tailscale, renewal, deploy transactions, scheduler, doctor, recover, backup/restore, ledger, root backup/offline root, browser name-constraint matrix | not started |
| 3 | Windows/macOS/FreeBSD adapters, installers + `lh-verify`, updater, release tooling (no publishing), Docker | not started |
| 4 | Extra integrations, multi-cert UX, optional DNS records, website + `/connect` | not started |
| 5 | Security review, regression, docs, readiness report | not started |

## Phase 0 checklist

- [x] Read the original repo at the pinned commit; audit written (`docs/audit/v1-baseline.md`)
- [x] Upstream behaviour verified: Technitium PFX auto-reload and chain; FTL TLS config, restart requirement and chain loading
- [x] Threat model (`docs/security/threat-model.md`), including maintainer corrections: the root key is not bounded by name constraints; ledger refusal has no override; CSP is not a non-transmission guarantee
- [x] ADRs 0001-0011 (`docs/adr/`)
- [x] Dependency and license review (`docs/dependencies.md`)
- [x] Go 1.27.4 installed via winget (official MSI, hash verified by winget)
- [x] `go.mod` (module `github.com/luizbizzio/local-https`, go 1.27.0, toolchain go1.27.4), LICENSE (MPL-2.0 copied verbatim from the original), README, `.gitignore`, `.gitattributes`
- [x] CI workflow (`.github/workflows/ci.yml`): gofmt, vet, staticcheck, govulncheck, tests on Linux/Windows/macOS, race, cross-compile matrix
- [ ] CI green on GitHub

## Phase 1 checklist

- [x] `internal/buildinfo`: version line `local-https X.Y.Z` (last field = version, as v1's updater requires); distribution repo and website set via ldflags
- [x] `internal/secret`: redacting secret type (fmt, JSON, slog)
- [x] `internal/formats`: strict PEM/DER parsing (no trailing data, no encrypted keys, bounded); PKCS#8/SEC1/PKCS#1 keys; v1 `server.pem` layout; bundle and full-chain; PFX via go-pkcs12 Modern2023 / LegacyDES
- [x] `internal/pki`: root (pathlen 1), name-constrained intermediate (critical NC; empty IP scope excludes all addresses), leaf issuance with policy check, legacy root-direct issuer for v1 `pathlen:0` roots, clamping to issuer expiry, 1 h backdate, 128-bit serials, RFC 7093 SKI, fingerprints
- [x] `internal/keystore`: atomic writes (O_EXCL temp file, fchown/fchmod before content, fsync, rename), symlink refusal, safe-directory walk, protected DACLs on Windows, drift repair (`ApplySpec`), file-backed `KeyHandle`
- [x] `internal/config`: schema v1, strict JSON, policy bounds (standard: leaf 1-90 d, renew window at least 1/3 and at least 12 h; legacy keeps 40/7), output and reload validation
- [x] `internal/state`: `state.json`; strict v1 `state.env` reader/writer (first occurrence wins, no shell constructs, no control characters)
- [x] `internal/lock`, `internal/execx` (trusted dirs only, no shell, minimal env, bounded output)
- [x] `internal/discovery`: interfaces with Linux IPv6 flags, v1 filter parity, trusted-prefix filter, IPv6 prefix proposals, Tailscale
- [x] `internal/ca`: hierarchy creation, crash-safe intermediate rotation (generation files plus pointer written last), offline-root warning, legacy profile, key-free public issuer for status/check
- [x] `internal/renewal`: v1 SAN order for the legacy profile, scope filtering with reasons, due reasons (expiry, SAN change, issuer change, key type, force), key rotation, generation directories, output reconciliation (content-compare incl. PFX), reload argv, clock guard, dry-run, read-only decisions
- [x] `internal/cli` + `cmd/local-https`: help, version, install (standard), add-cert, remove-cert, renew, check (v1 exit 10), status (`--json`), list, print-ca, export-ca, fingerprint, print-pfx-pass; v1 installs are detected and left untouched until Phase 2 migration
- [ ] CI green on Linux, macOS and Windows, including race and OpenSSL relying-party tests

Not in Phase 1 (by plan): service integrations, migration, scheduler, deploy transactions with health checks and rollback, doctor, backup/restore, root backup, offline root, ledger. These commands print "not available in this development build yet".

## Decisions log (beyond the ADRs)

| Date | Decision | Reason |
|---|---|---|
| 2026-11-30 | Module path is the final repository path, not `lh2` | Avoids rewriting imports when moving to the original repository (ADR 0001) |
| 2026-11-30 | No private keys committed, including test fixtures | Maintainer rule. v1-format fixtures are produced at test time with v1's own OpenSSL commands (`internal/pki/openssl_test.go`) |
| 2026-11-30 | v1 `state.env`: the first line for a key wins even if invalid | Matches v1's `grep … \| head -n1`; a later line can never override an earlier one |
| 2026-11-30 | New installs without Pi-hole default to `<hostname>.home.arpa` | RFC 8375 special-use name; with Pi-hole present the default stays `pi.hole` (v1 behaviour) |
| 2026-11-30 | Output files may live in group-writable (never world-writable) service directories | Writes remain symlink-safe (O_EXCL temp, descriptor-based chmod/chown, rename does not follow the destination) |

## Test evidence log

Format: date, where (local Windows / CI run URL), what ran, result.

- 2026-11-30, local Windows 11, Go 1.27.4: `go test ./...`, all 13 packages pass (cmd and three helper packages have no tests).
- 2026-11-30, local Windows 11, OpenSSL 3.5.9 (Git for Windows): `LOCAL_HTTPS_TEST_OPENSSL=1 go test -run OpenSSL ./internal/pki/`, pass. Covers verification of the new chain by DNS, IPv4 and IPv6; `permitted subtree violation` for out-of-scope DNS, IPv4 and IPv6 leaves; a v1 installation reproduced with v1's commands (fingerprint equal, v1 leaf verifies, v1 PFX decodes, 2.0 leaf and Modern2023 PFX accepted by OpenSSL).
- 2026-11-30, local: fuzzing (`FuzzNormalizeDNSName` 20 s, `FuzzLegacyEnv` 35 s total, `FuzzParse` 15 s). One finding (control characters in state.env values) was fixed.
- 2026-11-30, local: `staticcheck` v0.8.2 clean for linux, darwin, freebsd and windows; `govulncheck` v1.10.0 "No vulnerabilities found"; `go vet` clean for all four OSes.
- Unix-only tests (safe-dir rules, group-writable parent, mode checks) and race tests have not run yet; they run in CI.

## How to resume

1. Read this file and the newest ADRs.
2. Run `go test ./...` locally (Go is on PATH at `C:\Program Files\Go\bin`).
3. Continue with the first unchecked item of the current phase.
