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
| 0 | Audit, threat model, ADRs, dependency review, CI skeleton | in progress |
| 1 | Core: buildinfo, keystore, PKI, formats, config, state, discovery, lock, CLI basics, manual targets | not started |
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

## Decisions log (beyond the ADRs)

| Date | Decision | Reason |
|---|---|---|
| 2026-11-30 | Module path is the final repository path, not `lh2` | Avoids rewriting imports when moving to the original repository (ADR 0001) |

## Test evidence log

Format: date, where (local Windows / CI run URL), what ran, result.

(none yet)

## How to resume

1. Read this file and the newest ADRs.
2. Run `go test ./...` locally (Go is on PATH at `C:\Program Files\Go\bin`).
3. Continue with the first unchecked item of the current phase.
