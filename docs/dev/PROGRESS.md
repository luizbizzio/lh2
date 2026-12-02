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
| 0 | Audit, threat model, ADRs, dependency review, CI skeleton | done |
| 1 | Core: buildinfo, keystore, PKI, formats, config, state, discovery, lock, CLI basics, manual targets | done (gate met, CI run 46519158964) |
| 2 | Migration, Pi-hole/Lighttpd/Technitium/Tailscale, renewal, deploy transactions, scheduler, doctor, recover, backup/restore, ledger, root backup/offline root, browser name-constraint matrix, strict/compatibility modes (ADR 0012) | in progress (see checklist) |
| 3 | Windows/macOS/FreeBSD adapters, installers + `lh-verify`, updater, release tooling (no publishing), Docker | implemented (see checklist); signing keys to be generated offline by the maintainer |
| 4 | Extra integrations, multi-cert UX, optional DNS records, website + `/connect` | implemented, gate met (CI 46740363610, integration 46740363368); manual phone pass and website deploy wait for the maintainer |
| 5 | Security review, regression, docs, readiness report | done; see [readiness-2.0.0.md](../release/readiness-2.0.0.md) (maintainer actions remain) |

## Phase 0 checklist

- [x] Read the original repo at the pinned commit; audit written (`docs/audit/v1-baseline.md`)
- [x] Upstream behaviour verified: Technitium PFX auto-reload and chain; FTL TLS config, restart requirement and chain loading
- [x] Threat model (`docs/security/threat-model.md`), including maintainer corrections: the root key is not bounded by name constraints; ledger refusal has no override; CSP is not a non-transmission guarantee
- [x] ADRs 0001-0011 (`docs/adr/`)
- [x] Dependency and license review (`docs/dependencies.md`)
- [x] Go 1.27.4 installed via winget (official MSI, hash verified by winget)
- [x] `go.mod` (module `github.com/luizbizzio/local-https`, go 1.27.0, toolchain go1.27.4), LICENSE (MPL-2.0 copied verbatim from the original), README, `.gitignore`, `.gitattributes`
- [x] CI workflow (`.github/workflows/ci.yml`): gofmt, vet, staticcheck, govulncheck, tests on Linux/Windows/macOS, race, cross-compile matrix
- [x] CI green on GitHub (run 46519158964)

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
- [x] CI green on Linux, macOS and Windows, including race and OpenSSL relying-party tests

Not in Phase 1 (by plan): service integrations, migration, scheduler, deploy transactions with health checks and rollback, doctor, backup/restore, root backup, offline root, ledger. These commands print "not available in this development build yet".

Phase 1 gate: CI green on Linux, macOS and Windows (run 46519158964) including race tests; OpenSSL, .NET (Windows chain engine and Linux), NSS and macOS relying-party tests run in CI (see `docs/compatibility/name-constraints.md`).

## Phase 2 checklist

- [x] `internal/ledger`: hash-chained compromise ledger; union merge; fails closed; refusal has no override
- [x] `internal/migration`: read-only `Inspect`; `Adopt` with verified pre-migration snapshot, legacy-v1 config (v1 paths, modes, `certs` group, schedule, 40/7), adoption of the working certificate, config written last; blocked when the root key cannot be verified
- [x] Output reconciliation compares PEM content, so OpenSSL-encoded v1 files are not rewritten (no needless restarts)
- [x] `internal/deploy`: TLS health check against the local root and expected name; wait-for-new-certificate
- [x] `internal/platform`: service control (systemctl / SysV service) with unit-name validation
- [x] Transactional deployment in the engine (journal, snapshot, install, reload, TLS health check, commit or ledger-checked rollback, backoff, crash recovery at five points)
- [x] Pi-hole FTL adapter (official `pihole-FTL --config`, restart only on change, TLS ports from `webserver.port`, measured DNS gap, restart window)
- [x] Legacy Lighttpd adapter (v1 block, `lighttpd -tt`, restore on failure); unit-tested only, real Lighttpd fixture still to do
- [x] Technitium adapter (API over loopback with CA pinning, PFX, non-root user, drop-in, auto-reload with restart fallback); real Technitium passes in CI
- [x] CLI wiring: automatic adoption on first privileged run, `--configure`, `--uninstall`, `--rotate-pfx-pass`, `state.env` compatibility writes
- [x] Scheduler (systemd timer with time-sync ordering, cron fallback) for new installs; v1 schedule kept for migrated installs
- [x] `--doctor` (with `--report`, `--json`), `--backup`/`--restore`, `--backup-root`, `--offline-root`/`--online-root`/`--renew-intermediate`, `--recover`/`--revoke`
- [x] Ledger head/count cross-check in state and an anchor file (detects truncation); restore merges ledgers and fails closed
- [x] Strict and compatibility modes (ADR 0012): separate narrow non-critical intermediate, explicit opt-in, detection of FTL with mbed TLS, `--strict-mode` with rollback, status/doctor, backup/restore/recovery of both lines
- [x] CI integration workflow: real v1.1.2 install and migration with crash recovery, real Pi-hole 6, real Technitium, root/ACL tests, FTL criticality (stable and development)
- [x] v1 `--update` path end to end (Phase 5: `tests/integration/migration-v1-update.sh`)
- [x] Real Lighttpd on Pi-hole 5's layout (Ubuntu's Lighttpd and mod_openssl, stub pihole/pihole-FTL v5): new install, rollback when port 443 is taken, purge; real v1.1.2 migration on that layout with v1's block kept byte for byte
- [x] Move from the v1 root to the new hierarchy (ADR 0013): `--new-hierarchy`, then `--new-hierarchy activate`; integration-tested after both real v1 migrations
- [x] Browser name-constraint matrix (Playwright Chromium/Firefox/WebKit on Linux; Chrome/Edge on Windows; Chrome/WebKit on macOS), both criticality variants
- [x] Manual device checklist (iOS, Android) prepared for the maintainer: `docs/compatibility/device-checklist.md` with `local-https --selftest-server`
- [ ] Manual device results recorded (maintainer)

Phase 2 gate (revised with ADR 0012): green CI and integration runs covering the
v1 migration, both security modes on a real Pi-hole (including the strict-mode
rollback), Technitium, the ledger/restore tests and the browser matrix for
both criticality variants.

## Phase 3 checklist

- [x] Signing key custody decided (maintainer, 2026-12-01): offline primary and backup keys, CI never signs (ADR 0007, `docs/release/signing.md`)
- [x] `internal/release`: fixed-layout manifest, strict parsing, ECDSA P-256 verification against compiled-in keys, P1363, version compare
- [x] `cmd/lh-verify`: standard-library verifier for hosts without OpenSSL, pinned per platform in `install.sh`
- [x] `tools/releasesign`: keygen (age-encrypted), manifest, sign, verify, pins, embed (CI `-check`), testkey
- [x] `install.sh`: OpenSSL/LibreSSL or pinned lh-verify, else stop; no fallback after a failed OpenSSL check; size, SHA-256, minimum version, no downgrade; https only; v1 updater markers
- [x] `install.ps1`: .NET ECDsaCng, same checks, Program Files, machine PATH, UAC relaunch
- [x] `--update`: signed manifest, newer only, size and SHA-256, test-run before and after the swap, rollback, Windows rename of the running executable, `.bak` until the next successful renewal (revised before beta: R17-06)
- [x] Schedules: Windows Task Scheduler, macOS launchd, FreeBSD cron.d (real Windows and macOS tests in CI)
- [x] Release workflow: reproducible build with rebuild comparison, SBOMs, size budget, unsigned artifact; no publishing
- [x] Docker image: scratch, non-root, `/data`, `run` loop, `--update` disabled; tested in CI, never pushed
- [x] Budgets: 12 MiB per binary (CI), peak RSS under 50 MB, linux/armv6 under QEMU
- [x] Support matrix (`docs/compatibility/support-matrix.md`)
- [x] Maintainer: release keys generated offline on 2026-12-02 (primary `47d699dbd433a704`, backup `c5cb32e00128b9a6`); public keys committed and embedded in the installers
- [x] Maintainer: `lh-verify-v1` published on lh2 (2026-12-02)
- [ ] Maintainer: first signed release (needs approval)
- [ ] FreeBSD CI runner (cron.d and paths are implemented but not run in CI)

## Phase 4 checklist

- [x] `internal/connect`: link format, Go `crypto/x509` validation shared by the CLI and the page, private-key refusal, unsigned `.mobileconfig`, fuzzing
- [x] `cmd/connect-wasm` and `tools/site/build.sh` (size budget, external-resource and network-API scan)
- [x] Static website (`/`, `/connect/`), `_headers` with the ADR 0008 CSP, light and dark themes, no cookies or third-party resources
- [x] `tools/sitepreview`: loopback server applying `_headers`; test fixtures
- [x] `/connect` Playwright tests in Chromium, Firefox and WebKit with network capture (`tests/browser/connect.mjs`, CI job "Website and /connect")
- [x] `local-https --connect [--base <url>]`: link and, separately, the fingerprint; works with v1 roots
- [x] QR evaluation: not shipped in 2.0 (ADR 0008)
- [x] AdGuard Home integration (API over loopback, credentials never stored, hot reload by its file watcher, key written before the certificate); real v1.0.0 in CI
- [x] Nginx integration (managed snippet, server blocks untouched, `nginx -t` before a graceful reload, rollback, purge refusal); real Nginx in CI
- [x] Multi-certificate UX: `--add-cert`/`--remove-cert`/`--renew --only` (Phase 1), and `--list` with service, security mode (strict, compatibility, legacy) and last deployment result (`--json` too)
- [x] Optional local DNS record for Pi-hole 6 (`--dns-record`: one record, others kept and re-checked, conflicts refused, no FTL restart); real Pi-hole 6 in CI
- [ ] Technitium and AdGuard Home DNS records: not automated (credentials and zones); `--dns-record` prints the record to add (docs/integrations/dns-records.md)
- [ ] Maintainer: manual iOS and Android pass of `/connect`, then approval to deploy the website

## Phase 5 checklist

- [x] Code review (`/code-review`, high) over the whole tree: 8 findings, all fixed (`ccc6b17`)
- [x] Security self-review with checklist: [self-review-2.0.md](../security/self-review-2.0.md) (not an independent audit)
- [x] User documentation: README, SECURITY.md, `docs/migration/from-1.x.md`, `docs/release/verify.md`, integration guides; website `/install`, `/docs`, `/security`, `/compatibility`
- [x] Multi-architecture Docker build (amd64, arm64, ARMv7, ARMv6; not pushed)
- [x] 1.x compatibility shim (`local-https.sh`) and an end-to-end test of 1.x's own `--update` into a signed 2.0.0
- [x] Unit and race tests on Linux and Windows arm64 runners
- [x] Regression run: CI and integration green on the final Phase 5 commit
- [x] Release readiness report and final-integration checklist (`docs/release/`)
- [ ] Maintainer actions listed in the readiness report (keys, `lh-verify-v1`, phones, pre-release, final integration), each with approval

## Pre-beta hardening (2026-12-02)

- [x] Manifest parser fuzzed (`FuzzParseManifest`, `FuzzP1363`); every fuzz target runs 20 s in CI; a panic found and fixed; canonical manifest bytes required
- [x] Tampering, downgrade, rotation and compromise tests (updater unit tests; installer fixtures `recovery`, `badmanifest`, `badsigfile`, `install.rotated.*`, `install.nopins.sh`)
- [x] lh-verify bootstrap review ([lh-verify.md](../release/lh-verify.md)): per-key calls, pinned helper Go version, `pins -check` in CI, standard-library-only check; pins committed
- [x] GitHub Artifact Attestations: opt-in `attest` job in "Release build" and the new "lh-verify helpers build" workflow
- [x] New installations: 7-day certificates renewed at 3 days (ADR 0003 revised; migrated 1.x keeps 40/7)
- [x] Install recommends an offline Root CA and offers the guided procedure (default no)
- [x] CodeQL alerts #1-#6 fixed with regression tests (see self-review-2.0.md); whole suite also runs as 32-bit in CI
- [x] CI: Windows and macOS installer fixtures repaired (empty pin blocks are valid; platform-independent check); Linux browser job: the 25-minute stall was the silent `playwright install --with-deps` (apt); now split, bounded (apt network and lock timeouts, per-command limits as root) and logged with timings
- [x] lh-verify-v1 published on lh2 (2026-12-02, maintainer approval): helpers build run 46792254867 with attestations at `715fc3d`; byte-identical to a local rebuild; pins and attestations verified (negative control fails); release re-downloaded and verified ([lh-verify.md](../release/lh-verify.md))
- 2026-12-02 evidence: CodeQL 0 open alerts (#1-#7 fixed); CI 46790082553 (17 jobs) and integration 46790082628 (21 jobs) green at `715fc3d`; Linux browsers 66 s in the Playwright image, Technitium installer 5 s

## External review triage (2026-12-02)

- [x] Triage of the 154-finding static review: [review-2.0-triage.md](../security/review-2.0-triage.md)
- [x] Batch A, installers and updates (`289c86b`): explicit beta selection, SemVer ordering, safe binary swap, UAC parameters, backup kept until a successful renewal
- [x] Batch B, security and regressions (`8f9bbe1`): Tailscale relative path, Technitium redirects, task XML location, v1 directory mode, PFX rotation order, incomplete rollback, Lighttpd restart, clock order, DNS after restart, uninstall, Nginx wildcard, compatibility scope wording, v1 key copy
- [x] Batch C (`d44ba98`): `--repair-ledger` and fail-closed renewal, malformed state, confirmation, small fixes, scheduler repair
- [x] Batch D items moved before the beta (`bb7d02e`): global lock for every state change, interrupted restore and root recovery, compromised candidates, backup/restore key checks, removed certificates in `--recover --all`
- [ ] The scheduled items before the stable release (list in the triage page)

## Decisions log (beyond the ADRs)

| Date | Decision | Reason |
|---|---|---|
| 2026-11-30 | Module path is the final repository path, not `lh2` | Avoids rewriting imports when moving to the original repository (ADR 0001) |
| 2026-11-30 | No private keys committed, including test fixtures | Maintainer rule. v1-format fixtures are produced at test time with v1's own OpenSSL commands (`internal/pki/openssl_test.go`) |
| 2026-11-30 | v1 `state.env`: the first line for a key wins even if invalid | Matches v1's `grep … \| head -n1`; a later line can never override an earlier one |
| 2026-11-30 | New installs without Pi-hole default to `<hostname>.home.arpa` | RFC 8375 special-use name; with Pi-hole present the default stays `pi.hole` (v1 behaviour) |
| 2026-11-30 | Output files may live in group-writable (never world-writable) service directories | Writes remain symlink-safe (O_EXCL temp, descriptor-based chmod/chown, rename does not follow the destination) |
| 2026-12-01 | Migrated (legacy) installs reissue only when a needed name or address is missing | v1's address list differs slightly (temporary IPv6); exact comparison would reissue and restart Pi-hole right after migration |
| 2026-12-01 | Non-interactive Technitium setup without credentials is skipped with a message (v1 failed) | The rest of the installation still completes; `--configure` finishes it later |
| 2026-12-01 | Strict mode by default; compatibility mode only as an isolated, explicit opt-in (ADR 0012) | Maintainer decision after FTL (mbed TLS) was shown to refuse critical name constraints |
| 2026-12-01 | Full backups include the root key when it is online (`--exclude-root` to leave it out) | A backup that cannot rebuild the CA forces every device to re-trust a new root after a host loss; the file is encrypted and treated like the key |
| 2026-12-01 | `--recover --intermediate` and `--recover --root` reissue every certificate | Certificates signed by a replaced CA must not stay deployed |
| 2026-12-01 | Encrypted backups may be written into an administrator's own directory and are handed to `SUDO_UID` | They must be copied off the host without root; `CreateNewFile` never follows or replaces an existing path |
| 2026-12-01 | Pi-hole 5 is tested through a fixture (real Lighttpd, stub Pi-hole commands) | Pi-hole 5 is end of life and its installer now installs v6; everything Local HTTPS changes is real |
| 2026-12-01 | `--new-hierarchy activate` deletes the v1 root key once everything is deployed | Nothing issues from it after activation; keeping it would only add risk |
| 2026-12-01 | Pi-hole FTL: after a setting change, wait for FTL's own restart; restart the service only as a fallback | FTL restarts itself in place when `webserver.tls.*` changes; a `systemctl restart` right after it took about 60 s to stop FTL. Measured DNS gap: 1.5 s instead of about 60 s |
| 2026-12-02 | Leaf certificates for new installations: 7 days, renewed at 3 days (ADR 0003 revised) | Maintainer decision; FTL's own restart costs about 2 s of DNS and waits for the 03:00 restart window |
| 2026-12-02 | Signed manifests must be byte-for-byte canonical | install.sh, install.ps1 and Go parse the manifest differently; one form removes any disagreement |
| 2026-12-02 | lh-verify is built with its own pinned Go version | Its pins then change only for a reason (a Go security fix or a code change), each time with a new lh-verify-vN |
| 2026-12-01 | `/connect` links use `/connect/` (trailing slash) and the page also reads links opened in the same tab (`hashchange`) | Avoids a redirect; a second link only changes the hash, which left the fragment in the address bar |
| 2026-12-01 | AdGuard Home settings change only through its API; its YAML is read, never written | The API validates the pair and persists the setting; the current settings are sent back with only the needed changes, so unknown settings survive |
| 2026-12-01 | Nginx server blocks are never edited; Local HTTPS writes a snippet the user includes | Editing arbitrary Nginx configuration safely is not possible in general; purge is refused while the snippet is included |
| 2026-12-01 | AdGuard Home and Nginx are configured on new installations only | Migrated v1 installations keep v1's file set; they move to the new hierarchy first |

## Test evidence log

Format: date, where (local Windows / CI run URL), what ran, result.

- 2026-11-30, local Windows 11, Go 1.27.4: `go test ./...`, all 13 packages pass (cmd and three helper packages have no tests).
- 2026-11-30, local Windows 11, OpenSSL 3.5.9 (Git for Windows): `LOCAL_HTTPS_TEST_OPENSSL=1 go test -run OpenSSL ./internal/pki/`, pass. Covers verification of the new chain by DNS, IPv4 and IPv6; `permitted subtree violation` for out-of-scope DNS, IPv4 and IPv6 leaves; a v1 installation reproduced with v1's commands (fingerprint equal, v1 leaf verifies, v1 PFX decodes, 2.0 leaf and Modern2023 PFX accepted by OpenSSL).
- 2026-11-30, local: fuzzing (`FuzzNormalizeDNSName` 20 s, `FuzzLegacyEnv` 35 s total, `FuzzParse` 15 s). One finding (control characters in state.env values) was fixed.
- 2026-11-30, local: `staticcheck` v0.8.2 clean for linux, darwin, freebsd and windows; `govulncheck` v1.10.0 "No vulnerabilities found"; `go vet` clean for all four OSes.
- 2026-11-30, CI run 46518834808 (https://github.com/luizbizzio/lh2/actions/runs/46518834808): Linux and macOS failed in `TestUnsafeDirectoriesRefused`. A test bug: `os.Chmod(…, 0o1777)` does not set the sticky bit in Go. Fixed by using `os.ModeSticky`; the product check was correct.
- 2026-11-30, CI run 46519158964 (https://github.com/luizbizzio/lh2/actions/runs/46519158964): **all green**. gofmt, `go mod tidy`, vet, staticcheck, govulncheck, the no-openssl check; unit tests on ubuntu-latest, macos-latest and windows-latest; race tests on Linux and macOS; OpenSSL 3.5.5 relying-party tests on Linux; 10 cross-compile targets (linux amd64/arm64/armv7/armv6, windows amd64/arm64, darwin amd64/arm64, freebsd amd64/arm64).
- 2026-11-30, CI run 46520896601 (https://github.com/luizbizzio/lh2/actions/runs/46520896601): all green. Relying parties with a control leaf: Windows chain engine and Linux .NET 10.0.15 report `HasNotPermittedNameConstraint`; macOS 26.7.2 Security framework and NSS libpkix reject out-of-scope leaves with generic errors while accepting the control; .NET `X509CertificateLoader` reads our PFX (2 certificates, 1 key) on Windows and Linux. Details: `docs/compatibility/name-constraints.md`.

- 2026-12-01, integration run 46553685000: first real-browser results (Chromium, Firefox, WebKit on Linux; Chrome and WebKit on macOS) enforce name constraints; real Technitium renewal without a restart; root-ownership and elevated Windows ACL tests pass.
- 2026-12-01, integration runs 46554372150 and 46555570122: test fixes (v1 `install.sh` cannot open `/dev/tty` without a terminal, see the audit; reading v1's 0750 directory as root). Pi-hole FTL logged "Error initializing SSL context" with our chain.
- 2026-12-01, integration run 46557039630: `pihole-nc.sh` on real FTL v6.9 refused critical name constraints and served non-critical ones (chain verified). Browsers: 80 of 80 cases identical for both variants. Real v1.1.2 to 2.0 migration with crash recovery passes.
- 2026-12-01, CI run 46559246091: Go, OpenSSL 3.5.5, NSS, .NET (Windows, Linux) and macOS Security enforce non-critical constraints exactly like critical ones.
- 2026-12-01, local Windows 11: `go test ./...` (20 packages with tests) pass, including backup/restore with compromised material, interrupted restore rollback, offline root lifecycle, recovery, doctor, and both security modes end to end.

- 2026-12-01, integration run 46667785755 (all 11 jobs green) and CI run 46667785997: real Pi-hole 6.9 with both modes. Without approval, Pi-hole keeps its own certificate. With `--compatibility-mode`, FTL serves the non-critical compatibility chain while the strict intermediate stays critical. `--strict-mode` was refused by FTL and rolled back, and FTL kept serving the previous certificate. Measured DNS gaps: 1.5 s for the first deployment (FTL's own restart), 2.0 s and 1.9 s for service restarts. FTL development vDev-33ad755 (OpenSSL 4.0.0) serves strict chains.
- 2026-12-01, integration run 46678665648 (all 12 jobs green), CI run 46678665892:
  - real v1.1.2 → 2.0 migration on Lighttpd (Pi-hole 5 layout): adoption changes nothing; a forced renewal keeps v1's block byte for byte;
  - after both real migrations, the move to the new hierarchy: Lighttpd ends up strict, and Pi-hole FTL lands in compatibility mode with explicit approval (activation stops without it);
  - Lighttpd new installation, including the rollback when port 443 is taken;
  - measured DNS gaps on Pi-hole 6: 2.2 s for a renewal, 1.5 s for the move (FTL's own restart);
  - findings fixed on the way: v1's first-install block layout was treated as drift; v1 itself restarts FTL about 60 s after FTL's own restart, measured on its install.

- 2026-12-01, integration run 46687764324: install.ps1 under Windows PowerShell 5.1 and 7, including `--update` replacing the running executable; install.sh on macOS with LibreSSL and with lh-verify; real launchd daemon and Windows Task Scheduler task created and removed; all service and migration jobs green.

- 2026-12-01, CI run 46740363610 and integration run 46740363368 (all 20 integration jobs green):
  - `/connect` in the pinned Playwright 1.65.1 image: Chromium 159.0.8154.6, Firefox 159.0 and WebKit 27.2 pass all 153 checks, including the network capture;
  - real AdGuard Home v1.0.0: API configuration with at most 0.2 s of DNS interruption, two forced renewals served without a restart (same MainPID), no-op renewal, doctor, purge warning;
  - real Nginx 1.24.0 (Ubuntu): the installation leaves the loaded configuration unchanged; renewal is a graceful reload (same master PID); with a broken configuration the renewal fails with the `nginx -t` error, the files are restored and the old certificate stays served; purge is refused while the snippet is included;
  - real Pi-hole 6: `--dns-record` adds a record next to an existing one (both answered by `dig`), FTL is not restarted, a second run changes nothing, a conflicting address is refused.
- 2026-12-02, Phase 5 regression: CI run 46748830823 (17 jobs, including unit and race tests on `ubuntu-24.04-arm` and unit tests on `windows-11-arm`) and integration run 46748830753 (21 jobs) green at `d51bb4a`:
  - v1.1.2's own `--update` read this repository's `local-https.sh` (VERSION 2.0.0) and ran this repository's `install.sh`, which verified the test-signed manifest with OpenSSL 3.0.13 and installed 2.0.0; v1's timer then ran 2.0, which adopted the installation with the same Root CA; 2.0's updater reports the release as current;
  - the multi-architecture Docker build produced static binaries for x86-64, aarch64, ARMv7 and ARMv6;
  - `--dns-record` without `--ip` chose the runner's real address (10.1.0.32), not the Docker bridge.
  - An earlier run stalled for over 20 minutes in the Technitium installer (external download); integration jobs now have a 30-minute limit.
- 2026-12-01, CI findings fixed on the way: `go run staticcheck` with GOOS=js built staticcheck for WebAssembly; Playwright's `request.allHeaders()` never resolved in WebKit for some requests (now bounded); WebKit did not report `load` for a second page in one context; apt stalled while installing browser packages on the runner (the job now uses the official image); a `| grep -q` under pipefail (SIGPIPE).

## How to resume

1. Read this file and the newest ADRs.
2. Run `go test ./...` locally (Go is on PATH at `C:\Program Files\Go\bin`).
3. Continue with the first unchecked item of the current phase.
