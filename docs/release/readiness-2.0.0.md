# Release readiness: Local HTTPS 2.0.0

- Date: 2026-12-01
- Code: `luizbizzio/lh2` main (commit and CI runs in the evidence table)
- Verdict: **ready for a pre-release (`v2.0.0-beta.1`) once the maintainer
  actions below are done; not yet ready to be marked stable.** All nine
  criteria are met in code and CI. What is missing are steps only the
  maintainer can take (real signing keys, phone tests, publishing), each of
  which needs approval.

Nothing has been published: no tag, release, container image or website
deploy. The original repository has not been changed.

**Update 2026-12-02.** An external static review (154 finding IDs) was
triaged before the beta: the release blockers, every confirmed bug that could
lose data, corrupt state irreversibly or weaken security, and the small
confirmed bugs were fixed with regression tests; the rest is scheduled before
the stable release. Details and the status of every ID:
[review-2.0-triage.md](../security/review-2.0-triage.md). Notable behaviour
changes: a beta is installed only when chosen explicitly
(`LOCAL_HTTPS_VERSION=2.0.0-beta.1`), and a damaged compromise ledger now
stops renewals until `--repair-ledger` imports a proven copy.

## The nine acceptance criteria

| # | Criterion (short) | Status | Evidence |
|---|---|---|---|
| 1 | Existing features preserved, or an approved compatibility decision documented | **Met** | The v1 feature list (plan §2) is covered: every 1.x flag, environment variable and exit code (`TestVersionAndHelpCompatibility` and the CLI tests). Deliberate changes, each documented: new key per renewal for migrated installs (ADR 0003); temporary IPv6 addresses ignored; Pi-hole FTL in compatibility mode only with approval (ADR 0012, maintainer decision); `--purge-certs` no longer leaves services pointing at deleted files |
| 2 | Offline issuance and renewal, no OpenSSL binary, no public domain | **Met** | CI check that non-test code never runs `openssl`; TLS handshake proof without OpenSSL (Phase 1); the Docker image (`scratch`, no OpenSSL) installs and renews in CI; all services use private names such as `pi.hole` and `*.home.arpa` |
| 3 | Existing installations migrate without silent trust-anchor replacement, service breakage or lost data | **Met** | Real v1.1.2 to 2.0 on Pi-hole 6 and on Lighttpd, including a crash in the middle of a deployment; 1.x's own `--update` into a signed 2.0.0 (`migration-v1-update.sh`); same Root CA fingerprint, v1 files byte for byte, no service restart during adoption. A new root only through the explicit `--new-hierarchy` |
| 4 | Independent leaf keys, documented root/intermediate design, reliable chain verification, meaningful recovery | **Met** | ADRs 0002, 0004, 0011, 0012; a key per service and per renewal; chains checked by Go, OpenSSL, NSS, .NET (Windows and Linux), macOS Security and three browser engines; `--recover` for certificates, intermediate and root, with a ledger that refuses compromised material in rollback and restore |
| 5 | Renewal and deployment idempotent, safe on failure, no unnecessary restarts | **Met** | No-op renewals checked by process ID on Pi-hole, Technitium, AdGuard Home and Nginx; rollback tests (Lighttpd port taken, FTL refusing strict chains, `nginx -t` failure, FTL unable to read the file); crash recovery at five points; restart window for disruptive restarts |
| 6 | Installers pick the right binary, verify authenticity, preserve state; platforms documented | **Met in code and fixtures; blocked on real keys** | Installer end-to-end tests on Linux (glibc, Alpine/BusyBox), macOS and Windows (PowerShell 5.1 and 7): good, older, tampered signature, tampered binary, tampered helper, no hash tool, downgrade. [Support matrix](../compatibility/support-matrix.md). The real release keys are embedded (2026-12-02); `lh-verify` is not pinned yet (action 2) |
| 7 | Website optional, static, transparent, no private keys, no claimed automatic trust; `/connect` works from a link or a file | **Met in CI; phones pending** | 153 checks in Chromium, Firefox and WebKit, including a network capture that shows no transmission; file import; private keys refused; CSP; `tools/site/build.sh` scan. Pages: `/`, `/install`, `/docs`, `/security`, `/compatibility`, `/connect`. **Not yet checked on a real iPhone or Android** (action 3) |
| 8 | Tests pass for verified platforms; untested or deferred features marked | **Met** | CI and integration runs below; [support matrix](../compatibility/support-matrix.md) separates built, core-tested, scheduler-tested and integration-tested; deferred features in ADR 0009 (remote management, dashboard, hardware keys); phones and FreeBSD at runtime marked untested |
| 9 | Readable, licensed, reviewed for common security errors, documented; no stubs presented as finished | **Met** | MPL-2.0 headers; gofmt, vet, staticcheck, govulncheck, shellcheck in CI; [self-review](../security/self-review-2.0.md) (not an independent audit); no TODO stubs; user docs (README, `docs/`, website) |

## Maintainer actions before a release (each needs your approval)

1. **Release keys** (done 2026-12-02: primary `47d699dbd433a704`, backup
   `c5cb32e00128b9a6`). Generate the primary and backup signing keys offline
   (`go run ./tools/releasesign keygen`, see [signing.md](signing.md)), commit
   only the `.pub.pem` files to `internal/release/keys/`, and run
   `go run ./tools/releasesign embed`. CI then checks the installers carry
   them.
2. **`lh-verify-v1`** (done 2026-12-02: published on lh2 and verified,
   [lh-verify.md](lh-verify.md)). Publish the same files in the original
   repository at the final integration.
3. **Phones.** Run [device-checklist.md](../compatibility/device-checklist.md)
   on an iPhone or iPad and an Android phone: name constraints with
   `local-https --selftest-server`, and the `/connect` flow. Record the results
   in the support matrix.
4. **Pre-release.** Run the release workflow for `2.0.0-beta.1`, rebuild and
   compare locally, sign, and publish it on lh2 as a pre-release for testers.
   1.x users are not affected: their `--update` only accepts `X.Y.Z` versions
   from the original repository.
5. **Decide** the 1.x support statement in [SECURITY.md](../../SECURITY.md)
   (now: "please update").
6. **Final integration** into the original repository:
   [final-integration.md](final-integration.md). This is when existing users
   get 2.0.

## Known limits that do not block 2.0.0

- **Hardware.** ARMv7 and ARMv6 run only under emulation (QEMU); a test on a
  real Raspberry Pi is recommended before saying more than "built and
  emulated".
- **Platforms not run.** FreeBSD and macOS on Intel are built but not run. Linux
  and Windows on arm64 run the unit tests on GitHub's arm64 runners.
- **Services.** Proxmox VE, Jellyfin, Grafana, Cockpit, OpenMediaVault, Portainer
  and Home Assistant are not integrated; manual certificates work for them.
- **DNS records.** Local DNS records are automated for Pi-hole 6 only.
- **Revocation.** No CRL is published: browsers do not check private-CA
  revocation without a reachable distribution point (ADR 0009). Short
  lifetimes and the ledger are the mitigation.
- **QR codes.** Not shipped (ADR 0008): the link is too dense for a reliable
  scan.
- **Older Technitium.** Technitium older than v15 is best effort.

## Evidence

| What | Where |
|---|---|
| CI, 17 jobs green: lint, vet, staticcheck, govulncheck; tests on Linux, Windows, macOS, Linux arm64 and Windows arm64; race; cross-compile; website in three engines | run 46748830823 (commit `d51bb4a`) |
| Integration, 21 jobs green on disposable VMs: Pi-hole 6 (both modes, DNS record), Pi-hole FTL stable and development, Lighttpd, Technitium, AdGuard Home, Nginx, v1.1.2 migrations (Pi-hole 6, Lighttpd), v1.1.2's own `--update`, installers (Linux, macOS, Windows), launchd, Task Scheduler, root and ACL modes, resources, Docker (multi-architecture), browsers (Linux, Windows, macOS) | run 46748830753 (commit `d51bb4a`) |
| Development record and earlier evidence | [PROGRESS.md](../dev/PROGRESS.md) |
