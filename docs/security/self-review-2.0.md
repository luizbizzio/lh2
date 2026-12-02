# Security self-review for 2.0.0

This is the project's own review, done during development with automated
tooling and by reading the code. **It is not an independent security audit**,
and nothing here claims one.

- Date: 2026-12-01
- Code: `luizbizzio/lh2` at commit `ccc6b17` and later
- Threat model: [threat-model.md](threat-model.md)

## How it was reviewed

1. **Automated checks on every push** (`.github/workflows/ci.yml`):
   - gofmt, `go vet` (also for the WebAssembly build) and staticcheck 0.8.2 on
     Linux, Windows, macOS and FreeBSD;
   - govulncheck 1.10.0;
   - a check that non-test code never runs `openssl`;
   - shellcheck on the installers and test scripts;
   - the PowerShell parser on `install.ps1`;
   - a check that the release keys embedded in the installers match the binary.
2. **Code review** (`/code-review`, high effort) over the whole tree, focused on
   the newest code. It found 8 issues, and all 8 are fixed in `ccc6b17`
   (table below).
3. **Pattern search** for common errors across all non-test code, with the
   results below.
4. **Behaviour under attack**, covered by tests that run in CI (listed per
   area below).

## Findings of this review

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | important | `--dns-record` without `--ip` called an unset test hook (nil function) | Reads the real interfaces; covered by a test that leaves the hook unset |
| 2 | important | `--dns-record` could choose a Docker or VM bridge address | Bridges skipped; trusted prefixes preferred; asks for `--ip` when several addresses remain; checked on a real runner with `docker0` |
| 3 | important | `--purge-certs` relied on `nginx -T` running to see whether Nginx used the snippet | The purge is refused when that cannot be checked |
| 4 | important | An AdGuard Home YAML file that could not be read completely gave partial settings | Now an error; the size limit is 16 MiB |
| 5 | minor | AdGuard Home started with `-c` elsewhere was reported with a misleading error | The configuration path is read from the service |
| 6 | minor | The DNS record check could be answered from `/etc/hosts` | Asks Pi-hole directly (`deploy.LookupA`) |
| 7 | minor | The fallback restart of AdGuard Home ignored the restart window | AdGuard Home renewals follow the restart window |
| 8 | minor | The HTTPS port check only probed loopback | Also detects ports bound to a single address |

Pre-beta hardening (2026-12-02) found and fixed three more:

| # | Severity | Finding | Fix |
|---|---|---|---|
| 9 | minor | Fuzzing: the DER to P1363 signature conversion panicked on oversized values (only our own signatures reach it today) | Values are bounded by the P-256 order; the crashing input is kept as a regression case |
| 10 | hardening | `install.sh` reads the signed manifest line by line, while Go and PowerShell parse it as JSON. A validly signed but non-canonical manifest (duplicate keys, another layout) could be read differently | Only the exact canonical bytes are accepted (`ErrNotCanonical`) |
| 11 | minor | `install.sh` passed `lh-verify` key paths through word splitting (it failed closed with spaces) | One call per key, quoted |

GitHub CodeQL (2026-12-02) reported six high-severity alerts, and a seventh
after the first fix. All are fixed in code, not dismissed or suppressed:

| CodeQL | Rule | What it was | Fix | Regression test |
|---|---|---|---|---|
| #1, #2, #7 | go/incorrect-integer-conversion | `keystore` compared owners with `uint32(spec.UID)`. IDs from `strconv.Atoi` (passwd lookups, `SUDO_UID`) were unbounded: on 64-bit, 2^32 would truncate to 0 (root); on 32-bit ARM, IDs above 2^31-1 cannot be represented. #7 came from the first fix, whose bound (`uint64(v) > math.MaxInt`) CodeQL could not relate to the conversion | New `internal/ids`: every conversion is bounded by `math.MaxInt32`, so it is exact on 32-bit and 64-bit builds alike. IDs from 2^31 up are refused everywhere (many tools treat uid_t as signed; systemd advises against that range). Comparisons widen instead of narrowing, and every keystore entry point validates IDs before touching a file | `internal/ids` tests; `TestRefusesOutOfRangeOwners`; the whole suite also runs as 32-bit (GOARCH=386) in CI |
| #3 | go/disabled-certificate-check | `CheckTLSChain` skipped Go's verification and verified the chain by hand without a name; only v1 adoption used it, to tell whether Technitium serves v1's certificate | Removed. Adoption now uses the standard check (`CheckTLS`: chain and name) with a name taken from v1's own server certificate | `TestCheckAndWait`, `TestCheckTLSRefusesSelfSigned` |
| #4 | go/disabled-certificate-check | `ServedFingerprint` compared an unverified certificate's fingerprint while Pi-hole FTL restarts itself (a progress signal; the verified health check ran afterwards) | Removed. FTL gets the Root CA and recognises its new certificate only through a verified handshake; without the root it falls back to a service restart | `TestServingVerifiesTheChain` (right fingerprint over an untrusted chain is refused), `TestFTLUsesItsOwnRestart` |
| #5, #6 | go/path-injection | `tools/sitepreview` (a test server for the website, never shipped) joined the URL path to the site directory; `path.Clean` stopped `..`, but a symbolic link inside the site could point outside it | Files are opened through `os.OpenRoot`, which refuses `..` and symbolic links leaving the directory | `TestStaysInsideTheSite` (traversal, file and directory links to outside, dotfiles, `_headers`) |

While on it, Technitium's HTTPS API client, which CodeQL had not flagged,
stopped pinning our CA without a name check. It now uses Go's standard
verification with the installation's domain. The only remaining place that
can turn verification off is v1's explicit opt-in,
`LOCAL_HTTPS_TECH_INSECURE_TLS=1`: it applies to loopback only, prints a
warning, and is kept so that 1.x automation keeps working.
`TestNoDisabledCertificateChecks` fails if any other occurrence appears.

Earlier phases found and fixed other problems, listed with their dates in
[PROGRESS.md](../dev/PROGRESS.md). Examples: `--recover --intermediate` now
reissues every certificate, and v1's first-install Lighttpd block is no
longer treated as drift.

## Checklist

| Area | Result | Evidence |
|---|---|---|
| No shell interpretation | **Pass.** No `sh -c` and no direct `exec.Command` outside `internal/execx`, which takes argv only, resolves commands in trusted directories and uses a minimal environment. Reload commands with shell syntax are refused. | grep; `TestEndToEndStandard` ("shell syntax") |
| TLS verification | **Pass.** `InsecureSkipVerify` appears only where a `VerifyPeerCertificate` against our own root replaces it (health checks, the Technitium API), in `ServedFingerprint` (compares fingerprints, no trust), and with v1's explicit `LOCAL_HTTPS_TECH_INSECURE_TLS`, which is limited to loopback. | `internal/deploy/health.go`, `internal/integrations/technitium/api.go` |
| Credentials | **Pass.** Technitium and AdGuard Home passwords are used for one run, never stored, sent only to loopback addresses, and redirects are refused. Secrets use a redacting type; `Reveal()` is called only where the value is handed to a library or API. | grep `Reveal()`; `TestClientRefusesUnsafeAddresses`; integration tests check `config.json` |
| Randomness | **Pass.** Only `crypto/rand`; `math/rand` is not imported. | grep |
| File writes | **Pass.** Keys and certificates go through `keystore.WriteFileAtomic`: O_EXCL temporary file, permissions before content, fsync, rename, symlinks refused, unsafe parent directories refused, protected ACLs on Windows. The other `os.OpenFile` calls (lock file, the updater's new binary) use O_EXCL or O_NOFOLLOW. | keystore tests, root-permission and ACL integration jobs |
| Backup archives | **Pass.** The manifest is read first. Entry names come from a fixed allowlist mapped to fixed destinations (no paths are taken from the archive). Size and checksum are checked per entry; duplicate or unexpected entries are refused. scrypt work factor is bounded on read (at most 2^20). | `internal/backup` tests: wrong password, corruption, truncation, path-traversal names, interrupted restore |
| Compromised material | **Pass.** The ledger is hash-chained; on restore it is merged as a union and fails closed; ledger-listed material is refused with no override. | ledger and restore tests |
| Release authenticity (fuzzing, tampering, rotation) | **Pass.** The manifest parser and the signature conversion are fuzzed in CI. Tests cover manifests, signatures and binaries changed after signing, a garbage signature, a signature moved between releases, replay of an older signed release, a release signed by an untrusted key, and recovery from a compromised primary key (backup-signed release, revoked key refused) in Go, `install.sh` and `install.ps1`. The manifest signature (ECDSA P-256) is verified against keys built into the binary and installers before use. Size and SHA-256 are checked, downgrades refused, and only https (or loopback for tests) is allowed, redirects included. | `internal/release`, `internal/updater` tests; installer end-to-end tests with tampered signature, binary and helper |
| Name constraints | **Pass, with documented limits.** The issuance policy rejects out-of-scope names independently of X.509. Clients enforce constraints in tests (Go, OpenSSL, NSS, .NET, macOS, Chromium, Firefox, WebKit). The root key is not limited by them; the docs say so. | [name-constraints.md](../compatibility/name-constraints.md), [root-key.md](root-key.md) |
| `/connect` page | **Pass.** No `innerHTML` or `eval`; DOM written with `textContent` only; Trusted Types enforced by CSP; downloads built locally. A network capture in three engines shows no transmission. | `tests/browser/connect.mjs` (153 checks) |
| Website build | **Pass.** No external scripts, styles or fonts; the build fails on external resources or network APIs. | `tools/site/build.sh` |
| Logging and reports | **Pass.** No key or password is printed by default. `--doctor --report` masks names and addresses. `--print-pfx-pass` needs root and prints only on request. A generated backup passphrase is shown once, by design. | doctor tests |
| Dependencies | **Pass.** Four direct Go modules (age, go-pkcs12, x/sys, x/term) and two indirect ones (x/crypto, filippo.io/hpke), all BSD-3-Clause; govulncheck reports none; CI actions are pinned by commit SHA; the Docker base image and the Playwright CI image are pinned by digest. | [dependencies.md](../dependencies.md) |

## What this review does not cover

- **A compromised host.** Root on the host can read every software-held key.
  The threat model says so; an offline root reduces this risk for the root
  key only.
- **Hardware attacks, side channels, and the Go standard library itself.**
- **Real phones.** Name-constraint enforcement and `/connect` on iOS and
  Android need the manual device checklist.
- **Services and versions without a CI job.** See
  [support-matrix.md](../compatibility/support-matrix.md).
- **FreeBSD at runtime.** It builds and its paths are implemented, but no
  FreeBSD runner exists yet.
