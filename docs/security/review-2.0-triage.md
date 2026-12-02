# Triage of the consolidated static review (2026-12-02)

An external, AI-made static review of commit `7ee34a4` listed 154 finding IDs
(R1-01 to R138-01, plus coverage notes in Reviews 69-142). It was not an
independent audit and ran no project code. This page records what was done
with each finding before `2.0.0-beta.1`.

About 60 findings were checked line by line against the code. Every factual
claim checked was correct; several severities were too high (see the end of
this page). The rest were sorted by what their own description says.

**Rule for the beta.** Fixed before the beta: the release blockers, every
confirmed bug that can lose data, corrupt state irreversibly or weaken
security, and small confirmed bugs. Each fix has a regression test (most are
in `internal/cli/cli_prebeta_test.go`; the others are named below). The rest
is scheduled before the stable 2.0.0.

## Fixed before the beta

### Batch A: installers and updates (commit `289c86b`)

| ID | Fix | Test |
|---|---|---|
| R2-01 | Installers accept 2.0.0 pre-releases, only when chosen with `LOCAL_HTTPS_VERSION`/`-Version`; a pre-release found without that is refused. `--update` takes one only with an explicit `LOCAL_HTTPS_RELEASE_BASE`. | installer e2e (beta fixtures), `TestPrereleaseNeedsExplicitBase` |
| R2-02 | SemVer pre-release ordering (`beta.2 < beta.10`) in Go, `install.sh` and `install.ps1`. | `TestCompareVersions`, `tests/installer/version-order.{sh,ps1}` (dash, bash, BusyBox, macOS, PowerShell 5.1/7) |
| R20-01 | The signed manifest must be for exactly the requested version. | installer e2e |
| R2-03 | The new binary runs before anything is replaced; the old one is kept as `.bak` and put back if the post-swap check fails. | installer e2e (`broken` fixture) |
| R2-04 | On Unix the updater links the backup and replaces the binary by atomic rename; the update runs under the global lock (batch D). | updater tests, `TestMutatingCommandsTakeTheLock` |
| R10-02 | The UAC relaunch forwards `-Version` and `-ReleaseBase`, quoted. | `version-order.ps1` (quoting) |
| R17-06 | The previous binary is removed only after a successful renewal. | `TestUpdateBackupKeptUntilSuccessfulRenewal`, installer e2e |

### Batch B: security and regressions (commit `8f9bbe1`)

| ID | Fix | Test |
|---|---|---|
| R22-01 | Tailscale fallback directories are per OS; relative search directories are ignored (a Windows path was a relative name on Unix, resolved from a root process's working directory). | `TestLookPathIgnoresRelativeExtraDirs`, `TestTailscaleExtraDirsAreAbsolutePerOS` |
| R3-03 | The Technitium API client never follows a redirect (a 307/308 resends the login form). | `TestAPIDoesNotFollowRedirects` |
| R19-04 | The SYSTEM task XML is staged in a private directory, not the administrator's `%TEMP%`. | `TestTaskXMLStagedInProtectedDir`, `TestRealTaskScheduler` |
| R12-01 | Creating or rotating a migrated v1 install's PFX password no longer sets `/etc/ssl/servercerts` to 0700. | `TestLegacyPFXRotationKeepsSharedDirectory` |
| R7-02 | `--rotate-pfx-pass` logs in to Technitium before changing anything, and restores the old password and PFX if a later step fails. | `TestPFXRotationLogsInBeforeChangingAnything` |
| R3-01 | An incomplete rollback keeps its journal and snapshot; the next run retries it. | `TestIncompleteRollbackKeepsRecoveryData` |
| R32-01 | A failed Lighttpd restart counts as attempted, so the rollback restarts it. | `TestLighttpdFailedRestartCountsAsApplied` |
| R14-02 | The clock is checked before the issuer can renew the intermediate. | `TestClockCheckedBeforeCAWrites` |
| R21-02 | DNS answering before an AdGuard/Technitium restart and not after it fails the deployment. | `TestRestartDNSService` |
| R6-01, R6-02, R28-02, R30-01, Review 108 | Uninstall holds the lock and keeps the lock file, removes the schedule on every OS, unhooks services before a purge and stops if that fails, exits 1 when incomplete. `--dry-run` is refused by commands without one. | `TestUninstallSafety` |
| R31-01 | Nginx purge protection reads the files `nginx -T` loaded (wildcards). | `TestIncludes` |
| R65-01 | Docs and the approval prompt say that DNS name constraints include subdomains. | (documentation) |
| R1-01 | Activation of the new hierarchy deletes the v1 root key copy in the pre-migration snapshot. | `TestMoveV1ToNewHierarchy` |

### Batch C: ledger and small fixes (commit `d44ba98`)

| ID | Fix | Test |
|---|---|---|
| R18-03 | New `--repair-ledger FILE` (a ledger or a backup): accepts only a copy containing the heads recorded in the anchor and the state; no override. | `TestLedgerFailClosedAndRepair` |
| R9-02 | A damaged ledger stops renewal (fail closed); dry runs, status and doctor keep working. | `TestLedgerFailClosedAndRepair` |
| R60-01 | `--restore --ledger` with a missing file is an error. | `TestLedgerFailClosedAndRepair`, `TestMalformedHeadsAndMissingFile` |
| R18-04, R81-01, Review 132 | Malformed ledger heads and journal entries are parse errors. | `TestParseRejectsMalformedHeadsAndJournal`, `TestMalformedHeadsAndMissingFile` |
| R53-01 | Old-root fingerprints keep their digits. | `TestColonHex` |
| R105-01, Review 114 | EOF, read errors and five invalid answers never confirm. | `TestConfirmFailsClosed` |
| R28-01, R15-01, R35-01 | Corrupt state/config is reported; `--renew` validates `--only` before saving `--domain`. | `TestCorruptFilesAndInvalidRequests` |
| R33-01 | `--doctor --report --json` is masked. | `TestDoctor...` (cli_backup_test) |
| R17-04 | `--restore --dry-run` reports an interrupted restore and changes nothing. | `TestInterruptedRestoreIsRolledBack` |
| R11-01, R91-01 | `--dns-record --ip` is IPv4 only (IPv6 could not be verified) and normalized first. | `TestDNSRecordAddressRules` |
| R87-01 | Health address port 0 is refused. | `TestHealthAddressPorts` |
| R63-01, R10-03 | A "v1" schedule that is not on the host is replaced; a failed schedule makes `--install`/`--restore` exit 1. | `TestSchedulerRepairAndFailure` |

### Batch D items moved before the beta (commit `bb7d02e`)

Re-evaluated: these can lose data, corrupt state irreversibly or weaken
security.

| ID | Fix | Test |
|---|---|---|
| R8-01, R8-02 | Every state-changing command runs under the global lock (re-entrant within the process). | `TestMutatingCommandsTakeTheLock` |
| R9-03 | Renewal rolls back an interrupted restore first. | `TestRenewRollsBackInterruptedRestoreFirst` |
| R13-02 | Recovery never commits a candidate recorded as compromised. | `TestRecoveryDoesNotCommitCompromisedCandidate` |
| R17-01 | `--recover --intermediate` reissues every certificate it signed. | `TestIntermediateRecoveryReissuesEveryCertificate` |
| R56-01 | `--remove-cert` refuses during an interrupted deployment and drops the ID's journal and failures. | `TestRemoveCertWithPendingState` |
| R16-01, Review 127 | Restore checks every intermediate key slot (orphans, lines without a pointer). | `TestPlanRestoreChecksEveryCAKey` |
| R16-02 | `--exclude-root` leaves out both hierarchies' root keys. | `TestBackupExcludeRootCoversBothHierarchies` |
| R16-05 | Backup collection fails on unreadable files. | `TestCollectReportsUnreadableDirectories` |
| R18-05 | `--recover --all` records the keys of removed certificates. | `TestRecoverAllRecordsRemovedCertificates` |
| R115-01 | New backup files sync their directory. | `TestCreateNewFileSyncsDirectory` |
| R83-01 | Configuring one integration skips only that one; other consumers of a shared v1 certificate are still reloaded. | `TestWithoutKindKeepsOtherServices` |
| R17-02 | A root recovery interrupted after retiring the old CA can be finished by running it again. | `TestInterruptedRootRecoveryResumes` |

### Documentation only (R10-01, R100-01)

The `/connect` page, `--connect` and the device self-test told users to
compare the fingerprint shown **by the page**, which a changed page can fake.
They now say to compare the fingerprint the device shows for the certificate
it actually received.

## Scheduled before the stable 2.0.0

None of these can lose data or keys silently, corrupt state beyond the
documented recovery, or weaken a security boundary in a supported default
setup; most are reliability, diagnostics or hardening.

- **Partial setup and service handling:** R7-01, R12-02, R42-01 (setup
  retries), R21-01, R21-03, R14-03 and Review 89 (health semantics), R41-01
  and Review 93 (permission-only rollback), R43-01, R44-01, R46-01, R47-01
  and Review 98, R76-01, R77-01, R111-01, Review 113.
- **Transactions and recovery hardening:** R3-02, R9-01, R39-01, R45-01,
  R50-01, R51-01 and Review 109, R52-01, R54-01, R57-01, R58-01 and
  Review 84, R61-01, R70-01, R71-01, R121-01, R125-01, Reviews 74, 117, 118,
  123, 124, 126.
- **Compromise inventory and issuer checks:** R13-01, R14-01, R15-02, R16-03,
  R16-06 and Review 104, R17-03, R24-01, R40-01, R48-01, R72-01, R85-01,
  R86-01, R106-01, R122-01, R25-01 (public root copy compared with the CA's).
- **Diagnostics and UX:** R16-04, R17-05 and Review 79, R19-01, R38-01 and
  Reviews 107, 119, R49-01, R64-01, R78-01, R80-01, R82-01, R101-01, R110-01,
  Review 112.
- **Network identity:** R22-02, R22-03, R22-04, R95-01, R96-01, R97-01,
  Reviews 88, 102, 103.
- **Persistence and backup limits:** R18-01, R18-02, R20-04, R27-01 and
  Review 129, R34-01 and Review 130, R59-01, R128-01 and Review 142,
  R131-01 and Review 136, R138-01 and Review 141, R137-01, Reviews 139, 140.
- **Platform and privilege boundaries (conditional, need an attacker with
  local write access first):** R5-01, R5-02, R8-03, R19-02 and Review 92,
  R19-03, R62-01, R75-01, R90-01, R134-01 and Review 135, Review 116.
- **Release tooling:** none left for the beta; see "Release tooling
  decisions" below (R20-03 keeps a documented limit).
- **Other:** R4-01 (schedule vs `check_interval`), R11-02, R23-01, R23-02,
  R23-03, R24-02, R24-03, R26-01, R26-02, R36-01, R37-01, R55-01, R66-01,
  R68-01, R73-01, Reviews 94, 99.

## Final validation before the beta

### R17-02 for migrated v1 installations

A root recovery of a migrated installation touches only `rootCA.crt` and
`rootCA.key`. The recovery records the old root in the ledger first, then
deletes the old key, writes the new key and writes the new certificate.
`LoadRoot` reads only the certificate, so running `--recover --root` again
resumes at any of those points: the old root is recorded once (duplicates
are ignored), the leftover key is replaced, and nothing can be issued from
the old root in between (renewal refuses it). No code change was needed;
`TestInterruptedLegacyRootRecoveryResumes` covers both interruption points
and a renewal afterwards. For the new hierarchy the resume support was added
earlier (`TestInterruptedRootRecoveryResumes`).

### Ledger repair and fail-closed

`TestRepairLedgerKeepsEveryRecord` shows that `--repair-ledger` refuses an
older copy and a divergent copy (same length, different record), accepts a
copy that extends the recorded ledger and keeps every record, repairs a
ledger file that disappeared, and refuses everything when the anchor itself
is damaged. The way out when nothing can be proven (purge, then install
again) is tested with a damaged ledger and anchor. The fail-closed state is
therefore never a dead end: a certificate already deployed keeps working for
their own expiration date (anywhere from hours to 7 days on a new installation, to 40 days on a migrated v1; `--status` shows it), and the repair needs
only a copy at least as new as the recorded heads. A run that stopped after writing a
ledger record and before writing the anchor and the state leaves those heads
behind while the ledger itself, intact, still blocks the material; the next
renewal now brings the anchor up (`SyncAnchor`), and
`TestInterruptedLedgerWriteIsClosedByNextRenewal` shows that, after it, a copy
without the newest record is refused. What remains is a second, independent
failure inside that window (the ledger file lost before any renewal runs).

### Do the regression tests fail without their fix?

Each critical fix was disabled, one at a time, and its test run
(`go test -run`). 52 mutations were applied; 10 did not compile at first and
were rewritten.

- **Caught on the development machine (Windows):** every test below failed
  when its fix was removed: R22-01 (both parts), R3-03, R7-02, R3-01, R32-01,
  R14-02, R21-02, R28-02 (with both locking layers removed), R6-01, R6-02,
  R30-01, R31-01, R1-01, R9-02, R18-03, R60-01, R18-04 (ledger and state),
  R53-01, R105-01, R28-01, R15-01, R35-01, R33-01, R17-04, R91-01, R87-01,
  R63-01, R10-03, R8-01 (and dry runs taking no lock), R9-03, R13-02, R17-01,
  R56-01 (both parts), R16-01, R16-02, R18-05, R115-01, R83-01, R17-02,
  R2-01, R2-02 (Go and `install.sh`), R17-06, R29-01 (both parts), R19-04.
- **Caught on Linux CI** (their assertions are Unix-only, so they pass on
  Windows): R12-01 and R16-05. A throwaway branch with only those two fixes
  disabled failed `Test (ubuntu-latest)` on exactly
  `TestLegacyPFXRotationKeepsSharedDirectory` and
  `TestCollectReportsUnreadableDirectories`; the branch was deleted.
- **A gap found and closed:** the first test for R19-04 passed an explicit
  directory and so passed even with the production default reverted to the
  user's temporary directory. The default is now a method with its own test
  (`TestWindowsDefaultStagingIsNotTemp`), which fails without the fix.
- **Not mutation-tested:** the installers' own branches (pre-release refused,
  requested version must match, a binary that does not run) are covered by the
  end-to-end tests on Linux, macOS and Windows CI, which passed, but were not
  run with the fix disabled (they need a disposable VM). The UAC parameter
  forwarding of `install.ps1` (R10-02) cannot be tested without a real UAC
  prompt; only its quoting function is. The Unix no-gap swap of the updater
  (R2-04) has no test of the "no moment without an executable" property.

### Release tooling decisions

| ID | Decision |
|---|---|
| R20-02 | Closed for the beta. The installers parse the manifest more loosely than Go, but only a validly signed manifest reaches them, and the only signer is `releasesign manifest`, which writes the canonical form (Go's parser refuses anything else). A malformed or duplicated asset line makes the shell installer stop (the name, size and hash checks fail). The installers' end-to-end tests install manifests made by that tool. |
| R20-03 | Partly fixed. The `wget` fallback (BusyBox) now has the same 600 s timeout as `curl`. Not changed: it has no size limit while downloading (curl has 256 MiB), and PowerShell reads the manifest and signature without a bound. The size is checked against the signed manifest afterwards, so this is a resource limit for a hostile server or network, not an integrity problem. Scheduled before the stable release. |
| R29-01 | Fixed. `releasesign manifest -all` (used by `build.sh`) fails when a binary is missing, and `releasesign verify -dir DIR -all` rehashes the ten binaries against the signed manifest and refuses a missing, changed or extra file. The signing procedure uses it. The installers already refuse a binary that does not match the manifest, so this prevents publishing a wrong set, not an installation of one. |
| R67-01 | Fixed. `build.sh` and `build-helpers.sh` refuse ignored Go files and `go.work` (git ignores them, Go compiles them), and set `GOWORK=off`. The signing procedure's comparison with the CI build remains the main protection. The guard was tested with a real ignored `.go` file. |

## Severity corrections

- **R18-01** (High in the review): Low. Events in `state.json` are capped
  (`MaxEvents`), and reaching the 1/4/8 MiB read limits needs thousands of
  certificates or ledger records.
- **R21-03**: Pi-hole FTL serves one certificate file on every listener, so
  one listener with the right certificate and another with a wrong one does
  not happen within FTL. Only "unreachable versus failing" remains, Low.
- **R36-01**: cron does not act on exit codes and the error stays in the log.
  Low.
- **R2-04**: partly handled already (the updater tested the new binary and
  rolled back); the real gaps were the lock and the Unix swap window, both
  fixed.
- **R17-01**: the next scheduled run (within 12 h) already reissued the other
  certificates; fixed anyway.
- **Review 120**: rejected by the review itself; the existing sanitization
  stays.
