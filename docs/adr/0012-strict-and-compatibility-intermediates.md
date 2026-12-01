# ADR 0012: Strict mode by default, compatibility mode as an isolated opt-in

- Status: accepted (2026-12-01, maintainer decision)
- Amends: ADR 0002 (intermediate CA), ADR 0010 (name-constraint scope)

## Context
Pi-hole FTL v6 serves HTTPS through civetweb with mbedTLS. mbedTLS cannot
parse a certificate that carries a **critical** Name Constraints extension
(upstream [Mbed-TLS/mbedtls#8759](https://github.com/Mbed-TLS/mbedtls/issues/8759);
fix proposed in [#11027](https://github.com/Mbed-TLS/mbedtls/pull/11027), not
merged as of 2026-12-01). Verified on a real Pi-hole FTL v6.9 in CI
(`tests/integration/pihole-nc.sh`):
- with the intermediate's constraints marked critical, FTL logs "Error
  initializing SSL context" and stops serving HTTPS;
- with them marked non-critical, FTL serves the chain and it verifies.

mbedTLS **ignores** a non-critical Name Constraints extension. Every other
client we tested enforces the extension whether it is critical or not:
Chromium, Chrome, Edge, Firefox and WebKit on Linux, macOS and Windows; Go,
OpenSSL, NSS, .NET (Windows and Linux) and the macOS Security framework
(`docs/compatibility/name-constraints.md`). RFC 5280 requires CAs to mark the
extension critical; the CA/Browser Forum Baseline Requirements allow
non-critical for compatibility.

Pi-hole FTL's `development` branch replaced mbedTLS with OpenSSL
([pi-hole/FTL#2941](https://github.com/pi-hole/FTL/pull/2941), merged
2026-07-26). CI tests it: build vDev-33ad755 (OpenSSL 4.0.0) serves strict
chains, so a future FTL release should not need compatibility mode.

## Decision
Security comes first: the extension is never weakened globally because one
service has a limitation.

1. **Strict mode (default).** The host's intermediate CA keeps **critical**
   name constraints over the approved scope (ADR 0010). Every certificate uses
   it unless it is explicitly put in compatibility mode. Nothing ever
   downgrades silently.
2. **Compatibility mode (explicit opt-in, per certificate).**
   - A **separate** intermediate CA, signed by the same Root CA, with the name
     constraints marked **non-critical**. Its files are separate
     (`ca/compat-intermediate-<serial>.{crt,key}` and
     `ca/compat-intermediate.json`); the strict intermediate is never touched.
   - Its scope is as narrow as possible: exactly the DNS names of the
     certificates in compatibility mode (a DNS constraint also permits
     subdomains of each name) and each of their IP addresses as a single
     address (`/32`, `/128`), never whole prefixes. It is reissued when that
     set changes (root key online), so it never stays wider than needed.
   - Only certificates whose configuration says `"constraints":
     "compatibility"` use it.
   - Before enabling it, Local HTTPS explains the trade-off: clients that do
     not implement name constraints (such as mbedTLS-based clients) would not
     limit certificates issued by this intermediate if its key were stolen.
3. **Detection and approval.**
   - `--install` and `--configure` detect services that cannot load strict
     chains. Today that is Pi-hole FTL built with mbedTLS, recognised from
     `pihole-FTL -vv` or, failing that, a 6.x version.
   - Interactive runs ask for approval (default: no).
   - Non-interactive runs need an explicit option: `--compatibility-mode` or
     `LOCAL_HTTPS_COMPATIBILITY_MODE=1`. Without it, HTTPS for that service is
     skipped with an explanation, and the rest of the installation continues.
   - `--add-cert <id> --compatibility-mode` is the explicit opt-in for manual
     certificates.
   - The root never signs leaf certificates on the standard profile. Migrated
     v1 installations keep legacy-direct issuance (ADR 0002) and have no name
     constraints, so neither mode applies to them.
4. **Back to strict without re-trusting.**
   - `--configure --strict-mode` moves compatibility certificates back to
     the strict intermediate, under the same root, so devices need no change.
     It deploys immediately. If the service still cannot load the strict
     chain, the transactional deployment rolls back, the certificate stays in
     compatibility mode, and Local HTTPS says so.
   - When no certificate uses compatibility mode any more, the compatibility
     intermediate's key is deleted.
   - Modes never change automatically. `--status` and `--doctor` show the
     active mode, and `--doctor` says when a service no longer needs
     compatibility mode.
5. **Lifecycle parity.** The compatibility intermediate follows the strict
   one:
   - 1-year validity, renewal 60 days before expiry or when its scope
     changes;
   - `--renew-intermediate` and `--offline-root` (which renews intermediates
     with under 300 days left first) handle both;
   - compromise ledger checks before every use;
   - included in backups and checked on restore;
   - recorded and replaced by `--recover --intermediate` and `--recover --root`.

## Consequences
- A Pi-hole host in compatibility mode has two intermediates. If the
  compatibility key is stolen, the attacker can issue certificates only for the
  Pi-hole names and addresses. Every tested client rejects anything else; clients
  that ignore name constraints accept any name.
- If the strict intermediate's key is stolen, the impact is unchanged by
  compatibility mode.
- IP address changes on a compatibility certificate need a new compatibility
  intermediate. With the root key offline, the certificate cannot cover a new
  address until `--renew-intermediate --root-backup FILE` is run. Status and
  doctor say so.
- Tests cover both modes independently: issuance, isolation, renewal,
  migration back to strict (including a real rollback on FTL), backup, restore
  and recovery. CI also tracks FTL's development branch.
