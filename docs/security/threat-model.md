# Local HTTPS 2.0 threat model

Status: design baseline (Phase 0). It will be revised as features land; each
revision must keep the "what this does **not** protect" statements accurate.

## 1. System and trust boundaries

```
 client devices ── trust ──▶ Root CA certificate (installed once, by a human)
        │
        │ TLS (LAN / Tailscale)
        ▼
 managed services (Pi-hole FTL, Lighttpd, Technitium, manual targets)
        ▲ deploy (files + service config)            local-only
        │
 local-https binary (root/Administrator, short-lived runs; no listening port)
        │ reads/writes
        ▼
 /etc/local-https (CA + leaf keys, config)   /var/lib/local-https (state, ledger, snapshots)

 optional, outside the core:
   GitHub Releases ── signed manifest ──▶ installer / --update
   local-https.luizbizzio.com/connect (static page, runs only in the visitor's browser)
```

Trust boundaries:
1. **Client trust store** ↔ **Root CA**: the only thing that makes clients accept the certificates.
2. **Host root/Administrator** ↔ **everything on the host**: root can read every software-held key.
3. **Service accounts** (`pihole`, `dns-server`, `www-data`, …) ↔ **their own deployed key only** (new installs).
4. **LAN** ↔ **host**: local-https exposes no network service; it makes loopback connections only, for the Technitium API and TLS health checks.
5. **Release infrastructure** (GitHub, signing key) ↔ **installed binary**.
6. **Website** ↔ **visitor's browser**: the site is optional, and the core never depends on it.

## 2. Assets

| Asset | Sensitivity | Where |
|---|---|---|
| Root CA private key | Critical: whoever holds it can make clients trust certificates for **any** name | `/etc/local-https/ca/root.key` (new); `/etc/ssl/servercerts/rootCA.key` (migrated); offline backup |
| Intermediate CA private keys (new installs) | High: can issue for names and IPs inside its name constraints, on clients that enforce them | `/etc/local-https/ca/intermediate-<serial>.key` (strict); `/etc/local-https/ca/compat-intermediate-<serial>.key` (compatibility mode, only if opted in) |
| Leaf private keys | Medium: impersonate one service until the certificate expires | `/etc/local-https/private/…`, deployed copies |
| PFX passwords | Medium (protect the PFX at rest) | `/etc/local-https/private/secrets/` or `/etc/ssl/servercerts/.pfx-pass` |
| Technitium admin credentials | High (DNS server control) | Never stored; used in memory during configuration |
| Compromise ledger | Integrity-critical (prevents reuse of compromised material) | `/var/lib/local-https/compromise-ledger.json` and in backups |
| Backups | Same as their contents; encrypted | User-chosen location, off-host |
| Release signing key | Critical for every installation's update path | Maintainer-held, offline (ADR 0007) |

## 3. Threats, mitigations and residual risk

### 3.1 Stolen leaf key
- **Mitigations:**
  - an independent key per service (new installs);
  - a new key on every issuance (default);
  - short validity (7 days by default, renewed at 3 days; configurable from 1 to 90 days; 40 days on migrated installs);
  - `--recover` replaces it and records it in the ledger;
  - deployed copies are readable only by the owning service account.
- **Residual:** the attacker can impersonate that service until the certificate expires. Most clients do not check revocation for private CAs, and renewal does **not** invalidate older certificates. Copying a key is not detectable.

### 3.2 Stolen intermediate key (new hierarchy only)
A new installation has a **strict** intermediate (critical name constraints)
and, only if the administrator opted in, a separate **compatibility**
intermediate (non-critical name constraints, scoped to the DNS names, with
their subdomains, and the single addresses of the certificates that need it;
ADR 0012).
- **Mitigations:**
  - X.509 Name Constraints limit the strict intermediate to the approved local DNS names and trusted IP prefixes, and the compatibility intermediate to the DNS names and single addresses of its certificates. A DNS name constraint always includes the subdomains of the name (RFC 5280 has no exact-name form): a stolen compatibility key could still sign `anything.pi.hole` for a service named `pi.hole`;
  - the two intermediates have separate keys, so stealing one does not affect certificates issued by the other;
  - 1-year validity;
  - `--recover --intermediate` blocks further issuance with it, creates a new intermediate (needs the root) and reissues every leaf;
  - the ledger entry prevents reuse.
- **Residual:**
  - the attacker can issue certificates **within the constraints** until the intermediate expires;
  - clients that do not enforce name constraints would accept any name. For the strict intermediate, such clients reject the chain outright (the extension is critical); for the compatibility intermediate they ignore the extension (mbedTLS does). Enforcement is tested per client and documented in `docs/compatibility/name-constraints.md` and is **not** assumed universal;
  - revocation is not reliably checked, so replacing the root is the only complete recovery.

### 3.3 Stolen Root CA key
- **The intermediate's name constraints do NOT limit an attacker who holds the root key.** The root certificate itself has no name constraints (they are deliberately placed on the intermediate), so a root-key holder can:
  - mint a new **unconstrained** intermediate, or
  - sign leaf certificates directly,
  - for **any domain or IP address**, including public sites such as banking domains.
- This applies equally to new roots and to migrated v1 roots.
- **Mitigations:**
  - root-only 0600 file, never deployed to services or clients;
  - not needed for leaf renewal on new installs (only for intermediate issuance);
  - an easy encrypted root backup and a guided **offline-root** workflow that removes the key from the host after a verified backup;
  - recovery creates a new hierarchy and guides the user to remove the old root from every device;
  - the old root fingerprint is recorded in the ledger and can never be restored.
- **Residual:** every device that trusts the root will trust attacker-issued certificates for any site until a human removes the root from that device. There is no remote revocation of a trust anchor. **While the key is online, anyone with root on the host (section 3.5) has this capability.**

### 3.4 Compromised service account (e.g. `pihole`, `dns-server`, `www-data`)
- **Mitigations:** on new installs, deployment directories are `root:<service group>` 0750 and files 0640; each service can read only its own key, with no shared group.
- **Residual:** that service's own key is exposed (3.1). On migrated installs the v1 `certs` group is shared by design, so any member can read the shared `server.key`. Splitting it is an explicit opt-in.

### 3.5 Compromised host administrator / root
- **Mitigations:** none are possible on the host itself. Root can read any software-held key, use an online root key, alter the binary, and request signatures.
- **Residual:** full compromise of every key on the host, and of the root key while it is online. Recovery means rebuilding on a clean host, a new hierarchy, re-trusting it on clients, and rotating Technitium and Pi-hole credentials. TPM or hardware keys (future) would stop key *export* but not *misuse* by root.

### 3.6 Malicious LAN peer
- **Mitigations:**
  - local-https opens no listening socket and has no signing API (multi-server enrollment is deferred, and will require authenticated CSR enrollment if added);
  - the Technitium API is reached over loopback only;
  - TLS health checks verify against the local CA with an expected name;
  - nothing is fetched from the LAN.
- **Residual:** the peer can attack the managed services themselves, which is out of scope. DNS spoofing can redirect clients, but cannot produce a trusted certificate without a CA key.

### 3.7 Tampered installer or update
- **Mitigations:**
  - releases carry an ECDSA P-256 signed manifest (exact asset names, sizes, SHA-256, version);
  - the public key is embedded in the binary and the installers;
  - verification is **mandatory**: OpenSSL/LibreSSL, or the hash-pinned `lh-verify` helper on Unix, or .NET ECDsa on Windows;
  - downgrades are refused;
  - updates are explicit (no auto-update) and transactional with rollback;
  - the signing key stays off GitHub (ADR 0007).
- **Residual:** bootstrap trust is the installer script fetched over HTTPS from GitHub. Whoever can change that script (repository compromise) can change the embedded key. Documented safer path: download, inspect, verify with the published key fingerprint, then run.

### 3.8 Compromised public website
- **Mitigations:**
  - the site is static and optional; the CLI never depends on it;
  - `/connect` processes data only in the visitor's browser and the code never transmits the fragment, certificate bytes, fingerprint or anything derived from them;
  - CSP and other headers are defence in depth;
  - users are told to compare the fingerprint with the one printed by their own server terminal, both on the page and in the details their device shows for the certificate it actually downloaded (the page's own display is not independent: a changed page can show the right value and serve another file).
- **Residual:**
  - a malicious or compromised site can serve different JavaScript that shows a wrong fingerprint, swaps the certificate, or exfiltrates it;
  - **CSP does not prevent transmission**: `connect-src 'self'` still allows requests to the site's own origin, and navigation and downloads are not covered by connect-src;
  - the only real defence is comparing the fingerprint of the certificate the device actually received (as the operating system shows it) with the server terminal, or not using the website (CLI `--export-ca`).
  - The payload is a *public* certificate, so leaking it reveals only that the user runs Local HTTPS and the root's subject name.

### 3.9 Restoring compromised material (rollback, backup restore, offline root restore)
- **Mitigations:**
  - a hash-chained, append-only compromise ledger records key SPKI hashes, certificate serials and root fingerprints;
  - rollback snapshots, backup restores and `--online-root` all check the merged ledger (host ∪ backup) and **refuse ledger-listed material unconditionally, with no flag or confirmation override**;
  - snapshots holding a compromised key are deleted during `--recover`;
  - a tampered ledger (broken chain, or older than a recorded head) fails closed: nothing is issued, deployed, rolled back or restored until `--repair-ledger` imports a copy proven to contain every recorded head ([ledger-repair.md](ledger-repair.md)).
- **Residual:** if both the host and the ledger are lost and an old backup predates the compromise record, the software cannot know that material is compromised. Restore then shows fingerprints and dates and requires explicit confirmation, and the documentation tells users to run `--recover --all` after any suspected compromise.

### 3.10 Clock manipulation or skew
- **Mitigations:**
  - `NotBefore` is backdated 1 hour;
  - issuance is refused if the clock is earlier than the last recorded run or the binary's build time;
  - systemd units run after `time-sync.target`.
- **Residual:** clients with badly wrong clocks reject valid certificates; an attacker controlling NTP can delay renewals.

### 3.11 Local file attacks (symlinks, races, permissions)
- **Mitigations:**
  - managed paths are checked component by component (no symlinks; no group- or world-writable parents, except sticky system directories where allowed);
  - temporary files are created `O_EXCL|O_NOFOLLOW` in the target directory with final permissions set before content is written;
  - files and directories are fsynced and installed by atomic rename;
  - a single-instance lock is held;
  - Windows data directories get protected DACLs.
- **Residual:** root can bypass all of this (3.5).

### 3.12 Secret leakage through logs and diagnostics
- **Mitigations:**
  - a dedicated secret type redacts itself in string and JSON output;
  - keys and passwords are never printed except by the explicit commands `--print-pfx-pass`;
  - doctor reports mask IPs and hostnames by default.
- **Residual:** an administrator can still copy files or run the explicit print commands.

## 4. Non-goals

- Public trust, ACME, or public DNS validation (possible later, as separate work).
- Protecting against a fully compromised host (3.5).
- Silent installation of trust on clients: always a manual, OS-confirmed action.
- Guaranteeing that clients check revocation or enforce name constraints.
