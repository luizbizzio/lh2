## Local HTTPS 2.0.0-beta.1 (pre-release)

A native rewrite of Local HTTPS: one static binary for Linux, macOS, FreeBSD
and Windows, replacing the 1.x Bash script. **This is a beta for testing. It
is not offered as an update to anyone.**

### Not an automatic upgrade

- **1.x users are not moved to it.** Version 1.x's `--update` reads the
  original repository, which this release does not touch.
- **2.0 users are not moved to it either.** `--update` and the installers
  without a version only look at the latest *stable* release, and refuse a
  pre-release unless you choose it.
- To try it you have to ask for it by name (below). Once 2.0.0 is released it
  is a normal update from the beta.

### Install the beta

Linux, macOS, FreeBSD (read the script first if you prefer: it is the
`install.sh` attached to this release):

```
curl -fsSL https://github.com/luizbizzio/lh2/releases/download/v2.0.0-beta.1/install.sh | LOCAL_HTTPS_VERSION=2.0.0-beta.1 sh
```

Windows (PowerShell, as Administrator):

```
Invoke-WebRequest https://github.com/luizbizzio/lh2/releases/download/v2.0.0-beta.1/install.ps1 -OutFile install.ps1
.\install.ps1 -Version 2.0.0-beta.1
```

The installers check the ECDSA P-256 signature of `manifest.json` (made
offline with a key that is never on GitHub) and the size and SHA-256 of the
binary before they change anything, keep the previous binary, and refuse
downgrades. To check by hand, see [docs/release/verify.md](https://github.com/luizbizzio/lh2/blob/main/docs/release/verify.md).
Release signing keys: `47d699dbd433a704` (primary) and `c5cb32e00128b9a6`
(backup).

### Trying it on a host that runs 1.x

2.0 adopts a 1.x installation without changing its files, the Root CA, the
`certs` group or the 40-day/7-day schedule. Still: this is a beta, so use a
host you can afford to restore, and make a copy of `/etc/ssl/servercerts` and
`/var/lib/local-https` first. The steps and the way back are in
[docs/migration/from-1.x.md](https://github.com/luizbizzio/lh2/blob/main/docs/migration/from-1.x.md).

### What is new

- Root, intermediate and leaf certificates with name constraints; 7-day
  certificates renewed with 3 days left on new installations (1.x hosts keep
  40/7).
- Transactional deployment with a health check and rollback for Pi-hole,
  Technitium, AdGuard Home and Nginx.
- Encrypted backup and restore, offline Root CA, a compromise ledger that no
  restore or rollback can bypass, and `--recover`.
- Signed `--update`, `--doctor`, `--status`, `--connect` for phones.

### Known limits of this beta

- Tested on CI runners, containers and the real services listed in
  [docs/compatibility/support-matrix.md](https://github.com/luizbizzio/lh2/blob/main/docs/compatibility/support-matrix.md).
  **Not tested** on real iPhones, Android phones or physical ARM hardware.
- A damaged compromise ledger stops all renewals until `--repair-ledger`
  (the certificates keep working until their own expiry date).
  [docs/security/ledger-repair.md](https://github.com/luizbizzio/lh2/blob/main/docs/security/ledger-repair.md).
- Some hardening items are scheduled for 2.0.0 and listed, one by one, in
  [docs/security/review-2.0-triage.md](https://github.com/luizbizzio/lh2/blob/main/docs/security/review-2.0-triage.md).
  None can lose data or weaken security in a supported setup.
- The installers' download size limits are partly missing (see R20-03 there).

### Files

`local-https-<os>-<arch>[.exe]` (ten builds), `manifest.json` with
`manifest.json.sig` and `manifest.json.sig.p1363`, `install.sh`,
`install.ps1`, `SHA256SUMS`, and the SBOMs (`*.cdx.json`). The binaries are
reproducible: the same commit built twice gives identical files.
