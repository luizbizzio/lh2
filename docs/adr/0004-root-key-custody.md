# ADR 0004: Root key custody, encrypted root backup and offline root

- Status: accepted (2026-11-30)

## Context
Install-and-forget operation needs the root key available to renew the yearly
intermediate. Keeping it online means anyone with root on the host can issue
certificates trusted for **any** name. Name constraints on the intermediate do
not help, because a root-key holder can mint an unconstrained intermediate.

## Decision
- **Default (new installs): online root.** `/etc/local-https/ca/root.key`, mode 0600, owner root, used only to issue intermediates, never for leaves. Install, `--status` and `--doctor` show **"Root CA key: ONLINE"** with a short, accurate risk statement and a pointer to `docs/security/root-key.md`.
- **Easy encrypted backup:** `--backup-root [--out FILE]` writes an age/scrypt passphrase-encrypted file (ADR 0006). It offers a generated high-entropy passphrase, verifies the file immediately by decrypting it and matching the key, and prints the fingerprint plus off-host storage advice. **Revised before 2.0.0-beta.2:** the installation no longer asks about the backup or the offline root (a passphrase is a chore nobody wants during a setup); it ends with one optional line, `local-https --backup-root`, and `--status` and `--doctor` keep reminding you.
- **Guided offline root:** `--offline-root` takes a verified backup, asks you to confirm that the copy was moved off-host (and re-verifies a copy at a path you supply), then removes the key. It never removes the only verified copy. Intermediate renewal then uses `--renew-intermediate --root-backup FILE`, with the key held in memory only. Expiry warnings appear at 60/30/14/7/1 days. `--online-root` reverses the mode, subject to the ledger (ADR 0011).
- **Key backend abstraction:** all signing goes through `crypto.Signer` obtained from a `keystore.Backend`. 2.0 ships only the file backend. TPM 2.0 and PKCS#11 are future work (ADR 0009).

## Consequences
- Honest status text: a key on the host is never called "offline".
- Migrated v1 installs must keep the root online for every leaf renewal (ADR 0002), but can still use `--backup-root`.
