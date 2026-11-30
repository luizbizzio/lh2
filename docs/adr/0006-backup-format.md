# ADR 0006: Encrypted backup format

- Status: accepted (2026-11-30)

## Context
Backups hold CA keys. They must use established authenticated encryption with
a password KDF from a maintained library, must be recoverable without
Local HTTPS if necessary, and must not be extracted unsafely.

## Decision
- Container: **age** v1 format (`filippo.io/age`, BSD-3-Clause) with an scrypt passphrase recipient: ChaCha20-Poly1305 payload, random salt and file key. A user who loses Local HTTPS can decrypt with the `age` or `rage` CLIs.
- Payload: a tar stream containing `manifest.json` (format version, product version, created time, per-entry SHA-256 and role) plus allowlisted entries:
  - config;
  - state;
  - compromise ledger;
  - CA certificate and key (root only with `--include-root` or `--backup-root`);
  - leaf keys and certificates;
  - PFX passwords.
- Restore never takes a destination path from the archive. Entry names are matched against a fixed table that maps roles to destinations; anything else is rejected. Size limits apply per entry and overall.
- **scrypt work factor chosen by available memory:** log2 N = 18 (256 MiB) when at least 1 GiB of RAM is available, otherwise 16 (64 MiB), so a Pi Zero (512 MiB) can create and restore. The factor is in the age header; restore accepts at most 20.
- Restore validates decryption, manifest hashes, key and cert matches, versions, and ledger status before applying anything, then applies transactionally.
- The pre-migration snapshot is a local root-only (0700) unencrypted copy. Encrypting it with a key stored on the same host would add nothing; this is documented.

## Consequences
Backups are portable and independently decryptable. Wrong passwords, corrupted or truncated archives, path traversal names and interrupted restores are tested.
