# ADR 0011: Compromise ledger: compromised material is never restored

- Status: accepted (2026-11-30)

## Context
Rollback snapshots, backups and the offline-root backup all contain keys. After
`--recover`, `--revoke` or a root replacement, those copies must never come back
into service. That holds even if a user confirms a prompt.

## Decision
- `/var/lib/local-https/compromise-ledger.json` (0600 root) is **append-only and hash-chained**. Each entry has a type (`leaf-key`, `certificate`, `intermediate`, `root`), the SHA-256 of the SPKI and/or certificate DER, the serial, a reason, a timestamp, and the SHA-256 of the previous entry.
- **Unconditional refusal:**
  - deploy, rollback, snapshot restore, backup restore, `--online-root` and import all check the *merged* ledger (host ∪ backup);
  - any match is refused, and **no flag, environment variable or confirmation can override it**;
  - the backup's own ledger is always applied when restoring it.
- On restore, ledgers are **merged (union), never replaced or truncated**.
- `--recover` writes the ledger entry **before** deploying replacement material, then deletes snapshots that contain the compromised key.
- If no safe previous state exists during a failed deployment, the service stays on the new material, or is stopped with an alert. It is never put back on compromised material.
- **Integrity failure** (broken hash chain, unparseable file, older than a recorded head): every operation that could reinstate old material (rollback, restore, `--online-root`) fails closed until the user resolves it. **Revised before 2.0.0-beta.1:** renewal fails closed too (nothing is issued or deployed), because without the ledger it is unknown whether the issuing CA itself is recorded as compromised. `--renew --dry-run`, `--status` and `--doctor` keep working. The repair is `--repair-ledger FILE`, which accepts only a copy that contains the heads recorded in the anchor file and in the state ([ledger-repair.md](../security/ledger-repair.md)); an older or divergent copy is refused, with no override. An explicitly named `--restore --ledger FILE` that does not exist is an error, not an empty ledger.
- **Unknown material** (no ledger record anywhere, e.g. an old backup on a fresh host): restore shows fingerprints and dates and requires confirmation. It offers to import a ledger file first and recommends `--recover --all` after any suspected compromise. This confirmation is **only** for material with no ledger record.

## Consequences
Users cannot accidentally reinstate known-compromised keys. Material whose compromise was never recorded cannot be detected, which is a documented residual risk (threat model 3.9).
