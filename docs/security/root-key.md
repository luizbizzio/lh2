# The Root CA key: risks, backups and the offline root

Your devices trust the Local HTTPS Root CA. Whoever holds its **private key**
can create certificates those devices accept for **any** website or IP address,
including your bank's. This page explains where the key is, what protects it,
and how to back it up or take it off the host.

## Where the key is

| Installation | Root key file | Signs |
|---|---|---|
| New (standard profile) | `/etc/local-https/ca/root.key` (0600, root) | only the intermediate CA, about once a year |
| Migrated from v1 (legacy profile) | `/etc/ssl/servercerts/rootCA.key` (0600, root) | every server certificate, as in v1 |

`local-https --status` and `local-https --doctor` say whether the key is
**ONLINE** (on this host) or **OFFLINE**.

## What the risk is while the key is online

- Anyone who gains root on this host can copy the key. So can malware or a
  malicious update running as root.
- Backups of `/etc` (for example full-disk or SD-card images) contain it.
- The intermediate CA's name constraints do **not** limit the root key. They
  limit only certificates issued through the intermediate. A root-key holder
  can issue a new, unconstrained intermediate, or sign leaf certificates
  directly.
- Nothing running on the same host can prevent this. Only taking the key off
  the host does.

The intermediate CA key stays on the host in both modes. If it is stolen, the
attacker can issue certificates only for the names and networks you approved,
and only on clients that enforce name constraints (see
[`../compatibility/name-constraints.md`](../compatibility/name-constraints.md)).

## Encrypted root backup

```
sudo local-https --backup-root
```

- The file is encrypted with [age](https://age-encryption.org) using a
  passphrase (scrypt). You can type one (at least 12 characters, asked twice)
  or let Local HTTPS generate a strong one, which it shows once.
- Local HTTPS reads the file back from disk and decrypts it before reporting
  success, so you know the backup works.
- Under `sudo`, the file belongs to the administrator who ran the command, so
  it can be copied off the host without root.
- Store the file and the passphrase **apart**, both off the host (for example
  the file on a USB drive in a drawer, the passphrase in a password manager).
  Delete the copy on the host afterwards.
- If Local HTTPS is ever lost, the standard `age` tool can decrypt the file
  (`age -d file.age > backup.tar`).

`local-https --backup` makes a full backup (configuration, state, CA, service
keys, compromise ledger). By default it **includes** the root key when the key
is on the host, so the backup can rebuild everything; `--exclude-root` leaves it
out (both root keys while a move to the new hierarchy is prepared). Treat a full
backup like the root key itself.

## Offline root (new installations)

```
sudo local-https --offline-root
```

The guided steps:
1. If the intermediate CA has less than 300 days left, it is renewed first,
   so you will not need the root key again for about a year.
2. An encrypted root backup is written and verified (or pass
   `--root-backup FILE` to use one you already have).
3. You copy it off the host. You can name the copy (for example on a USB
   drive), and Local HTTPS decrypts that copy to prove it works.
4. You type `OFFLINE`, and the key file is deleted.

Certificates keep renewing automatically through the intermediate CA. About
once a year, renew the intermediate with the backup:

```
sudo local-https --renew-intermediate --root-backup /media/usb/local-https-root-….age
```

The key is decrypted into memory, used once, and never written to disk.
Reminders start 60 days before the intermediate expires, in `--status`,
`--doctor` and every renewal log.

To put the key back on the host: `sudo local-https --online-root --root-backup FILE`.

Migrated v1 installations cannot use an offline root: their root signs every
server certificate directly (the v1 design, because the v1 root has
`pathlen:0` and cannot sign an intermediate). Keep an encrypted backup with
`--backup-root`.

## If the key may have been exposed

```
sudo local-https --recover --root
```

- The old root (and every key on this host) is recorded in the compromise
  ledger. Recorded material is never restored from any backup and never
  reinstated by a rollback. There is no override.
- A new Root CA is created, and every certificate is reissued and deployed.
- If the recovery stops halfway (power loss), run the same command again: it
  finishes the recovery, and the old root stays recorded.
- **You must install the new root on every device and remove the old one.**
  Until the old root is removed from a device, whoever has the old key can
  still create certificates that device trusts. Local HTTPS cannot do this for
  you.

Other recoveries: `--recover --cert ID` (one service key), `--recover --all`
(every service key, including the keys of certificates removed with
`--remove-cert`, which stay on disk), `--recover --intermediate` (every
certificate the old intermediate signed is reissued, even with `--cert`).

## Limits you should know

- **Deleting a file is best effort.** Filesystems, SSDs and SD cards may keep
  old blocks after deletion. If the key was ever on a disk that leaves your
  control, treat it as exposed.
- **Root on the host defeats everything.** An attacker with root on the host
  while the key is online can copy it. An attacker with lasting root can also
  wait for your next `--renew-intermediate` and capture the key from memory.
- **Revocation is not checked.** Browsers do not check revocation for private
  CAs, so recorded or revoked certificates remain valid on clients until they
  expire. Short lifetimes (7 days by default) limit this.
- **Backups are as strong as their passphrase.** A generated passphrase has
  160 bits of entropy; a short, guessable one does not.
- TPM 2.0 and hardware-backed keys are planned for a later release (ADR 0009).
