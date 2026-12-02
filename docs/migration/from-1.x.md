# Upgrading from 1.x

The upgrade keeps your Root CA, so **devices do not need to trust anything new**.
Your files, schedule and commands stay as they are, and nothing is deleted.

## How

```sh
sudo local-https --update        # as before, from a 1.x installation
```

or run the 2.0 installer (see the [README](../../README.md)). Both install the
2.0 binary at the same path, `/usr/local/sbin/local-https`.

To see what will happen first, run this once 2.0 is installed:

```sh
sudo local-https --renew --dry-run
```

## What happens on the first run

The first command that needs administrator rights (usually the scheduled
renewal) **adopts** the 1.x installation:

1. It reads 1.x's files and `state.env` without running anything from them.
   If something is inconsistent, for example a Root CA key that does not match
   the certificate, it stops and changes nothing.
2. It makes a pre-migration snapshot (root-only, mode 0700) under
   `/var/lib/local-https/snapshots/`. It includes a copy of the 1.x Root CA
   key, which is deleted when you move to the new hierarchy (activation) or
   purge; until then it is protected like the original key.
3. It writes `/etc/local-https/config.json` with the **legacy** profile:
   - the same Root CA, signing the service certificate directly, as 1.x did;
   - the same files in `/etc/ssl/servercerts` and the same `certs` group;
   - the same 40-day certificates renewed 7 days before expiry;
   - the same timer or cron line and the same domain;
   - only the services 1.x actually deployed to.
4. It keeps using the current certificate until it is due, so services are not
   restarted just because of the upgrade.

1.x's `state.env` is still written, so scripts that read it keep working. The
one deliberate change is that each renewal now gets a new key, which every 1.x
consumer handles because the certificate and key change together.

## Optional: the new hierarchy

New installations use a Root CA that signs only a name-constrained
intermediate (see [ADR 0002](../adr/0002-pki-hierarchy-and-legacy-direct.md)).
The 1.x Root CA cannot sign an intermediate (`pathlen:0`), so moving to that
design means a **new Root CA that your devices must trust**. It is an
explicit, two-step choice:
[new-hierarchy.md](new-hierarchy.md).

## Going back

The 1.x files, `state.env` and schedule stay in place, so putting the 1.x
script back at `/usr/local/sbin/local-https` (from the original repository at
tag v1.1.2) should let 1.x continue with them. This downgrade has **not been
tested**. If you try it, keep the pre-migration snapshot, and do not restore
anything that `--recover` recorded as compromised.

## Tested

The CI jobs "Real v1.1.2 to 2.0 migration" install v1.1.2 from its pinned
commit on Pi-hole 6 and on Pi-hole 5's Lighttpd layout, then upgrade. They
check that the Root CA fingerprint is unchanged, that v1's timer runs 2.0, that
a renewal works, and that a second run changes nothing. One run kills the
upgrade in the middle of a deployment and checks the recovery.
