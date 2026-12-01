# ADR 0013: Moving a migrated v1 installation to the new hierarchy

- Status: accepted (2026-12-01)
- Builds on: ADR 0002 (legacy-direct for v1), ADR 0012 (strict and compatibility modes)

## Context
A migrated v1 installation keeps v1's root (`pathlen:0`), which signs leaf
certificates directly and cannot carry name constraints. The root key must
stay online, and a stolen root key has unlimited scope. A new root with a
name-constrained intermediate fixes both, but every device must trust the
new root first. Switching before that breaks every client, so the move can
never be automatic.

## Decision
`local-https --new-hierarchy` is an explicit, two-step opt-in.

1. **Prepare** (`--new-hierarchy`):
   - creates a new root (`pathlen:1`) and a strict intermediate under
     `/etc/local-https/ca`, and prints the new root for the user to install
     on every device;
   - changes nothing that is served, so the v1 root keeps signing;
   - running it again just prints the root again.
2. **Activate** (`--new-hierarchy activate`), after typed confirmation or
   `--yes`:
   - the configuration becomes the standard profile: 30/10-day policy,
     twice-daily timer replacing v1's, restart window;
   - the v1 certificate entry keeps its file paths, owner, group, modes and
     v1's PFX password, so Technitium, Pi-hole and custom consumers keep
     working. `server.crt` becomes leaf + intermediate and `server.pem`
     leaf + intermediate + key, because clients now need the intermediate;
   - Pi-hole FTL built with mbed TLS cannot load the strict chain. It gets
     its own compatibility-mode certificate (ADR 0012, explicit approval);
     without approval, activation stops and nothing changes. The v1 files
     used by other services stay strict;
   - every certificate is reissued and deployed transactionally;
   - only when every certificate is deployed from the new hierarchy:
     - the v1 root's private key is deleted;
     - v1's `rootCA.crt` path receives the new root (scripts that hand it
       out keep working);
     - the v1 root is kept as `rootCA-v1.crt` for reference.
   - If a deployment fails, that service keeps its v1-root certificate,
     which devices still trust, and running `activate` again finishes the
     move.
3. `state.env` keeps being written (with the new root's fingerprint).
   `--print-pfx-pass` and `--rotate-pfx-pass` keep using v1's password
   file. `--status` and `--doctor` show the move and remind the user to
   remove the v1 root from devices.

## Consequences
- After activation the installation behaves like a new one: an offline
  root, compatibility mode and every Phase 2 feature are available.
- Public IP addresses that v1 put into certificates are left out unless the
  user adds their prefix to `network.trusted_prefixes` (ADR 0010).
- There is no way back to the v1 root after activation: its key is gone by
  design.
- Tests: CLI unit test on a full v1 installation. Real integration on Pi-hole
  6 (FTL in compatibility mode) and on Lighttpd (strict) after the real
  v1.1.2 migrations.
