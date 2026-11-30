# ADR 0003: Leaf validity, renewal schedule and key rotation

- Status: accepted (2026-11-30)

## Context
The brief proposed a 7-day leaf, renewal at 3 days remaining, and 12 h checks.
Verified constraint: Pi-hole FTL has no TLS reload path. `webserver.tls.cert` is
`FLAG_RESTART_FTL`, and FTL's RT signals do not reload certificates. Every
deployment to FTL therefore restarts the DNS server and briefly interrupts name
resolution for the network. Technitium reloads its PFX by itself every 60 s.

## Decision
- **New installs:** leaf validity **30 days**, renew when **≤ 10 days** remain, checks every **12 h** with up to 1 h random jitter, plus a check at boot (`Persistent=true`).
- **User-configurable, including shorter lifetimes:** leaf 1-90 days; renewal window ≥ 1/3 of the lifetime and ≥ 12 h; check interval ≤ half of the renewal window. Out-of-bounds values are rejected with a clear message.
- **Migrated installs:** keep v1's **40 days / 7 days** and the daily 03:00 schedule unless the user opts in to the new policy.
- **Key rotation:** a new leaf key on every issuance, for new **and** migrated installs (approved). `rotate_key=false` exists per certificate only as a documented compatibility exception. The cert and key always change together, so every v1 consumer (FTL, Lighttpd, Technitium, manual services reading cert+key) keeps working.

## Consequences
- With the defaults, FTL restarts about every 20 days; with 7/3, about every 4 days. The docs state this trade-off.
- Rotation does not invalidate previously issued certificates; the docs say so explicitly.
- A host that is off longer than the renewal window comes back with an expiring or expired certificate until the boot-time run renews it.
