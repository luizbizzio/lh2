# ADR 0003: Leaf validity, renewal schedule and key rotation

- Status: accepted (2026-11-30); validity revised 2026-12-02 (maintainer decision)

## Context
The brief proposed a 7-day leaf, renewal at 3 days remaining, and 12 h checks.
Verified constraint: Pi-hole FTL has no TLS reload path. `webserver.tls.cert` is
`FLAG_RESTART_FTL`, and FTL's RT signals do not reload certificates. Every
deployment to FTL therefore restarts the DNS server and briefly interrupts name
resolution for the network. Technitium and AdGuard Home reload certificates by
themselves, and Nginx reloads gracefully.

The first decision (30 days, renew at 10) limited FTL restarts. Phase 2 then
measured them and added a restart window:
- FTL restarts itself in about 1.5-2 s;
- disruptive restarts wait for 02:00-05:00, and the schedule runs at 03:00
  inside that window.

With those facts, the maintainer chose the shorter lifetime on 2026-12-02.

## Decision
- **New installs:** leaf validity **7 days**, renew when **≤ 3 days** remain, checks every **12 h** with up to 1 h random jitter (03:00 and 15:00), plus a check at boot (`Persistent=true`).
- **Disruptive deployments** (Pi-hole FTL, a restart fallback) wait for the restart window. They go ahead at once within 48 h of expiry. The renewal window (3 days) therefore always includes at least one 03:00 run before a deployment becomes urgent.
- **User-configurable:** leaf 1-90 days; renewal window ≥ 1/3 of the lifetime and ≥ 12 h; check interval ≤ half of the renewal window. Out-of-bounds values are rejected with a clear message.
- **Migrated installs:** keep v1's **40 days / 7 days** and the daily 03:00 schedule unless the user opts in to the new hierarchy. Moving to the new hierarchy (`--new-hierarchy`) adopts the standard policy.
- **Existing 2.x configurations** keep the values stored in their `config.json`; only new installations get the new default.
- **Key rotation:** a new leaf key on every issuance, for new **and** migrated installs (approved). `rotate_key=false` exists per certificate only as a documented compatibility exception. The cert and key always change together, so every v1 consumer (FTL, Lighttpd, Technitium, manual services reading cert+key) keeps working.

## Consequences
- **FTL restarts more often.** Pi-hole FTL now restarts about every 4 days, in the restart window, with a measured DNS gap of about 2 s each time. With the earlier 30/10 default it restarted about every 20 days.
- **Smaller exposure from a leaked key.** A leaked service key is useful for at most 7 days.
- **Less tolerance for downtime.** A host that is off for more than about 3 days comes back with an expiring or expired certificate. The boot-time run renews it at once.
- **Rotation is not revocation.** It does not invalidate previously issued certificates; the docs say so explicitly.
