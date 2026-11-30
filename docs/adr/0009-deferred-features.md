# ADR 0009: Features deferred past 2.0.0

- Status: accepted (2026-11-30; deferrals approved by the maintainer)

| Feature | Why deferred | Design hooks kept in 2.0 |
|---|---|---|
| Remote multi-server management / enrollment | Needs authenticated CSR enrollment resistant to malicious LAN peers, per-target identity scope, and key-free distribution. Too much risk for the first native release. | `Issuer` signs public keys and templates only; leaf keys are always generated on the target; certificate entries have stable IDs and scope fields. No unauthenticated signing API will ever exist. |
| Local web administration dashboard | Needs loopback binding, authentication and CSRF protection; not core. | Core has no dependency on the CLI, so a dashboard could reuse it. |
| TPM 2.0 / PKCS#11 / hardware-backed keys | Pure-Go TPM support, resource cost on small boards, and the recovery story need evaluation. | `keystore.Backend` returns `crypto.Signer`; CA keys are never handled as raw bytes outside explicit backup and export. Evaluation criteria: pure Go, no CGO where possible, memory under 50 MB, a documented recovery path. TPM and hardware keys prevent export, not misuse by root. |
| CRL / OCSP publication | Private-CA revocation is not checked by mainstream browsers without reachable distribution points; little practical value. | Revocations are recorded in the compromise ledger (ADR 0011) and block reuse; short validity is the primary control. |
| Private ACME | Optional future integration; Lego is a client, not a CA. | Separate from the private CA design. |
| Local DNS record automation beyond Pi-hole and Technitium | Must be explicit, scoped and safe per platform. | Planned for Phase 4 only for the two platforms with safe APIs, if time allows. |
