# Local HTTPS 2.0 (in development)

> [!WARNING]
> This repository holds the **in-development** 2.0 rewrite of
> [Local HTTPS](https://github.com/luizbizzio/local-https). It is not released,
> not supported, and not ready for production use. Use the stable 1.x release
> from the original repository.

Local HTTPS creates and maintains a **private** certificate authority for your
home lab or local network, issues certificates for your local services, deploys
them to supported services (Pi-hole, Technitium DNS, and others), and renews
them automatically. It works offline: no public domain, public CA, account,
cloud service, or internet connection is needed for issuance and renewal.

Version 2.0 is a native Go program that replaces the 1.x Bash script while
keeping existing installations, trusted Root CAs, file paths, commands, and
automation working.

## Status

Development progress, phase by phase, is tracked in
[`docs/dev/PROGRESS.md`](docs/dev/PROGRESS.md). Design decisions are recorded
in [`docs/adr/`](docs/adr/). The v1 baseline audit is in
[`docs/audit/v1-baseline.md`](docs/audit/v1-baseline.md), and the threat model
is in [`docs/security/threat-model.md`](docs/security/threat-model.md).

Nothing here should be presented as a supported feature until it has test
evidence; see the support matrix once it exists.

## Trust model in one paragraph

Devices accept these certificates only after you install the Root CA
certificate on them once, as a deliberate trust decision. No website or tool can
silently do that for you, and Local HTTPS never disables TLS verification to
fake success. Anyone who obtains the Root CA private key can issue certificates
your devices will trust for **any** name, so the key must be protected; 2.0 adds
an encrypted root backup and an offline-root workflow for that reason.

## License

[Mozilla Public License 2.0](LICENSE). Copyright (c) 2024-2026 Luiz Bizzio.
