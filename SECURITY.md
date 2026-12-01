# Security Policy

## Supported versions

Security updates are provided for the latest stable release of `local-https`.

| Version | Supported |
| --- | --- |
| 2.x | Yes |
| 1.x | Please update to 2.x: `local-https --update` keeps your installation and Root CA |
| Older versions | No |

If you use an older version, update before reporting a bug, unless the issue
also affects the latest release.

## Project scope

`local-https` runs a private certificate authority for home and lab networks.
It issues certificates for local services, deploys them to supported services
(Pi-hole, Technitium DNS, AdGuard Home, Nginx and manual targets), and renews
them.

It is not a public Certificate Authority. It does not provide public internet
TLS, public domain validation, or managed PKI for organizations.

## Security model

This tool assumes:

- You control the machine where `local-https` runs. Anyone with root or
  administrator access to it can use every key stored on it.
- Trusting the Root CA on a device lets that device trust certificates signed
  by this CA. **A Root CA private key can sign certificates for any name.** The
  intermediate CA's name constraints do not limit the root key.
- You keep the CA keys, service keys, PFX passwords and backup passphrases
  private, and keep encrypted backups off the server.

The full threat model is in
[`docs/security/threat-model.md`](docs/security/threat-model.md), and the
project's own security review (not an independent audit) is in
[`docs/security/self-review-2.0.md`](docs/security/self-review-2.0.md).

If a key may have leaked, `local-https --recover` replaces it and records it so
that it is never restored. If the Root CA key leaked, remove the old Root CA
from every device and trust the new one. See
[`docs/security/root-key.md`](docs/security/root-key.md).

## Reporting a vulnerability

Please do not report security vulnerabilities in public issues.

Use GitHub Private Vulnerability Reporting for this repository (Security >
Report a vulnerability).

If private reporting is not available, open a public issue with only a minimal
message, for example:

> I would like to report a security issue privately.

Do not include keys, passwords, certificates with private data, or exploit
details in a public issue. `local-https --doctor --report` produces a
diagnostic report with names and addresses masked.
