# Name-constraint enforcement: evidence by client

New Local HTTPS installations sign leaves with an intermediate CA that carries
critical X.509 Name Constraints (ADR 0002, ADR 0010). This page records which
clients were **tested** to accept in-scope certificates and reject out-of-scope
ones. A client is listed as enforcing only with test evidence. Everything else
is "untested", which does **not** mean "not enforcing".

Important limits:
- Name constraints sit on the intermediate. They do **not** limit anyone who
  holds the Root CA private key (threat model 3.3).
- Local HTTPS also enforces the same scope in its own issuance policy, before
  signing, whatever clients do.

## Test design

Each relying party gets the same fixture, generated at test time:
- `good`: an in-scope leaf issued through the normal policy (`pi.hole`,
  `pihole`, `192.168.1.10`, `fd00::10`);
- `ctrl`: a **control** leaf signed directly with the intermediate key,
  bypassing the policy, with in-scope names (`pi.hole`, `192.168.1.10`);
- `dns`, `ip4`, `ip6`: leaves built exactly like `ctrl` (same key, SKI,
  CN rule, usages and validity) but naming a public DNS name
  (`bank.example.com`), a public IPv4 address (`8.8.8.8`) or a public IPv6
  address (`2001:db8::1`).

When a client accepts `ctrl` and rejects `dns`/`ip4`/`ip6`, the names are the
only difference, so the rejection is attributable to the name constraints
even if the client reports a generic error. Trust is passed per invocation;
no system trust store is modified.

## Results

| Relying party | Platform / version | `good` and `ctrl` accepted | Out-of-scope rejected | Reported reason | Evidence |
|---|---|---|---|---|---|
| Go `crypto/x509` | Go 1.27.4, all OSes | yes | DNS, IPv4, IPv6 | `CANotAuthorizedForThisName` | `TestNameConstraintsEnforcedByGoVerifier`, CI |
| OpenSSL `verify` | 3.5.9 (Windows, local), 3.5.5 (Ubuntu, CI) | yes | DNS, IPv4, IPv6 | `permitted subtree violation` | `TestOpenSSLEnforcesNameConstraints` |
| Windows chain engine via .NET `X509Chain` (CustomRootTrust) | windows-latest runner, PowerShell 7.6.10, .NET 10.0.15 | yes | DNS, IPv4, IPv6 | `HasNotPermittedNameConstraint` | `TestDotNetRelyingParty`, CI run 46520896601 |
| .NET `X509Chain` on Linux (OpenSSL backend) | ubuntu-latest runner, .NET 10.0.15 | yes | DNS, IPv4, IPv6 | `HasNotPermittedNameConstraint` | `TestDotNetRelyingParty`, CI run 46520896601 |
| macOS Security framework (`security verify-cert -p ssl`, explicit anchor) | macos-latest runner, macOS 26.7.2 | yes (exit 0, "certificate verification successful") | DNS, IPv4, IPv6 (exit 1) | generic `CSSMERR_TP_INVALID_CERTIFICATE`; attributable to the names because `ctrl` passes | `TestMacOSSecurityRelyingParty`, CI run 46520896601 |
| NSS library verifier, `vfychain -pp` (libpkix) | ubuntu-latest runner | yes | DNS, IPv4, IPv6 | generic `SEC_ERROR_INVALID_ARGS` on the intermediate; attributable to the names because `ctrl` passes | `TestNSSRelyingParty`, CI run 46520896601 |
| Chromium, Firefox, WebKit, Chrome, Edge, Safari | — | untested | untested | — | Phase 2 browser matrix |
| iOS / iPadOS, Android | — | untested | untested | — | Phase 2 manual device checklist |

Notes:
- macOS prints "Certificate Transparency (CT) status: not verified" for every case, including the accepted ones. It is informational for a custom anchor and is not why the out-of-scope leaves fail: the control passes with the same note.
- NSS's command-line verifier is not Firefox's verifier (Firefox uses mozilla::pkix). Firefox gets its own result in the browser matrix.
- "Rejected" for macOS and NSS means rejection with a generic error, attributed by the control leaf. Only Go, OpenSSL and .NET name the constraint explicitly.

## Related compatibility checks

| Check | Result | Evidence |
|---|---|---|
| .NET `X509CertificateLoader.LoadPkcs12CollectionFromFile` (the loader Technitium uses) reads a Local HTTPS Modern2023 PFX | 2 certificates, 1 with private key | `TestDotNetRelyingParty`, Windows and Linux CI |
| OpenSSL reads a Local HTTPS Modern2023 PFX | yes | `TestOpenSSLV1Import` |
| Local HTTPS reads a PFX produced by `openssl pkcs12 -export` (v1) | yes | `TestOpenSSLV1Import` |
