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
- one in-scope leaf issued through the normal policy (`pi.hole`, `pihole`,
  `192.168.1.10`, `fd00::10`);
- three leaves signed directly with the intermediate key, **bypassing** the
  policy: a public DNS name (`bank.example.com`), a public IPv4 address
  (`8.8.8.8`) and a public IPv6 address (`2001:db8::1`).

Trust is passed per invocation. No system trust store is modified.

## Results

| Relying party | Platform / version | In-scope accepted | Out-of-scope rejected | Reported reason | Evidence |
|---|---|---|---|---|---|
| Go `crypto/x509` | Go 1.27.4, all OSes | yes | DNS, IPv4, IPv6 | `CANotAuthorizedForThisName` | `TestNameConstraintsEnforcedByGoVerifier`, CI |
| OpenSSL `verify` | 3.5.9 (Windows, local), 3.5.5 (Ubuntu, CI) | yes | DNS, IPv4, IPv6 | `permitted subtree violation` | `TestOpenSSLEnforcesNameConstraints` |
| Windows chain engine via .NET `X509Chain` (CustomRootTrust) | windows-latest runner, PowerShell 7.6.10, .NET 10.0.15 | yes | DNS, IPv4, IPv6 | `HasNotPermittedNameConstraint` | `TestDotNetRelyingParty`, CI run 46519958685 |
| .NET `X509Chain` on Linux (OpenSSL backend) | ubuntu-latest runner, .NET 10.0.15 | yes | DNS, IPv4, IPv6 | `HasNotPermittedNameConstraint` | `TestDotNetRelyingParty`, CI run 46519958685 |
| NSS `vfychain -pp` (libpkix) | ubuntu-latest runner | yes | rejected, but reason inconclusive | `SEC_ERROR_INVALID_ARGS`, not a name-constraint error | `TestNSSRelyingParty`; not counted as enforcement evidence |
| macOS Security framework (`security verify-cert`) | macos-latest runner, macOS 26.7.2 | under investigation | under investigation | output mentions a Certificate Transparency (SCT) requirement for every case; being clarified | `TestMacOSSecurityRelyingParty` |
| Chromium, Firefox, WebKit, Chrome, Edge, Safari | — | untested | untested | — | Phase 2 browser matrix |
| iOS / iPadOS, Android | — | untested | untested | — | Phase 2 manual device checklist |

## Related compatibility checks

| Check | Result | Evidence |
|---|---|---|
| .NET `X509CertificateLoader.LoadPkcs12CollectionFromFile` (the loader Technitium uses) reads a Local HTTPS Modern2023 PFX | 2 certificates, 1 with private key | `TestDotNetRelyingParty`, Windows and Linux CI |
| OpenSSL reads a Local HTTPS Modern2023 PFX | yes | `TestOpenSSLV1Import` |
| Local HTTPS reads a PFX produced by `openssl pkcs12 -export` (v1) | yes | `TestOpenSSLV1Import` |
