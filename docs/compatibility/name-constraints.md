# Name-constraint enforcement: evidence by client

New Local HTTPS installations sign leaves with an intermediate CA that carries
critical X.509 Name Constraints (strict mode, ADR 0002, ADR 0010). Services that
cannot parse critical constraints can opt into compatibility mode: a separate,
narrowly scoped intermediate whose constraints are non-critical (ADR 0012).
Every test below runs against **both** variants. This page records which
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
| Chromium (Playwright) | 159.0.8154.6, Ubuntu 24.04 | yes | DNS, IPv4, IPv6 | `net::ERR_CERT_INVALID` | `tests/browser/nc.mjs`, integration runs 46557039630, 46558286268 |
| Firefox (Playwright, NSS profile) | 159.0, Ubuntu 24.04 | yes | DNS, IPv4, IPv6 | `SEC_ERROR_UNKNOWN` | same |
| WebKit (Playwright) | 27.2, Ubuntu 24.04 and macOS | yes | DNS, IPv4, IPv6 | "Unacceptable TLS certificate" / "The certificate for this server is invalid" | same |
| Google Chrome | 158.0.8127.37 (macOS), 158.0.8127.89 (Windows) | yes | DNS, IPv4, IPv6 | `net::ERR_CERT_INVALID` | same |
| Microsoft Edge | 158.0.4370.33, Windows | yes | DNS, IPv4, IPv6 | `net::ERR_CERT_INVALID` | same |
| Safari (the app, not WebKit) | — | untested | untested | — | needs a signed-in macOS session; WebKit above shares its engine |
| iOS / iPadOS, Android | — | untested | untested | — | manual: [device-checklist.md](device-checklist.md) with `local-https --selftest-server` |

Every row above was run with the constraints marked critical **and** with
them marked non-critical (`LOCAL_HTTPS_TEST_NC_NONCRITICAL=1` for the library
tests, ports 845x for the browsers). The results were identical: no tested
client ignores a non-critical name constraints extension (CI run 46559246091
for the libraries; 80 of 80 browser cases in run 46557039630).

The Windows browser job skips the `192.168.250.1` in-scope address (it cannot
be added to the runner's loopback); every other case runs on all platforms.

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

## Services that load the chain (servers)

| Service | TLS library | Critical constraints | Non-critical constraints | Evidence |
|---|---|---|---|---|
| Pi-hole FTL v6.9 (stable) | mbed TLS 4.0.0 | **refused**: "Error initializing SSL context", HTTPS stops | served, chain verifies | `tests/integration/pihole-nc.sh`, integration runs 46558286268, 46667785755 |
| Pi-hole FTL `development` branch (vDev-33ad755) | OpenSSL 4.0.0 (pi-hole/FTL#2941) | served, chain verifies | served, chain verifies | same job, `ftl: development` (tracked, not required), run 46667785755 |
| Technitium DNS Server (release current at test time) | .NET (`SslStream`) | served | not needed | `tests/integration/technitium.sh`, every integration run |
| Lighttpd with `mod_openssl` (Pi-hole 5) | OpenSSL | not yet tested in CI | — | Phase 2 Lighttpd fixture |

mbed TLS cannot parse a critical Name Constraints extension and ignores a
non-critical one (Mbed-TLS/mbedtls#8759; enforcement proposed in #11027). That
also applies to mbed TLS **clients**: they reject strict chains and do not
enforce compatibility-mode constraints.
