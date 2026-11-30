# ADR 0005: PKCS#12 (PFX) encoding profile

- Status: accepted (2026-11-30)

## Context
Technitium loads the PFX with .NET `X509CertificateLoader.LoadPkcs12CollectionFromFile`
(verified in `DnsWebService.cs`). v1 produced RC2/3DES on hosts with OpenSSL 1.1.1
and AES-256/PBKDF2 on hosts with OpenSSL 3. Go's standard library has no PKCS#12 encoder.

## Decision
- Use `software.sslmate.com/src/go-pkcs12` v0.7.4 (BSD-3-Clause, maintained). It is the encoder `golang.org/x/crypto/pkcs12` points to.
- Default encoder: **`pkcs12.Modern2023`**, referenced explicitly rather than through the `Modern` alias, which may change: PBES2 + PBKDF2-HMAC-SHA256 + AES-256-CBC, HMAC-SHA256 MAC, 2048 iterations. These are the same algorithms as the OpenSSL 3 default, readable by OpenSSL ≥ 1.1.1, .NET, Java ≥ 12 and Windows Server 2019+.
- Compatibility option `pfx_profile: legacy-des` (`pkcs12.LegacyDES`) for old consumers.
- **Not** `Modern2026`: its PBMAC1 MAC needs OpenSSL ≥ 3.4 and is not expected to load in .NET.
- PFX passwords are high-entropy random values (base64 of 32 random bytes, as in v1), so the low iteration count does not weaken them. User-supplied passwords are accepted for v1 compatibility, and the docs explain the weaker protection.
- Contents: key + leaf + chain. New installs use the intermediate (never the root). Legacy installs use the root, as in v1.

## Verification
Round-trip tests with go-pkcs12; `openssl pkcs12` in CI; .NET `X509CertificateLoader` on the Windows runner (the same loader Technitium uses); a live Technitium container in Phase 2.
