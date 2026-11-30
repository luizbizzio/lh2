# ADR 0008: `/connect` CA-transfer page

- Status: accepted for design (2026-11-30)

## Context
Users need an easy way to move the **public** Root CA certificate from a server
to their devices. The page must not handle secrets, must not claim to install
trust silently, and must not depend on a backend. Parsing X.509 must not rely on
a fragile custom ASN.1 implementation.

## Decision
- Official site: `https://local-https.luizbizzio.com`, page `/connect`. It is never deployed without maintainer approval.
- CLI: `local-https --connect` prints `https://local-https.luizbizzio.com/connect#v=1&ca=<base64url DER>`, and prints the SHA-256 fingerprint **separately** for independent comparison. Only the public root certificate may enter the fragment, at most 4 KiB of DER.
- Parsing and validation in the browser use **Go's `crypto/x509` compiled to WebAssembly** from `internal/connect`, the same code and tests as the CLI. Checks: exactly one certificate, CA:true, keyCertSign, validity window, self-signature; reject private keys, extra PEM blocks, multiple certificates and oversize input. If the measured bundle is impractical on mobile, the fallback is a vendored, pinned, license-reviewed JS X.509 library. That would need a new ADR.
- **Non-transmission is a property of the code, not of CSP.** The page never sends the fragment, certificate bytes, fingerprint or anything derived from them. Network activity is limited to GET requests for a fixed allowlist of same-origin static assets with no query strings, all started before parsing. Playwright network-capture tests in Chromium, Firefox and WebKit assert this (no request after parsing starts; no request URL, header or body containing the DER, its base64/hex, or the fingerprint).
- CSP (defence in depth only): `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'`. `connect-src 'self'` is needed to fetch the `.wasm`. **It does not prevent transmission** to the site's own origin or through navigation and downloads, and the docs must not claim otherwise. `'unsafe-eval'` is never used. `.wasm` is served as `application/wasm`.
- The fragment is removed from the address bar after parsing. The docs explain that history, extensions and sync may still see it, and that a malicious site could show a wrong fingerprint.
- Downloads are generated locally: `.crt` (PEM), `.cer` (DER), and an optional **unsigned** iOS `.mobileconfig` containing only a `com.apple.security.root` payload, XML-escaped and labelled unsigned. There is no silent installation and no scripts.

## Consequences
WASM needs Chrome 95+, Firefox 102+ or Safari 16+. Older browsers get an explicit message and the CLI path. Real-device iOS and Android checks are done manually before any deploy request.
