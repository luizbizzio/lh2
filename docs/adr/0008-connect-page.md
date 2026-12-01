# ADR 0008: `/connect` CA-transfer page

- Status: accepted (2026-11-30); implemented 2026-12-01

## Context
Users need an easy way to move the **public** Root CA certificate from a server
to their devices. The page must not handle secrets, must not claim to install
trust silently, and must not depend on a backend. Parsing X.509 must not rely on
a fragile custom ASN.1 implementation.

## Decision
- Official site: `https://local-https.luizbizzio.com`, page `/connect`. It is never deployed without maintainer approval.
- CLI: `local-https --connect [--base <url>]` prints `https://local-https.luizbizzio.com/connect/#v=1&ca=<base64url DER>` (the trailing slash avoids a redirect), and prints the SHA-256 fingerprint **separately** for independent comparison. Only the public root certificate may enter the fragment, at most 4 KiB of DER.
- Parsing and validation in the browser use **Go's `crypto/x509` compiled to WebAssembly** from `internal/connect`, the same code and tests as the CLI. Checks: exactly one certificate, CA:true, keyCertSign, validity window, self-signature; reject private keys, extra PEM blocks, multiple certificates and oversize input. If the measured bundle is impractical on mobile, the fallback is a vendored, pinned, license-reviewed JS X.509 library. That would need a new ADR.
- **Non-transmission is a property of the code, not of CSP.** The page never sends the fragment, certificate bytes, fingerprint or anything derived from them. Network activity is limited to GET requests for a fixed allowlist of same-origin static assets with no query strings, all started before parsing. Playwright network-capture tests in Chromium, Firefox and WebKit assert this (no request after parsing starts; no request URL, header or body containing the DER, its base64/hex, or the fingerprint).
- CSP (defence in depth only): `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'`. `connect-src 'self'` is needed to fetch the `.wasm`. **It does not prevent transmission** to the site's own origin or through navigation and downloads, and the docs must not claim otherwise. `'unsafe-eval'` is never used. `.wasm` is served as `application/wasm`.
- The fragment is removed from the address bar after parsing. The docs explain that history, extensions and sync may still see it, and that a malicious site could show a wrong fingerprint.
- Downloads are generated locally: `.crt` (PEM), `.cer` (DER), and an optional **unsigned** iOS `.mobileconfig` containing only a `com.apple.security.root` payload, XML-escaped and labelled unsigned. There is no silent installation and no scripts.

## Consequences
WASM needs Chrome 95+, Firefox 102+ or Safari 16+. Older browsers get an explicit message and the CLI path. Real-device iOS and Android checks are done manually before any deploy request.

## Measurements (2026-12-01)

- `connect.wasm` (Go 1.27.4, `-trimpath -ldflags "-s -w"`): 5,524,710 bytes, 1,542,457 bytes with gzip -9. The build fails above 2.5 MB compressed (`tools/site/build.sh`). A JS X.509 library is therefore not needed.
- A P-256 root from `local-https` is 478 bytes of DER. The link to the official site is 689 characters.

## QR codes: not in 2.0

A 689-character link needs QR version 18 (89 x 89 modules) at the lowest error
correction, or version 21 at medium. Drawn in a terminal with half-block
characters, that is about 97 columns by 49 lines, wider than a standard 80-column
terminal, and phones read such dense codes from a screen unreliably. A QR
encoder would also be a new dependency or new code to maintain. Without
real-device evidence that it scans reliably, `--connect` prints the link and the
fingerprint, and the page also accepts the `rootCA.crt` file. To be revisited
with device tests after 2.0.

## Evidence

- `internal/connect`: unit tests (round trip, refusals including private keys
  in PEM and DER, oversize, expired and not-yet-valid roots, XML escaping) and
  `FuzzParseFragment`.
- `tests/browser/connect.mjs` (CI job "Website and /connect"): Playwright
  Chromium, Firefox and WebKit against the built site, served with the real
  `_headers` by `tools/sitepreview`. It checks the CSP header, zero CSP
  violations, `application/wasm`, fingerprint, fragment removal, byte-exact
  downloads, file import (and refusal of a file with a private key), inert
  hostile subjects, refused malformed links, no service worker, and a network
  capture of every request in the browser context: GET only, same origin, a
  fixed asset list, no query strings, nothing after parsing, and no 16-character
  piece of the certificate (base64, base64url, hex) or of the fingerprint in
  any URL, header or body. A link opened in a tab already on `/connect/`
  (only the hash changes) is read and removed as well, with no request.
- First green run: CI 46740363610 (2026-12-01), Chromium 159.0.8154.6,
  Firefox 159.0 and WebKit 27.2 (Playwright 1.65.1 image), 153 checks.
- Not yet tested: Safari on iOS and Chrome on Android on real devices
  (required before the site is deployed).
