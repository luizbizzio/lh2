# Dependencies and license review

Local HTTPS is licensed under MPL-2.0. Every dependency must use a license that
is compatible with distributing MPL-2.0 binaries (BSD, MIT, Apache-2.0 and ISC
are acceptable; copyleft licenses need a separate review). A dependency is only
added when the standard library cannot reasonably do the job; each addition
updates this file in the same commit.

Versions were checked against `proxy.golang.org` on 2026-11-30.

## Runtime (compiled into the binary)

| Module | Version | License | Purpose | Notes |
|---|---|---|---|---|
| Go standard library | go1.27.4 | BSD-3-Clause | Everything else | `CGO_ENABLED=0` |
| `software.sslmate.com/src/go-pkcs12` | v0.7.4 | BSD-3-Clause | PFX encode/decode | `Modern2023` and `LegacyDES` encoders (ADR 0005) |
| `filippo.io/age` | v1.3.2 | BSD-3-Clause | Encrypted backups (scrypt recipient) | Added in Phase 2 (ADR 0006) |
| `golang.org/x/sys` | v0.50.0 (or newer at add time) | BSD-3-Clause | Windows ACLs, flock, Unix syscalls | |
| `golang.org/x/term` | v0.48.0 (or newer at add time) | BSD-3-Clause | Hidden password prompts | |
| `golang.org/x/crypto` | indirect (via age) | BSD-3-Clause | scrypt, chacha20poly1305 | Not imported directly |

## Build, test and CI tools (not shipped)

| Tool | Version | License | Use |
|---|---|---|---|
| `honnef.co/go/tools` (staticcheck) | v0.8.2 | MIT | Static analysis, run with `go run …@v0.8.2` |
| `golang.org/x/vuln` (govulncheck) | v1.10.0 | BSD-3-Clause | Dependency vulnerability scan |
| OpenSSL (system) | runner-provided | Apache-2.0 | Test-only independent relying party and v1 fixture generation |
| NSS tools (`vfychain`, `certutil`) | runner-provided | MPL-2.0 | Test-only relying party |
| Playwright | pinned in Phase 2 | Apache-2.0 | Real-browser tests on CI runners only |
| ShellCheck | runner-provided | GPL-3.0 | Lints scripts; a tool, not distributed or linked |

## Website (shipped as static assets)

| Asset | License | Notes |
|---|---|---|
| `wasm_exec.js` from the Go distribution | BSD-3-Clause | Copied from the pinned toolchain at build time |
| `connect.wasm` built from `internal/connect` | MPL-2.0 (this project) | Includes the Go runtime and `crypto/x509` (BSD-3-Clause) |

## Notices

Binary distributions include `THIRD_PARTY_NOTICES` with the license texts of the
modules above (generated at release time from `go mod` metadata; added in
Phase 3).
