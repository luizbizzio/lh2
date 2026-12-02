# Support matrix

A level is claimed only with CI evidence or a recorded manual run. "Emulated"
means QEMU user-mode, not real hardware.

| Level | Meaning |
|---|---|
| **buildable** | The binary cross-compiles in CI, within the 12 MiB size budget |
| **core-tested** | Unit tests (PKI, storage, configuration, renewal, CLI) run on that OS in CI |
| **scheduler-tested** | The real renewal schedule is created, checked and removed in CI |
| **integration-tested** | Installer, services or migration run end to end on a disposable CI machine |

## Operating systems and architectures

| Target | Level | Evidence | Notes |
|---|---|---|---|
| Linux amd64 | integration-tested | `ci.yml` tests; `integration.yml` (Pi-hole 6, Lighttpd, Technitium, v1 migrations, installer, updater, Docker) | Ubuntu 24.04 runners |
| Linux arm64 | core-tested | `ci.yml` unit and race tests on GitHub's `ubuntu-24.04-arm` runners | static binary, no libc dependency |
| Linux armv7 | buildable | `ci.yml` cross-compile | Raspberry Pi 2/3/4 with 32-bit OS |
| Linux armv6 | buildable; runs under emulation | `ci.yml` cross-compile; `tests/integration/resources.sh` runs it under QEMU | Raspberry Pi Zero and 1; real hardware untested |
| Linux (Alpine, musl, BusyBox) | integration-tested (installer) | `tests/installer/e2e-linux.sh` in Alpine containers | `lh-verify` path, no OpenSSL |
| macOS arm64 | core-tested, scheduler-tested, installer-tested | `ci.yml` on macos-latest; launchd job; `tests/installer/e2e-macos.sh` | LibreSSL and `lh-verify` paths |
| macOS amd64 | buildable | cross-compile | |
| Windows amd64 | core-tested, scheduler-tested, installer-tested | `ci.yml` on windows-latest; Task Scheduler and ACL jobs; `tests/installer/e2e-windows.ps1` (PowerShell 5.1 and 7), `--update` replacing the running executable | manual certificates only (no Windows service integrations yet) |
| Windows arm64 | core-tested | `ci.yml` unit tests on GitHub's `windows-11-arm` runners | |
| FreeBSD amd64, arm64 | buildable | cross-compile | cron.d schedule and paths implemented; no FreeBSD CI runner yet |
| Docker (linux/amd64) | integration-tested | `tests/integration/docker.sh` | non-root, `scratch` image; never pushed without approval |
| Docker (linux/arm64, arm/v7, arm/v6) | buildable | integration job "Docker image": multi-architecture build, each binary checked as static for its CPU | not run on those CPUs |
| riscv64, OpenRC, OpenWrt, NAS systems | not supported | | evaluated after 2.0 |

## Services

| Service | Level | Evidence |
|---|---|---|
| Pi-hole 6 (FTL, mbed TLS) | integration-tested | `tests/integration/pihole.sh`: compatibility mode, strict-mode rollback, DNS gap ≈ 1.5-2 s |
| Pi-hole FTL development (OpenSSL) | tracked | `tests/integration/pihole-nc.sh`, `ftl: development` (serves strict chains) |
| Pi-hole 5 web server (Lighttpd) | integration-tested on Pi-hole 5's layout | `tests/integration/lighttpd.sh`, `migration-v1-lighttpd.sh` (Pi-hole 5 itself is end of life; its commands are stubs) |
| Technitium DNS Server | integration-tested | `tests/integration/technitium.sh` |
| Manual targets (any program reading PEM/PFX files) | core-tested | CLI tests; Docker exports |
| AdGuard Home v1.0.0 (native install) | integration-tested | `tests/integration/adguard.sh`: API configuration (DNS gap ≤ 0.2 s), renewals without a restart. The snap and containers are not configured automatically ([guide](../integrations/adguard-home.md)) |
| Nginx (Ubuntu package) | integration-tested | `tests/integration/nginx.sh`: graceful reload, rollback when `nginx -t` fails, purge refusal ([guide](../integrations/nginx.md)) |
| Proxmox VE, Jellyfin, Grafana, Cockpit, ... | planned | after 2.0; manual targets work today |

## Upgrades from v1

| Path | Level | Evidence |
|---|---|---|
| v1.1.2 → 2.0 on Pi-hole 6 (FTL), v1's own timer adopting it | integration-tested | `migration-v1.sh`, including a crash in the middle of a deployment |
| v1.1.2 → 2.0 on Lighttpd | integration-tested | `migration-v1-lighttpd.sh` |
| Move from the v1 root to the new hierarchy | integration-tested | both migration tests |
| v1.1.2's own `--update` installing a signed 2.0.0 | integration-tested (fixture release) | `tests/integration/migration-v1-update.sh`: this repository's `local-https.sh` and `install.sh` over HTTPS, test-signed release, adoption by v1's timer | the real path needs the published release (final-integration.md) |

## Clients (name constraints)

See [name-constraints.md](name-constraints.md). Phones are tested by hand with
[device-checklist.md](device-checklist.md).

## Browsers (`/connect` page)

| Browser | Evidence |
|---|---|
| Chromium 159, Firefox 159, WebKit 27.2 (Playwright 1.65.1, Linux) | CI job "Website and /connect" on every push (153 checks, including the network capture) |
| Safari on iOS, Chrome on Android | Not yet tested on real devices (required before the site is deployed) |
| Browsers without WebAssembly (before Chrome 95, Firefox 102, Safari 16) | Shown a message and the `--export-ca` path |
