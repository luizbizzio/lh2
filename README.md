# Local HTTPS

> [!NOTE]
> This is version **2.0**, prepared for release. No 2.0 release has been
> published yet; until then, the stable version is 1.x in
> [luizbizzio/local-https](https://github.com/luizbizzio/local-https). See
> [the release readiness report](docs/release/readiness-2.0.0.md).

Local HTTPS runs a **private** certificate authority for your home or lab
network. It issues certificates for your local services, deploys them to
Pi-hole, Technitium DNS, AdGuard Home, Nginx or any program that reads PEM or
PFX files, and renews them on its own. It works offline: no public domain,
public CA, account, cloud service or internet connection is needed to issue or
renew.

Version 2.0 is a native Go program. It replaces the 1.x Bash script and keeps
existing installations, trusted Root CAs, file paths, commands and automation
working.

## Install

Linux, macOS, FreeBSD:

```sh
curl -fsSL https://github.com/luizbizzio/local-https/releases/latest/download/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://github.com/luizbizzio/local-https/releases/latest/download/install.ps1 -OutFile install.ps1; .\install.ps1
```

The installers choose the right binary, verify the release signature before
anything is installed (there is no option to skip it), and ask for
administrator rights only for the final step. To download, read and verify
first, see [docs/release/verify.md](docs/release/verify.md). Releases are
signed with one of these keys (ECDSA P-256; the ID is the start of the SHA-256
of the public key):

| Key | ID |
|---|---|
| primary (signs releases) | `47d699dbd433a704` |
| backup (only to replace the primary) | `c5cb32e00128b9a6` |

A Docker image
is described in the [Dockerfile](Dockerfile).

From 1.x: `sudo local-https --update` (or the installer above). Your Root CA,
files, schedule and commands stay as they are; see
[docs/migration/](docs/migration/).

## Quick start

```sh
sudo local-https --install          # private CA; detects services and asks before changing them
local-https --connect               # a link that puts the Root CA on a phone or computer, plus its fingerprint
sudo local-https --dns-record       # optional: a Pi-hole DNS record for this host's name
sudo local-https --backup-root      # recommended: encrypted Root CA backup, keep it off the server
local-https --status                # what is installed, which mode, when it renews
sudo local-https --doctor           # checks everything and suggests fixes
```

`local-https --help` lists every command. All 1.x flags (`--install`,
`--renew`, `--force-renew`, `--check`, `--status`, `--configure`, `--domain`,
`--print-ca`, `--print-pfx-pass`, `--rotate-pfx-pass`, `--update`,
`--uninstall`, `--purge-certs`, `--yes`) behave as before, including exit
codes, with one deliberate change: `--uninstall` exits 1 when something
could not be removed, instead of reporting success.

## What 2.0 adds

- **A certificate hierarchy for new installations.** The Root CA signs only an
  intermediate CA, which may sign only your local names and private addresses
  (X.509 name constraints). Every service gets its own key, which is replaced
  at every renewal. Certificates last 7 days and renew when 3 days remain
  (upgraded 1.x installations keep their 40/7).
- **Safe deployment.** Every change is staged, checked, applied, verified with
  a real TLS handshake, and rolled back if the service does not serve the new
  certificate. Services are not restarted when nothing changed.
- **Recovery.** Encrypted backups, an offline Root CA, and `--recover`, which
  replaces keys or CAs that may have leaked and records them so they can never
  come back through a rollback or restore.
- **More systems and services.** Linux, Windows, macOS and FreeBSD builds,
  native schedulers, signed updates, Docker, AdGuard Home and Nginx.
- **[Connect a device](https://local-https.luizbizzio.com/connect/)**, an
  optional page that turns the Root CA into the right file for each device,
  in your browser only.

## Security in one paragraph

Devices accept these certificates only after you install the Root CA on them,
as a deliberate decision; no website or tool can do that silently, and Local
HTTPS never turns off TLS verification to fake success. Anyone who obtains the
Root CA private key can issue certificates your devices trust for **any**
name. The intermediate's name constraints do not limit the root key, so
protect it: make an encrypted root backup, and consider taking the root key
offline. Read [SECURITY.md](SECURITY.md) and
[docs/security/](docs/security/). The project's own security review is
published; no independent audit has been done.

## What is tested

See the [support matrix](docs/compatibility/support-matrix.md). In short:

- **Tested on real software in CI:** Pi-hole 6, Pi-hole 5's Lighttpd layout,
  Technitium, AdGuard Home and Nginx, and upgrades from v1.1.2.
- **Platforms tested in CI:** Linux amd64, Windows amd64 and macOS on Apple
  silicon.
- **Built but not yet run on real hardware:** ARM boards and FreeBSD.
- **Not tested yet:** phones; a manual checklist exists.

## Documentation

| Topic | Where |
|---|---|
| Services | [docs/integrations/](docs/integrations/) |
| Root key, offline root, compatibility mode, threat model | [docs/security/](docs/security/) |
| Upgrading from 1.x and moving to the new hierarchy | [docs/migration/](docs/migration/) |
| Release signing and verification | [docs/release/](docs/release/) |
| Design decisions | [docs/adr/](docs/adr/) |
| Development record and test evidence | [docs/dev/PROGRESS.md](docs/dev/PROGRESS.md) |

## License

[Mozilla Public License 2.0](LICENSE). Copyright (c) 2024-2026 Luiz Bizzio.
