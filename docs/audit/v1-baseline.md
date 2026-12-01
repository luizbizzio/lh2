# Local HTTPS v1 baseline audit

This document records what Local HTTPS 1.x actually does, as the compatibility
baseline for 2.0. Each statement is marked **verified** (read in source at the
pinned commit) or **unverified/assumed**.

## Baseline

| Item | Value |
|---|---|
| Repository | https://github.com/luizbizzio/local-https (read-only reference) |
| Commit | `3bbc39e01517c0b551e2516c8ec06bfb697f7c43` (2026-11-25, "docs: add contribution guide") |
| Script version | `VERSION="1.1.2"` (`local-https.sh:50`) |
| Latest release | v1.1.2 (2026-08-13); earlier: v1.1.0, v1.0.1, v1.0.0 |
| Files read | `local-https.sh` (2657 lines), `install.sh` (260), `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.github/workflows/update-install-sha.yml`, `.github/dependabot.yml`, `legacy/pihole-https.sh`, `legacy/uninstall-pihole-https.sh` |
| Issues read | #1-#7, #9, #13 and PR #11 (all closed) |
| Method | Source read through the GitHub API. The v1 installer was **not executed** on any developer machine. |

Line references below are `local-https.sh:<line>` unless another file is named.

## 1. PKI and certificate formats (verified)

**Root CA** (`create_or_reuse_ca`, `:1115-1145`)
- EC P-256 (`prime256v1`, named curve), created with `openssl genpkey` under `umask 077`.
- Self-signed, 3650 days, SHA-256, `CN = Local Server Root CA` (identical CN on every installation).
- Extensions: `basicConstraints = critical, CA:TRUE, pathlen:0`; `keyUsage = critical, keyCertSign, cRLSign`; SKI `hash`; AKI `keyid:always,issuer`.
- **Consequence:** `pathlen:0` forbids any intermediate CA below this root. A v1 root cannot issue a valid intermediate. Relying parties (Go, OpenSSL, NSS, browsers) enforce the trust anchor's path length, so v2 migrated installs must keep **direct root → leaf issuance**. This is the "legacy-direct" issuer mode (ADR 0002).
- The root is created only if `rootCA.key` or `rootCA.crt` is missing, and it is never rotated.

**Server (leaf) certificate** (`issue_or_renew_server_cert`, `:1157-1281`)
- EC P-256 key, **generated once and reused forever** (`if [ ! -f "$SERVER_KEY" ]`, `:1228`).
- CSR with `CN = <hostname>`. Extensions: `basicConstraints = CA:FALSE`, `keyUsage = digitalSignature`, `extendedKeyUsage = serverAuth`, SAN.
- SAN order: `DNS.1 = <hostname>`; `<domain>` if ≠ hostname; Tailscale FQDN if not equal to domain or hostname; Tailscale short name if ≠ hostname and ≠ the first label of the domain; then `IP.n` for each filtered IP.
- Signed with `openssl x509 -req -days 40 -sha256 -CAserial rootCA.srl -CAcreateserial`. `NotBefore` is the signing time (no backdating).
- AKI/SKI on the leaf: not requested in `v3_req`. Whether OpenSSL adds them by default depends on its version. **Unverified.**

**Bundles**
- `server.pem` = `server.crt` followed by `server.key` (`:1237`).
- `server.pfx` = key + leaf + **root** (`-certfile rootCA.crt`), password from `.pfx-pass` (`:1404-1421`). The encryption algorithm is whatever the host's `openssl pkcs12 -export` default is: RC2/3DES on OpenSSL 1.1.1, AES-256-CBC + PBKDF2 on OpenSSL 3.x.
- `.pfx-pass`: `openssl rand -base64 32`, mode 0600 root:root (`:1283-1349`). Overrides: `LOCAL_HTTPS_PFX_PASSWORD`, `LOCAL_HTTPS_PFX_PASSWORD_FILE`. Interactive installs may type a password instead.
- `server.csr`, `ca-openssl.cnf`, `server-openssl.cnf` and `rootCA.srl` are left in the directory.

## 2. Renewal (verified)

- `server_cert_needs_renew` (`:1147-1155`): renew if `server.crt` is missing or expires within 7 days (`openssl x509 -checkend 604800`).
- **Only expiry or `--force-renew` triggers issuance.** A changed IP set, a new Tailscale name, or `--renew --domain X` without `--force-renew` does not reissue: the domain is persisted (`write_state`) but the certificate is unchanged until it is due (`:2342`, `:2365-2369`).
- On a no-op `--renew`: nothing is rebuilt, nothing restarts, and the state is rewritten (`:2365-2369`).
- On renewal: rebuild the PFX, reapply permissions, restart Pi-hole (FTL or Lighttpd), and **restart Technitium** whenever it is detected (`:2371-2388`).

## 3. Host identity and SANs (verified)

- Hostname: `hostname`, with `localhost` as a fallback (`:1062-1066`).
- **Domain precedence** (`resolve_domain`, `:218-246`):
  1. `--domain` CLI flag;
  2. `LOCAL_HTTPS_DOMAIN`;
  3. `domain` in `state.env`;
  4. Pi-hole `webserver.domain` (via `pihole-FTL --config webserver.domain`, falling back to an awk parse of `/etc/pihole/pihole.toml`), only when Pi-hole is detected;
  5. `pi.hole`.
- **Domain grammar** (`sanitize_domain`, `:158-187`):
  - trimmed, lowercased, trailing dot removed, ≤ 253 characters, only `[a-z0-9.-]`;
  - no leading dot, no `..`, no trailing `-`, not a dotted-quad;
  - each label 1-63 characters, not starting or ending with `-`.
  - CLI and env values that fail are fatal; an invalid state value falls through to the next source.
- **IP SANs** (`collect_san_ips_from_hostname_i`, `ip_ok_for_san`, `:370-432`):
  - source `hostname -I`;
  - drops entries containing `%`, `0.0.0.0`, `127.*`, `169.254.*`, `172.17.*`-`172.20.*`, `::1`, `fe80:*`/`FE80:*`;
  - everything else is kept, including public IPv4, global IPv6 and **temporary (privacy) IPv6 addresses**;
  - capped at `LOCAL_HTTPS_SAN_MAX_IPS` (default 20).
  - `hostname -I` does not exist on BusyBox (issue #2).
- **Tailscale** (`:1089-1104`, `:2346-2356`): only if both `tailscale` and `jq` exist; `tailscale status -json | jq -r .Self.DNSName`, trailing dot stripped; the short name is the first label.

## 4. Files, ownership and permissions (verified, `apply_permissions` `:1870-1963`)

| Path | Mode | Owner |
|---|---|---|
| `/etc/ssl/servercerts/` | 0750 | root:certs |
| `rootCA.crt`, `server.crt`, `rootCA.srl` | 0644 | root:certs |
| `rootCA.key` | 0600 | root:certs |
| `server.key`, `server.pem`, `server.pfx` | 0640 | root:certs |
| `.pfx-pass` | 0600 | root:certs (group set by `chgrp -R`) |

- Group `certs` is created if missing.
- Added to `certs`: `www-data` and `pihole` (if they exist), the Technitium `dns-server` user (when Technitium is reachable), the custom Technitium service user, and `$SUDO_USER` only when `LOCAL_HTTPS_ADD_SUDO_USER_TO_CERT_GROUP=1`. Existing members are re-added (preserved).
- The README tells users to add their own services (grafana, nginx) to `certs`. **A shared group plus a shared key is a documented user contract** that migrated installs must preserve.
- `chown -R root:root` then `chgrp -R certs` on the directory: every file in it ends up root:certs.

## 5. Integrations (verified)

### 5.1 Pi-hole
- Detection: `command -v pihole` (`:1033`).
- Stack (`detect_pihole_stack`, `:1423-1454`): Lighttpd if `/etc/lighttpd/conf-enabled/15-pihole-admin.conf` or `10-pihole.conf` exists, or if lighttpd is active or running while Pi-hole is present. Otherwise FTL if `pihole-FTL` exists. Otherwise unknown.
- Applying at install: interactive prompt (default No); non-interactive only with `LOCAL_HTTPS_AUTO_PIHOLE=1`. The default is 1 under BOOTSTRAP, i.e. when run from `install.sh` (`:26-39`).
- **FTL (v6+)** (`deploy_pihole_ftl_tls`, `:1505-1515`):
  - `pihole-FTL --config webserver.tls.cert /etc/ssl/servercerts/server.pem` and `pihole-FTL --config webserver.tls.validity 0`, **and also** an awk rewrite of `/etc/pihole/pihole.toml` that creates the file if missing (`:1456-1503`);
  - restart `pihole-FTL` (the message warns it "can take up to 90s");
  - a check with `curl -k https://127.0.0.1/admin/` (TLS verification disabled; the result is only printed).
- **Lighttpd (Pi-hole < 6)** (`:1583-1635`):
  - `apt-get update && apt-get install -y lighttpd-mod-openssl` (needs internet);
  - inserts `"mod_openssl",` after `server.modules = (` with sed;
  - upserts a `# BEGIN local-https` / `# END local-https` block in `/etc/lighttpd/lighttpd.conf`, containing `$SERVER["socket"] == ":443" { ssl.engine = "enable"; ssl.pemfile = server.pem }` and a `:80` redirect `^/admin(.*)` → `https://<preferred>/admin$1`;
  - validates with `lighttpd -tt -f`; on test or restart failure, restores the backup and dies.
- Preferred URL host (`choose_preferred_dns`, `:1517-1534`): the domain if Pi-hole is present, else the Tailscale FQDN, else the hostname, else the first IPv4, else `localhost`.

### 5.2 Technitium DNS
- Reachability (`technitium_detect_base_url`, `:998-1028`): `curl -k https://127.0.0.1:53443/` (any HTTP code); else `http://127.0.0.1:5380/` returning 200; a 3xx from 5380 → retry 53443.
- Service name (`:504-542`): first loaded unit among `dns.service`, `technitium-dns.service`, `technitiumdns.service`, `TechnitiumDnsServer.service` whose `ExecStart` matches `technitium|TechnitiumDnsServer|dnsserver`; else the first `technitium*.service` unit file with a matching ExecStart.
- Service user: `systemctl show -p User`; empty → `root` (`:544-555`).
- Sandbox drop-in for non-root users (`:557-597`): `/etc/systemd/system/<svc>.d/local-https.conf` with the marker comment `# Managed by local-https: Technitium certificate access` and `ReadOnlyPaths=/etc/ssl/servercerts/server.pfx`, then `daemon-reload`. When access changed, Technitium is restarted before configuration (`:1732-1742`).
- Running-process group check via `/proc/<MainPID>/status` (`:1906-1926`).
- Configuration (`configure_technitium_required_install`, `:1721-1868`):
  - `POST /api/user/login` (user default `admin`, password required, optional TOTP), then `POST /api/settings/set` with `webServiceEnableTls=true`, `webServiceUseSelfSignedTlsCertificate=false`, `webServiceTlsCertificatePath=<pfx>`, `webServiceTlsCertificatePassword=<pass>`, then logout;
  - 5 interactive retries;
  - credentials from `LOCAL_HTTPS_TECH_USER`, `LOCAL_HTTPS_TECH_PASS`, `LOCAL_HTTPS_TECH_PASS_FILE` and `LOCAL_HTTPS_TECH_TOTP`; they are **never persisted**.
- **TLS to the API** (`tech_curl_tls_flags`, `:1703-1719`): over HTTPS, it tries `--cacert rootCA.crt` and **falls back to `-k` (no verification)**, or always uses `-k` when `LOCAL_HTTPS_TECH_INSECURE_TLS=1`.
- Upstream behaviour (verified in Technitium `DnsServerCore/DnsWebService.cs`, master, v15.6.x):
  - the web-service PFX is **re-read automatically** when its `LastWriteTimeUtc` changes, checked every 60 s (`StartTlsCertificateUpdateTimer`);
  - the whole PFX collection is served as the chain (`SslStreamCertificateContext.Create(cert, collection, false)`);
  - the file must end in `.pfx` or `.p12`; path and password are each at most 255 characters;
  - loading uses `.NET X509CertificateLoader.LoadPkcs12CollectionFromFile`.
  - A restart on renewal is therefore not required by Technitium itself.
- Upstream `DnsServerApp/systemd.service`: `User=dns-server`, `ProtectSystem=strict`, and a comment asking for `ReadOnlyPaths=` for certificates outside `/etc/dns`.
- **Inode pitfall:** a `ReadOnlyPaths=<file>` drop-in bind-mounts that file's inode into the service namespace. Replacing the file by atomic rename leaves the service seeing the old inode until restart. v1 hides this because `openssl pkcs12 -out` rewrites in place and v1 restarts anyway.

### 5.3 Pi-hole FTL upstream facts (verified in `pi-hole/FTL` master, v6.9)
- `webserver.tls.cert`: a PEM containing a certificate and a private key; every directory on the path must be accessible by the FTL user (typically `pihole`); flagged `FLAG_RESTART_FTL` (`src/config/config.c`).
- `webserver.tls.validity`: 0 means FTL never regenerates the certificate; otherwise it regenerates **its own** certificates 2 days before expiry (default 47, minimum 7).
- If the configured certificate file is **missing or unreadable**, FTL tries to generate a self-signed certificate at that path (`src/webserver/webserver.c`).
- civetweb/mbedTLS loads every certificate in the file (`mbedtls_x509_crt_parse_file`) and passes the list to `mbedtls_ssl_conf_own_cert` (`civetweb/mod_mbedtls.inl`). A leaf + intermediate + key PEM should therefore serve the chain. Static analysis only; **runtime unverified**.
- There is no TLS reload signal (`src/signals.c` RT signals cover lists, aliases, hostnames, ARP). **Loading a new certificate requires restarting FTL, which is also the DNS server.**

## 6. Scheduling (verified, `:1965-2096`)

- systemd (preferred): `/etc/systemd/system/local-https-renew.service` (`Type=oneshot`, `ExecStart=/usr/local/sbin/local-https --renew`, explicit PATH) and `local-https-renew.timer` (`OnCalendar=*-*-* 03:00:00`, `RandomizedDelaySec=30m`, `Persistent=true`, `WantedBy=timers.target`), `enable --now`.
- No `After=time-sync.target`. On hosts without an RTC (Raspberry Pi) a `Persistent=true` catch-up run at boot may happen before NTP sync. **Assumed risk, not observed.**
- cron fallback: installs `cron` with apt if `crontab` is missing; the line is `0 3 * * * /usr/local/sbin/local-https --renew 2>&1 | logger -t local-https`, or `>> /var/log/local-https-renew.log 2>&1` plus `/etc/logrotate.d/local-https-renew` when `logger` is missing.
- Interactive install offers systemd, cron or skip (typing `SKIP` confirms).

## 7. State (verified, `:122-156`, `:442-502`)

- `/var/lib/local-https/state.env`: lines `key='value'` (single quotes, `'` escaped as `'\''` by `sh_quote`). **Read with grep and parsed, never sourced.**
- Keys: `installed_at`, `last_run_at`, `hostname`, `domain`, `applied_targets` (`pihole+technitium`|`pihole`|`technitium`|`none`), `autorenew_method` (`systemd`|`cron`|`none`), `pihole_detected`, `technitium_detected` (`0`/`1`), `tailscale_detected` (`yes`/`no`), `rootca_fingerprint_sha256` (DER SHA-256, uppercase colon-separated), `server_enddate_raw`, `server_enddate_epoch`, `server_enddate_utc`, `cert_renewed`.
- Marker `/var/lib/local-https/installed`.

## 8. CLI contract (verified, `parse_cli` `:2523-2657`)

| Invocation | Behaviour | Exit |
|---|---|---|
| no args, `--help`, `-h`, unknown first arg | print help | 0 |
| `--version`, `--v`, `-V` | prints `local-https 1.1.2` | 0 |
| `--update [--yes]` | see section 10; unknown sub-option → error | 0/1 |
| `--install [--domain X \| --domain=X]` | refuses if marker or state exists (unless BOOTSTRAP); unknown sub-options ignored | 0/1 |
| `--renew [--force-renew] [--domain X]` | forces non-interactive; requires root and an installed system | 0/1 |
| `--check` | "renew needed" or `server.crt` missing → **10**; valid → 0 | 0/10/1 |
| `--status` | no root needed; prints install, host and state sections | 0 |
| `--print-ca` | requires an installed system; prints `rootCA.crt` | 0/1 |
| `--print-pfx-pass` | requires root | 0/1 |
| `--rotate-pfx-pass` | new password, rebuilds the PFX, reconfigures Technitium (needs credentials when non-interactive) | 0/1 |
| `--configure [--domain X]` | re-detect, reissue if missing, rebuild the PFX, redeploy | 0/1 |
| `--uninstall [--yes] [--purge-certs]` | typed confirmations `UNINSTALL` / `PURGE` unless `--yes` | 0/1 |

- Missing `--domain` value → error. `--domain` beginning with `--` → error.
- Errors print `[ERROR] …` to stderr and exit 1.
- Non-interactive when `LOCAL_HTTPS_NONINTERACTIVE` is truthy **or stdin is not a TTY** (`:41`).
- Truthy values: `1|true|TRUE|yes|YES`.

**Environment variables:**

| Variable | Purpose |
|---|---|
| `LOCAL_HTTPS_NONINTERACTIVE`, `LOCAL_HTTPS_VERBOSE`, `LOCAL_HTTPS_BOOTSTRAP` | mode switches |
| `LOCAL_HTTPS_SAN_MAX_IPS` | IP SAN cap |
| `LOCAL_HTTPS_ADD_SUDO_USER_TO_CERT_GROUP` | add sudo user to `certs` |
| `LOCAL_HTTPS_TECH_INSECURE_TLS`, `LOCAL_HTTPS_TECH_USER`, `LOCAL_HTTPS_TECH_PASS`, `LOCAL_HTTPS_TECH_PASS_FILE`, `LOCAL_HTTPS_TECH_TOTP` | Technitium access |
| `LOCAL_HTTPS_AUTO_PIHOLE` | non-interactive Pi-hole apply |
| `LOCAL_HTTPS_DOMAIN` | domain |
| `LOCAL_HTTPS_PFX_PASSWORD`, `LOCAL_HTTPS_PFX_PASSWORD_FILE` | PFX password source |
| `LOCAL_HTTPS_SHOW_REPO_HINT` | repo hint banner |
| `LOCAL_HTTPS_SOURCE_URL`, `LOCAL_HTTPS_INSTALLER_URL` | update sources |
| `STEP_DELAY` | cosmetic delay |

`install.sh` adds `LOCAL_HTTPS_RAW_BASE`, `LOCAL_HTTPS_EXPECTED_SHA256` and `LOCAL_HTTPS_UPDATE_ONLY`.

## 9. Uninstall (verified, `:2231-2295`)

- Removes `/usr/local/sbin/local-https`, the systemd units (disable/stop first), the cron line (any line containing `--renew` and the path or `local-https`), the cron log, the logrotate file, **the whole `/var/lib/local-https`**, and the Lighttpd block (then restarts Lighttpd).
- `--purge-certs`: also removes the Technitium drop-in (only if it carries the marker) and `rm -rf /etc/ssl/servercerts`.
- **Gaps:**
  - FTL keeps `webserver.tls.cert` pointing at the deleted `server.pem`, so FTL then tries to generate a certificate in a directory that no longer exists and HTTPS breaks;
  - Technitium keeps pointing at the deleted PFX;
  - the `certs` group remains.

## 10. Install and update channel (verified)

**`install.sh`:**
- root only;
- downloads `local-https.sh` from `raw.githubusercontent.com/luizbizzio/local-https/main` (overridable);
- checks SHA-256 against `EXPECTED_SHA256_DEFAULT`, which a workflow rewrites on every push (`update-install-sha.yml`);
- sanity checks: shebang, not HTML, contains `SCRIPT_CMD_NAME="local-https"` or `parse_cli`, `bash -n`, at least 2000 bytes;
- atomic install to `/usr/local/sbin/local-https`;
- then runs `--install` with BOOTSTRAP unless already configured or `LOCAL_HTTPS_UPDATE_ONLY=1`.

**Security property:** the expected hash and the script come from the same origin and are updated together, so this is an **integrity check, not authentication**.

**Limitation found in CI (2026-12-01):** on a machine without a controlling terminal (GitHub Actions; some automation), `[ -r /dev/tty ]` succeeds, but opening `/dev/tty` fails with "No such device or address". The final `exec </dev/tty …` in `run_installer_interactive` (`install.sh:124-131`) then aborts the installation after the binary was installed. The 2.0 installer must not depend on `/dev/tty` being openable.

**v1 `--update` contract that any 2.0 delivery to existing users must satisfy** (`:828-946`):
1. GET `LOCAL_HTTPS_SOURCE_URL` (default `.../local-https/main/local-https.sh`) and extract `VERSION="X.Y.Z"` using the strict regex `^[0-9]+(\.[0-9]+){2}$`. A pre-release suffix makes the comparison fail, so it is reported as "installed is newer" and nothing happens.
2. GET `LOCAL_HTTPS_INSTALLER_URL` (default `.../main/install.sh`). It must start with `#!`, contain the literal `EXPECTED_SHA256_DEFAULT=`, and pass `bash -n`.
3. Run it as root: `env LOCAL_HTTPS_UPDATE_ONLY=1 LOCAL_HTTPS_NONINTERACTIVE=1 bash install.sh`.
4. Require the last whitespace-separated field of `/usr/local/sbin/local-https --version` to equal the new version.

Consequences for 2.0:
- the original repository must keep a `local-https.sh` that carries `VERSION="2.0.0"`;
- the new `install.sh` must be bash-parsable and contain that literal;
- the v2 binary must live at `/usr/local/sbin/local-https`;
- the v2 binary must print `local-https 2.0.0`;
- the existing timer and cron line (`/usr/local/sbin/local-https --renew`) must keep working unchanged with the v2 binary.

## 11. Pre-1.0 legacy (verified, `legacy/pihole-https.sh`)

The pre-1.0 "pihole-https" used a self-signed RSA-2048 **leaf** (10 years) in `/etc/ssl/mycerts/<hostname>.{key,crt,pem}`, with no CA, and optionally copied the `.crt` into `/var/www/html/admin`. v1 does not migrate it; v2 only detects and reports it (`--doctor`).

## 12. Behaviours worth preserving or fixing

| # | Observation | 2.0 handling |
|---|---|---|
| 1 | Root `pathlen:0` | Legacy-direct issuer for migrated installs (ADR 0002) |
| 2 | Leaf key never rotated | New key on every issuance by default; `rotate_key=false` compatibility switch (ADR 0003) |
| 3 | SAN/domain change does not reissue | SAN-set change triggers renewal (stable addresses only) |
| 4 | Install shows `sha256sum rootCA.crt` (file hash) as "Root CA SHA-256 fingerprint" (`:2141-2146`), which differs from the certificate fingerprint operating systems show | Always show the DER fingerprint; the migration notes explain why the number differs from v1's install screen |
| 5 | Technitium API reached with `-k` | Prefer loopback HTTP; for HTTPS, verify against the local CA; `LOCAL_HTTPS_TECH_INSECURE_TLS` honoured for loopback API calls only, with a warning, and never for health checks |
| 6 | FTL configured twice (CLI and awk on the TOML) | Official `pihole-FTL --config` only |
| 7 | Technitium restarted on every renewal | Rely on its 60 s reloader, verified by a TLS handshake; restart as a fallback. Keep v1 restarts while a v1 per-file drop-in is in place |
| 8 | Purge leaves services pointing at deleted files | Revert FTL to its default path before purging; warn about Technitium |
| 9 | Temporary IPv6 addresses in SANs | Ignored, so they cannot cause renewal churn |
| 10 | No time-sync ordering | `After=time-sync.target` plus a clock-sanity guard |
| 11 | Same-origin hash pin | ECDSA-signed manifest (ADR 0007) |
| 12 | Unknown commands print help with exit 0 | Preserved for the v1 command set; new commands validate strictly |

## 13. Issue history relevant to compatibility

| Issue | Lesson |
|---|---|
| #2 | Pi-hole inside Docker; BusyBox lacks `hostname -I` and `apt-get` |
| #3, #6 | Users run Pi-hole and Lighttpd on non-default ports; never change ports |
| #4 | Two Pi-holes named `pi.hole` → the configurable domain (PR #11) |
| #7 | Users need a reversible install and a clean uninstall |
| #9 | Firefox rejects a CA:TRUE leaf (`MOZILLA_PKIX_ERROR_CA_CERT_USED_AS_END_ENTITY`) → separate root and leaf; origin of `pathlen:0` |
| #13 | Technitium v15 runs as non-root `dns-server` under `ProtectSystem=strict`; the PFX must be group-readable and allowed by `ReadOnlyPaths=` |

## 14. Feature parity matrix

| v1 feature | 2.0 plan | Phase |
|---|---|---|
| `--version/--v/-V` → `local-https X.Y.Z` | Same format; the last field is the bare version | 1 |
| Help and unknown command → exit 0 | Same; new commands strict (exit 2) | 1 |
| `--install [--domain]` | Same; adds a detection preview and confirmation | 2 |
| `--renew [--force-renew] [--domain]` | Same; adds SAN/scope/issuer-change triggers | 2 |
| `--check` 0/10 | Same codes; `--json` | 1 |
| `--status` without root | Same plus certificates and deployments; `--json` | 1-2 |
| `--configure [--domain]` | Same, with a plan preview | 2 |
| `--print-ca` | Same PEM output | 1 |
| `--print-pfx-pass`, `--rotate-pfx-pass` | Same; `--target <id>` | 2 |
| `--update [--yes]` | Signed manifest, explicit, transactional | 3 |
| `--uninstall [--yes] [--purge-certs]` | Same prompts; keeps keys by default; purge reverts FTL first | 2 |
| Files in `/etc/ssl/servercerts`, `certs` group | Preserved for migrated installs | 2 |
| Pi-hole FTL and Lighttpd deployment | Adapters with snapshot, health check and rollback | 2 |
| Technitium configuration, non-root user, drop-in | Adapter; directory drop-in; reload verified by handshake | 2 |
| Tailscale SAN | Native JSON parsing, no jq | 2 |
| systemd timer, cron fallback | Preserved for migrated installs; new installs use a 12 h jittered timer | 2 |
| All `LOCAL_HTTPS_*` variables | Honoured | 1-2 |

New in 2.0: `--doctor`, `--list`, `--export-ca`, `--fingerprint`, `--connect`, `--backup`, `--restore`, `--backup-root`, `--offline-root`, `--recover`, `--revoke`, `--dry-run`, `--json`, `--no-color`/`NO_COLOR`, and subcommand aliases.

## 15. Open verification items

- Leaf + intermediate chain served by FTL and Lighttpd at runtime: Phase 2 container tests.
- Name-constraint enforcement in real browsers and operating systems: Phase 2 browser matrix plus manual mobile checklist.
- Technitium versions older than 15: best effort.
- Exact `hostname -I` output across distributions versus the Go interface enumeration: Phase 2 tests on the CI VM.
