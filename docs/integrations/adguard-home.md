# AdGuard Home

Local HTTPS can give AdGuard Home's web interface (and its DNS-over-HTTPS and
DNS-over-TLS endpoints) a certificate from your Local HTTPS CA and keep it
renewed.

## What is supported

- A native AdGuard Home installed with its official install script or release
  archive: the `AdGuardHome` systemd service, with its configuration in
  `/opt/AdGuardHome/AdGuardHome.yaml` or wherever the service's `-c` option
  points.
- New Local HTTPS installations (strict mode). Migrated v1 installations first
  move to the new hierarchy (`local-https --new-hierarchy`).
- Not configured automatically: the snap package (its confinement cannot read
  files outside the snap) and AdGuard Home in a container. For a container,
  bind-mount a directory and use a manual certificate:

  ```sh
  local-https --add-cert adguard --out key:/srv/adguard/certs/key.pem \
    --out fullchain:/srv/adguard/certs/fullchain.pem
  ```

  List the key output first, then point AdGuard Home's encryption settings at
  the two files as seen inside the container.

## Setting it up

`local-https --install` and `local-https --configure` detect AdGuard Home and
ask before changing anything. AdGuard Home's settings change only through its
own API, which needs your AdGuard Home user name and password. They are used
for that one run and never stored.

Without a terminal, opt in and pass the credentials through the environment:

| Variable | Meaning |
|---|---|
| `LOCAL_HTTPS_AUTO_ADGUARD=1` | Configure AdGuard Home without asking |
| `LOCAL_HTTPS_ADGUARD_USER` | AdGuard Home user name |
| `LOCAL_HTTPS_ADGUARD_PASS` or `LOCAL_HTTPS_ADGUARD_PASS_FILE` | Its password (the file form keeps it out of the process list) |
| `LOCAL_HTTPS_ADGUARD_HTTPS_PORT` | HTTPS port when encryption is still off (default 443; refused if the port is in use) |
| `LOCAL_HTTPS_ADGUARD_URL` | API address if the web interface is not on `0.0.0.0` or loopback (must be a loopback address) |

What happens:

1. Local HTTPS issues a certificate for AdGuard Home with its own key, in
   `/etc/local-https/deploy/adguard/` (`key.pem` 0600 and `fullchain.pem`, owned
   by root, which AdGuard Home runs as).
2. It reads AdGuard Home's current encryption settings and sends them back with
   only these changes: encryption on, the two file paths, the server name and,
   if encryption was off, the HTTPS port. Every other setting, including ones
   Local HTTPS does not know about, is sent back unchanged.
3. AdGuard Home checks the pair. If it refuses, its previous settings are put
   back. A warning that the chain is "not signed by a trusted CA" is expected:
   AdGuard Home checks against the public CAs, and yours is private.
4. AdGuard Home applies the settings, which also reconfigures its DNS server.
   Local HTTPS measures how long DNS stopped answering and prints it.
5. Local HTTPS checks that AdGuard Home serves the new certificate.

## Renewals

AdGuard Home v0.107.72 and later watch the certificate files and load a new
pair in memory, without a restart and without touching DNS. Local HTTPS writes
the key before the certificate (AdGuard Home reloads when the certificate
changes and reads both then) and checks that the new certificate is served. If
it is not served within 30 seconds, for example on an older AdGuard Home,
Local HTTPS restarts the service once. A restart briefly interrupts DNS, and
the measured interruption is printed. Because of that possible restart,
scheduled AdGuard Home renewals wait for the restart window (02:00-05:00 by
default) unless the certificate is close to expiry, like other DNS servers.

## Removing

`local-https --uninstall --purge-certs` cannot change AdGuard Home's settings
(the password is not stored). It warns instead. AdGuard Home keeps serving the
loaded certificate until it restarts and then turns HTTPS off. To avoid that,
open Settings > Encryption settings first and choose another certificate or
turn encryption off.

## Tested

The CI job "AdGuard Home" installs AdGuard Home v1.0.0 from its release
archive (SHA-256 pinned), finishes its setup wizard, configures it with Local
HTTPS, and runs two forced renewals that must change the served certificate
without restarting AdGuard Home. It also runs a no-op renewal, `--doctor` and
the purge warning.
