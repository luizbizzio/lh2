# Moving from the v1 root to the new hierarchy (optional)

When Local HTTPS 2.0 takes over a v1 installation, it keeps everything as v1
had it: the same Root CA (already trusted by your devices), the same files in
`/etc/ssl/servercerts`, the same schedule. Nothing has to change.

v1's root signs every certificate directly, so its private key must stay on
the host, and it has no name constraints. New installations instead use a
root that only signs an intermediate CA limited to your local names and
networks, and that root key can be taken off the host
([root-key.md](../security/root-key.md)). This guide moves a v1 installation
to that design. It is optional.

## 1. Prepare (nothing changes yet)

```
sudo local-https --new-hierarchy
```

This creates a new Root CA and prints it, with its fingerprint. Your services
keep using certificates from the v1 root.

## 2. Trust the new root on every device

Install the new root (`/etc/local-https/rootCA.crt`) on every device, **next
to** the v1 root, exactly like you installed the v1 root. Compare the
fingerprint. Take your time: nothing breaks while you do this.
`local-https --status` reminds you that the move is prepared.

## 3. Activate

```
sudo local-https --new-hierarchy activate
```

You confirm by typing `ACTIVATE`. Then:
- every certificate is reissued from the new intermediate CA and deployed;
- the files stay where they are, with the same owners, permissions and PFX
  password. `server.crt` and `server.pem` now also contain the intermediate
  CA. Software that reads `server.crt` as its certificate file serves the
  full chain, which clients need;
- if Pi-hole FTL uses mbed TLS (Pi-hole 6.x), it cannot load the strict
  chain. You are asked to approve [compatibility mode](../security/compatibility-mode.md)
  for it, and it gets its own certificate. Without approval nothing changes.
  Non-interactive: add `--yes --compatibility-mode`;
- once everything is deployed, the v1 root's private key is deleted, so it
  can never sign again, together with its copy in the pre-migration snapshot. The new root replaces it in
  `/etc/ssl/servercerts/rootCA.crt`, and the v1 root is kept as
  `rootCA-v1.crt` for reference.

If a service cannot be deployed, it keeps its v1-root certificate (your
devices still trust it). Fix the problem shown and run the command again.

## 4. Afterwards

- Remove the v1 root from your devices (`--status` shows its fingerprint).
- Make an encrypted backup of the new root key and consider taking it off
  the host: `sudo local-https --backup-root`, then `--offline-root`.
- Certificates now last 7 days and renew 3 days before expiry, checked
  twice a day. Pi-hole restarts only happen between 02:00 and 05:00 unless a
  certificate is about to expire or must be replaced urgently.
- Public IP addresses are no longer put into certificates unless you add
  their prefix to `network.trusted_prefixes` in `/etc/local-https/config.json`.

There is no way back to the v1 root after activation, by design: its key is
gone.
