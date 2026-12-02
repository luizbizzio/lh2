# Repairing a damaged compromise ledger

The compromise ledger (`/var/lib/local-https/compromise-ledger.json`, ADR
0011) lists every key, certificate and CA recorded as compromised. Each entry
is hash-chained to the previous one, and the newest head (count and hash) is
also written to an **anchor file** (`/etc/local-https/ledger.head`)
and to `state.json`. A ledger that is unreadable, has a broken chain, or is
older than either recorded head is **damaged**.

## What a damaged ledger stops (fail closed)

Without an intact ledger it is unknown which keys and CAs must never be used
again, so Local HTTPS stops everything that signs, deploys or brings material
back:

- `--renew` (and the schedule), `--configure`, `--add-cert`: nothing is
  issued or deployed. `--renew --dry-run` still shows what would happen.
- Rollback to an old certificate, `--restore`, `--online-root`: refused.

Certificates already deployed keep working **until their own expiration
date**, and no longer: nothing renews them while the ledger is damaged. The
time you have to repair is therefore that date minus now, and it differs per
certificate. Run `local-https --status` (it works with a damaged ledger) to
see each expiry. As a guide: a new installation issues 7-day certificates and
renews them with 3 days left, so a certificate can have anywhere from a few
hours to 7 days left when the ledger is damaged (a host that was already
failing to renew may have less than 3); a migrated 1.x installation issues
40-day certificates and renews them with 7 days left. A certificate that
expires before the ledger is repaired stops working until it is.

`--status` and `--doctor` keep working and say what is wrong. Repair first,
or plan the replacement (below) before the earliest expiry.

## Repair

```
sudo local-https --repair-ledger FILE
```

`FILE` is either a copy of the ledger (`compromise-ledger.json`) or a full
backup made by `local-https --backup` (it asks for the backup's passphrase,
or use `--passphrase-file`).

The copy is accepted only if it is **proven complete**: its hash chain is
intact, and it contains the head recorded in the anchor file and in
`state.json`. A copy that is older (a backup made before the newest record)
or that differs from what this host recorded is refused: it would lose
compromise records. There is no option to accept it anyway.

The damaged file is kept next to the ledger as
`compromise-ledger.json.damaged-<time>` for investigation.

## If no copy can be proven complete

This happens when the anchor file is damaged too, or when every available
copy is older than the newest record. Local HTTPS cannot tell which keys were
recorded after that point, so it cannot safely reuse anything. The safe way
out is a new CA:

1. Note which services use Local HTTPS certificates.
2. `sudo local-https --uninstall --purge-certs` (this deletes every key and
   certificate, including any that may be compromised).
3. `sudo local-https --install` and add the certificates again.
4. Remove the old Root CA from every device and trust the new one.

This is disruptive on purpose: it is the only way to be sure no compromised
key comes back.
