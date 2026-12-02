# Local DNS records

A certificate is only useful if your devices can find the name it is issued
for. `local-https --doctor` warns when the configured name does not resolve.

## Pi-hole 6

```sh
sudo local-https --dns-record                    # this host's name -> its private IPv4
sudo local-https --dns-record --name nas.home.arpa --ip 192.168.1.20
```

`--ip` takes an IPv4 address: an IPv6 record could be added but not
verified yet (the check asks for A records only), so it is refused.
Without `--ip`, the address is this host's private IPv4 address on a real
interface (Docker, VM and other bridges are skipped), preferring the trusted
prefixes. If there are several, it lists them and asks for `--ip`.

The command is never run automatically. It:

- adds one entry to Pi-hole's Local DNS Records (`dns.hosts`) through the
  official `pihole-FTL --config` command, which validates it;
- keeps every other record, and checks afterwards that they are all still
  there;
- does nothing if the record already exists;
- refuses, without changing anything, when the name already points at a
  different address (that record is yours; change it in Pi-hole's web
  interface if it is wrong), or when Pi-hole's current records cannot be read
  unambiguously;
- does not restart Pi-hole (FTL applies `dns.hosts` without a restart), and
  then asks Pi-hole itself (not the hosts file) whether it answers the name
  with the address.

`--dry-run` shows the record without adding it.

## Other DNS servers

Technitium, AdGuard Home and routers are not changed automatically: their
APIs need credentials or zones that Local HTTPS should not create on its own.
Without Pi-hole 6, `--dns-record` prints the record to add by hand. In
Technitium it goes in a zone (for example `home.arpa`) as an A record, and in
AdGuard Home under Filters > DNS rewrites.

## Tested

`tests/integration/pihole.sh` on a real Pi-hole 6 adds a record next to an
existing one. It checks both with `dig`, confirms FTL was not restarted, and
checks that a second run changes nothing and that a conflicting address is
refused.
