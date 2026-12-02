# Strict mode and compatibility mode

New Local HTTPS installations sign service certificates with an
**intermediate CA** that carries X.509 **name constraints**: it may only
vouch for your approved local names and networks. If its key were ever
stolen, clients that enforce name constraints would still refuse a
certificate for, say, your bank. (The constraints do not limit the Root CA
key; see [root-key.md](root-key.md).)

## Strict mode (default)

The name constraints are marked **critical**, as RFC 5280 requires. A client
that does not understand them must reject the certificate instead of ignoring
them. Every certificate uses strict mode unless you explicitly choose
otherwise.

## Why compatibility mode exists

Some services cannot load a certificate chain with critical name
constraints. Today the known case is **Pi-hole FTL 6.x**: its web server
uses mbed TLS, which cannot parse the extension
([Mbed-TLS/mbedtls#8759](https://github.com/Mbed-TLS/mbedtls/issues/8759)). We
tested a real FTL 6.9: with a strict chain it stops serving HTTPS ("Error
initializing SSL context").

## What compatibility mode does

- The service gets its certificate from a **separate** intermediate CA,
  signed by the same Root CA, so your devices need no change.
- That intermediate's name constraints are marked **non-critical**, and they
  cover **only** that service's own DNS names and addresses: each address as
  a single address, never a whole network. An X.509 DNS name constraint
  always permits the name **and its subdomains** (RFC 5280, section
  4.2.1.10; there is no exact-name form): a constraint for `pi.hole` also
  permits `x.pi.hole`. When the names or addresses change, the intermediate
  is reissued (this needs the root key, see below).
- Every other certificate keeps the strict intermediate. Its key is separate.

## The trade-off

Every client we tested enforces the constraints whether they are critical or
not: Chrome, Edge, Firefox and Safari/WebKit on Windows, macOS and Linux, and
the Windows, macOS, OpenSSL, NSS, .NET and Go verifiers
([evidence](../compatibility/name-constraints.md)).

A client that does not implement name constraints at all treats the two modes
differently:
- in strict mode, it rejects the chain;
- in compatibility mode, it ignores the constraints. mbed TLS-based clients
  do this.

So if the compatibility intermediate's key were stolen, such a client would
accept a certificate for any name from it. Clients that enforce constraints
would still reject anything outside the service's own names.

## Turning it on

Local HTTPS detects Pi-hole FTL built with mbed TLS during `--install` and
`--configure`. It explains the trade-off and asks; the default answer is
**no**. Without approval, Pi-hole keeps its own certificate and nothing else
changes.

| How you run it | How to approve |
|---|---|
| Interactive | answer **y** when asked |
| Non-interactive | `--compatibility-mode` or `LOCAL_HTTPS_COMPATIBILITY_MODE=1` |
| Another service with the same limitation | `local-https --add-cert <id> ... --compatibility-mode` |

Local HTTPS never switches modes on its own, and it never signs service
certificates with the root key instead (only migrated v1 installations do
that, as v1 did).

## Seeing the active mode

`local-https --status` shows the security mode, both intermediates, and which
certificates use compatibility mode. `local-https --doctor` checks that:
- the strict intermediate is critical;
- the compatibility intermediate is non-critical and no wider than its
  certificates' names (with their subdomains) and single addresses.

It also tells you when Pi-hole FTL no longer needs compatibility mode.

## Going back to strict mode

```
sudo local-https --configure --strict-mode
```

The certificates move to the strict intermediate under the same root, so
devices need no change, and they are deployed right away. If a service still
cannot load the strict chain, the deployment is rolled back, the service keeps
serving its previous certificate, and the certificate stays in compatibility
mode. Once nothing uses compatibility mode, its intermediate CA key is
deleted.

Pi-hole FTL's development branch has moved to OpenSSL
([pi-hole/FTL#2941](https://github.com/pi-hole/FTL/pull/2941)), and in our CI
it serves strict chains. Once a release with it reaches you, `--doctor`
suggests switching back, and new installations no longer ask.

## With an offline root

The compatibility intermediate is created and renewed with the root key,
like the strict one. `--offline-root` renews both first if they have less
than 300 days left. While the root is offline, a new address for a
compatibility-mode service cannot be added until you run
`local-https --renew-intermediate --root-backup FILE`; `--status` and
`--doctor` say when this is needed.
