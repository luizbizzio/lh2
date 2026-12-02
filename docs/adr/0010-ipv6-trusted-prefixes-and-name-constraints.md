# ADR 0010: IPv6, trusted network prefixes and name-constraint scope

- Status: accepted (2026-11-30)

## Context
v1 puts every non-excluded address from `hostname -I` into the SANs, including
public IPv4, global IPv6 and temporary privacy addresses. 2.0 renews on SAN
changes and, on new hierarchies, constrains the intermediate to an approved
scope. Unfiltered churn would cause constant renewals and constraint violations.

## Decision
- **`network.trusted_prefixes`** (CIDR list, IPv4 and IPv6). Defaults: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (Tailscale/CGNAT), `fc00::/7` (ULA). Users add delegated global IPv6 prefixes and, if they want, public IPv4. Only host addresses inside a trusted prefix become IP SANs (new installs).
- **Discovery:**
  - stable addresses only;
  - on Linux, `/proc/net/if_inet6` flags exclude temporary (0x01), deprecated (0x20), tentative (0x40) and DAD-failed (0x08) addresses;
  - loopback, link-local, multicast, unspecified and zone-scoped addresses are excluded;
  - IPv4-mapped IPv6 is normalised;
  - EUI-64 and RFC 7217 stable-privacy addresses are both treated as stable;
  - known virtual interfaces (docker*, br-*, veth*, virbr*, cni*, flannel*, cali*, podman*, lxcbr*) are excluded on new installs;
  - capped at `LOCAL_HTTPS_SAN_MAX_IPS` (default 20).
- Install lists detected global IPv6 prefixes (/64 unless configured otherwise) and says how to trust one (`network.trusted_prefixes`); it does not ask. Revised before 2.0.0-beta.2: a provider's prefix changes, and devices reach the host by name or private address.
- **Name constraints (new hierarchy):** permitted IP ranges = trusted prefixes; permitted DNS = the configured domain, the short hostname, detected Tailscale tailnet suffix and short name, and explicitly allowed names. Names or addresses discovered later are **not** added automatically: status and doctor report them, and an explicit command expands the scope, which reissues the intermediate (requires the root key).
- **Compatibility intermediate (ADR 0012):** when a certificate is in compatibility mode, its separate intermediate permits only that certificate's exact DNS names and each of its addresses as a single `/32` or `/128`, never whole prefixes.
- **Policy check** enforces the same scope before signing, independently of the X.509 extension.
- **Legacy profile:** v1's address filter (`ip_ok_for_san`) is replicated exactly, except that temporary and deprecated IPv6 addresses are ignored to avoid renewal churn. Trusted prefixes are opt-in.
- Health checks try `127.0.0.1`, `[::1]` and the service's bind addresses; Pi-hole `webserver.port` entries such as `[::]:443s` are parsed; IPv6 URLs are printed in brackets.

## Verification
Name-constraint acceptance and rejection are tested with Go, OpenSSL, NSS `vfychain`, .NET `X509Chain` and macOS `security verify-cert`, **and in real browsers** (Chromium, Firefox and WebKit on Linux; Chrome and Edge on Windows; Chrome and Safari on macOS) on disposable CI VMs, plus a manual iOS and Android checklist. No client is called "enforcing" without evidence. The constraints never limit a stolen root key (threat model 3.3).
