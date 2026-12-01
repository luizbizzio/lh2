// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/pki"
)

// cmdDNSRecord adds a Pi-hole local DNS record for this host's name, so
// devices find the name the certificate is issued for. It is explicit
// (never automatic), adds one record, and never changes or removes any
// other record; a name that already points elsewhere is left alone.
func (a *App) cmdDNSRecord(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	in := a.detect()
	if in.kind != installV2 || in.err != nil {
		a.ui.Error("%v", firstErr(in.err, errNotInstalled))
		return ExitError
	}
	name, err := pki.NormalizeDNSName(firstNonEmpty(o.value("--name"), in.cfg.Identity.Domain))
	if err != nil {
		a.ui.Error("--name: %v", err)
		return ExitError
	}
	ip, err := a.recordAddress(o.value("--ip"))
	if err != nil {
		a.ui.Error("%v", err)
		return ExitUsage
	}
	ctx := context.Background()
	pi, err := pihole.Detect(ctx, a.Runner, nil)
	if err != nil || !pi.Present || pi.Stack != pihole.StackFTL {
		a.ui.Error("local DNS records are added only to Pi-hole 6 on this host. In your DNS server, add: %s %s", ip, name)
		return ExitError
	}
	a.ui.Info("Pi-hole local DNS record: %s -> %s (other records are not changed)", name, ip)
	if o.has("--dry-run") {
		a.ui.Info("Dry run: nothing changed.")
		return ExitOK
	}
	if a.ui.interactive && !o.has("--yes") && !a.ui.Confirm("Add it?", true) {
		a.ui.Info("Cancelled.")
		return ExitOK
	}
	added, err := pihole.AddHost(ctx, a.Runner, ip, name)
	switch {
	case errors.Is(err, pihole.ErrHostConflict):
		a.ui.Error("%v. Local HTTPS does not replace it; change it in Pi-hole (Settings > Local DNS Records) if it is wrong.", err)
		return ExitError
	case err != nil:
		a.ui.Error("%v", err)
		return ExitError
	case !added:
		a.ui.OK("Pi-hole already has this record.")
	default:
		a.ui.OK("Added to Pi-hole: %s %s", ip, name)
	}
	if resolvesTo(ctx, "127.0.0.1:53", name, ip, 10*time.Second) {
		a.ui.OK("%s resolves to %s through Pi-hole.", name, ip)
	} else {
		a.ui.Warn("Pi-hole does not answer %s with %s yet; check Settings > Local DNS Records in its web interface.", name, ip)
	}
	return ExitOK
}

// recordAddress returns --ip, or this host's first private IPv4 address.
func (a *App) recordAddress(flag string) (netip.Addr, error) {
	if flag != "" {
		ip, err := netip.ParseAddr(flag)
		if err != nil || ip.Zone() != "" || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return netip.Addr{}, errors.New("--ip must be a unicast address of this host on your network")
		}
		return ip.Unmap(), nil
	}
	addrs, err := a.Addresses()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ad := range addrs {
		if ip := ad.IP.Unmap(); ip.Is4() && ip.IsPrivate() {
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("no private IPv4 address found on this host; give one with --ip")
}

// resolvesTo asks the DNS server at addr for name until it answers with ip
// or timeout passes.
func resolvesTo(ctx context.Context, addr, name string, ip netip.Addr, timeout time.Duration) bool {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, network, addr)
	}}
	deadline := time.Now().Add(timeout)
	for {
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		got, err := r.LookupNetIP(qctx, "ip", name)
		cancel()
		if err == nil && slices.ContainsFunc(got, func(g netip.Addr) bool { return g.Unmap() == ip }) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}
