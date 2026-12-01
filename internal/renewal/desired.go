// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package renewal decides when certificates must be (re)issued, issues them
// with fresh keys, and reconciles the files that consumers read.
package renewal

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/pki"
)

// Host is the discovered identity of this machine.
type Host struct {
	Hostname  string
	Addrs     []discovery.Addr
	Tailscale *discovery.Tailscale
}

// Desired is the certificate content a configuration entry asks for.
type Desired struct {
	CommonName string
	DNS        []string
	IPs        []netip.Addr
	KeyType    pki.KeyType
	// Skipped lists names/addresses left out, with the reason, so status and
	// doctor can explain them (out of scope, cap reached, invalid).
	Skipped []string
}

// Desire computes the SAN set for c.
func Desire(cfg *config.Config, c *config.Certificate, h Host, scope *pki.Scope) Desired {
	d := Desired{}
	d.KeyType, _ = pki.ParseKeyType(c.KeyType)
	addDNS := func(n string) {
		if n == "" {
			return
		}
		norm, err := pki.NormalizeDNSName(n)
		if err != nil {
			d.Skipped = append(d.Skipped, n+": "+err.Error())
			return
		}
		if !slices.Contains(d.DNS, norm) {
			d.DNS = append(d.DNS, norm)
		}
	}
	addIP := func(a netip.Addr) {
		ip, err := pki.NormalizeIP(a)
		if err != nil || slices.Contains(d.IPs, ip) {
			return
		}
		d.IPs = append(d.IPs, ip)
	}

	if c.HostIdentity {
		domain, _ := pki.NormalizeDNSName(cfg.Identity.Domain)
		host := h.Hostname
		if cfg.Profile == config.ProfileLegacyV1 {
			// v1 order and rules (local-https.sh:1184-1210): hostname, domain,
			// Tailscale FQDN, Tailscale short name, then IPs.
			d.CommonName = host
			addDNS(host)
			if domain != host {
				addDNS(domain)
			}
			if ts := h.Tailscale; cfg.Identity.Tailscale && ts != nil {
				if ts.FQDN != domain && ts.FQDN != host {
					addDNS(ts.FQDN)
				}
				domainShort := strings.SplitN(domain, ".", 2)[0]
				if ts.Short != host && ts.Short != domainShort {
					addDNS(ts.Short)
				}
			}
		} else {
			addDNS(domain)
			addDNS(host)
			if ts := h.Tailscale; cfg.Identity.Tailscale && ts != nil {
				addDNS(ts.FQDN)
				addDNS(ts.Short)
			}
		}
		for _, n := range cfg.Identity.ExtraNames {
			addDNS(n)
		}
		var found []netip.Addr
		var truncated bool
		if cfg.Profile == config.ProfileLegacyV1 && !cfg.Network.UseTrustedPrefixes {
			found, truncated = discovery.FilterLegacyV1(h.Addrs, cfg.Identity.MaxIPs)
		} else {
			found, truncated = discovery.FilterStandard(h.Addrs, cfg.TrustedPrefixes(), cfg.Identity.MaxIPs)
		}
		if truncated {
			d.Skipped = append(d.Skipped, "more addresses than identity.max_ips; extra addresses were left out")
		}
		for _, a := range found {
			addIP(a)
		}
		for _, s := range cfg.Identity.ExtraIPs {
			if a, err := pki.ParseIP(s); err == nil {
				addIP(a)
			}
		}
	}
	for _, n := range c.DNSNames {
		addDNS(n)
	}
	for _, s := range c.IPs {
		if a, err := pki.ParseIP(s); err == nil {
			addIP(a)
		}
	}

	// On a constrained issuer, never request what the intermediate cannot
	// sign; report it instead of silently widening the scope (ADR 0010).
	if scope != nil {
		var dns []string
		for _, n := range d.DNS {
			if scope.PermitsDNS(n) {
				dns = append(dns, n)
			} else {
				d.Skipped = append(d.Skipped, n+": outside the approved scope (run local-https --configure to approve it)")
			}
		}
		var ips []netip.Addr
		for _, a := range d.IPs {
			if scope.PermitsIP(a) {
				ips = append(ips, a)
			} else {
				d.Skipped = append(d.Skipped, a.String()+": outside the trusted network prefixes")
			}
		}
		d.DNS, d.IPs = dns, ips
		if d.CommonName != "" && !scope.PermitsDNS(d.CommonName) {
			d.CommonName = ""
		}
	}
	if d.CommonName == "" && len(d.DNS) > 0 {
		d.CommonName = d.DNS[0]
	}
	return d
}

// SANKey is a canonical representation of a SAN set for change detection.
func SANKey(dns []string, ips []netip.Addr) string {
	d := slices.Clone(dns)
	slices.Sort(d)
	var is []string
	for _, a := range ips {
		is = append(is, a.String())
	}
	slices.Sort(is)
	return strings.Join(d, ",") + "|" + strings.Join(is, ",")
}

// CompatibilityScope is the name-constraint scope of the compatibility
// intermediate (ADR 0012): exactly the DNS names of the certificates in
// compatibility mode and each of their addresses as a single /32 or /128.
// strict is the strict intermediate's scope, which already filtered the
// names, so the result is never wider than the approved scope.
func CompatibilityScope(cfg *config.Config, h Host, strict *pki.Scope) (pki.Scope, error) {
	var sc pki.Scope
	for i := range cfg.Certificates {
		c := &cfg.Certificates[i]
		if !c.Compatibility() {
			continue
		}
		d := Desire(cfg, c, h, strict)
		sc.DNS = append(sc.DNS, d.DNS...)
		for _, a := range d.IPs {
			sc.IP = append(sc.IP, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return sc.Normalize()
}
