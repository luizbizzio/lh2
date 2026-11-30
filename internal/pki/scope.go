// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Scope is the set of names and addresses an intermediate CA may certify. It
// is written into the intermediate as critical X.509 Name Constraints and is
// also enforced by IssueLeaf before signing, independently of whether
// relying parties enforce the extension (ADR 0010).
//
// Security boundary: a Scope constrains the intermediate only. It does not
// limit anyone holding the root key, who can create a new, unconstrained
// intermediate (threat model 3.3).
type Scope struct {
	// DNS lists permitted names. Following RFC 5280 and Go's verifier, the
	// entry "pi.hole" permits "pi.hole" and every name below it.
	DNS []string
	// IP lists permitted address prefixes. An empty list permits no IP SANs:
	// the intermediate then excludes all addresses (see constraintsFor).
	IP []netip.Prefix
}

// Normalize returns a validated, de-duplicated, sorted copy.
func (s Scope) Normalize() (Scope, error) {
	var out Scope
	for _, d := range s.DNS {
		n, err := NormalizeDNSName(d)
		if err != nil {
			return Scope{}, fmt.Errorf("scope: %w", err)
		}
		if !slices.Contains(out.DNS, n) {
			out.DNS = append(out.DNS, n)
		}
	}
	for _, p := range s.IP {
		if !p.IsValid() {
			return Scope{}, errors.New("scope: invalid IP prefix")
		}
		if p.Addr().Zone() != "" {
			return Scope{}, fmt.Errorf("scope: prefix %s has a zone", p)
		}
		if p.Addr().Is4In6() {
			return Scope{}, fmt.Errorf("scope: write IPv4-mapped prefix %s in IPv4 notation", p)
		}
		p = p.Masked()
		if !slices.Contains(out.IP, p) {
			out.IP = append(out.IP, p)
		}
	}
	if len(out.DNS) == 0 {
		// Go cannot express "exclude every DNS name", so an intermediate with
		// no permitted DNS names would be unconstrained for DNS. Refuse.
		return Scope{}, errors.New("scope: at least one permitted DNS name is required")
	}
	slices.Sort(out.DNS)
	slices.SortFunc(out.IP, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out, nil
}

// PermitsDNS reports whether name is inside the scope.
func (s Scope) PermitsDNS(name string) bool {
	n, err := NormalizeDNSName(name)
	if err != nil {
		return false
	}
	for _, c := range s.DNS {
		if n == c || strings.HasSuffix(n, "."+c) {
			return true
		}
	}
	return false
}

// PermitsIP reports whether addr is inside one of the permitted prefixes.
func (s Scope) PermitsIP(addr netip.Addr) bool {
	a := addr.Unmap()
	for _, p := range s.IP {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Covers reports whether every name and prefix in o is already permitted by
// s, i.e. whether certificates valid under o can be issued without reissuing
// the intermediate.
func (s Scope) Covers(o Scope) bool {
	for _, d := range o.DNS {
		if !s.PermitsDNS(d) {
			return false
		}
	}
	for _, p := range o.IP {
		ok := false
		for _, q := range s.IP {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// Check returns an error naming the first SAN outside the scope.
func (s Scope) Check(dnsNames []string, ips []netip.Addr) error {
	for _, d := range dnsNames {
		if !s.PermitsDNS(d) {
			return fmt.Errorf("DNS name %q is outside the approved scope %v", d, s.DNS)
		}
	}
	for _, a := range ips {
		if !s.PermitsIP(a) {
			return fmt.Errorf("IP address %s is outside the trusted network prefixes", a)
		}
	}
	return nil
}

// constraintsFor converts the scope into the fields Go writes as a Name
// Constraints extension.
func constraintsFor(s Scope) (permittedDNS []string, permittedIP, excludedIP []*net.IPNet) {
	permittedDNS = slices.Clone(s.DNS)
	for _, p := range s.IP {
		permittedIP = append(permittedIP, prefixToIPNet(p))
	}
	if len(permittedIP) == 0 {
		// Without any IP subtree, IP SANs would be unconstrained. Exclude the
		// whole IPv4 and IPv6 space instead.
		excludedIP = []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
	}
	return permittedDNS, permittedIP, excludedIP
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	p = p.Masked()
	a := p.Addr()
	if a.Is4() {
		b := a.As4()
		return &net.IPNet{IP: net.IP(b[:]), Mask: net.CIDRMask(p.Bits(), 32)}
	}
	b := a.As16()
	return &net.IPNet{IP: net.IP(b[:]), Mask: net.CIDRMask(p.Bits(), 128)}
}

// ScopeFromCertificate reads the permitted subtrees back from an
// intermediate certificate. ok is false when the certificate carries no
// DNS name constraints.
func ScopeFromCertificate(c *x509.Certificate) (s Scope, ok bool) {
	if len(c.PermittedDNSDomains) == 0 {
		return Scope{}, false
	}
	s.DNS = slices.Clone(c.PermittedDNSDomains)
	for _, n := range c.PermittedIPRanges {
		a, ok1 := netip.AddrFromSlice(n.IP)
		ones, _ := n.Mask.Size()
		if ok1 {
			s.IP = append(s.IP, netip.PrefixFrom(a.Unmap(), ones))
		}
	}
	return s, true
}
