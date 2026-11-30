// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// NormalizeDNSName validates and normalizes a DNS name using the same grammar
// as v1's sanitize_domain (local-https.sh:158-187): trimmed, lowercased,
// one trailing dot removed, at most 253 characters, labels of 1-63 characters
// from [a-z0-9-] that neither start nor end with '-', and not a dotted-quad
// IPv4 address. Single-label names (host names such as "pihole") are valid.
// Wildcards are not supported.
func NormalizeDNSName(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(s))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", errors.New("empty DNS name")
	}
	if len(d) > 253 {
		return "", fmt.Errorf("DNS name %q is longer than 253 characters", s)
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return "", fmt.Errorf("DNS name %q contains invalid character %q (allowed: letters, digits, '.', '-')", s, c)
		}
	}
	if isDottedQuad(d) {
		return "", fmt.Errorf("%q is an IPv4 address, not a DNS name", s)
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" {
			return "", fmt.Errorf("DNS name %q has an empty label", s)
		}
		if len(label) > 63 {
			return "", fmt.Errorf("DNS name %q has a label longer than 63 characters", s)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("DNS name %q has a label that starts or ends with '-'", s)
		}
	}
	return d, nil
}

// isDottedQuad mirrors v1's `^([0-9]{1,3}\.){3}[0-9]{1,3}$` check.
func isDottedQuad(d string) bool {
	parts := strings.Split(d, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) < 1 || len(p) > 3 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

// NormalizeIP validates an address for use in a certificate SAN or scope.
// IPv4-mapped IPv6 addresses become IPv4. Zoned, unspecified and multicast
// addresses are rejected; whether an address is *wanted* (loopback,
// link-local, public) is decided by the address policy, not here.
func NormalizeIP(a netip.Addr) (netip.Addr, error) {
	if !a.IsValid() {
		return netip.Addr{}, errors.New("invalid IP address")
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("IP address %s has a zone; zoned addresses cannot be used in certificates", a)
	}
	a = a.Unmap()
	if a.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("IP address %s is unspecified", a)
	}
	if a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("IP address %s is multicast", a)
	}
	return a, nil
}

// ParseIP parses and normalizes an IP address string (no brackets, no zone).
func ParseIP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q", s)
	}
	return NormalizeIP(a)
}
