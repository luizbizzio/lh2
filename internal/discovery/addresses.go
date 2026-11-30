// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package discovery reads host identity (hostname, addresses, Tailscale
// names) without modifying anything. Address policies decide which of the
// discovered addresses become certificate SANs (ADR 0010).
package discovery

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// Addr is one address configured on a network interface.
type Addr struct {
	IP    netip.Addr
	Iface string
	// IPv6 address flags (Linux only; false elsewhere).
	Temporary  bool
	Deprecated bool
	Tentative  bool
	DADFailed  bool
}

// Stable reports whether the address is suitable for a certificate: not a
// temporary privacy address and not deprecated, tentative or DAD-failed.
func (a Addr) Stable() bool {
	return !a.Temporary && !a.Deprecated && !a.Tentative && !a.DADFailed
}

// Hostname returns the host name lowercased, as v1 would put it in the
// certificate (local-https.sh:1065), or "localhost" if unknown.
func Hostname() string {
	h, err := os.Hostname()
	h = strings.ToLower(strings.TrimSpace(h))
	if err != nil || h == "" {
		return "localhost"
	}
	return h
}

// Addresses lists addresses on all interfaces except loopback interfaces,
// in interface order, with IPv6 flags where the platform provides them.
func Addresses() ([]Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	flags := ipv6Flags()
	var out []Addr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			ad := Addr{IP: ip, Iface: ifc.Name}
			if f, ok := flags[ip]; ok {
				ad.Temporary = f&ifaFTemporary != 0
				ad.Deprecated = f&ifaFDeprecated != 0
				ad.Tentative = f&ifaFTentative != 0
				ad.DADFailed = f&ifaFDADFailed != 0
			}
			out = append(out, ad)
		}
	}
	return out, nil
}

// Linux IFA_F_* flags as shown in /proc/net/if_inet6.
const (
	ifaFTemporary  = 0x01
	ifaFDADFailed  = 0x08
	ifaFDeprecated = 0x20
	ifaFTentative  = 0x40
)

// FilterLegacyV1 reproduces v1's ip_ok_for_san (local-https.sh:380-402) on
// top of the `hostname -I` behaviour (no loopback, no IPv6 link-local):
// drop 0.0.0.0, 127/8, 169.254/16, 172.17-172.20.x.x, ::1 and fe80::/10, and
// keep everything else, up to max. Unlike v1, temporary and deprecated IPv6
// addresses are ignored so they cannot trigger renewals as they rotate.
func FilterLegacyV1(addrs []Addr, max int) (kept []netip.Addr, truncated bool) {
	for _, a := range addrs {
		if !a.Stable() || !legacyV1OK(a.IP) {
			continue
		}
		if slices.Contains(kept, a.IP) {
			continue
		}
		if len(kept) >= max {
			truncated = true
			continue
		}
		kept = append(kept, a.IP)
	}
	return kept, truncated
}

func legacyV1OK(ip netip.Addr) bool {
	if ip.Zone() != "" || !ip.IsValid() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		switch {
		case ip.IsUnspecified(), b[0] == 127, b[0] == 169 && b[1] == 254:
			return false
		case b[0] == 172 && b[1] >= 17 && b[1] <= 20:
			return false
		}
		return true
	}
	return !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

// virtualIfacePrefixes are container and VM bridges whose addresses are not
// how users reach this host. Tailscale (tailscale0, utun) is not excluded.
var virtualIfacePrefixes = []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "vxlan", "lxcbr", "lxdbr", "podman", "vmnet", "vboxnet"}

// IsVirtualInterface reports whether name looks like a container/VM bridge.
func IsVirtualInterface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range virtualIfacePrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// FilterStandard keeps stable, globally meaningful addresses inside the
// trusted prefixes, skipping virtual bridges, up to max.
func FilterStandard(addrs []Addr, trusted []netip.Prefix, max int) (kept []netip.Addr, truncated bool) {
	for _, a := range addrs {
		ip := a.IP
		if !a.Stable() || IsVirtualInterface(a.Iface) || ip.Zone() != "" {
			continue
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		in := false
		for _, p := range trusted {
			if p.Contains(ip) {
				in = true
				break
			}
		}
		if !in || slices.Contains(kept, ip) {
			continue
		}
		if len(kept) >= max {
			truncated = true
			continue
		}
		kept = append(kept, ip)
	}
	return kept, truncated
}

// GlobalIPv6Prefixes returns the /64 prefixes of stable global IPv6
// addresses that are not yet trusted, for interactive confirmation.
func GlobalIPv6Prefixes(addrs []Addr, trusted []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		ip := a.IP
		if !ip.Is6() || ip.Is4In6() || !a.Stable() || IsVirtualInterface(a.Iface) || !ip.IsGlobalUnicast() {
			continue
		}
		if netip.MustParsePrefix("fc00::/7").Contains(ip) {
			continue
		}
		p, _ := ip.Prefix(64)
		covered := false
		for _, t := range trusted {
			if t.Bits() <= 64 && t.Contains(p.Addr()) {
				covered = true
			}
		}
		if !covered && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
