// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package discovery

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/luizbizzio/local-https/internal/execx"
)

func a(ip, iface string) Addr { return Addr{IP: netip.MustParseAddr(ip), Iface: iface} }

func ips(xs []netip.Addr) []string {
	var out []string
	for _, x := range xs {
		out = append(out, x.String())
	}
	return out
}

func eq(t *testing.T, got []netip.Addr, want ...string) {
	t.Helper()
	g := ips(got)
	if len(g) != len(want) {
		t.Fatalf("got %v, want %v", g, want)
	}
	for i := range g {
		if g[i] != want[i] {
			t.Fatalf("got %v, want %v", g, want)
		}
	}
}

func sample() []Addr {
	temp := a("2001:db8:1:2::abcd", "eth0")
	temp.Temporary = true
	dep := a("2001:db8:1:2::dead", "eth0")
	dep.Deprecated = true
	return []Addr{
		a("192.168.1.10", "eth0"),
		a("2001:db8:1:2::10", "eth0"),
		temp, dep,
		a("fe80::1", "eth0"),
		a("172.17.0.1", "docker0"),
		a("172.21.0.1", "br-abc"),
		a("100.101.102.103", "tailscale0"),
		a("fd7a:115c:a1e0::1", "tailscale0"),
		a("169.254.1.1", "eth1"),
		a("203.0.113.9", "eth1"),
		a("fd00::10", "eth0"),
	}
}

func TestFilterLegacyV1(t *testing.T) {
	got, trunc := FilterLegacyV1(sample(), 20)
	// v1 keeps public IPv4/IPv6 and docker networks other than 172.17-20;
	// 2.0 additionally ignores temporary/deprecated IPv6.
	eq(t, got, "192.168.1.10", "2001:db8:1:2::10", "172.21.0.1", "100.101.102.103", "fd7a:115c:a1e0::1", "203.0.113.9", "fd00::10")
	if trunc {
		t.Fatal("unexpected truncation")
	}
	got, trunc = FilterLegacyV1(sample(), 2)
	if len(got) != 2 || !trunc {
		t.Fatal("max must be enforced and reported")
	}
}

func TestFilterStandard(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}
	got, _ := FilterStandard(sample(), trusted, 20)
	eq(t, got, "192.168.1.10", "100.101.102.103", "fd7a:115c:a1e0::1", "fd00::10")

	withGUA := append(trusted, netip.MustParsePrefix("2001:db8:1::/48"))
	got, _ = FilterStandard(sample(), withGUA, 20)
	eq(t, got, "192.168.1.10", "2001:db8:1:2::10", "100.101.102.103", "fd7a:115c:a1e0::1", "fd00::10")

	prefixes := GlobalIPv6Prefixes(sample(), trusted)
	if len(prefixes) != 1 || prefixes[0].String() != "2001:db8:1:2::/64" {
		t.Fatalf("GlobalIPv6Prefixes = %v", prefixes)
	}
	if len(GlobalIPv6Prefixes(sample(), withGUA)) != 0 {
		t.Fatal("already-trusted prefixes must not be proposed again")
	}
}

func TestParseIfInet6(t *testing.T) {
	data := `20010db8000100020000000000000010 02 40 00 80     eth0
20010db800010002000000000000abcd 02 40 00 01     eth0
20010db800010002000000000000dead 02 40 00 a0     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
garbage line
`
	m := parseIfInet6([]byte(data))
	if m[netip.MustParseAddr("2001:db8:1:2::abcd")]&ifaFTemporary == 0 {
		t.Fatal("temporary flag not parsed")
	}
	if m[netip.MustParseAddr("2001:db8:1:2::dead")]&ifaFDeprecated == 0 {
		t.Fatal("deprecated flag not parsed")
	}
	if m[netip.MustParseAddr("2001:db8:1:2::10")] != 0x80 {
		t.Fatal("permanent address flags wrong")
	}
	if len(m) != 4 {
		t.Fatalf("parsed %d entries", len(m))
	}
}

type fakeRunner struct {
	out  string
	err  error
	have bool
}

func (f fakeRunner) LookPath(string) (string, error) {
	if !f.have {
		return "", execx.ErrNotFound
	}
	return "/usr/bin/tailscale", nil
}

func (f fakeRunner) Run(context.Context, string, ...string) (execx.Result, error) {
	return execx.Result{Stdout: []byte(f.out)}, f.err
}

func TestTailscale(t *testing.T) {
	st := `{"MagicDNSSuffix":"tail1234.ts.net","Self":{"DNSName":"PiHole.tail1234.ts.net.","TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1"]},"Peer":{}}`
	ts, err := DetectTailscale(context.Background(), fakeRunner{out: st, have: true})
	if err != nil {
		t.Fatal(err)
	}
	if ts.FQDN != "pihole.tail1234.ts.net" || ts.Short != "pihole" || ts.Suffix != "tail1234.ts.net" || len(ts.IPs) != 2 {
		t.Fatalf("parsed %+v", ts)
	}
	if _, err := DetectTailscale(context.Background(), fakeRunner{}); !errors.Is(err, ErrNoTailscale) {
		t.Fatalf("missing CLI: %v", err)
	}
	if _, err := DetectTailscale(context.Background(), fakeRunner{out: `{"Self":{"DNSName":""}}`, have: true}); err == nil {
		t.Fatal("logged-out node must be an error")
	}
	if _, err := DetectTailscale(context.Background(), fakeRunner{out: `{"Self":{"DNSName":"bad_name.ts.net"}}`, have: true}); err == nil {
		t.Fatal("invalid DNS name must be rejected")
	}
}

func TestAddressesRuns(t *testing.T) {
	// Real interfaces: only check that enumeration works and loopback is skipped.
	addrs, err := Addresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, ad := range addrs {
		if ad.IP.IsLoopback() {
			t.Fatalf("loopback address %s returned", ad.IP)
		}
	}
	if Hostname() == "" {
		t.Fatal("empty hostname")
	}
}
