// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"testing"
)

// Cases mirror v1's sanitize_domain (local-https.sh:158-187).
func TestNormalizeDNSNameMatchesV1(t *testing.T) {
	ok := map[string]string{
		"pi.hole":                        "pi.hole",
		"  Home.LAN  ":                   "home.lan",
		"dns.home.":                      "dns.home",
		"pihole":                         "pihole",
		"a-b.c-d.e":                      "a-b.c-d.e",
		"xn--bcher-kva.example":          "xn--bcher-kva.example",
		"1.2.3":                          "1.2.3",
		"1.2.3.4.5":                      "1.2.3.4.5",
		strings.Repeat("a", 63) + ".lan": strings.Repeat("a", 63) + ".lan",
	}
	for in, want := range ok {
		got, err := NormalizeDNSName(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDNSName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", " ", ".", ".pi.hole", "pi..hole", "pi.hole-", "-pi.hole", "pi.-hole", "pi_hole.lan",
		"*.pi.hole", "pi hole", "192.168.1.10", "999.1.1.1", "pi.hole/x", "exämple.lan",
		strings.Repeat("a", 64) + ".lan", strings.Repeat("a.", 127) + "ab",
	}
	for _, in := range bad {
		if got, err := NormalizeDNSName(in); err == nil {
			t.Errorf("NormalizeDNSName(%q) = %q, want error", in, got)
		}
	}
}

func FuzzNormalizeDNSName(f *testing.F) {
	for _, s := range []string{"pi.hole", "a..b", "-x", "1.2.3.4", "xn--a", "\x00", "A.B."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeDNSName(s)
		if err != nil {
			return
		}
		// Output must be idempotent and inside the allowed alphabet.
		if n2, err := NormalizeDNSName(n); err != nil || n2 != n {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", s, n, n2, err)
		}
		if len(n) == 0 || len(n) > 253 || strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
			t.Fatalf("invalid output %q for %q", n, s)
		}
	})
}

func TestNormalizeIP(t *testing.T) {
	good := map[string]string{"192.168.1.10": "192.168.1.10", "::ffff:10.0.0.1": "10.0.0.1", "fd00::1": "fd00::1", "127.0.0.1": "127.0.0.1"}
	for in, want := range good {
		a, err := ParseIP(in)
		if err != nil || a.String() != want {
			t.Errorf("ParseIP(%q) = %v, %v", in, a, err)
		}
	}
	for _, in := range []string{"", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%eth0", "[::1]", "1.2.3"} {
		if _, err := ParseIP(in); err == nil {
			t.Errorf("ParseIP(%q) should fail", in)
		}
	}
}

func TestScopeSemantics(t *testing.T) {
	s, err := Scope{DNS: []string{"Pi.Hole", "pi.hole", "home.arpa"}, IP: []netip.Prefix{mustPrefix("192.168.1.77/24")}}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.DNS) != 2 || s.IP[0].String() != "192.168.1.0/24" {
		t.Fatalf("normalize: %+v", s)
	}
	for name, want := range map[string]bool{
		"pi.hole": true, "x.pi.hole": true, "a.b.pi.hole": true, "notpi.hole": false, "pi.hole.evil": false,
		"home.arpa": true, "nas.home.arpa": true, "arpa": false, "evil.com": false,
	} {
		if got := s.PermitsDNS(name); got != want {
			t.Errorf("PermitsDNS(%q) = %v", name, got)
		}
	}
	if !s.PermitsIP(netip.MustParseAddr("192.168.1.200")) || s.PermitsIP(netip.MustParseAddr("192.168.2.1")) {
		t.Error("PermitsIP wrong")
	}
	if !s.PermitsIP(netip.MustParseAddr("::ffff:192.168.1.5")) {
		t.Error("IPv4-mapped address should be matched as IPv4")
	}
	wide := Scope{DNS: []string{"home.arpa"}, IP: []netip.Prefix{mustPrefix("192.168.0.0/16")}}
	narrow := Scope{DNS: []string{"nas.home.arpa"}, IP: []netip.Prefix{mustPrefix("192.168.5.0/24")}}
	if !wide.Covers(narrow) || narrow.Covers(wide) {
		t.Error("Covers wrong")
	}
	if _, err := (Scope{DNS: []string{"x"}, IP: []netip.Prefix{mustPrefix("::ffff:10.0.0.0/104")}}).Normalize(); err == nil {
		t.Error("IPv4-mapped prefix notation should be rejected")
	}
}

func TestFingerprintFormats(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	sum := sha256.Sum256(h.root.Raw)
	colon := FingerprintColon(h.root)
	if len(colon) != 95 || strings.ToUpper(colon) != colon || strings.Count(colon, ":") != 31 {
		t.Fatalf("colon format wrong: %s", colon)
	}
	n, err := NormalizeFingerprint(colon)
	if err != nil || n != FingerprintHex(h.root) {
		t.Fatalf("NormalizeFingerprint: %v", err)
	}
	if ColonHex(sum) != colon {
		t.Fatal("ColonHex mismatch")
	}
	if _, err := NormalizeFingerprint("abcd"); err == nil {
		t.Fatal("short fingerprint accepted")
	}
}
