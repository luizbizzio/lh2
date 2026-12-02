// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package config

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// nativeAbs builds an absolute path for the current OS; output paths are
// validated with the host's own path rules.
func nativeAbs(parts ...string) string {
	root := "/"
	if runtime.GOOS == "windows" {
		root = `C:\`
	}
	return filepath.Join(append([]string{root}, parts...)...)
}

func TestDefaultsValidate(t *testing.T) {
	for _, c := range []*Config{NewStandard("pi.hole"), NewLegacyV1("pi.hole")} {
		if err := c.Validate(); err != nil {
			t.Fatalf("%s defaults invalid: %v", c.Profile, err)
		}
	}
	s := NewStandard("pi.hole")
	if s.Policy.LeafValidity.Std() != 7*day || s.Policy.RenewBefore.Std() != 3*day || s.Policy.CheckInterval.Std() != 12*time.Hour {
		t.Fatal("standard defaults must be 7d / 3d / 12h (ADR 0003, revised 2026-12-02)")
	}
	l := NewLegacyV1("pi.hole")
	if l.Policy.LeafValidity.Std() != 40*day || l.Policy.RenewBefore.Std() != 7*day {
		t.Fatal("legacy defaults must keep v1's 40d / 7d")
	}
	if !s.RotateKeyFor(&Certificate{}) || !l.RotateKeyFor(&Certificate{}) {
		t.Fatal("key rotation must default to on for both profiles")
	}
	f := false
	if s.RotateKeyFor(&Certificate{RotateKey: &f}) {
		t.Fatal("per-certificate override must win")
	}
}

func TestShorterLifetimesAllowed(t *testing.T) {
	c := NewStandard("pi.hole")
	c.Policy.LeafValidity = Duration(7 * day)
	c.Policy.RenewBefore = Duration(3 * day)
	c.Policy.CheckInterval = Duration(12 * time.Hour)
	if err := c.Validate(); err != nil {
		t.Fatalf("7d/3d must be allowed: %v", err)
	}
	c.Policy.LeafValidity = Duration(day)
	c.Policy.RenewBefore = Duration(12 * time.Hour)
	c.Policy.CheckInterval = Duration(time.Hour)
	c.Policy.Jitter = Duration(10 * time.Minute)
	if err := c.Validate(); err != nil {
		t.Fatalf("1d/12h must be allowed: %v", err)
	}
}

func TestPolicyBounds(t *testing.T) {
	mut := map[string]func(*Config){
		"leaf too long":      func(c *Config) { c.Policy.LeafValidity = Duration(91 * day) },
		"leaf too short":     func(c *Config) { c.Policy.LeafValidity = Duration(time.Hour) },
		"renew >= leaf":      func(c *Config) { c.Policy.RenewBefore = c.Policy.LeafValidity },
		"renew < third":      func(c *Config) { c.Policy.RenewBefore = Duration(2 * day) },
		"check too long":     func(c *Config) { c.Policy.CheckInterval = Duration(6 * day) },
		"check too short":    func(c *Config) { c.Policy.CheckInterval = Duration(time.Minute) },
		"jitter too long":    func(c *Config) { c.Policy.Jitter = Duration(7 * time.Hour) },
		"bad pfx profile":    func(c *Config) { c.Policy.PFXProfile = "modern2026" },
		"bad domain":         func(c *Config) { c.Identity.Domain = "bad_domain" },
		"bad prefix":         func(c *Config) { c.Network.TrustedPrefixes = []string{"10.0.0.0/33"} },
		"max ips":            func(c *Config) { c.Identity.MaxIPs = 0 },
		"mode/profile clash": func(c *Config) { c.Issuer.Mode = "legacy-root-direct" },
		"intermediate 10y":   func(c *Config) { c.Issuer.IntermediateValidity = Duration(3650 * day) },
		"schema":             func(c *Config) { c.Schema = 2 },
		"unknown key type":   func(c *Config) { c.Issuer.KeyType = "dsa" },
		"bad scope name":     func(c *Config) { c.Issuer.ScopeDNS = []string{"*.lan"} },
	}
	for name, m := range mut {
		c := NewStandard("pi.hole")
		m(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestCertificateValidation(t *testing.T) {
	good := Certificate{ID: "grafana", Kind: KindManual, HostIdentity: true, Outputs: []Output{
		{Format: FormatBundle, Path: nativeAbs("etc", "grafana", "tls.pem"), Owner: "grafana", Mode: "0640"},
	}, Reload: []string{"systemctl", "reload", "grafana-server"}, Health: &Health{Address: "127.0.0.1:3000"}}
	c := NewStandard("pi.hole")
	c.Certificates = []Certificate{good}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid certificate rejected: %v", err)
	}
	bad := map[string]func(*Certificate){
		"id":            func(x *Certificate) { x.ID = "Bad ID" },
		"no names":      func(x *Certificate) { x.HostIdentity = false },
		"relative path": func(x *Certificate) { x.Outputs[0].Path = "tls.pem" },
		"unclean path": func(x *Certificate) {
			x.Outputs[0].Path = nativeAbs("etc") + string(filepath.Separator) + ".." + string(filepath.Separator) + "x.pem"
		},
		"world readable": func(x *Certificate) { x.Outputs[0].Mode = "0644" },
		"world writable": func(x *Certificate) { x.Outputs[0].Format, x.Outputs[0].Mode = FormatCert, "0666" },
		"bad mode":       func(x *Certificate) { x.Outputs[0].Mode = "rw-r-----" },
		"pfx ext":        func(x *Certificate) { x.Outputs[0].Format = FormatPFX },
		"format":         func(x *Certificate) { x.Outputs[0].Format = "zip" },
		"kind":           func(x *Certificate) { x.Kind = "apache" },
		"health":         func(x *Certificate) { x.Health.Address = "localhost" },
		"reload empty":   func(x *Certificate) { x.Reload = []string{""} },
		"bad sid":        func(x *Certificate) { x.Outputs[0].WindowsReadSIDs = []string{"Everyone"} },
	}
	for name, m := range bad {
		x := good
		x.Outputs = append([]Output(nil), good.Outputs...)
		h := *good.Health
		x.Health = &h
		m(&x)
		c.Certificates = []Certificate{x}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	c.Certificates = []Certificate{good, good}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate id/path must be rejected: %v", err)
	}
}

func TestParseStrict(t *testing.T) {
	b, err := NewStandard("pi.hole").Marshal()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil || c.Identity.Domain != "pi.hole" {
		t.Fatalf("round trip: %v", err)
	}
	if !strings.Contains(string(b), `"leaf_validity": "7d"`) {
		t.Fatalf("durations should be human-readable: %s", b)
	}
	unknown := strings.Replace(string(b), `"schema": 1`, `"schema": 1, "surprise": true`, 1)
	if _, err := Parse([]byte(unknown)); err == nil {
		t.Fatal("unknown fields must be rejected")
	}
	if _, err := Parse(append(append([]byte{}, b...), []byte(`{"x":1}`)...)); err == nil {
		t.Fatal("trailing data must be rejected")
	}
	if _, err := Parse([]byte(`{"schema":1,"policy":{"leaf_validity":30}}`)); err == nil {
		t.Fatal("numeric durations must be rejected")
	}
	if _, err := Parse(make([]byte, MaxConfigSize+1)); err == nil {
		t.Fatal("oversize config must be rejected")
	}
}

func TestDurationFormat(t *testing.T) {
	for in, want := range map[string]string{"30d": "30d", "12h": "12h0m0s", "36h": "36h0m0s", "48h": "2d", "90m": "1h30m0s"} {
		d, err := ParseDuration(in)
		if err != nil || d.String() != want {
			t.Errorf("%s -> %s, %v (want %s)", in, d, err, want)
		}
	}
	for _, in := range []string{"", "-1d", "1y", "x", "99999999d"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) should fail", in)
		}
	}
}

func FuzzParse(f *testing.F) {
	b, _ := NewStandard("pi.hole").Marshal()
	f.Add(b)
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		// Anything accepted must survive a round trip and still validate.
		out, err := c.Marshal()
		if err != nil {
			t.Fatalf("accepted config failed to marshal: %v", err)
		}
		if _, err := Parse(out); err != nil {
			t.Fatalf("round trip failed: %v", err)
		}
	})
}

func TestRestartWindow(t *testing.T) {
	w, err := ParseWindow("02:00-05:00")
	if err != nil {
		t.Fatal(err)
	}
	at := func(h, m int) time.Time { return time.Date(2026, 12, 1, h, m, 0, 0, time.UTC) }
	if !w.Contains(at(3, 30)) || w.Contains(at(5, 0)) || w.Contains(at(1, 59)) {
		t.Fatal("window bounds wrong")
	}
	wrap, _ := ParseWindow("23:00-01:30")
	if !wrap.Contains(at(23, 30)) || !wrap.Contains(at(0, 10)) || wrap.Contains(at(2, 0)) {
		t.Fatal("wrapping window wrong")
	}
	for _, bad := range []string{"3-5", "02:00", "25:00-01:00", "02:00-02:00"} {
		if _, err := ParseWindow(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	c := NewStandard("pi.hole")
	c.Policy.RestartWindow = "nope"
	if c.Validate() == nil {
		t.Fatal("invalid window must fail validation")
	}
}

// R87-01: port 0 is refused for literal IPv4/IPv6 addresses and names alike.
func TestHealthAddressPorts(t *testing.T) {
	for _, bad := range []string{"127.0.0.1:0", "[::1]:0", "web.lan:0", "127.0.0.1:65536", "web.lan:", "127.0.0.1"} {
		if _, _, err := splitHostPort(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:1", "[::1]:443", "web.lan:65535"} {
		if _, _, err := splitHostPort(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}
