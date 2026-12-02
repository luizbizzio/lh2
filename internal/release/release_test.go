// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package release

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func sample() *Manifest {
	return &Manifest{Schema: Schema, Product: Product, Version: "2.0.0", Date: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Assets: []Asset{
			{OS: "linux", Arch: "amd64", Name: "local-https-linux-amd64", Size: 10, SHA256: strings.Repeat("a", 64)},
			{OS: "linux", Arch: "armv6", Name: "local-https-linux-armv6", Size: 11, SHA256: strings.Repeat("b", 64)},
			{OS: "windows", Arch: "arm64", Name: "local-https-windows-arm64.exe", Size: 12, SHA256: strings.Repeat("c", 64)},
		}}
}

func TestManifestLayoutAndRoundTrip(t *testing.T) {
	b, err := sample().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// install.sh reads these exact lines with grep and sed.
	for _, want := range []string{
		"\n\"version\": \"2.0.0\",\n",
		"\n{\"os\": \"linux\", \"arch\": \"armv6\", \"name\": \"local-https-linux-armv6\", \"size\": 11, \"sha256\": \"" + strings.Repeat("b", 64) + "\"},\n",
	} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("layout lacks %q:\n%s", want, b)
		}
	}
	m, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := m.Find("windows", "arm64"); !ok || a.Size != 12 {
		t.Fatalf("find: %+v", a)
	}
}

func TestManifestValidation(t *testing.T) {
	for name, mut := range map[string]func(*Manifest){
		"schema":    func(m *Manifest) { m.Schema = 2 },
		"product":   func(m *Manifest) { m.Product = "other" },
		"version":   func(m *Manifest) { m.Version = "v2.0" },
		"os":        func(m *Manifest) { m.Assets[0].OS = "plan9" },
		"name":      func(m *Manifest) { m.Assets[0].Name = "../evil" },
		"size":      func(m *Manifest) { m.Assets[0].Size = 0 },
		"sha256":    func(m *Manifest) { m.Assets[0].SHA256 = "XYZ" },
		"duplicate": func(m *Manifest) { m.Assets[1] = m.Assets[0] },
	} {
		m := sample()
		mut(m)
		if _, err := m.Marshal(); err == nil {
			t.Fatalf("%s: invalid manifest accepted", name)
		}
	}
	if _, err := Parse([]byte(`{"schema":1,"product":"local-https","version":"2.0.0","date":"2026-12-01T00:00:00Z","assets":[],"extra":1}`)); err == nil {
		t.Fatal("unknown fields must be rejected")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"2.0.0", "2.0.0", 0}, {"2.0.1", "2.0.0", 1}, {"1.9.9", "2.0.0", -1}, {"2.10.0", "2.9.0", 1},
		{"2.0.0-dev", "2.0.0", -1}, {"2.0.0", "2.0.0-rc.1", 1}, {"2.0.0-rc.1", "2.0.0-rc.2", -1},
		// R2-02: numeric identifiers compare by value, not as text.
		{"2.0.0-beta.10", "2.0.0-beta.2", 1}, {"2.0.0-beta.2", "2.0.0-beta.10", -1},
		{"2.0.0-beta.9", "2.0.0-beta.10", -1}, {"2.0.0-beta.10", "2.0.0-beta.10", 0},
		// SemVer 11.4: numeric < alphanumeric; a shorter label sorts first.
		{"2.0.0-1", "2.0.0-alpha", -1}, {"2.0.0-alpha", "2.0.0-alpha.1", -1},
		{"2.0.0-alpha.1", "2.0.0-alpha.beta", -1}, {"2.0.0-beta", "2.0.0-beta.2", -1},
		{"2.0.0-beta.11", "2.0.0-rc.1", -1}, {"2.0.0-rc.1", "2.0.0", -1},
		{"2.0.0-0", "2.0.0-beta.1", -1}, {"2.0.0-beta.1", "1.9.9", 1},
	} {
		got, err := CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Fatalf("%s vs %s: %d %v", c.a, c.b, got, err)
		}
	}
	if _, err := CompareVersions("1.1", "2.0.0"); err == nil {
		t.Fatal("invalid versions must be rejected")
	}
	if !IsPrerelease("2.0.0-beta.1") || IsPrerelease("2.0.0") || IsPrerelease("bad") {
		t.Fatal("IsPrerelease")
	}
}

func TestVerifyAndP1363(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	data, _ := sample().Marshal()
	sum := sha256.Sum256(data)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if id, err := Verify(data, sig, []*ecdsa.PublicKey{&other.PublicKey, &k.PublicKey}); err != nil || id != KeyID(&k.PublicKey) {
		t.Fatalf("verify: %s %v", id, err)
	}
	if _, err := Verify(append(data, ' '), sig, []*ecdsa.PublicKey{&k.PublicKey}); err != ErrBadSignature {
		t.Fatal("a modified manifest must not verify")
	}
	if _, err := Verify(data, sig, nil); err == nil {
		t.Fatal("no keys must be an error")
	}
	p, err := P1363(sig)
	if err != nil || len(p) != 64 {
		t.Fatalf("p1363: %v", err)
	}
	if _, err := P1363([]byte{1, 2, 3}); err == nil {
		t.Fatal("garbage must not convert")
	}
}

// TestBuiltInKeys pins the release keys compiled into local-https (ADR
// 0007, generated offline by the maintainer on 2026-12-02). Changing them
// must be deliberate: update this test, the README and docs/release/verify.md.
func TestBuiltInKeys(t *testing.T) {
	keys, err := TrustedKeys()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, k := range keys {
		ids = append(ids, KeyID(k))
	}
	slices.Sort(ids)
	if want := []string{"47d699dbd433a704", "c5cb32e00128b9a6"}; !slices.Equal(ids, want) {
		t.Fatalf("built-in release keys %v, want %v (primary, backup)", ids, want)
	}
}

func TestParseRequiresCanonicalLayout(t *testing.T) {
	canon, err := sample().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(canon); err != nil {
		t.Fatalf("canonical manifest refused: %v", err)
	}
	s := string(canon)
	for name, variant := range map[string]string{
		// A duplicate key: Go keeps the last value, install.sh the first.
		"duplicate version": strings.Replace(s, "\"version\": \"2.0.0\",\n", "\"version\": \"2.0.0\",\n\"version\": \"9.9.9\",\n", 1),
		"compact JSON":      strings.ReplaceAll(s, "\n", ""),
		"CRLF":              strings.ReplaceAll(s, "\n", "\r\n"),
		"key order":         strings.Replace(s, "\"schema\": 1,\n\"product\": \"local-https\",\n", "\"product\": \"local-https\",\n\"schema\": 1,\n", 1),
		"escaped name":      strings.Replace(s, "\"local-https-linux-amd64\"", "\"local-https-linux-\\u0061md64\"", 1),
		"date offset":       strings.Replace(s, "2026-12-01T00:00:00Z", "2026-12-01T01:00:00+01:00", 1),
		"trailing newline":  s + "\n",
	} {
		if variant == s {
			t.Fatalf("%s: variant did not change the manifest", name)
		}
		if _, err := Parse([]byte(variant)); err == nil {
			t.Errorf("%s: a non-canonical manifest must be refused", name)
		}
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keys := []*ecdsa.PublicKey{&k.PublicKey}
	data, _ := sample().Marshal()
	sum := sha256.Sum256(data)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if _, err := Verify(data, sig, keys); err != nil {
		t.Fatal(err)
	}
	// Every single-byte change to the manifest or the signature fails.
	for i := range data {
		d := slices.Clone(data)
		d[i] ^= 0x01
		if _, err := Verify(d, sig, keys); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("manifest byte %d modified: %v", i, err)
		}
	}
	for i := range sig {
		s := slices.Clone(sig)
		s[i] ^= 0x01
		if _, err := Verify(data, s, keys); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("signature byte %d modified: %v", i, err)
		}
	}
	for name, bad := range map[string][]byte{
		"empty":     nil,
		"truncated": sig[:len(sig)-1],
		"appended":  append(slices.Clone(sig), 0),
		"P1363":     func() []byte { p, _ := P1363(sig); return p }(),
	} {
		if _, err := Verify(data, bad, keys); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s signature: %v", name, err)
		}
	}
}

// FuzzParseManifest: whatever Parse accepts is valid, canonical and stable.
func FuzzParseManifest(f *testing.F) {
	canon, _ := sample().Marshal()
	f.Add(canon)
	f.Add([]byte(strings.ReplaceAll(string(canon), "\n", "")))
	f.Add([]byte(`{"schema":1,"product":"local-https","version":"2.0.0","date":"2026-12-01T00:00:00Z","assets":[]}`))
	f.Add([]byte(`{"schema":1,"schema":1}`))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Parse(data)
		if err != nil {
			if m != nil {
				t.Fatal("a refused manifest must not be returned")
			}
			return
		}
		if err := m.Validate(); err != nil {
			t.Fatalf("accepted an invalid manifest: %v", err)
		}
		again, err := m.Marshal()
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted a manifest that is not canonical: %v", err)
		}
		for _, a := range m.Assets {
			if got, ok := m.Find(a.OS, a.Arch); !ok || got != a {
				t.Fatalf("asset %s/%s not found back", a.OS, a.Arch)
			}
		}
	})
}

// FuzzP1363 checks the DER to IEEE P1363 conversion used for Windows.
func FuzzP1363(f *testing.F) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sum := sha256.Sum256([]byte("x"))
	sig, _ := ecdsa.SignASN1(rand.Reader, k, sum[:])
	f.Add(sig)
	f.Add([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, der []byte) {
		p, err := P1363(der)
		if err == nil && len(p) != 64 {
			t.Fatalf("P1363 output of %d bytes", len(p))
		}
	})
}
