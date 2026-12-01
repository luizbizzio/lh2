// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package release

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
	} {
		got, err := CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Fatalf("%s vs %s: %d %v", c.a, c.b, got, err)
		}
	}
	if _, err := CompareVersions("1.1", "2.0.0"); err == nil {
		t.Fatal("invalid versions must be rejected")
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

func TestNoBuiltInKeysYet(t *testing.T) {
	keys, err := TrustedKeys()
	if err != nil {
		t.Fatal(err)
	}
	// Until the maintainer adds the offline-generated public keys, a build
	// trusts nothing and --update refuses to run.
	if len(keys) != 0 {
		t.Logf("%d built-in keys", len(keys))
	}
}
