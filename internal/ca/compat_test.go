// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package ca

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/pki"
)

func narrowScope(ips ...string) pki.Scope {
	sc := pki.Scope{DNS: []string{"pi.hole"}}
	for _, ip := range ips {
		a := netip.MustParseAddr(ip)
		sc.IP = append(sc.IP, netip.PrefixFrom(a, a.BitLen()))
	}
	return sc
}

// TestCompatibilityLineIsolation checks ADR 0012: the compatibility
// intermediate is separate from the strict one, non-critical, exactly as
// narrow as requested, and neither line's maintenance touches the other.
func TestCompatibilityLineIsolation(t *testing.T) {
	s := testStore(t)
	cfg := testConfig()
	strictIs, err := s.Initialize(cfg, "pihole", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompatibilityIssuer(cfg, narrowScope("192.168.1.10"), now, false); err == nil {
		t.Fatal("without reissue permission a missing compatibility intermediate must not be created")
	}
	compat, st, err := s.CompatibilityIssuer(cfg, narrowScope("192.168.1.10"), now, true)
	if err != nil || !st.Reissued {
		t.Fatalf("create: %v %+v", err, st)
	}
	if !strictIs.Cert.PermittedDNSDomainsCritical {
		t.Fatal("the strict intermediate must stay critical")
	}
	if compat.Cert.PermittedDNSDomainsCritical {
		t.Fatal("the compatibility intermediate must be non-critical")
	}
	if pki.PublicKeysEqual(compat.Cert.PublicKey, strictIs.Cert.PublicKey) {
		t.Fatal("the two intermediates must have separate keys")
	}
	if !strings.Contains(compat.Cert.Subject.CommonName, "Compatibility") {
		t.Fatalf("CN %q", compat.Cert.Subject.CommonName)
	}
	have, _ := pki.ScopeFromCertificate(compat.Cert)
	if len(have.DNS) != 1 || have.DNS[0] != "pi.hole" || len(have.IP) != 1 || have.IP[0].Bits() != 32 {
		t.Fatalf("compatibility scope must be exact: %+v", have)
	}
	if err := compat.Cert.CheckSignatureFrom(strictIs.Root); err != nil {
		t.Fatal("both lines must chain to the same root")
	}
	// Out-of-scope issuance is refused by policy even under compatibility.
	k, _ := pki.GenerateKey(pki.KeyECDSAP256)
	if _, err := compat.IssueLeaf(k.Public(), pki.LeafRequest{DNSNames: []string{"bank.example.com"}, Now: now, Validity: 24 * 3600e9}); err == nil {
		t.Fatal("the compatibility issuer must refuse names outside its scope")
	}
	if _, err := compat.IssueLeaf(k.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("192.168.1.11")}, Now: now, Validity: 24 * 3600e9}); err == nil {
		t.Fatal("the compatibility issuer must refuse addresses it was not scoped for")
	}

	// A new address widens it; dropping the address narrows it again.
	wider, st, err := s.CompatibilityIssuer(cfg, narrowScope("192.168.1.10", "192.168.1.11"), now, true)
	if err != nil || !st.Reissued || wider.Cert.Equal(compat.Cert) {
		t.Fatalf("widen: %v %+v", err, st)
	}
	narrower, st, err := s.CompatibilityIssuer(cfg, narrowScope("192.168.1.10"), now, true)
	if err != nil || !st.Reissued || narrower.Cert.Equal(wider.Cert) {
		t.Fatalf("the compatibility intermediate must never stay wider than needed: %v %+v", err, st)
	}
	same, st, err := s.CompatibilityIssuer(cfg, narrowScope("192.168.1.10"), now, true)
	if err != nil || st.Reissued || !same.Cert.Equal(narrower.Cert) {
		t.Fatalf("an unchanged scope must not reissue: %v %+v", err, st)
	}

	// Pruning either line leaves the other alone.
	if err := s.PruneIntermediates(); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneLine(Compatibility); err != nil {
		t.Fatal(err)
	}
	if cur, err := s.CurrentIntermediate(); err != nil || !cur.Equal(strictIs.Cert) {
		t.Fatalf("strict line damaged: %v", err)
	}
	if cur, err := s.CurrentLine(Compatibility); err != nil || !cur.Equal(narrower.Cert) {
		t.Fatalf("compatibility line damaged: %v", err)
	}
	compatFiles, _ := filepath.Glob(filepath.Join(s.Paths.CADir, "compat-intermediate-*"))
	if len(compatFiles) != 2 {
		t.Fatalf("old compatibility generations must be pruned: %v", compatFiles)
	}
	ims, err := s.Intermediates()
	if err != nil || len(ims) != 2 {
		t.Fatalf("Intermediates must list both lines: %d %v", len(ims), err)
	}

	// Retiring the compatibility line removes only its files.
	if err := s.RetireLine(Compatibility); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.Paths.CADir, "compat-intermediate*")); len(left) != 0 {
		t.Fatalf("retired files left: %v", left)
	}
	if _, err := s.CurrentIntermediate(); err != nil {
		t.Fatal("retiring compatibility mode must not touch the strict intermediate")
	}

	// Offline root: a missing compatibility intermediate cannot be created.
	if err := os.Remove(s.RootKey(config.ProfileStandard).Path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompatibilityIssuer(cfg, narrowScope("192.168.1.10"), now, true); err == nil || !strings.Contains(err.Error(), "--root-backup") {
		t.Fatalf("offline root: %v", err)
	}
}

func TestCompatibilityRefusedOnLegacyProfile(t *testing.T) {
	s := testStore(t)
	cfg := config.NewLegacyV1("pi.hole")
	if _, _, err := s.CompatibilityIssuer(cfg, narrowScope(), now, true); err == nil {
		t.Fatal("legacy installations have no intermediate")
	}
	cfg.Certificates = []config.Certificate{{ID: "x", Kind: config.KindManual, HostIdentity: true, Constraints: config.ConstraintsCompatibility}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "standard profile") {
		t.Fatalf("config must refuse compatibility mode on the legacy profile: %v", err)
	}
}
