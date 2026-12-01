// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
)

func chainOf(t *testing.T, bundle string) (leaf, inter *x509.Certificate) {
	t.Helper()
	certs, _, err := formats.ParseBundle(mustReadT(t, bundle))
	if err != nil || len(certs) < 2 {
		t.Fatalf("bundle %s: %v (%d certificates)", bundle, err, len(certs))
	}
	return certs[0], certs[1]
}

// TestStrictAndCompatibilityModes covers ADR 0012 end to end: strict by
// default, an explicit per-certificate opt-in with its own narrow
// non-critical intermediate, backup/restore and recovery of both lines,
// and the way back to strict mode under the same root.
func TestStrictAndCompatibilityModes(t *testing.T) {
	h := newHarness(t)
	strictBundle := installedWithCert(t, h)
	compatBundle := filepath.Join(h.root, "svc", "compat.pem")
	if code, o, e := h.run("--add-cert", "legacy-app", "--out", "bundle:"+compatBundle, "--compatibility-mode"); code != 0 {
		t.Fatalf("add-cert --compatibility-mode: %d %s %s", code, o, e)
	} else if !strings.Contains(o+e, "non-critical") {
		t.Fatalf("the trade-off must be explained before enabling:\n%s%s", o, e)
	}
	// --list shows each certificate's mode and last deployment.
	_, lj, _ := h.run("--list", "--json")
	var rows []struct {
		ID         string `json:"id"`
		Mode       string `json:"mode"`
		LastDeploy *struct {
			OK bool `json:"ok"`
		} `json:"last_deploy"`
	}
	if err := json.Unmarshal([]byte(lj), &rows); err != nil || len(rows) != 2 {
		t.Fatalf("--list --json: %v %s", err, lj)
	}
	for _, r := range rows {
		want := map[string]string{"legacy-app": "compatibility"}[r.ID]
		if want == "" {
			want = "strict"
		}
		if r.Mode != want || r.LastDeploy == nil || !r.LastDeploy.OK {
			t.Fatalf("--list row %+v: mode %q expected, and a successful deployment", r, want)
		}
	}
	if _, lt, _ := h.run("--list"); !strings.Contains(lt, "MODE") || !strings.Contains(lt, "compatibility") {
		t.Fatalf("--list text:\n%s", lt)
	}
	root := mustRoot(t, h)
	sLeaf, sInter := chainOf(t, strictBundle)
	cLeaf, cInter := chainOf(t, compatBundle)
	if !sInter.PermittedDNSDomainsCritical {
		t.Fatal("other certificates must stay on the strict (critical) intermediate")
	}
	if cInter.PermittedDNSDomainsCritical {
		t.Fatal("the compatibility certificate must use the non-critical intermediate")
	}
	if sInter.Equal(cInter) || pki.PublicKeysEqual(sInter.PublicKey, cInter.PublicKey) {
		t.Fatal("the two modes must use separate intermediates")
	}
	for _, c := range []struct{ leaf, inter *x509.Certificate }{{sLeaf, sInter}, {cLeaf, cInter}} {
		if err := pki.VerifyServerChain(c.leaf, []*x509.Certificate{c.inter}, root, h.now, "home.lan"); err != nil {
			t.Fatalf("chain must verify to the same root: %v", err)
		}
	}
	// Exactly the compatibility certificate's names and single addresses.
	sc, _ := pki.ScopeFromCertificate(cInter)
	for _, p := range sc.IP {
		if p.Bits() != p.Addr().BitLen() {
			t.Fatalf("compatibility scope must use single addresses, got %s", p)
		}
	}
	if len(sc.IP) != len(cLeaf.IPAddresses) || len(sc.DNS) != len(cLeaf.DNSNames) {
		t.Fatalf("compatibility scope %+v differs from the certificate's names %v %v", sc, cLeaf.DNSNames, cLeaf.IPAddresses)
	}
	if code, o, _ := h.run("--status"); code != 0 || !strings.Contains(o, "compatibility mode (non-critical name constraints) for: legacy-app") || !strings.Contains(o, "Compatibility-mode intermediate CA") {
		t.Fatalf("status must show the active modes:\n%s", o)
	}
	if code, o, e := h.run("--doctor"); code != 0 || !strings.Contains(o+e, "Compatibility intermediate CA: expires") {
		t.Fatalf("doctor: %d\n%s\n%s", code, o, e)
	}
	if code, o, _ := h.run("--renew"); code != 0 || strings.Contains(o, "issued and deployed") {
		t.Fatalf("a second run must be a no-op:\n%s", o)
	}

	// Backup and restore after host loss keep both lines.
	pf := passFile(t, h, "correct horse battery staple")
	bk := filepath.Join(h.root, "both.age")
	if code, o, e := h.run("--backup", "--out", bk, "--passphrase-file", pf); code != 0 {
		t.Fatalf("backup: %s %s", o, e)
	}
	wipeHost(t, h)
	if code, o, e := h.run("--restore", bk, "--passphrase-file", pf, "--yes"); code != 0 {
		t.Fatalf("restore: %d %s %s", code, o, e)
	}
	if _, i := chainOf(t, compatBundle); !i.Equal(cInter) {
		t.Fatal("restore must bring back the same compatibility intermediate")
	}
	if code, o, _ := h.run("--renew"); code != 0 || strings.Contains(o, "issued and deployed") {
		t.Fatalf("renewal after restore must be a no-op:\n%s", o)
	}

	// Recovering the intermediates replaces and records both lines.
	if code, o, e := h.run("--recover", "--intermediate", "--yes"); code != 0 || !strings.Contains(o, "compatibility-mode intermediate CA issued") {
		t.Fatalf("recover --intermediate: %d\n%s\n%s", code, o, e)
	}
	_, sInter2 := chainOf(t, strictBundle)
	_, cInter2 := chainOf(t, compatBundle)
	if sInter2.Equal(sInter) || cInter2.Equal(cInter) || !sInter2.PermittedDNSDomainsCritical || cInter2.PermittedDNSDomainsCritical {
		t.Fatal("both intermediates must be replaced, keeping their modes")
	}
	l, err := ledger.Load(h.paths.LedgerFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*x509.Certificate{sInter, cInter} {
		if l.Check("", pki.FingerprintHex(c)) == nil {
			t.Fatal("both old intermediates must be recorded as compromised")
		}
	}

	// Back to strict under the same root: devices need no change.
	if code, o, e := h.run("--configure", "--strict-mode"); code != 0 || !strings.Contains(o, "All certificates use strict mode") {
		t.Fatalf("strict-mode: %d %s %s", code, o, e)
	}
	_, i := chainOf(t, compatBundle)
	if !i.PermittedDNSDomainsCritical || !mustRoot(t, h).Equal(root) {
		t.Fatal("the certificate must move to the strict intermediate under the same root")
	}
	if left, _ := filepath.Glob(filepath.Join(h.paths.CADir, "compat-intermediate*")); len(left) != 0 {
		t.Fatalf("the unused compatibility intermediate must be deleted: %v", left)
	}
	cfg, err := config.Load(h.paths.ConfigFile)
	if err != nil || len(cfg.CompatibilityIDs()) != 0 {
		t.Fatalf("configuration still in compatibility mode: %v", err)
	}
	if _, o, _ := h.run("--status"); !strings.Contains(o, "strict (critical name constraints)") {
		t.Fatalf("status:\n%s", o)
	}
}

// TestCompatibilityNeverImplicit checks that nothing enables compatibility
// mode without the explicit option.
func TestCompatibilityNeverImplicit(t *testing.T) {
	h := newHarness(t)
	bundle := installedWithCert(t, h)
	if _, i := chainOf(t, bundle); !i.PermittedDNSDomainsCritical {
		t.Fatal("certificates must be strict by default")
	}
	if left, _ := filepath.Glob(filepath.Join(h.paths.CADir, "compat-intermediate*")); len(left) != 0 {
		t.Fatal("no compatibility intermediate may exist unless a certificate opted in")
	}
	// The environment variable only approves services detected as
	// incompatible; a manual certificate needs the flag itself.
	h.env[envCompatibility] = "1"
	other := filepath.Join(h.root, "svc", "other.pem")
	if code, o, e := h.run("--add-cert", "other", "--out", "bundle:"+other); code != 0 {
		t.Fatalf("add-cert: %s %s", o, e)
	}
	if _, i := chainOf(t, other); !i.PermittedDNSDomainsCritical {
		t.Fatal("a certificate added without --compatibility-mode must be strict")
	}
	if _, err := os.Stat(filepath.Join(h.paths.CADir, "compat-intermediate.json")); !os.IsNotExist(err) {
		t.Fatal("compatibility intermediate created without an opt-in")
	}
}
