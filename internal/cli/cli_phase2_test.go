// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

func (h *harness) withFakeScheduler() *harness {
	h.sched = func(context.Context) (string, error) { return "systemd", nil }
	return h
}

// writeFullV1 creates a complete v1 installation (every file v1 writes).
func writeFullV1(t *testing.T, root string, leafExpiresIn time.Duration, now time.Time) (platform.Paths, map[string][]byte) {
	t.Helper()
	p := platform.Under(root)
	ds := keystore.DirSpec{Mode: 0o750, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	for _, d := range []string{p.LegacyCertDir, p.StateDir} {
		if err := keystore.EnsureDir(d, ds); err != nil {
			t.Fatal(err)
		}
	}
	fs := func(m os.FileMode) keystore.FileSpec {
		return keystore.FileSpec{Mode: m, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	}
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	r, _ := pki.CreateRoot(rk, pki.RootParams{CommonName: "Local Server Root CA", Now: now.Add(-400 * 24 * time.Hour), Validity: 3650 * 24 * time.Hour, MaxPathLen: 0})
	is, _ := pki.NewLegacyRootIssuer(r, rk)
	lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), pki.LeafRequest{CommonName: "pihole", DNSNames: []string{"pihole", "home.lan"},
		// v1 also listed a temporary IPv6 address that 2.0 ignores; the
		// extra entry must not force a reissue after migration.
		IPAddresses: []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("2001:db8::abcd")},
		Now:         now.Add(leafExpiresIn - 40*24*time.Hour), Validity: 40 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(keystore.WriteFileAtomic(p.Legacy(platform.LegacyRootCert), formats.EncodeCertificatesPEM(r), fs(0o644)))
	must((keystore.FileKey{Path: p.Legacy(platform.LegacyRootKey), Spec: fs(0o600)}).Store(rk))
	must(keystore.WriteFileAtomic(p.Legacy(platform.LegacyServerCert), formats.EncodeCertificatesPEM(leaf), fs(0o644)))
	must((keystore.FileKey{Path: p.Legacy(platform.LegacyServerKey), Spec: fs(0o640)}).Store(lk))
	pem, _ := formats.LegacyServerPEM(leaf, lk)
	must(keystore.WriteFileAtomic(p.Legacy(platform.LegacyServerPEM), pem, fs(0o640)))
	pfx, _ := formats.EncodePFX(lk, leaf, []*x509.Certificate{r}, secret.FromString("v1-pass"), formats.PFXLegacyDES)
	must(keystore.WriteFileAtomic(p.Legacy(platform.LegacyServerPFX), pfx, fs(0o640)))
	must(keystore.WriteFileAtomic(p.Legacy(platform.LegacyPFXPass), []byte("v1-pass"), fs(0o600)))
	must(keystore.WriteFileAtomic(p.LegacyStateEnv, []byte("installed_at='2026-01-10T03:00:00+00:00'\ndomain='home.lan'\nautorenew_method='systemd'\n"), fs(0o644)))
	must(keystore.WriteFileAtomic(p.InstallMarker, nil, fs(0o644)))
	files := map[string][]byte{}
	for _, n := range []string{platform.LegacyRootCert, platform.LegacyRootKey, platform.LegacyServerCert, platform.LegacyServerKey, platform.LegacyServerPEM, platform.LegacyServerPFX, platform.LegacyPFXPass} {
		files[n], _ = os.ReadFile(p.Legacy(n))
	}
	return p, files
}

func mustReadT(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestV1AdoptionThroughRenewThenV1CompatibleRenewal(t *testing.T) {
	h := newHarness(t)
	p, files := writeFullV1(t, h.root, 30*24*time.Hour, h.now)
	code, out, errOut := h.run("--renew")
	if code != 0 || !strings.Contains(out, "adopting it without changing it") {
		t.Fatalf("adoption via --renew: %d\n%s\n%s", code, out, errOut)
	}
	for n, b := range files {
		if got, _ := os.ReadFile(p.Legacy(n)); !bytes.Equal(got, b) {
			t.Fatalf("v1 file %s changed although nothing was due", n)
		}
	}
	cfg, err := config.Load(p.ConfigFile)
	if err != nil || cfg.Profile != config.ProfileLegacyV1 || cfg.Identity.Domain != "home.lan" || cfg.Scheduler.Origin != "v1" {
		t.Fatalf("config: %+v %v", cfg, err)
	}
	env := string(mustReadT(t, p.LegacyStateEnv))
	for _, want := range []string{"domain='home.lan'", "cert_renewed='0'", "autorenew_method='systemd'", "installed_at='2026-01-10T03:00:00+00:00'", "rootca_fingerprint_sha256='"} {
		if !strings.Contains(env, want) {
			t.Fatalf("state.env lacks %q:\n%s", want, env)
		}
	}
	if code, out, _ := h.run("--renew"); code != 0 || strings.Contains(out, "adopting") {
		t.Fatalf("second run must not adopt again: %s", out)
	}
	if code, _, _ := h.run("--check"); code != 0 {
		t.Fatal("check after adoption")
	}
	// Five days before expiry: v1's 7-day window applies.
	h.now = h.now.Add(25 * 24 * time.Hour)
	if code, _, _ := h.run("--check"); code != ExitRenewalDue {
		t.Fatal("check must report renewal due inside v1's 7-day window")
	}
	code, out, errOut = h.run("--renew")
	if code != 0 || !strings.Contains(out, "issued and deployed") {
		t.Fatalf("legacy renewal: %d\n%s\n%s", code, out, errOut)
	}
	if !bytes.Equal(mustReadT(t, p.Legacy(platform.LegacyRootCert)), files[platform.LegacyRootCert]) {
		t.Fatal("rootCA.crt must never change")
	}
	newLeaf, _ := formats.ParseCertificate(mustReadT(t, p.Legacy(platform.LegacyServerCert)))
	if newLeaf.Subject.CommonName != "pihole" || newLeaf.NotAfter.Sub(newLeaf.NotBefore) != 40*24*time.Hour+time.Hour {
		t.Fatal("legacy policy (40 days, CN=hostname) must be kept")
	}
	if _, l, _, err := formats.DecodePFX(mustReadT(t, p.Legacy(platform.LegacyServerPFX)), secret.FromString("v1-pass")); err != nil || !l.Equal(newLeaf) {
		t.Fatalf("PFX must keep v1's password: %v", err)
	}
	if env := string(mustReadT(t, p.LegacyStateEnv)); !strings.Contains(env, "cert_renewed='1'") {
		t.Fatalf("state.env must record the renewal:\n%s", env)
	}
	if st, err := state.Load(p.StateFile); err != nil || len(st.Journal) != 0 {
		t.Fatalf("journal must be empty after a successful run: %v", err)
	}
}

func TestUninstallKeepsKeysUnlessPurged(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	if code, out, errOut := h.run("--install", "--domain", "home.lan"); code != 0 || !strings.Contains(out, "Automatic renewal enabled (systemd") {
		t.Fatalf("install: %d\n%s\n%s", code, out, errOut)
	}
	p := platform.Under(h.root)
	if code, _, _ := h.run("--uninstall"); code == 0 {
		t.Fatal("non-interactive uninstall without --yes must not proceed")
	}
	if code, _, _ := h.run("--uninstall", "--yes"); code != 0 {
		t.Fatal("uninstall --yes")
	}
	if _, err := os.Stat(filepath.Join(p.CADir, "root.key")); err != nil {
		t.Fatal("uninstall without --purge-certs must keep the Root CA key")
	}
	if _, err := os.Stat(p.StateFile); !os.IsNotExist(err) {
		t.Fatal("runtime state should be removed")
	}
	if code, out, _ := h.run("--install"); code != 0 || !strings.Contains(out, "Already installed") {
		t.Fatal("reinstall after uninstall must reuse the kept CA")
	}
	if code, _, _ := h.run("--uninstall", "--yes", "--purge-certs"); code != 0 {
		t.Fatal("purge")
	}
	if _, err := os.Stat(p.ConfigDir); !os.IsNotExist(err) {
		t.Fatal("--purge-certs must remove the CA and configuration")
	}
}

func TestRotatePFXPassword(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != 0 {
		t.Fatal("install")
	}
	out := filepath.Join(h.root, "svc")
	_ = keystore.EnsureDir(out, keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1, WindowsIncludeCurrentUser: true})
	pfx := filepath.Join(out, "app.pfx")
	if code, o, e := h.run("--add-cert", "app", "--out", "pfx:"+pfx, "--ip", "192.168.1.20"); code != 0 {
		t.Fatalf("add-cert: %s %s", o, e)
	}
	p := platform.Under(h.root)
	old := mustReadT(t, p.SecretFile("app"))
	if code, o, e := h.run("--rotate-pfx-pass"); code != 0 {
		t.Fatalf("rotate: %s %s", o, e)
	}
	newPass := mustReadT(t, p.SecretFile("app"))
	if bytes.Equal(old, newPass) {
		t.Fatal("password unchanged")
	}
	data := mustReadT(t, pfx)
	if _, _, _, err := formats.DecodePFX(data, secret.New(newPass)); err != nil {
		t.Fatalf("PFX must open with the new password: %v", err)
	}
	if _, _, _, err := formats.DecodePFX(data, secret.New(old)); err == nil {
		t.Fatal("PFX must no longer open with the old password")
	}
}
