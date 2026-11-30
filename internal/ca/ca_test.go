// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package ca

import (
	"errors"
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
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func testStore(t *testing.T) Store {
	t.Helper()
	p := platform.Under(t.TempDir())
	st := NewStore(p)
	st.PrivateSpec.WindowsIncludeCurrentUser = true
	st.PublicSpec.WindowsIncludeCurrentUser = true
	st.DirSpec.WindowsIncludeCurrentUser = true
	for _, d := range []string{p.ConfigDir, p.StateDir} {
		if err := keystore.EnsureDir(d, keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func testConfig() *config.Config {
	c := config.NewStandard("pi.hole")
	c.Issuer.ScopeDNS = []string{"pihole"}
	return c
}

func TestInitializeAndLoad(t *testing.T) {
	s := testStore(t)
	cfg := testConfig()
	is, err := s.Initialize(cfg, "PiHole", now)
	if err != nil {
		t.Fatal(err)
	}
	if is.Mode != pki.ModeIntermediate || !strings.HasPrefix(is.Root.Subject.CommonName, "Local HTTPS Root CA (pihole ") {
		t.Fatalf("unexpected issuer: %s %q", is.Mode, is.Root.Subject.CommonName)
	}
	pub, err := os.ReadFile(s.Paths.PublicRoot)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := formats.ParseCertificate(pub); err != nil || !c.Equal(is.Root) {
		t.Fatal("public root copy must equal the root")
	}
	if _, err := s.Initialize(cfg, "pihole", now); err == nil {
		t.Fatal("Initialize must refuse to replace an existing root")
	}
	is2, st, err := s.Issuer(cfg, now.Add(time.Hour), true)
	if err != nil {
		t.Fatal(err)
	}
	if st.Reissued || !is2.Cert.Equal(is.Cert) || !st.RootOnline {
		t.Fatalf("a fresh intermediate must be reused: %+v", st)
	}
	lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	if _, err := is2.IssueLeaf(lk.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole", "pihole"}, Now: now, Validity: time.Hour}); err != nil {
		t.Fatalf("leaf in scope: %v", err)
	}
	if _, err := is2.IssueLeaf(lk.Public(), pki.LeafRequest{DNSNames: []string{"other.lan"}, Now: now, Validity: time.Hour}); err == nil {
		t.Fatal("leaf outside scope must be refused")
	}
}

func TestIntermediateRotation(t *testing.T) {
	s := testStore(t)
	cfg := testConfig()
	first, err := s.Initialize(cfg, "pihole", now)
	if err != nil {
		t.Fatal(err)
	}
	// Scope change: a new approved name requires a new intermediate.
	cfg.Issuer.ScopeDNS = append(cfg.Issuer.ScopeDNS, "home.arpa")
	is, st, err := s.Issuer(cfg, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Reissued || len(st.Warnings) == 0 || !is.Cert.Equal(first.Cert) {
		t.Fatal("without permission to reissue, the old intermediate is kept and a warning raised")
	}
	is, st, err = s.Issuer(cfg, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Reissued || is.Cert.Equal(first.Cert) || !is.Scope.PermitsDNS("nas.home.arpa") {
		t.Fatalf("scope change must reissue: %+v", st)
	}
	// Expiry: within 60 days of the end, the intermediate is replaced.
	late := is.Cert.NotAfter.Add(-30 * 24 * time.Hour)
	is3, st, err := s.Issuer(cfg, late, true)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Reissued || is3.Cert.Equal(is.Cert) {
		t.Fatal("near-expiry intermediate must be replaced")
	}
	if err := s.PruneIntermediates(); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(s.Paths.CADir)
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "intermediate-") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("after pruning only the current generation (crt+key) should remain, found %d files", n)
	}
}

func TestOfflineRootWarnsInsteadOfReissuing(t *testing.T) {
	s := testStore(t)
	cfg := testConfig()
	if _, err := s.Initialize(cfg, "pihole", now); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.RootKey(config.ProfileStandard).Path); err != nil {
		t.Fatal(err)
	}
	cfg.Issuer.ScopeDNS = append(cfg.Issuer.ScopeDNS, "home.arpa")
	_, st, err := s.Issuer(cfg, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if st.RootOnline || st.Reissued || len(st.Warnings) == 0 || !strings.Contains(st.Warnings[0], "offline") {
		t.Fatalf("offline root must not reissue and must warn: %+v", st)
	}
}

func TestCrashBeforePointerKeepsOldIntermediate(t *testing.T) {
	s := testStore(t)
	cfg := testConfig()
	first, err := s.Initialize(cfg, "pihole", now)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after writing a new generation's files but before
	// the pointer: stray files must not be picked up.
	stray := filepath.Join(s.Paths.CADir, "intermediate-deadbeef.crt")
	if err := keystore.WriteFileAtomic(stray, []byte("garbage"), s.PublicSpec); err != nil {
		t.Fatal(err)
	}
	is, _, err := s.Issuer(cfg, now, false)
	if err != nil || !is.Cert.Equal(first.Cert) {
		t.Fatalf("pointer must still select the original intermediate: %v", err)
	}
	if err := s.PruneIntermediates(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stray); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stray generation should be pruned")
	}
}

func TestLegacyProfileUsesV1Files(t *testing.T) {
	s := testStore(t)
	if err := keystore.EnsureDir(s.Paths.LegacyCertDir, s.DirSpec); err != nil {
		t.Fatal(err)
	}
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	root, err := pki.CreateRoot(rk, pki.RootParams{CommonName: "Local Server Root CA", Now: now, Validity: 3650 * 24 * time.Hour, MaxPathLen: 0})
	if err != nil {
		t.Fatal(err)
	}
	if err := keystore.WriteFileAtomic(s.Paths.Legacy(platform.LegacyRootCert), formats.EncodeCertificatesPEM(root), s.PublicSpec); err != nil {
		t.Fatal(err)
	}
	if err := (keystore.FileKey{Path: s.Paths.Legacy(platform.LegacyRootKey), Spec: s.PrivateSpec}).Store(rk); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewLegacyV1("pi.hole")
	is, st, err := s.Issuer(cfg, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if is.Mode != pki.ModeLegacyRootDirect || !is.Root.Equal(root) || st.RootFingerprint != pki.FingerprintColon(root) {
		t.Fatal("legacy profile must sign with the v1 root unchanged")
	}
	if err := os.Remove(s.Paths.Legacy(platform.LegacyRootKey)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Issuer(cfg, now, true); !errors.Is(err, ErrRootOffline) {
		t.Fatalf("legacy profile without root key must fail with ErrRootOffline, got %v", err)
	}
}
