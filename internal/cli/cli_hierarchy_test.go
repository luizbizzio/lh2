// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

// TestMoveV1ToNewHierarchy covers ADR 0013: prepare changes nothing that is
// served, activation needs confirmation, then every v1 file keeps its path
// and password but chains to the new root through the strict intermediate,
// and the v1 root key is deleted.
func TestMoveV1ToNewHierarchy(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	p, v1 := writeFullV1(t, h.root, 30*24*time.Hour, h.now)
	if code, o, e := h.run("--renew"); code != 0 {
		t.Fatalf("adopt: %s %s", o, e)
	}
	oldRoot, _ := formats.ParseCertificate(v1[platform.LegacyRootCert])

	// Prepare: a new root appears; the v1 files and issuance do not change.
	code, o, e := h.run("--new-hierarchy")
	if code != 0 || !strings.Contains(o, "Install the NEW Root CA") {
		t.Fatalf("prepare: %d %s %s", code, o, e)
	}
	newRoot, err := formats.ParseCertificate(mustReadT(t, p.PublicRoot))
	if err != nil || newRoot.Equal(oldRoot) || newRoot.MaxPathLen != 1 {
		t.Fatalf("new root: %v", err)
	}
	for name, want := range v1 {
		if !bytes.Equal(mustReadT(t, p.Legacy(name)), want) {
			t.Fatalf("prepare changed %s", name)
		}
	}
	if code, o, _ := h.run("--renew", "--force-renew"); code != 0 || !strings.Contains(o, "issued and deployed") {
		t.Fatalf("forced renewal before activation: %s", o)
	}
	leaf, _ := formats.ParseCertificate(mustReadT(t, p.Legacy(platform.LegacyServerCert)))
	if leaf.CheckSignatureFrom(oldRoot) != nil {
		t.Fatal("until activation, certificates must still come from the v1 root")
	}
	if code, _, _ := h.run("--new-hierarchy"); code != 0 {
		t.Fatal("preparing twice must be harmless")
	}

	// Activation needs confirmation.
	if code, _, e := h.run("--new-hierarchy", "activate"); code == 0 || !strings.Contains(e, "--yes") {
		t.Fatalf("activation without confirmation: %d %s", code, e)
	}
	code, o, e = h.run("--new-hierarchy", "activate", "--yes")
	if code != 0 || !strings.Contains(o, "v1 root's private key was deleted") {
		t.Fatalf("activate: %d\n%s\n%s", code, o, e)
	}
	// R1-01: no copy of the v1 root key survives in the migration snapshot
	// (the other snapshot files are kept).
	if copies, _ := filepath.Glob(filepath.Join(p.SnapshotDir, "pre-migration-*", "*-"+platform.LegacyRootKey)); len(copies) != 0 {
		t.Fatalf("the v1 root key is still in the snapshot: %v", copies)
	}
	if certs, _ := filepath.Glob(filepath.Join(p.SnapshotDir, "pre-migration-*", "*-"+platform.LegacyRootCert)); len(certs) == 0 {
		t.Fatal("the rest of the migration snapshot must be kept")
	}
	cfg, err := config.Load(p.ConfigFile)
	if err != nil || cfg.Profile != config.ProfileStandard || cfg.Policy.LeafValidity.Std() != 7*24*time.Hour {
		t.Fatalf("config after activation: %v %+v", err, cfg)
	}
	// server.crt now carries the chain; it verifies to the new root only.
	certs, err := formats.ParseCertificatesPEM(mustReadT(t, p.Legacy(platform.LegacyServerCert)))
	if err != nil || len(certs) != 2 {
		t.Fatalf("server.crt must hold leaf and intermediate: %v (%d)", err, len(certs))
	}
	if !certs[1].PermittedDNSDomainsCritical {
		t.Fatal("the v1 file set must use the strict intermediate")
	}
	if err := pki.VerifyServerChain(certs[0], certs[1:], newRoot, h.now, "home.lan"); err != nil {
		t.Fatalf("chain to the new root: %v", err)
	}
	if err := pki.VerifyServerChain(certs[0], certs[1:], oldRoot, h.now, "home.lan"); err == nil {
		t.Fatal("the new certificates must not verify against the v1 root")
	}
	bundle, key, err := formats.ParseBundle(mustReadT(t, p.Legacy(platform.LegacyServerPEM)))
	if err != nil || len(bundle) != 2 || key == nil {
		t.Fatalf("server.pem must be leaf + intermediate + key: %v", err)
	}
	// Same PFX password as v1 (Technitium keeps working).
	if _, _, chain, err := formats.DecodePFX(mustReadT(t, p.Legacy(platform.LegacyServerPFX)), secret.FromString("v1-pass")); err != nil || len(chain) == 0 {
		t.Fatalf("PFX must open with v1's password and carry the chain: %v", err)
	}
	if _, err := os.Stat(p.Legacy(platform.LegacyRootKey)); !os.IsNotExist(err) {
		t.Fatal("the v1 root key must be deleted after activation")
	}
	if r, _ := formats.ParseCertificate(mustReadT(t, p.Legacy(platform.LegacyRootCert))); !r.Equal(newRoot) {
		t.Fatal("v1's rootCA.crt must now hold the new root")
	}
	if r, _ := formats.ParseCertificate(mustReadT(t, p.Legacy("rootCA-v1.crt"))); !r.Equal(oldRoot) {
		t.Fatal("the v1 root must be kept as rootCA-v1.crt for reference")
	}
	st, _ := state.Load(p.StateFile)
	if st.HierarchyMove == nil || st.HierarchyMove.ActivatedAt.IsZero() {
		t.Fatal("state must record the activation")
	}
	if env := string(mustReadT(t, p.LegacyStateEnv)); !strings.Contains(env, pki.FingerprintColon(newRoot)) {
		t.Fatalf("state.env must keep being written, with the new root: %s", env)
	}
	if code, o, _ := h.run("--renew"); code != 0 || !strings.Contains(o, "No renewal needed") {
		t.Fatalf("renewal after activation must be a no-op: %s", o)
	}
	if code, o, _ := h.run("--new-hierarchy", "activate"); code != 0 || !strings.Contains(o, "already uses") {
		t.Fatalf("activating twice: %s", o)
	}
	if code, o, _ := h.run("--print-pfx-pass"); code != 0 || o != "v1-pass" {
		t.Fatalf("--print-pfx-pass must still print v1's password: %q", o)
	}
	if _, o, _ := h.run("--print-ca"); !strings.Contains(o, strings.TrimSpace(string(formats.EncodeCertificatesPEM(newRoot)))) {
		t.Fatal("--print-ca must print the new root")
	}
}

func TestNewHierarchyOnStandardInstall(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	if code, o, _ := h.run("--new-hierarchy"); code != 0 || !strings.Contains(o, "already uses") {
		t.Fatalf("standard installs already use the hierarchy: %s", o)
	}
}
