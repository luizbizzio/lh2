// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/state"
)

var (
	testDir  = keystore.DirSpec{Mode: 0o700, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	testOpen = keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	testPriv = keystore.FileSpec{Mode: 0o600, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	testPub  = keystore.FileSpec{Mode: 0o644, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
)

// realHost creates a standard installation (config, state, root and
// intermediate) and returns its paths and a full archive of it.
func realHost(t *testing.T) (platform.Paths, *Archive) {
	t.Helper()
	p := platform.Under(t.TempDir())
	for _, d := range []string{p.ConfigDir, p.StateDir} {
		if err := keystore.EnsureDir(d, testOpen); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{p.CADir, p.PrivateDir, p.SnapshotDir} {
		if err := keystore.EnsureDir(d, testDir); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	cfg := config.NewStandard("home.lan")
	if err := cfg.Save(p.ConfigFile, testPub); err != nil {
		t.Fatal(err)
	}
	s := ca.Store{Paths: p, PrivateSpec: testPriv, PublicSpec: testPub, DirSpec: testDir}
	if _, err := s.Initialize(cfg, "pihole", now); err != nil {
		t.Fatal(err)
	}
	if err := state.New(now).Save(p.StateFile, testPub); err != nil {
		t.Fatal(err)
	}
	slots, err := Collect(p, KindFull)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Write(&buf, p, KindFull, slots, pass, 10, Manifest{CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	a, err := Read(&buf, pass)
	if err != nil {
		t.Fatal(err)
	}
	return p, a
}

func applyOpts(p platform.Paths) ApplyOptions {
	st := ledger.Store{Path: p.LedgerFile, AnchorPath: p.LedgerAnchor, Spec: testPriv, AnchorSpec: testPub}
	return ApplyOptions{PrivateSpec: testPriv, PublicSpec: testPub, DirSpec: testDir, OpenDirSpec: testOpen, LegacyDirSpec: testDir,
		Now: time.Now(), SaveLedger: func(l *ledger.Ledger) error { _, err := st.Save(l); return err }}
}

func TestPlanRestoreChecks(t *testing.T) {
	p, a := realHost(t)
	root, key, err := RootFromArchive(a)
	if err != nil || key == nil {
		t.Fatalf("root: %v", err)
	}
	plan, err := PlanRestore(a, ledger.New(), root, p)
	if err != nil || !plan.RootKnown || !plan.RootKeyIncluded {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	if last := plan.Files[len(plan.Files)-1]; last.Slot != "config.json" {
		t.Fatalf("config.json must be written last, got %s", last.Slot)
	}

	other, _ := pki.GenerateKey(pki.KeyECDSAP256)
	otherRoot, _ := pki.CreateRoot(other, pki.RootParams{CommonName: "other", Now: time.Now(), Validity: time.Hour * 24, MaxPathLen: 1})
	if _, err := PlanRestore(a, ledger.New(), otherRoot, p); !errors.Is(err, ErrDifferentRoot) {
		t.Fatalf("different root: %v", err)
	}

	led := ledger.New()
	spki, _ := pki.SPKIHash(root.PublicKey)
	if err := led.Append(ledger.Record{Kind: ledger.KindRoot, SPKISHA256: spki, Reason: "test"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanRestore(a, led, nil, p); !errors.Is(err, ledger.ErrCompromised) {
		t.Fatalf("a compromised root must be refused unconditionally: %v", err)
	}

	// The current intermediate recorded as compromised refuses the backup.
	inter := ""
	for s := range a.Files {
		if strings.HasPrefix(s, "ca/intermediate-") && strings.HasSuffix(s, ".crt") {
			inter = s
		}
	}
	ic, err := formats.ParseCertificate(a.Files[inter])
	if err != nil {
		t.Fatal(err)
	}
	led2 := ledger.New()
	if err := led2.Append(ledger.Record{Kind: ledger.KindIntermediate, CertSHA256: pki.FingerprintHex(ic), Reason: "test"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanRestore(a, led2, root, p); err == nil || !strings.Contains(err.Error(), "current intermediate") {
		t.Fatalf("compromised intermediate: %v", err)
	}

	// A root key backup is not a full backup.
	a.Manifest.Kind = KindRoot
	if _, err := PlanRestore(a, ledger.New(), root, p); !errors.Is(err, ErrRootBackup) {
		t.Fatalf("root backup: %v", err)
	}
}

func TestApplyInterruptedThenRolledBack(t *testing.T) {
	p, a := realHost(t)
	root, _, _ := RootFromArchive(a)
	plan, err := PlanRestore(a, ledger.New(), root, p)
	if err != nil {
		t.Fatal(err)
	}
	// Change the host after the backup, so a rollback is observable.
	changed := []byte(`{"schema":1,"installed_at":"2026-11-30T12:00:00Z","last_run_at":"0001-01-01T00:00:00Z","certificates":{},"events":[{"at":"2026-11-30T12:00:00Z","kind":"x","message":"after backup"}]}`)
	if err := keystore.WriteFileAtomic(p.StateFile, changed, testPub); err != nil {
		t.Fatal(err)
	}
	stateIdx := -1
	for i, f := range plan.Files {
		if f.Slot == "state.json" {
			stateIdx = i
		}
	}
	// Stop (as if the process died) right after state.json was written.
	crashHook = func(i int) {
		if i == stateIdx+1 {
			panic("simulated crash")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_ = Apply(plan, p, applyOpts(p))
	}()
	crashHook = nil
	if _, err := os.Stat(JournalPath(p)); err != nil {
		t.Fatal("the journal must survive the interruption")
	}
	if b, _ := os.ReadFile(p.StateFile); bytes.Equal(b, changed) {
		t.Fatal("test setup: state.json was not replaced before the crash")
	}
	rolled, err := RecoverInterrupted(p, applyOpts(p))
	if err != nil || !rolled {
		t.Fatalf("recover: %v %v", rolled, err)
	}
	if b, _ := os.ReadFile(p.StateFile); !bytes.Equal(b, changed) {
		t.Fatal("state.json was not rolled back")
	}
	if entries, _ := os.ReadDir(p.SnapshotDir); len(entries) != 0 {
		t.Fatalf("snapshot not removed: %v", entries)
	}
	if rolled, err := RecoverInterrupted(p, applyOpts(p)); rolled || err != nil {
		t.Fatal("nothing left to recover")
	}
	// A complete apply leaves no journal.
	if err := Apply(plan, p, applyOpts(p)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(JournalPath(p)); !os.IsNotExist(err) {
		t.Fatal("journal left after a complete restore")
	}
	if _, err := os.Stat(filepath.Join(p.CADir, "root.key")); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverRejectsJournalOutsideSnapshots(t *testing.T) {
	p, _ := realHost(t)
	j := `{"snapshot_dir":"/etc","files":[]}`
	if err := keystore.WriteFileAtomic(JournalPath(p), []byte(j), testPriv); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverInterrupted(p, applyOpts(p)); err == nil {
		t.Fatal("a journal pointing outside the snapshot directory must be refused")
	}
}

// R16-01, Review 127: an intermediate key without its certificate, or a
// pair of a line whose pointer is missing that is recorded as compromised,
// is never restored by the generic file loop.
func TestPlanRestoreChecksEveryCAKey(t *testing.T) {
	p, a := realHost(t)
	root, _, err := RootFromArchive(a)
	if err != nil {
		t.Fatal(err)
	}
	orphanKey, _ := pki.GenerateKey(pki.KeyECDSAP256)
	kb, _ := formats.EncodePrivateKeyPEM(orphanKey)
	a.Files["ca/intermediate-00aa.key"] = kb
	// A compatibility pair without its pointer, whose key is recorded.
	ck, _ := pki.GenerateKey(pki.KeyECDSAP256)
	ckb, _ := formats.EncodePrivateKeyPEM(ck)
	cc, err := pki.CreateRoot(ck, pki.RootParams{CommonName: "compat", Now: time.Now(), Validity: 24 * time.Hour, MaxPathLen: 0})
	if err != nil {
		t.Fatal(err)
	}
	a.Files["ca/compat-intermediate-00bb.key"] = ckb
	a.Files["ca/compat-intermediate-00bb.crt"] = formats.EncodeCertificatesPEM(cc)
	led := ledger.New()
	spki, _ := pki.SPKIHash(ck.Public())
	if err := led.Append(ledger.Record{Kind: ledger.KindIntermediate, SPKISHA256: spki, Reason: "test"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanRestore(a, led, root, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plan.Files {
		switch f.Slot {
		case "ca/intermediate-00aa.key", "ca/compat-intermediate-00bb.key", "ca/compat-intermediate-00bb.crt":
			t.Errorf("%s must not be restored", f.Slot)
		}
	}
	if len(plan.Skipped) < 2 {
		t.Fatalf("skipped material must be reported: %v", plan.Skipped)
	}
}
