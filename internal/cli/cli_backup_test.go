// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/backup"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/state"
)

// installedWithCert installs the standard profile and one certificate
// written to a bundle file, and returns the bundle path.
func installedWithCert(t *testing.T, h *harness) string {
	t.Helper()
	h.withFakeScheduler()
	if code, out, errOut := h.run("--install", "--domain", "home.lan", "--yes"); code != 0 {
		t.Fatalf("install: %s %s", out, errOut)
	}
	dir := filepath.Join(h.root, "svc")
	if err := keystore.EnsureDir(dir, keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "tls.pem")
	if code, out, errOut := h.run("--add-cert", "web", "--out", "bundle:"+bundle); code != 0 {
		t.Fatalf("add-cert: %s %s", out, errOut)
	}
	return bundle
}

func passFile(t *testing.T, h *harness, pass string) string {
	t.Helper()
	p := filepath.Join(h.root, "pass.txt")
	if err := os.WriteFile(p, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func servedKeySPKI(t *testing.T, bundle string) string {
	t.Helper()
	certs, _, err := formats.ParseBundle(mustReadT(t, bundle))
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := pki.SPKIHash(certs[0].PublicKey)
	return spki
}

func rootFP(t *testing.T, h *harness) string {
	t.Helper()
	c, err := formats.ParseCertificate(mustReadT(t, h.paths.PublicRoot))
	if err != nil {
		t.Fatal(err)
	}
	return pki.FingerprintHex(c)
}

// wipeHost simulates losing the host's configuration and state.
func wipeHost(t *testing.T, h *harness) {
	t.Helper()
	for _, d := range []string{h.paths.ConfigDir, h.paths.StateDir} {
		if err := os.RemoveAll(d); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBackupAndRestoreAfterHostLoss(t *testing.T) {
	h := newHarness(t)
	bundle := installedWithCert(t, h)
	pf := passFile(t, h, "correct horse battery staple")
	out := filepath.Join(h.root, "full.age")
	if code, o, e := h.run("--backup", "--out", out, "--passphrase-file", pf); code != 0 || !strings.Contains(o, "written and verified") {
		t.Fatalf("backup: %d %s %s", code, o, e)
	}
	if code, _, _ := h.run("--backup", "--out", out, "--passphrase-file", pf); code == 0 {
		t.Fatal("an existing backup file must never be overwritten")
	}
	fp := rootFP(t, h)
	spki := servedKeySPKI(t, bundle)

	wipeHost(t, h)
	if code, _, e := h.run("--restore", out, "--passphrase-file", pf, "--no-deploy"); code == 0 || !strings.Contains(e, "add --yes") {
		t.Fatalf("an unknown root on a fresh host needs confirmation: %d %s", code, e)
	}
	if code, o, e := h.run("--restore", out, "--passphrase-file", pf, "--dry-run"); code != 0 || !strings.Contains(o, "Dry run") {
		t.Fatalf("dry run: %d %s %s", code, o, e)
	}
	if _, err := os.Stat(h.paths.ConfigFile); !os.IsNotExist(err) {
		t.Fatal("a dry run must not write anything")
	}
	if code, o, e := h.run("--restore", out, "--passphrase-file", pf, "--yes"); code != 0 {
		t.Fatalf("restore: %d %s %s", code, o, e)
	}
	if rootFP(t, h) != fp {
		t.Fatal("the restored root differs")
	}
	if _, err := os.Stat(backup.JournalPath(h.paths)); !os.IsNotExist(err) {
		t.Fatal("restore journal left behind")
	}
	// The restored master copy is deployed again with the same key.
	if servedKeySPKI(t, bundle) != spki {
		t.Fatal("the restored certificate was not redeployed")
	}
	if code, o, _ := h.run("--renew"); code != 0 || !strings.Contains(o, "No renewal needed") {
		t.Fatalf("renewal after restore must be a no-op: %s", o)
	}
	// Restoring the same backup over the same root needs no typed confirmation.
	if code, o, e := h.run("--restore", out, "--passphrase-file", pf, "--yes", "--no-deploy"); code != 0 || !strings.Contains(o, "already uses this Root CA") {
		t.Fatalf("second restore: %d %s %s", code, o, e)
	}
	wrong := passFile(t, h, "not the right passphrase")
	if code, _, e := h.run("--restore", out, "--passphrase-file", wrong, "--yes"); code == 0 || !strings.Contains(e, "wrong passphrase") {
		t.Fatalf("wrong passphrase: %d %s", code, e)
	}
}

func TestRestoreRefusesDifferentRootAndDamagedLedger(t *testing.T) {
	a := newHarness(t)
	installedWithCert(t, a)
	pf := passFile(t, a, "correct horse battery staple")
	out := filepath.Join(a.root, "a.age")
	if code, o, e := a.run("--backup", "--out", out, "--passphrase-file", pf); code != 0 {
		t.Fatalf("backup: %s %s", o, e)
	}
	b := newHarness(t)
	installedWithCert(t, b)
	if code, _, e := b.run("--restore", out, "--passphrase-file", pf, "--yes"); code == 0 || !strings.Contains(e, "different Root CA") {
		t.Fatalf("a different root must be refused: %d %s", code, e)
	}

	// A truncated host ledger fails closed.
	if code, o, e := a.run("--recover", "--cert", "web", "--yes"); code != 0 {
		t.Fatalf("recover: %s %s", o, e)
	}
	if err := os.WriteFile(a.paths.LedgerFile, []byte(`{"version":1,"entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := a.run("--restore", out, "--passphrase-file", pf, "--yes"); code == 0 || !strings.Contains(e, "cannot be trusted") {
		t.Fatalf("a damaged ledger must stop restore: %d %s", code, e)
	}
	if code, _, e := a.run("--backup", "--out", out+".2", "--passphrase-file", pf); code == 0 || !strings.Contains(e, "ledger") {
		t.Fatalf("a damaged ledger must stop backups: %d %s", code, e)
	}
}

func TestCompromisedMaterialIsNeverRestored(t *testing.T) {
	h := newHarness(t)
	bundle := installedWithCert(t, h)
	pf := passFile(t, h, "correct horse battery staple")
	before := filepath.Join(h.root, "before.age")
	if code, o, e := h.run("--backup", "--out", before, "--passphrase-file", pf); code != 0 {
		t.Fatalf("backup: %s %s", o, e)
	}
	oldSPKI := servedKeySPKI(t, bundle)
	oldGen := mustGenDirs(t, h, "web")

	if code, o, e := h.run("--recover", "--cert", "web", "--yes"); code != 0 || !strings.Contains(o, "Recorded") {
		t.Fatalf("recover: %d %s %s", code, o, e)
	}
	newSPKI := servedKeySPKI(t, bundle)
	if newSPKI == oldSPKI {
		t.Fatal("recovery must deploy a new key")
	}
	for _, g := range oldGen {
		if _, err := os.Stat(g); !os.IsNotExist(err) {
			t.Fatalf("compromised generation %s was not deleted", g)
		}
	}

	// Same host: the old backup's leaf is refused, everything else restores.
	code, o, e := h.run("--restore", before, "--passphrase-file", pf, "--yes")
	if code != 0 || !strings.Contains(o+e, "Not restored: certificate web/") {
		t.Fatalf("restore with a compromised leaf: %d\n%s\n%s", code, o, e)
	}
	if s := servedKeySPKI(t, bundle); s == oldSPKI {
		t.Fatal("the compromised key was deployed again")
	}

	// Fresh host with the ledger imported: same refusal.
	ledgerCopy := filepath.Join(h.root, "ledger.json")
	if err := os.WriteFile(ledgerCopy, mustReadT(t, h.paths.LedgerFile), 0o600); err != nil {
		t.Fatal(err)
	}
	wipeHost(t, h)
	code, o, e = h.run("--restore", before, "--passphrase-file", pf, "--ledger", ledgerCopy, "--yes", "--no-deploy")
	if code != 0 || !strings.Contains(o+e, "Not restored: certificate web/") {
		t.Fatalf("fresh host with ledger: %d\n%s\n%s", code, o, e)
	}
	l, err := ledger.Load(h.paths.LedgerFile)
	if err != nil || len(l.Entries) == 0 {
		t.Fatalf("the imported ledger must be kept on the host: %v", err)
	}
}

func TestRecoverRootRefusesOldBackupsForever(t *testing.T) {
	h := newHarness(t)
	bundle := installedWithCert(t, h)
	pf := passFile(t, h, "correct horse battery staple")
	before := filepath.Join(h.root, "before.age")
	if code, o, e := h.run("--backup", "--out", before, "--passphrase-file", pf); code != 0 {
		t.Fatalf("backup: %s %s", o, e)
	}
	oldFP := rootFP(t, h)
	if code, _, e := h.run("--recover", "--root"); code == 0 || !strings.Contains(e, "--yes") {
		t.Fatalf("root recovery needs confirmation: %d %s", code, e)
	}
	code, o, e := h.run("--recover", "--root", "--yes")
	if code != 0 || !strings.Contains(o, "New Root CA") || !strings.Contains(o, "Remove old Root CA") {
		t.Fatalf("recover --root: %d\n%s\n%s", code, o, e)
	}
	if rootFP(t, h) == oldFP {
		t.Fatal("a new root must be created")
	}
	certs, _, _ := formats.ParseBundle(mustReadT(t, bundle))
	if len(certs) < 2 || certs[1].CheckSignatureFrom(mustRoot(t, h)) != nil {
		t.Fatal("the deployed chain must lead to the new root")
	}
	retired, _ := filepath.Glob(h.paths.CADir + ".retired-*")
	if len(retired) != 1 {
		t.Fatalf("retired CA directory: %v", retired)
	}
	keys, _ := filepath.Glob(filepath.Join(retired[0], "*.key"))
	if len(keys) != 0 {
		t.Fatalf("old CA keys must be deleted: %v", keys)
	}
	// The old backup is refused on this host (different root) and on a
	// fresh host that has the ledger.
	if code, _, _ := h.run("--restore", before, "--passphrase-file", pf, "--yes"); code == 0 {
		t.Fatal("old backup restored over the new root")
	}
	ledgerCopy := filepath.Join(h.root, "ledger.json")
	if err := os.WriteFile(ledgerCopy, mustReadT(t, h.paths.LedgerFile), 0o600); err != nil {
		t.Fatal(err)
	}
	wipeHost(t, h)
	code, _, e = h.run("--restore", before, "--passphrase-file", pf, "--ledger", ledgerCopy, "--yes")
	if code == 0 || !strings.Contains(e, "recorded as compromised") {
		t.Fatalf("a compromised root must never be restored: %d %s", code, e)
	}
	if _, err := os.Stat(h.paths.ConfigFile); !os.IsNotExist(err) {
		t.Fatal("a refused restore must not write the configuration")
	}
}

func TestOfflineRootLifecycle(t *testing.T) {
	h := newHarness(t)
	bundle := installedWithCert(t, h)
	pf := passFile(t, h, "correct horse battery staple")
	rb := filepath.Join(h.root, "root.age")
	if code, o, e := h.run("--backup-root", "--out", rb, "--passphrase-file", pf); code != 0 || !strings.Contains(o, "written and verified") {
		t.Fatalf("backup-root: %d %s %s", code, o, e)
	}
	if code, o, _ := h.run("--status"); code != 0 || !strings.Contains(o, "verified") {
		t.Fatalf("status must show the verified key backup:\n%s", o)
	}
	if code, _, e := h.run("--offline-root"); code == 0 || !strings.Contains(e, "--yes") {
		t.Fatalf("offline-root needs confirmation: %d %s", code, e)
	}
	// The interrupted attempt above wrote a second backup; this one uses
	// the existing verified file.
	code, o, e := h.run("--offline-root", "--root-backup", rb, "--passphrase-file", pf, "--yes")
	if code != 0 || !strings.Contains(o, "OFFLINE") {
		t.Fatalf("offline-root: %d %s %s", code, o, e)
	}
	if _, err := os.Stat(filepath.Join(h.paths.CADir, "root.key")); !os.IsNotExist(err) {
		t.Fatal("the root key must be deleted")
	}
	if _, o, _ := h.run("--status"); !strings.Contains(o, "OFFLINE since") {
		t.Fatalf("status:\n%s", o)
	}
	// Leaves keep renewing through the intermediate.
	if code, o, e := h.run("--renew", "--force-renew"); code != 0 {
		t.Fatalf("renewal with an offline root: %s %s", o, e)
	}
	oldInter := mustInter(t, h)
	if code, _, e := h.run("--renew-intermediate"); code == 0 || !strings.Contains(e, "--root-backup") {
		t.Fatalf("renew-intermediate without the key: %d %s", code, e)
	}
	if code, o, e := h.run("--renew-intermediate", "--root-backup", rb, "--passphrase-file", pf); code != 0 {
		t.Fatalf("renew-intermediate: %s %s", o, e)
	}
	if mustInter(t, h).Equal(oldInter) {
		t.Fatal("a new intermediate must be issued")
	}
	certs, _, _ := formats.ParseBundle(mustReadT(t, bundle))
	if len(certs) < 2 || !certs[1].Equal(mustInter(t, h)) {
		t.Fatal("leaves must be reissued under the new intermediate")
	}
	if _, err := os.Stat(filepath.Join(h.paths.CADir, "root.key")); !os.IsNotExist(err) {
		t.Fatal("renew-intermediate must not write the root key to disk")
	}
	if code, o, e := h.run("--online-root", "--root-backup", rb, "--passphrase-file", pf); code != 0 || !strings.Contains(o, "back on this host") {
		t.Fatalf("online-root: %d %s %s", code, o, e)
	}
	if _, err := os.Stat(filepath.Join(h.paths.CADir, "root.key")); err != nil {
		t.Fatal("the root key must be restored")
	}
}

func TestInterruptedRestoreIsRolledBack(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	cfgBefore := mustReadT(t, h.paths.ConfigFile)
	// A journal from an interrupted restore that already replaced the
	// configuration.
	app := h.app(nil, nil)
	opts := app.restoreApplyOptions()
	snap := filepath.Join(h.paths.SnapshotDir, "pre-restore-x")
	if err := keystore.EnsureDir(snap, opts.DirSpec); err != nil {
		t.Fatal(err)
	}
	if err := keystore.WriteFileAtomic(filepath.Join(snap, "0000"), cfgBefore, opts.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	newFile := filepath.Join(h.paths.PrivateDir, "secrets", "ghost.pfx-pass")
	_ = keystore.EnsureDir(filepath.Dir(newFile), opts.DirSpec)
	if err := keystore.WriteFileAtomic(newFile, []byte("x"), opts.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	if err := keystore.WriteFileAtomic(h.paths.ConfigFile, []byte(`{"broken":true}`), opts.PublicSpec); err != nil {
		t.Fatal(err)
	}
	j := `{"started_at":"2026-11-30T12:00:00Z","snapshot_dir":` + jsonString(snap) + `,"files":[` +
		`{"path":` + jsonString(h.paths.ConfigFile) + `,"secret":false,"existed":true,"copy":` + jsonString(filepath.Join(snap, "0000")) + `,"mode":420,"uid":-1,"gid":-1},` +
		`{"path":` + jsonString(newFile) + `,"secret":true,"existed":false,"uid":-1,"gid":-1}]}`
	if err := keystore.WriteFileAtomic(backup.JournalPath(h.paths), []byte(j), opts.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	// R17-04: a dry run reports the interrupted restore and changes nothing.
	journal := mustReadT(t, backup.JournalPath(h.paths))
	if code, _, errOut := h.run("--restore", filepath.Join(h.root, "x.age"), "--dry-run"); code == ExitOK || !strings.Contains(errOut, "interrupted") {
		t.Fatalf("restore --dry-run with a pending journal: %d %s", code, errOut)
	}
	if string(mustReadT(t, h.paths.ConfigFile)) != `{"broken":true}` || string(mustReadT(t, backup.JournalPath(h.paths))) != string(journal) {
		t.Fatal("a dry run changed files or the journal")
	}
	if _, err := os.Stat(newFile); err != nil {
		t.Fatal("a dry run removed a file")
	}
	rolled, err := backup.RecoverInterrupted(h.paths, opts)
	if err != nil || !rolled {
		t.Fatalf("recover: %v %v", rolled, err)
	}
	if string(mustReadT(t, h.paths.ConfigFile)) != string(cfgBefore) {
		t.Fatal("configuration not rolled back")
	}
	if _, err := os.Stat(newFile); !os.IsNotExist(err) {
		t.Fatal("a file the restore created must be removed")
	}
	if _, err := os.Stat(snap); !os.IsNotExist(err) {
		t.Fatal("snapshot not cleaned up")
	}
}

func TestRevokeReplacesCertificateInUse(t *testing.T) {
	h := newHarness(t)
	bundle := installedWithCert(t, h)
	st, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	serial := st.Certificates["web"].Serial
	certs, _, _ := formats.ParseBundle(mustReadT(t, bundle))
	if code, o, e := h.run("--revoke", serial); code != 0 || !strings.Contains(o, "recorded as revoked") {
		t.Fatalf("revoke: %d %s %s", code, o, e)
	}
	now, _, _ := formats.ParseBundle(mustReadT(t, bundle))
	if now[0].Equal(certs[0]) {
		t.Fatal("the revoked certificate is still deployed")
	}
	if code, _, _ := h.run("--revoke", "deadbeef"); code == 0 {
		t.Fatal("an unknown serial must fail")
	}
}

func TestOfflineRootRefusedForMigratedV1(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	writeFullV1(t, h.root, 30*24*time.Hour, h.now)
	if code, o, e := h.run("--renew"); code != 0 {
		t.Fatalf("adopt: %s %s", o, e)
	}
	if code, _, e := h.run("--offline-root", "--yes"); code == 0 || !strings.Contains(e, "signs certificates directly") {
		t.Fatalf("legacy offline-root: %d %s", code, e)
	}
	// A root key backup still works and holds v1's root.
	pf := passFile(t, h, "correct horse battery staple")
	rb := filepath.Join(h.root, "root.age")
	if code, o, e := h.run("--backup-root", "--out", rb, "--passphrase-file", pf); code != 0 {
		t.Fatalf("legacy backup-root: %s %s", o, e)
	}
}

func mustGenDirs(t *testing.T, h *harness, id string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(h.paths.CertDir(id), "*"))
	if len(m) == 0 {
		t.Fatal("no generations")
	}
	return m
}

func mustRoot(t *testing.T, h *harness) *x509.Certificate {
	t.Helper()
	c, err := formats.ParseCertificate(mustReadT(t, h.paths.PublicRoot))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustInter(t *testing.T, h *harness) *x509.Certificate {
	t.Helper()
	s := h.app(nil, nil).store()
	c, err := s.CurrentIntermediate()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func jsonString(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func TestDoctor(t *testing.T) {
	h := newHarness(t)
	if code, o, e := h.run("--doctor"); code != ExitError || !strings.Contains(o+e, "not installed") {
		t.Fatalf("doctor without installation: %d %s", code, o)
	}
	installedWithCert(t, h)
	code, o, e := h.run("--doctor")
	for _, want := range []string{"Compromise ledger: intact", "Root CA key: ONLINE", "local-https --backup-root", "Name constraints: names", "Certificate web: expires"} {
		if !strings.Contains(o+e, want) {
			t.Fatalf("doctor output lacks %q (code %d):\n%s\n%s", want, code, o, e)
		}
	}
	// --report masks the host name, the domain and addresses.
	_, rep, _ := h.run("--doctor", "--report")
	for _, leak := range []string{"home.lan", "192.168.1.10", "pihole"} {
		if strings.Contains(rep, leak) {
			t.Fatalf("--report leaks %q:\n%s", leak, rep)
		}
	}
	// R33-01: the same with --json; plain --json keeps the real values.
	_, repJSON, _ := h.run("--doctor", "--report", "--json")
	for _, leak := range []string{"home.lan", "192.168.1.10", "pihole"} {
		if strings.Contains(repJSON, leak) {
			t.Fatalf("--report --json leaks %q:\n%s", leak, repJSON)
		}
	}
	if !strings.Contains(repJSON, `"masked": true`) {
		t.Fatalf("--report --json must say it is masked:\n%s", repJSON)
	}
	if _, plain, _ := h.run("--doctor", "--json"); !strings.Contains(plain, "home.lan") {
		t.Fatal("plain --json must keep the real names")
	}
	// A missing output and a damaged ledger are problems.
	if err := os.Remove(filepath.Join(h.root, "svc", "tls.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.paths.LedgerAnchor, []byte(`{"count":5,"hash":"`+strings.Repeat("a", 64)+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, o, e = h.run("--doctor")
	if code != ExitError || !strings.Contains(o+e, "output missing") || !strings.Contains(o+e, "Compromise ledger") {
		t.Fatalf("doctor must report problems: %d\n%s\n%s", code, o, e)
	}
}

// R9-03: a renewal rolls back an interrupted restore before touching
// anything, instead of running on a half-restored installation.
func TestRenewRollsBackInterruptedRestoreFirst(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	cfgBefore := mustReadT(t, h.paths.ConfigFile)
	opts := h.app(nil, nil).restoreApplyOptions()
	snap := filepath.Join(h.paths.SnapshotDir, "pre-restore-y")
	if err := keystore.EnsureDir(snap, opts.DirSpec); err != nil {
		t.Fatal(err)
	}
	if err := keystore.WriteFileAtomic(filepath.Join(snap, "0000"), cfgBefore, opts.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	if err := keystore.WriteFileAtomic(h.paths.ConfigFile, []byte(`{"broken":true}`), opts.PublicSpec); err != nil {
		t.Fatal(err)
	}
	j := `{"started_at":"2026-11-30T12:00:00Z","snapshot_dir":` + jsonString(snap) + `,"files":[` +
		`{"path":` + jsonString(h.paths.ConfigFile) + `,"secret":false,"existed":true,"copy":` + jsonString(filepath.Join(snap, "0000")) + `,"mode":420,"uid":-1,"gid":-1}]}`
	if err := keystore.WriteFileAtomic(backup.JournalPath(h.paths), []byte(j), opts.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	// The broken configuration is detected first: renewal needs a valid
	// one. A restore journal makes --renew roll back before loading it.
	code, o, e := h.run("--renew")
	if string(mustReadT(t, h.paths.ConfigFile)) != string(cfgBefore) {
		t.Fatalf("the interrupted restore was not rolled back by --renew (%d):\n%s\n%s", code, o, e)
	}
	if _, err := os.Stat(backup.JournalPath(h.paths)); !os.IsNotExist(err) {
		t.Fatal("the restore journal must be gone")
	}
}
