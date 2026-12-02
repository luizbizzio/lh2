// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

// Regression tests for the findings fixed before 2.0.0-beta.1 (the IDs
// refer to docs/security/review-2.0-triage.md).

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/lock"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/scheduler"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
	"github.com/luizbizzio/local-https/internal/updater"
)

// R17-06: the binary kept by an update is removed only by a successful
// renewal, never by --update --check or by a failed or dry-run renewal.
func TestUpdateBackupKeptUntilSuccessfulRenewal(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	exe := filepath.Join(h.root, "local-https")
	bak := exe + ".bak"
	h.upd = func() (*updater.Updater, error) {
		// No keys: Check fails after the point where cleanup used to run.
		return &updater.Updater{Base: "https://127.0.0.1:1", Client: updater.NewClient(), Exe: exe, Current: "2.0.0"}, nil
	}
	if err := os.WriteFile(bak, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept := func(what string) {
		t.Helper()
		if _, err := os.Stat(bak); err != nil {
			t.Fatalf("%s removed the previous binary: %v", what, err)
		}
	}
	h.run("--update", "--check")
	kept("--update --check")
	h.run("--update", "--yes")
	kept("a failed --update")
	if code, _, _ := h.run("--renew"); code == ExitOK {
		t.Fatal("renew without an installation must fail")
	}
	kept("a failed renewal")
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	if code, _, _ := h.run("--renew", "--dry-run"); code != ExitOK {
		t.Fatal("dry run")
	}
	kept("a dry-run renewal")
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew: %s %s", o, e)
	}
	if _, err := os.Stat(bak); !os.IsNotExist(err) {
		t.Fatal("a successful renewal must remove the previous binary")
	}
}

// adoptedV1 is a migrated v1 installation (v1 files, then 2.0's adoption).
func adoptedV1(t *testing.T) (*harness, platform.Paths) {
	t.Helper()
	h := newHarness(t)
	p, _ := writeFullV1(t, h.root, 30*24*time.Hour, h.now)
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("adoption: %s %s", o, e)
	}
	return h, p
}

// R12-01: rotating the PFX password of a migrated v1 installation keeps
// v1's shared directory traversable by the certs group (0750), and the
// new PFX opens with the new password.
func TestLegacyPFXRotationKeepsSharedDirectory(t *testing.T) {
	h, p := adoptedV1(t)
	old := mustReadT(t, p.Legacy(platform.LegacyPFXPass))
	if code, o, e := h.run("--rotate-pfx-pass"); code != ExitOK {
		t.Fatalf("rotate: %s %s", o, e)
	}
	newPass := mustReadT(t, p.Legacy(platform.LegacyPFXPass))
	if bytes.Equal(old, newPass) {
		t.Fatal("password unchanged")
	}
	if _, _, _, err := formats.DecodePFX(mustReadT(t, p.Legacy(platform.LegacyServerPFX)), secret.New(newPass)); err != nil {
		t.Fatalf("PFX must open with the new password: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p.LegacyCertDir)
		if err != nil || fi.Mode().Perm() != 0o750 {
			t.Fatalf("%s must stay 0750 for the certs group, got %v %v", p.LegacyCertDir, fi.Mode().Perm(), err)
		}
	}
}

// R7-02: when Technitium uses the PFX, a failed API login changes nothing:
// not the password, not the PFX.
func TestPFXRotationLogsInBeforeChangingAnything(t *testing.T) {
	h, p := adoptedV1(t)
	cfg, err := config.Load(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates[0].Services = append(cfg.Certificates[0].Services, config.KindTechnitium)
	if err := cfg.Save(p.ConfigFile, h.app(new(bytes.Buffer), new(bytes.Buffer)).PublicSpec); err != nil {
		t.Fatal(err)
	}
	h.env["LOCAL_HTTPS_TECH_PASS"] = "dummy-password"
	pass := mustReadT(t, p.Legacy(platform.LegacyPFXPass))
	pfx := mustReadT(t, p.Legacy(platform.LegacyServerPFX))
	code, _, errOut := h.run("--rotate-pfx-pass")
	if code == ExitOK || !strings.Contains(errOut, "not changed") {
		t.Fatalf("rotation without a working Technitium login must fail: %d %s", code, errOut)
	}
	if !bytes.Equal(pass, mustReadT(t, p.Legacy(platform.LegacyPFXPass))) || !bytes.Equal(pfx, mustReadT(t, p.Legacy(platform.LegacyServerPFX))) {
		t.Fatal("a failed login changed the password or the PFX")
	}
}

// dirDigest maps every file under dir to its content.
func dirDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			m[p] = string(b)
		}
		return nil
	})
	return m
}

// R14-02: with a clock earlier than the last run, renewal stops before
// the CA can be touched (an intermediate due for rotation would otherwise
// be replaced first).
func TestClockCheckedBeforeCAWrites(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew: %s %s", o, e)
	}
	// The previous run is recorded 400 days ahead, and the clock now reads
	// a date at which the intermediate CA is due for rotation: the clock
	// check must come first.
	st, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	st.LastRunAt = h.now.Add(400 * 24 * time.Hour)
	if err := st.Save(h.paths.StateFile, h.app(new(bytes.Buffer), new(bytes.Buffer)).PublicSpec); err != nil {
		t.Fatal(err)
	}
	before := dirDigest(t, h.paths.CADir)
	h.now = h.now.Add(330 * 24 * time.Hour)
	code, _, errOut := h.run("--renew")
	if code == ExitOK || !strings.Contains(errOut, "Nothing was changed") {
		t.Fatalf("a clock earlier than the last run must stop the renewal: %d %s", code, errOut)
	}
	after := dirDigest(t, h.paths.CADir)
	if len(after) != len(before) {
		t.Fatalf("the CA directory changed: %d -> %d files", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("%s changed although the clock was wrong", p)
		}
	}
}

// countingScheduler records Remove calls.
type countingScheduler struct{ removes int }

func (c *countingScheduler) Install(context.Context) (string, error) { return "test", nil }
func (c *countingScheduler) Remove(context.Context) error            { c.removes++; return nil }
func (c *countingScheduler) Detect(context.Context) string           { return "" }

// R30-01, R28-02, R6-01, R6-02: --dry-run is refused by uninstall; the
// uninstall waits for the lock and keeps the lock file; it removes the
// schedule on every system; an incomplete uninstall exits non-zero.
func TestUninstallSafety(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	cs := &countingScheduler{}
	h.hsched = func() scheduler.Installer { return cs }
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	bin := h.paths.Binary
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--uninstall", "--dry-run", "--yes"); code != ExitUsage || !strings.Contains(errOut, "no --dry-run") {
		t.Fatalf("--uninstall --dry-run must be refused: %d %s", code, errOut)
	}
	if _, err := os.Stat(bin); err != nil || cs.removes != 0 {
		t.Fatal("a refused dry run changed something")
	}
	// Another run holds the lock: nothing happens.
	l, err := lock.Acquire(h.paths.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.run("--uninstall", "--yes"); code == ExitOK {
		t.Fatal("uninstall must not run while another run holds the lock")
	}
	l.Release()
	if _, err := os.Stat(bin); err != nil || cs.removes != 0 {
		t.Fatal("uninstall changed something while the lock was held")
	}
	if code, o, e := h.run("--uninstall", "--yes"); code != ExitOK {
		t.Fatalf("uninstall: %s %s", o, e)
	}
	if cs.removes != 1 {
		t.Fatalf("the schedule must be removed on %s too", runtime.GOOS)
	}
	if _, err := os.Stat(h.paths.LockFile); err != nil {
		t.Fatal("the lock file must never be deleted")
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Fatal("binary not removed")
	}
	// Something that cannot be removed (the binary path is a directory):
	// the uninstall says so and exits non-zero.
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--uninstall", "--yes"); code == ExitOK || !strings.Contains(errOut, "incomplete") {
		t.Fatalf("an incomplete uninstall must exit non-zero: %d %s", code, errOut)
	}
	// Commands without a dry run refuse it; the ones with one accept it.
	if code, _, _ := h.run("--rotate-pfx-pass", "--dry-run"); code != ExitUsage {
		t.Fatal("--rotate-pfx-pass --dry-run must be refused")
	}
	if code, _, _ := h.run("--install", "--dry-run"); code != ExitOK {
		t.Fatal("--install --dry-run must stay available")
	}
}

// R18-03, R9-02, R60-01: a damaged ledger stops renewals (fail closed);
// --repair-ledger accepts only a copy that holds every recorded record;
// an explicitly named ledger that is missing is an error.
func TestLedgerFailClosedAndRepair(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	a := h.app(new(bytes.Buffer), new(bytes.Buffer))
	store := a.ledgerStore()
	empty := filepath.Join(h.root, "empty-ledger.json")
	if err := ledger.New().Save(empty, a.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	l := ledger.New()
	if err := l.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: strings.Repeat("a", 64), Reason: "test"}, h.now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(l); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(h.root, "good-ledger.json")
	if err := os.WriteFile(good, mustReadT(t, h.paths.LedgerFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew with an intact ledger: %s %s", o, e)
	}
	// Damage the ledger.
	if err := os.WriteFile(h.paths.LedgerFile, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--renew"); code == ExitOK || !strings.Contains(errOut, "nothing is issued or deployed") {
		t.Fatalf("a damaged ledger must stop the renewal: %d %s", code, errOut)
	}
	if code, _, _ := h.run("--renew", "--dry-run"); code != ExitOK {
		t.Fatal("a dry run stays available for diagnosis")
	}
	// The expiry of every certificate stays visible: it is the time left to
	// repair (docs/security/ledger-repair.md).
	if code, o, e := h.run("--status"); code != ExitOK || !strings.Contains(strings.ToLower(o), "expires") {
		t.Fatalf("--status with a damaged ledger must show expiry dates: %d %s %s", code, o, e)
	}
	if code, _, _ := h.run("--repair-ledger", filepath.Join(h.root, "missing.json")); code == ExitOK {
		t.Fatal("a missing copy must be refused")
	}
	if code, _, errOut := h.run("--repair-ledger", empty); code == ExitOK || !strings.Contains(errOut, "older than") {
		t.Fatalf("a copy without the recorded record must be refused: %d %s", code, errOut)
	}
	if code, o, e := h.run("--repair-ledger", good); code != ExitOK {
		t.Fatalf("repair from a complete copy: %s %s", o, e)
	}
	if damaged, _ := filepath.Glob(h.paths.LedgerFile + ".damaged-*"); len(damaged) != 1 {
		t.Fatal("the damaged ledger must be kept for investigation")
	}
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew after the repair: %s %s", o, e)
	}
	// R60-01: --restore --ledger with a missing file stops before anything.
	if code, _, errOut := h.run("--restore", filepath.Join(h.root, "x.age"), "--ledger", filepath.Join(h.root, "typo.json"), "--yes"); code == ExitOK || !strings.Contains(errOut, "typo.json") {
		t.Fatalf("a missing --ledger file must be an error: %d %s", code, errOut)
	}
}

// R105-01, Review 114: end of input, a read error or five invalid answers
// never confirm; an empty line takes the default; y/n are explicit.
func TestConfirmFailsClosed(t *testing.T) {
	ask := func(input string, def bool) bool {
		u := &ui{out: new(bytes.Buffer), err: new(bytes.Buffer), in: bufio.NewReader(strings.NewReader(input)), interactive: true}
		return u.Confirm("Restore?", def)
	}
	for input, want := range map[string]bool{
		"":                    false, // EOF
		"maybe\nx\n?\n.\n-\n": false, // five invalid answers
		"y\n":                 true,
		"no\n":                false,
		"\n":                  true, // explicit empty line: the default
	} {
		if got := ask(input, true); got != want {
			t.Errorf("Confirm(%q, default yes) = %v, want %v", input, got, want)
		}
	}
	if ask("\n", false) {
		t.Error("an empty line with default no must be no")
	}
}

// R53-01: digits are kept, letters upper-cased; invalid input is not altered.
func TestColonHex(t *testing.T) {
	if got := colonHex("0123456789abcdef"); got != "01:23:45:67:89:AB:CD:EF" {
		t.Fatalf("colonHex = %q", got)
	}
	if got := colonHex("not hex"); got != "not hex" {
		t.Fatalf("invalid input must be shown as it is: %q", got)
	}
}

// R28-01, R15-01, R35-01: corrupt state or configuration is reported, not
// a panic or "Already installed"; --renew --domain with an unknown --only
// changes nothing.
func TestCorruptFilesAndInvalidRequests(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	cfgBefore := mustReadT(t, h.paths.ConfigFile)
	if code, _, errOut := h.run("--renew", "--domain", "other.lan", "--only", "nope"); code == ExitOK || !strings.Contains(errOut, "nope") {
		t.Fatalf("unknown --only: %d %s", code, errOut)
	}
	if !bytes.Equal(cfgBefore, mustReadT(t, h.paths.ConfigFile)) {
		t.Fatal("an invalid request changed the configuration")
	}
	if err := os.WriteFile(h.paths.StateFile, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--list"); code != ExitError || !strings.Contains(errOut, "state") {
		t.Fatalf("--list with corrupt state: %d %s", code, errOut)
	}
	if err := os.WriteFile(h.paths.ConfigFile, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := h.run("--install"); code == ExitOK || strings.Contains(out, "Already installed") {
		t.Fatalf("--install with a corrupt configuration must not report success: %d %s", code, out)
	}
}

// R11-01, R91-01: --dns-record --ip takes IPv4 only (IPv6 records cannot be
// verified yet) and normalizes before checking (::ffff:0.0.0.0).
func TestDNSRecordAddressRules(t *testing.T) {
	h := newHarness(t)
	a := h.app(new(bytes.Buffer), new(bytes.Buffer))
	for _, bad := range []string{"::ffff:0.0.0.0", "::ffff:127.0.0.1", "fd00::5", "2001:db8::1"} {
		if _, err := a.recordAddress(bad, nil); err == nil {
			t.Errorf("--ip %s must be refused", bad)
		}
	}
	if ip, err := a.recordAddress("::ffff:192.168.1.20", nil); err != nil || ip.String() != "192.168.1.20" {
		t.Fatalf("an IPv4-mapped address is its IPv4 address: %v %v", ip, err)
	}
}

// fakeHostScheduler reports a fixed Detect result and counts Install.
type fakeHostScheduler struct {
	detected string
	installs int
}

func (f *fakeHostScheduler) Install(context.Context) (string, error) {
	f.installs++
	return "systemd", nil
}
func (f *fakeHostScheduler) Remove(context.Context) error  { return nil }
func (f *fakeHostScheduler) Detect(context.Context) string { return f.detected }

// R63-01, R10-03: a v1 schedule that is really there is kept; a
// configuration saying "v1" on a host without one gets a schedule; a
// failed installation is reported as a failure of --install.
func TestSchedulerRepairAndFailure(t *testing.T) {
	h := newHarness(t)
	fs := &fakeHostScheduler{detected: "systemd"}
	h.hsched = func() scheduler.Installer { return fs }
	h.sched = nil
	a := h.app(new(bytes.Buffer), new(bytes.Buffer))
	a.setupUI(nil)
	cfg := &config.Config{Scheduler: config.Scheduler{Method: "systemd", Origin: "v1"}}
	if !a.ensureScheduler(cfg) || fs.installs != 0 || cfg.Scheduler.Origin != "v1" {
		t.Fatal("an existing v1 schedule must be kept")
	}
	fs.detected = ""
	if err := os.MkdirAll(filepath.Dir(h.paths.ConfigFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if !a.ensureScheduler(cfg) || fs.installs != 1 || cfg.Scheduler.Origin != "local-https" {
		t.Fatalf("a missing v1 schedule must be replaced: installs=%d origin=%s", fs.installs, cfg.Scheduler.Origin)
	}
	h2 := newHarness(t)
	h2.sched = func(context.Context) (string, error) { return "", errors.New("no systemd and no cron") }
	if code, _, errOut := h2.run("--install", "--domain", "home.lan"); code == ExitOK || !strings.Contains(errOut, "NOT set up") {
		t.Fatalf("--install without a schedule must fail visibly: %d %s", code, errOut)
	}
}

// R8-01, R2-04: commands that change state wait for nobody: while another
// run holds the global lock they refuse and change nothing; nested
// operations (a command that renews) do not deadlock on their own lock.
func TestMutatingCommandsTakeTheLock(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	cfgBefore := mustReadT(t, h.paths.ConfigFile)
	l, err := lock.Acquire(h.paths.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--add-cert", "api", "--out", "bundle:" + filepath.Join(h.root, "svc", "api.pem"), "--ip", "192.168.1.30"},
		{"--remove-cert", "web"},
		{"--configure", "--domain", "other.lan"},
		{"--update", "--yes"},
	} {
		if code, _, errOut := h.run(args...); code == ExitOK || !strings.Contains(errOut, "in progress") {
			t.Errorf("%v must refuse while the lock is held: %d %s", args, code, errOut)
		}
	}
	l.Release()
	if !bytes.Equal(cfgBefore, mustReadT(t, h.paths.ConfigFile)) {
		t.Fatal("a refused command changed the configuration")
	}
	// add-cert issues and deploys (a nested renewal) under the same lock.
	if code, o, e := h.run("--add-cert", "api", "--out", "bundle:"+filepath.Join(h.root, "svc", "api.pem"), "--ip", "192.168.1.30"); code != ExitOK {
		t.Fatalf("add-cert with the lock free: %s %s", o, e)
	}
}

// R17-01: replacing the intermediate reissues every certificate it signed,
// also when --cert names only some of them.
func TestIntermediateRecoveryReissuesEveryCertificate(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	if code, o, e := h.run("--add-cert", "api", "--out", "bundle:"+filepath.Join(h.root, "svc", "api.pem"), "--ip", "192.168.1.30"); code != ExitOK {
		t.Fatalf("add-cert: %s %s", o, e)
	}
	before, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Hour)
	if code, o, e := h.run("--recover", "--intermediate", "--cert", "web", "--yes"); code != ExitOK {
		t.Fatalf("recover: %s %s", o, e)
	}
	after, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"web", "api"} {
		if after.Certificates[id].Serial == before.Certificates[id].Serial {
			t.Errorf("%s still uses a certificate from the replaced intermediate", id)
		}
	}
}

// R56-01: a certificate with an interrupted deployment cannot be removed
// until it is resolved; removing one drops its journal and failure state,
// so a new certificate with the same ID starts clean.
func TestRemoveCertWithPendingState(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	st, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	cur := st.Certificates["web"]
	st.Journal = map[string]*state.Txn{"web": {Phase: state.PhaseApplying, Candidate: cur}}
	st.Failures = map[string]*state.Failure{"web": {Count: 3, LastError: "old failure"}}
	save := func() {
		if err := st.Save(h.paths.StateFile, h.app(new(bytes.Buffer), new(bytes.Buffer)).PublicSpec); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if code, _, errOut := h.run("--remove-cert", "web"); code == ExitOK || !strings.Contains(errOut, "interrupted") {
		t.Fatalf("remove-cert with an interrupted deployment: %d %s", code, errOut)
	}
	st.Journal["web"].Phase = state.PhaseStaged
	save()
	if code, o, e := h.run("--remove-cert", "web"); code != ExitOK {
		t.Fatalf("remove-cert: %s %s", o, e)
	}
	after, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if after.Journal["web"] != nil || after.Failures["web"] != nil || after.Certificates["web"] != nil {
		t.Fatal("the removed certificate's state must not be left for a new one")
	}
}

// R16-02: --exclude-root leaves out the root keys of both hierarchies
// while a move to the new hierarchy is prepared.
func TestBackupExcludeRootCoversBothHierarchies(t *testing.T) {
	h, _ := adoptedV1(t)
	h.withFakeScheduler()
	if code, o, e := h.run("--new-hierarchy"); code != ExitOK {
		t.Fatalf("prepare: %s %s", o, e)
	}
	pf := passFile(t, h, "correct horse battery staple")
	out := filepath.Join(h.root, "noroot.age")
	code, o, e := h.run("--backup", "--out", out, "--passphrase-file", pf, "--exclude-root")
	if code != ExitOK {
		t.Fatalf("backup: %s %s", o, e)
	}
	ar, _, err := readArchive(out, secret.FromString("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Wipe()
	for _, slot := range []string{"ca/root.key", "legacy/" + platform.LegacyRootKey} {
		if _, ok := ar.Files[slot]; ok {
			t.Errorf("--exclude-root kept %s", slot)
		}
	}
	if strings.Contains(o, "contains the Root CA private key") {
		t.Fatal("the backup must not claim to hold a root key")
	}
}

// R18-05: --recover --all records the keys of a certificate removed with
// --remove-cert (they stay on disk), so a backup holding them is refused.
func TestRecoverAllRecordsRemovedCertificates(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	if code, o, e := h.run("--add-cert", "old", "--out", "bundle:"+filepath.Join(h.root, "svc", "old.pem"), "--ip", "192.168.1.40"); code != ExitOK {
		t.Fatalf("add-cert: %s %s", o, e)
	}
	st, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	oldSPKI := st.Certificates["old"].KeySPKISHA256
	if code, o, e := h.run("--remove-cert", "old"); code != ExitOK {
		t.Fatalf("remove-cert: %s %s", o, e)
	}
	if code, o, e := h.run("--recover", "--all", "--yes"); code != ExitOK {
		t.Fatalf("recover --all: %s %s", o, e)
	}
	led, err := ledger.Load(h.paths.LedgerFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := led.Check(oldSPKI, ""); !errors.Is(err, ledger.ErrCompromised) {
		t.Fatal("the removed certificate's key must be recorded by --recover --all")
	}
}

// R83-01: configuring Technitium for a shared v1 certificate skips only
// Technitium; Pi-hole, which uses the same files, is still reloaded and
// checked.
func TestWithoutKindKeepsOtherServices(t *testing.T) {
	var got []config.Kind
	build := func(c *config.Certificate) []deploy.Service {
		got = append([]config.Kind(nil), serviceKinds(c)...)
		return nil
	}
	shared := &config.Certificate{ID: "legacy", Kind: config.KindLegacyV1, Services: []config.Kind{config.KindPiholeFTL, config.KindTechnitium}}
	withoutKind(build, config.KindTechnitium)(shared)
	if len(got) != 1 || got[0] != config.KindPiholeFTL {
		t.Fatalf("services kept: %v, want only Pi-hole", got)
	}
	if len(shared.Services) != 2 {
		t.Fatal("the configuration itself must not change")
	}
	got = nil
	withoutKind(build, config.KindTechnitium)(&config.Certificate{ID: "technitium", Kind: config.KindTechnitium})
	if got != nil {
		t.Fatal("the service being configured is skipped")
	}
}

// R17-02: a root recovery interrupted after the old CA was retired (no
// root left) can be finished by running it again; the old root stays
// recorded and is never used.
func TestInterruptedRootRecoveryResumes(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	a := h.app(new(bytes.Buffer), new(bytes.Buffer))
	a.setupUI(nil)
	store := a.store()
	cfg, err := config.Load(h.paths.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot, err := store.LoadRoot(cfg.Profile)
	if err != nil {
		t.Fatal(err)
	}
	// What the first run did before it stopped: record, then retire.
	st, _ := state.Load(h.paths.StateFile)
	led, err := a.loadLedger(st)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := store.RootMaterial(cfg.Profile)
	if err := led.Append(ledger.Record{Kind: ledger.KindRoot, SPKISHA256: m.SPKISHA256, CertSHA256: m.CertSHA256, Reason: "test"}, h.now); err != nil {
		t.Fatal(err)
	}
	hd, err := a.ledgerStore().Save(led)
	if err != nil {
		t.Fatal(err)
	}
	st.LedgerHead = &state.LedgerHead{Count: hd.Count, Hash: hd.Hash}
	if err := st.Save(h.paths.StateFile, a.PublicSpec); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RetireStandardHierarchy(h.now); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Minute)
	code, o, e := h.run("--recover", "--root", "--yes")
	if code != ExitOK || !strings.Contains(o+e, "interrupted") {
		t.Fatalf("resumed root recovery: %d %s %s", code, o, e)
	}
	newRoot, err := store.LoadRoot(cfg.Profile)
	if err != nil || newRoot.Equal(oldRoot) {
		t.Fatalf("a new root must exist: %v", err)
	}
}

// A dry run takes no lock and leaves no trace: no state directory and no
// lock file on a host where nothing is installed yet.
func TestDryRunCreatesNothing(t *testing.T) {
	h := newHarness(t)
	if code, o, e := h.run("--install", "--dry-run", "--domain", "home.lan"); code != ExitOK {
		t.Fatalf("install --dry-run: %s %s", o, e)
	}
	for _, p := range []string{h.paths.StateDir, h.paths.LockFile, h.paths.ConfigFile} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("--install --dry-run created %s", p)
		}
	}
}

// R17-02 (migrated v1): a root recovery interrupted after the old key was
// deleted, or after the new key was written but before its certificate, is
// finished by running the same command again. The old root stays recorded
// once, the new key matches the new certificate, and renewal works again.
func TestInterruptedLegacyRootRecoveryResumes(t *testing.T) {
	for _, point := range []string{"key-deleted", "new-key-written"} {
		t.Run(point, func(t *testing.T) {
			h, p := adoptedV1(t)
			h.withFakeScheduler()
			oldCert := mustReadT(t, p.Legacy(platform.LegacyRootCert))
			oldRoot, err := formats.ParseCertificate(oldCert)
			if err != nil {
				t.Fatal(err)
			}
			a := h.app(new(bytes.Buffer), new(bytes.Buffer))
			a.setupUI(nil)
			// What the interrupted run had done: recorded the root...
			st, _ := state.Load(h.paths.StateFile)
			led, err := a.loadLedger(st)
			if err != nil {
				t.Fatal(err)
			}
			m, _ := a.store().RootMaterial(config.ProfileLegacyV1)
			if err := led.Append(ledger.Record{Kind: ledger.KindRoot, SPKISHA256: m.SPKISHA256, CertSHA256: m.CertSHA256, Reason: "test"}, h.now); err != nil {
				t.Fatal(err)
			}
			hd, err := a.ledgerStore().Save(led)
			if err != nil {
				t.Fatal(err)
			}
			st.LedgerHead = &state.LedgerHead{Count: hd.Count, Hash: hd.Hash}
			if err := st.Save(h.paths.StateFile, a.PublicSpec); err != nil {
				t.Fatal(err)
			}
			// ...deleted the old key, and maybe written the new one.
			if err := os.Remove(p.Legacy(platform.LegacyRootKey)); err != nil {
				t.Fatal(err)
			}
			if point == "new-key-written" {
				k, _ := pki.GenerateKey(pki.KeyECDSAP256)
				if err := (keystore.FileKey{Path: p.Legacy(platform.LegacyRootKey), Spec: a.PrivateSpec}).Store(k); err != nil {
					t.Fatal(err)
				}
			}
			// In between, nothing can be issued from the compromised root.
			if code, _, _ := h.run("--renew", "--force-renew"); code == ExitOK {
				t.Fatal("a renewal must be refused while the root is recorded as compromised")
			}
			h.now = h.now.Add(time.Minute)
			if code, o, e := h.run("--recover", "--root", "--yes"); code != ExitOK {
				t.Fatalf("resumed recovery: %d %s %s", code, o, e)
			}
			newCert := mustReadT(t, p.Legacy(platform.LegacyRootCert))
			newRoot, err := formats.ParseCertificate(newCert)
			if err != nil || newRoot.Equal(oldRoot) {
				t.Fatalf("a new root certificate is expected: %v", err)
			}
			key, err := (keystore.FileKey{Path: p.Legacy(platform.LegacyRootKey)}).Signer()
			if err != nil || !pki.PublicKeysEqual(newRoot.PublicKey, key.Public()) {
				t.Fatalf("the root key must match the new certificate: %v", err)
			}
			final, err := ledger.Load(h.paths.LedgerFile)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, e := range final.Entries {
				if e.Kind == ledger.KindRoot && strings.EqualFold(e.CertSHA256, m.CertSHA256) {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("the old root must be recorded exactly once, got %d", n)
			}
			if code, o, e := h.run("--renew", "--force-renew"); code != ExitOK {
				t.Fatalf("renewal after the recovery: %s %s", o, e)
			}
		})
	}
}

// ledgerWith writes a ledger with the given SPKI hashes as records.
func ledgerWith(t *testing.T, path string, a *App, now time.Time, spkis ...string) {
	t.Helper()
	l := ledger.New()
	for _, s := range spkis {
		if err := l.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: strings.Repeat(s, 64), Reason: "test " + s}, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Save(path, a.PrivateSpec); err != nil {
		t.Fatal(err)
	}
}

// R18-03, R9-02: --repair-ledger never loses a record this host recorded:
// a divergent copy and an older copy are refused, a copy that extends the
// recorded ledger is accepted and keeps every record, a ledger file that
// disappeared is repairable, and a damaged anchor stops the repair.
func TestRepairLedgerKeepsEveryRecord(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	a := h.app(new(bytes.Buffer), new(bytes.Buffer))
	store := a.ledgerStore()
	base := ledger.New()
	for _, s := range []string{"a", "b"} {
		if err := base.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: strings.Repeat(s, 64), Reason: "test " + s}, h.now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Save(base); err != nil {
		t.Fatal(err)
	}
	st, _ := state.Load(h.paths.StateFile)
	hd := base.Head()
	st.LedgerHead = &state.LedgerHead{Count: hd.Count, Hash: hd.Hash}
	if err := st.Save(h.paths.StateFile, a.PublicSpec); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	divergent := filepath.Join(dir, "divergent.json") // same length, different second record
	ledgerWith(t, divergent, a, h.now, "a", "c")
	older := filepath.Join(dir, "older.json")
	ledgerWith(t, older, a, h.now, "a")
	newer := filepath.Join(dir, "newer.json") // the recorded ledger plus one more
	ext := ledger.New()
	for _, s := range []string{"a", "b", "d"} {
		if err := ext.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: strings.Repeat(s, 64), Reason: "test " + s}, h.now); err != nil {
			t.Fatal(err)
		}
	}
	if err := ext.Save(newer, a.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good.json")
	if err := base.Save(good, a.PrivateSpec); err != nil {
		t.Fatal(err)
	}

	damage := func() { _ = os.WriteFile(h.paths.LedgerFile, []byte("{garbage"), 0o600) }
	damage()
	for name, f := range map[string]string{"divergent": divergent, "older": older} {
		if code, _, errOut := h.run("--repair-ledger", f); code == ExitOK || !strings.Contains(errOut, "Nothing was changed") {
			t.Fatalf("%s copy must be refused: %d %s", name, code, errOut)
		}
		if b := mustReadT(t, h.paths.LedgerFile); string(b) != "{garbage" {
			t.Fatalf("a refused repair changed the ledger file (%s)", name)
		}
	}
	// A copy that extends what was recorded keeps all its records.
	if code, o, e := h.run("--repair-ledger", newer); code != ExitOK {
		t.Fatalf("a newer copy must be accepted: %s %s", o, e)
	}
	repaired, err := ledger.Load(h.paths.LedgerFile)
	if err != nil || len(repaired.Entries) != 3 {
		t.Fatalf("repaired ledger: %v %v", repaired, err)
	}
	for _, s := range []string{"a", "b", "d"} {
		if err := repaired.Check(strings.Repeat(s, 64), ""); !errors.Is(err, ledger.ErrCompromised) {
			t.Fatalf("record %s was lost by the repair", s)
		}
	}
	// A ledger file that disappeared is repairable too.
	if err := os.Remove(h.paths.LedgerFile); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.run("--renew"); code == ExitOK {
		t.Fatal("a missing ledger with a recorded head must stop the renewal")
	}
	// The head is 3 now: the older two-record copy is refused, the current
	// one is accepted.
	if code, _, _ := h.run("--repair-ledger", good); code == ExitOK {
		t.Fatal("a copy older than the repaired ledger must be refused")
	}
	if code, o, e := h.run("--repair-ledger", newer); code != ExitOK {
		t.Fatalf("repair of a missing ledger: %s %s", o, e)
	}
	// With a damaged anchor nothing can be proven: refused (the escape is
	// documented in docs/security/ledger-repair.md).
	damage()
	if err := os.WriteFile(h.paths.LedgerAnchor, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--repair-ledger", good); code == ExitOK || !strings.Contains(errOut, "anchor") {
		t.Fatalf("a damaged anchor must stop the repair: %d %s", code, errOut)
	}
	// The documented way out works: purge, then install again.
	if code, o, e := h.run("--uninstall", "--yes", "--purge-certs"); code != ExitOK {
		t.Fatalf("uninstall --purge-certs with a damaged ledger: %s %s", o, e)
	}
	if code, o, e := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatalf("a fresh installation after the purge: %s %s", o, e)
	}
}

// A run interrupted after it wrote the ledger but before it wrote the
// anchor and the state leaves those heads behind. The ledger itself still
// blocks the material. One renewal brings the heads up, after which a
// ledger that lacks the newest record can no longer be accepted as a repair.
func TestInterruptedLedgerWriteIsClosedByNextRenewal(t *testing.T) {
	h := newHarness(t)
	installedWithCert(t, h)
	a := h.app(new(bytes.Buffer), new(bytes.Buffer))
	store := a.ledgerStore()
	older := ledger.New()
	if err := older.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: strings.Repeat("a", 64), Reason: "first"}, h.now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(older); err != nil {
		t.Fatal(err)
	}
	copyOlder := filepath.Join(h.root, "older.json")
	if err := older.Save(copyOlder, a.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	// The interrupted run: one more record reached the ledger file only.
	newer, err := ledger.Load(h.paths.LedgerFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := newer.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: strings.Repeat("b", 64), Reason: "second"}, h.now); err != nil {
		t.Fatal(err)
	}
	if err := newer.Save(h.paths.LedgerFile, a.PrivateSpec); err != nil {
		t.Fatal(err)
	}
	if anchor, _ := store.Anchor(); anchor.Count != 1 {
		t.Fatalf("setup: anchor must be behind, got %d", anchor.Count)
	}
	// While the ledger is intact the newest record blocks its key.
	led, err := a.loadLedger(mustState(t, h))
	if err != nil || led.Check(strings.Repeat("b", 64), "") == nil {
		t.Fatalf("the intact ledger must still block the key: %v", err)
	}
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew: %s %s", o, e)
	}
	if anchor, _ := store.Anchor(); anchor.Count != 2 {
		t.Fatalf("the renewal must bring the anchor up to the ledger, got %d", anchor.Count)
	}
	// Now the ledger is lost; the copy without the newest record is refused.
	if err := os.WriteFile(h.paths.LedgerFile, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--repair-ledger", copyOlder); code == ExitOK || !strings.Contains(errOut, "older than") {
		t.Fatalf("a copy without the newest record must be refused: %d %s", code, errOut)
	}
}

func mustState(t *testing.T, h *harness) *state.State {
	t.Helper()
	st, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// A stable installation is never moved to a beta by --update: the default
// release location (GitHub's "latest", which never points to a pre-release)
// does not accept one, and only an explicit LOCAL_HTTPS_RELEASE_BASE does.
func TestUpdateAcceptsPrereleaseOnlyFromExplicitBase(t *testing.T) {
	h := newHarness(t)
	a := h.app(new(bytes.Buffer), new(bytes.Buffer))
	a.Updater = nil
	u, err := a.newUpdater()
	if err != nil {
		t.Fatal(err)
	}
	if u.AllowPrerelease || !strings.Contains(u.Base, "/releases/latest/download") {
		t.Fatalf("default: AllowPrerelease=%v base=%s", u.AllowPrerelease, u.Base)
	}
	h.env["LOCAL_HTTPS_RELEASE_BASE"] = "https://example.test/beta"
	u, err = h.app(new(bytes.Buffer), new(bytes.Buffer)).newUpdater()
	if err != nil || !u.AllowPrerelease {
		t.Fatalf("an explicit base allows a pre-release: %v", err)
	}
}

// The wait shows progress: a plain line outside a terminal, and fn's error
// is returned either way.
func TestWaitReportsAndReturnsTheError(t *testing.T) {
	var o bytes.Buffer
	u := &ui{out: &o, err: &o}
	want := errors.New("boom")
	if err := u.Wait("Waiting for the service", func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("Wait must return fn's error: %v", err)
	}
	if !strings.Contains(o.String(), "Waiting for the service") {
		t.Fatalf("no progress line: %q", o.String())
	}
}

// A closed port is noticed at once (not after 90 seconds), an open one too.
func TestWaitPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !waitPort(context.Background(), ln.Addr().String(), 3*time.Second) {
		t.Fatal("an open port must be found")
	}
	addr := ln.Addr().String()
	ln.Close()
	start := time.Now()
	if waitPort(context.Background(), addr, 1500*time.Millisecond) {
		t.Fatal("a closed port must not be reported open")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("waiting for a closed port took too long")
	}
}

// Technitium is touched only after a yes (interactive), or when its login
// was given to a non-interactive run; an already configured host is kept
// in sync without a question.
func TestConfirmTechnitium(t *testing.T) {
	h := newHarness(t)
	cfg := &config.Config{}
	ask := func(input string, interactive bool, env map[string]string) bool {
		var o bytes.Buffer
		a := h.app(&o, &o)
		a.Getenv = func(k string) string { return env[k] }
		a.ui = &ui{out: &o, err: &o, in: bufio.NewReader(strings.NewReader(input)), interactive: interactive}
		return a.confirmTechnitium(cfg)
	}
	if ask("", true, nil) || ask("n\n", true, nil) || ask("\n", true, nil) {
		t.Fatal("anything but an explicit yes must leave Technitium alone")
	}
	if !ask("y\n", true, nil) {
		t.Fatal("yes must go on")
	}
	if ask("", false, nil) {
		t.Fatal("a non-interactive run without the login must leave Technitium alone")
	}
	if !ask("", false, map[string]string{"LOCAL_HTTPS_TECH_PASS": "dummy"}) {
		t.Fatal("a non-interactive run that was given the login goes on")
	}
	cfg.Certificates = []config.Certificate{{ID: "technitium", Kind: config.KindTechnitium}}
	if !ask("", false, nil) {
		t.Fatal("an installation that already uses it stays in sync without a question")
	}
}
