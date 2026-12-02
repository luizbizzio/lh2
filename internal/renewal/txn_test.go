// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package renewal

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/state"
)

// fakeService "serves" whatever certificate is in the bundle file, like a
// real service that reads its file on reload/restart.
type fakeService struct {
	file          string
	disruptive    bool
	failApply     bool
	failVerify    bool
	failNextVerif int // number of upcoming Verify calls that fail
	failRestores  int // number of upcoming Restore calls that fail
	served        *x509.Certificate
	applies       int
	restores      int
	setting       string // a service setting (like webserver.tls.cert)
}

func (f *fakeService) Name() string                        { return "fake" }
func (f *fakeService) Disruptive() bool                    { return f.disruptive }
func (f *fakeService) Drift(context.Context) (bool, error) { return f.setting != f.file, nil }
func (f *fakeService) Snapshot(context.Context) (map[string]string, error) {
	return map[string]string{"setting": f.setting}, nil
}

func (f *fakeService) load() {
	b, err := os.ReadFile(f.file)
	if err != nil {
		f.served = nil
		return
	}
	certs, _, err := formats.ParseBundle(b)
	if err == nil && len(certs) > 0 {
		f.served = certs[0]
	}
}

func (f *fakeService) Apply(_ context.Context, changed bool) (deploy.Report, error) {
	f.applies++
	if f.failApply {
		return deploy.Report{}, errors.New("restart failed")
	}
	f.setting = f.file
	f.load()
	return deploy.Report{Restarted: true, Interruption: "DNS unavailable for 1.2 s"}, nil
}

func (f *fakeService) Verify(_ context.Context, want, _ *x509.Certificate) error {
	if f.failVerify || f.failNextVerif > 0 {
		if f.failNextVerif > 0 {
			f.failNextVerif--
		}
		return errors.New("TLS handshake failed")
	}
	if f.served == nil || !f.served.Equal(want) {
		return deploy.ErrWrongCertificate
	}
	return nil
}

func (f *fakeService) Restore(_ context.Context, s map[string]string) error {
	f.restores++
	if f.failRestores > 0 {
		f.failRestores--
		return errors.New("restart failed during restore")
	}
	f.setting = s["setting"]
	f.load()
	return nil
}

type txFixture struct {
	*fixture
	svc   *fakeService
	saves int
	led   *ledger.Ledger
}

func newTx(t *testing.T) *txFixture {
	f := newFixture(t)
	f.cfg.Certificates[0].Reload = nil
	tf := &txFixture{fixture: f, svc: &fakeService{file: filepath.Join(f.outDir, "bundle.pem")}, led: ledger.New()}
	return tf
}

func (tf *txFixture) engine(t *testing.T, now time.Time) *Engine {
	e := tf.fixture.engine(t, now)
	e.Services = func(*config.Certificate) []deploy.Service { return []deploy.Service{tf.svc} }
	e.Ledger = tf.led
	e.Save = func() error { tf.saves++; return nil }
	e.Location = time.UTC
	return e
}

func (tf *txFixture) run(t *testing.T, now time.Time) Result {
	t.Helper()
	rs, err := tf.engine(t, now).Run(context.Background(), tf.host, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rs[0]
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTransactionCommitAndJournal(t *testing.T) {
	tf := newTx(t)
	r := tf.run(t, t0)
	if r.Err != nil || !r.Deployed || !r.Issued || tf.svc.applies != 1 {
		t.Fatalf("first deployment: %+v", r)
	}
	if len(tf.st.Journal) != 0 || tf.saves < 4 {
		t.Fatalf("journal must be cleared after commit and state saved at each phase (saves=%d)", tf.saves)
	}
	if ld := tf.st.Certificates["web"].LastDeploy; ld == nil || !ld.OK || ld.Interruption != "fake: DNS unavailable for 1.2 s" {
		t.Fatalf("deploy result: %+v", ld)
	}
	if entries, _ := os.ReadDir(tf.paths.SnapshotDir); len(entries) != 0 {
		t.Fatal("snapshots (which contain old keys) must be removed after commit")
	}
	// No-op second run: no apply, no restart.
	if r := tf.run(t, t0.Add(time.Hour)); r.Err != nil || r.Deployed || tf.svc.applies != 1 {
		t.Fatalf("second run must not touch the service: %+v", r)
	}
	// Service setting drift (someone repointed the service) is repaired.
	tf.svc.setting = "/elsewhere"
	if r := tf.run(t, t0.Add(2*time.Hour)); r.Err != nil || r.Issued || !r.Deployed || tf.svc.setting != tf.svc.file {
		t.Fatalf("drift repair: %+v", r)
	}
}

func TestFailedApplyRollsBack(t *testing.T) {
	tf := newTx(t)
	tf.run(t, t0)
	before := readFile(t, tf.svc.file)
	prevSerial := tf.st.Certificates["web"].Serial
	tf.svc.failApply = true
	r := tf.run(t, t0.Add((4*24+6)*time.Hour))
	if r.Err == nil || !r.RolledBack {
		t.Fatalf("expected rollback: %+v", r)
	}
	if !bytes.Equal(readFile(t, tf.svc.file), before) {
		t.Fatal("bundle must be restored to the previous content")
	}
	if tf.st.Certificates["web"].Serial != prevSerial || len(tf.st.Journal) != 0 {
		t.Fatal("state must keep the previous certificate and clear the journal")
	}
	if !r.RollbackVerified || tf.svc.restores != 1 {
		t.Fatalf("rollback must restore settings and verify the previous certificate: %+v", r)
	}
	f := tf.st.Failures["web"]
	if f == nil || f.Count != 1 || !f.NextAttemptAt.Equal(t0.Add((4*24+6)*time.Hour+15*time.Minute)) {
		t.Fatalf("backoff: %+v", f)
	}
	// Backoff: the next run within 15 minutes is skipped...
	tf.svc.failApply = false
	if r := tf.run(t, t0.Add((4*24+6)*time.Hour+5*time.Minute)); r.Skipped == "" || r.Deployed {
		t.Fatalf("expected backoff skip: %+v", r)
	}
	// ...and a later run succeeds and clears the failure.
	if r := tf.run(t, t0.Add((4*24+6)*time.Hour+20*time.Minute)); r.Err != nil || !r.Deployed || tf.st.Failures["web"] != nil {
		t.Fatalf("retry after backoff: %+v", r)
	}
}

func TestFailedHealthCheckRollsBackAndRemovesNewFilesOnFirstDeploy(t *testing.T) {
	tf := newTx(t)
	tf.svc.failVerify = true
	r := tf.run(t, t0)
	if r.Err == nil || !r.RolledBack || r.RollbackVerified {
		t.Fatalf("first deployment failure: %+v", r)
	}
	for _, o := range tf.cfg.Certificates[0].Outputs {
		if _, err := os.Stat(o.Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("files created by a failed first deployment must be removed: %s", o.Path)
		}
	}
	if tf.st.Certificates["web"] != nil {
		t.Fatal("no certificate may be committed")
	}
}

func TestCompromisedPreviousIsNeverRestored(t *testing.T) {
	tf := newTx(t)
	tf.run(t, t0)
	prev := *tf.st.Certificates["web"]
	if err := tf.led.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: prev.KeySPKISHA256, Reason: "key leaked"}, t0); err != nil {
		t.Fatal(err)
	}
	tf.svc.failVerify = true
	r := tf.run(t, t0.Add(time.Hour))
	if !r.Issued || r.Err == nil || r.RolledBack {
		t.Fatalf("compromised previous material must not be restored: %+v", r)
	}
	if !strings.Contains(r.Err.Error(), "NOT restored") {
		t.Fatalf("error must say the old material was not restored: %v", r.Err)
	}
	cur := tf.st.Certificates["web"]
	if cur.Serial == prev.Serial || cur.KeySPKISHA256 == prev.KeySPKISHA256 {
		t.Fatal("the compromised certificate must not remain current")
	}
	certs, _, _ := formats.ParseBundle(readFile(t, tf.svc.file))
	if pkiHex(certs[0]) == prev.CertSHA256 {
		t.Fatal("the compromised certificate is back in the deployed file")
	}
}

func TestCompromisedKeyIsNotReused(t *testing.T) {
	tf := newTx(t)
	no := false
	tf.cfg.Certificates[0].RotateKey = &no
	tf.run(t, t0)
	prev := *tf.st.Certificates["web"]
	_ = tf.led.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: prev.KeySPKISHA256, Reason: "key leaked"}, t0)
	r := tf.run(t, t0.Add(time.Hour))
	if r.Err != nil || !r.Issued || tf.st.Certificates["web"].KeySPKISHA256 == prev.KeySPKISHA256 {
		t.Fatalf("a compromised key must trigger renewal with a new key even when rotation is off: %+v", r)
	}
}

func TestRestartWindowDefersDisruptiveDeployments(t *testing.T) {
	tf := newTx(t)
	tf.svc.disruptive = true
	tf.cfg.Policy.RestartWindow = "02:00-05:00"
	// First deployment is urgent (nothing deployed yet): not deferred at noon.
	if r := tf.run(t, t0); r.Err != nil || !r.Deployed {
		t.Fatalf("first deployment must not wait: %+v", r)
	}
	// Renewal due (just under 3 days left, more than 48 h): deferred,
	// candidate staged.
	noon := time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)
	r := tf.run(t, noon)
	if !r.Deferred || r.Deployed || tf.svc.applies != 1 {
		t.Fatalf("expected deferral: %+v", r)
	}
	staged := tf.st.Journal["web"]
	if staged == nil || staged.Phase != state.PhaseStaged || staged.DeferredAt.IsZero() {
		t.Fatalf("candidate must stay staged: %+v", staged)
	}
	// A later run outside the window reuses the staged candidate (no new key).
	if r := tf.run(t, noon.Add(6*time.Hour)); !r.Deferred || r.Issued {
		t.Fatalf("second deferral must not reissue: %+v", r)
	}
	// Inside the window the staged candidate is deployed.
	night := time.Date(2026, 12, 5, 3, 15, 0, 0, time.UTC)
	r = tf.run(t, night)
	if r.Err != nil || !r.Deployed || r.Issued || tf.st.Certificates["web"].Serial != staged.Candidate.Serial {
		t.Fatalf("window deployment: %+v", r)
	}
	// Near expiry (< 48 h) a disruptive deployment happens immediately.
	cur := tf.st.Certificates["web"]
	urgentAt := time.Date(cur.NotAfter.Year(), cur.NotAfter.Month(), cur.NotAfter.Day(), 12, 0, 0, 0, time.UTC).Add(-36 * time.Hour)
	if r := tf.run(t, urgentAt); r.Err != nil || !r.Deployed || r.Deferred {
		t.Fatalf("urgent deployment must not wait for the window: %+v", r)
	}
}

func TestInterruptedDeploymentsRecover(t *testing.T) {
	for _, point := range []string{"after-stage", "after-snapshot", "mid-install", "after-install", "after-apply"} {
		t.Run(point, func(t *testing.T) {
			tf := newTx(t)
			tf.run(t, t0)
			prev := *tf.st.Certificates["web"]
			prevBundle := readFile(t, tf.svc.file)

			crashPoint = func(p string) bool { return p == point }
			r := tf.run(t, t0.Add(21*24*time.Hour))
			crashPoint = nil
			if !errors.Is(r.Err, errSimulatedCrash) {
				t.Fatalf("crash not simulated: %+v", r)
			}
			if tf.st.Journal["web"] == nil {
				t.Fatal("an interrupted deployment must leave a journal entry")
			}
			// Simulate the service restarting with whatever is on disk
			// (as after a reboot), then let the next run resolve it.
			tf.svc.load()
			r = tf.run(t, t0.Add(21*24*time.Hour+time.Minute))
			if r.Err != nil {
				t.Fatalf("recovery run failed: %+v", r)
			}
			if len(tf.st.Journal) != 0 {
				t.Fatal("journal must be empty after recovery")
			}
			cur := tf.st.Certificates["web"]
			if cur.Serial == prev.Serial {
				t.Fatal("the renewal must complete after recovery")
			}
			certs, _, _ := formats.ParseBundle(readFile(t, tf.svc.file))
			if pkiHex(certs[0]) != cur.CertSHA256 || tf.svc.served == nil || pkiHex(tf.svc.served) != cur.CertSHA256 {
				t.Fatal("deployed file and served certificate must match the committed state")
			}
			if point != "after-stage" && r.Recovered == "" {
				t.Fatal("recovery must be reported")
			}
			_ = prevBundle
		})
	}
}

func TestInterruptedThenUnhealthyRollsBack(t *testing.T) {
	tf := newTx(t)
	tf.run(t, t0)
	prev := *tf.st.Certificates["web"]
	prevBundle := readFile(t, tf.svc.file)
	crashPoint = func(p string) bool { return p == "after-install" }
	tf.run(t, t0.Add(21*24*time.Hour))
	crashPoint = nil
	// The service never picked up the new files and the next health check
	// fails: the recovery must roll back to the previous certificate.
	tf.svc.failNextVerif = 1
	r := tf.run(t, t0.Add(21*24*time.Hour+time.Minute))
	if !strings.Contains(r.Recovered, "rolled back") {
		t.Fatalf("expected rollback during recovery: %+v", r)
	}
	if tf.st.Certificates["web"].Serial == prev.Serial {
		// The same run then renews again and deploys successfully.
		t.Fatalf("after rollback the run must renew again: %+v", r)
	}
	_ = prevBundle
}

func pkiHex(c *x509.Certificate) string {
	h := formatsFingerprint(c)
	return h
}

func formatsFingerprint(c *x509.Certificate) string { return pki.FingerprintHex(c) }

func TestDamagedLedgerBlocksRestoreButNotRenewal(t *testing.T) {
	tf := newTx(t)
	tf.run(t, t0)
	prev := *tf.st.Certificates["web"]
	e := tf.engine(t, t0.Add(21*24*time.Hour))
	e.LedgerDamaged = ledger.ErrTampered
	tf.svc.failVerify = true
	rs, err := e.Run(context.Background(), tf.host, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := rs[0]
	if !r.Issued || r.RolledBack || r.Err == nil || !strings.Contains(r.Err.Error(), "NOT restored") {
		t.Fatalf("with a damaged ledger, old material must not be restored: %+v", r)
	}
	if tf.st.Certificates["web"].Serial == prev.Serial {
		t.Fatal("the new certificate must remain in place")
	}
	// A healthy renewal still works with a damaged ledger, and a current
	// certificate is not treated as compromised (no reissue loop).
	tf.svc.failVerify = false
	e2 := tf.engine(t, t0.Add(21*24*time.Hour+time.Hour))
	e2.LedgerDamaged = ledger.ErrTampered
	e2.Force = true
	rs, _ = e2.Run(context.Background(), tf.host, nil)
	if rs[0].Err != nil || !rs[0].Deployed {
		t.Fatalf("renewal with a damaged ledger: %+v", rs[0])
	}
	e3 := tf.engine(t, t0.Add(21*24*time.Hour+2*time.Hour))
	e3.LedgerDamaged = ledger.ErrTampered
	rs, _ = e3.Run(context.Background(), tf.host, nil)
	if rs[0].Issued || rs[0].Deployed {
		t.Fatalf("a damaged ledger must not cause a reissue on every run: %+v", rs[0])
	}
}

// R3-01: a rollback that cannot put everything back keeps its journal
// entry and snapshot; the next run retries it and only then cleans up.
func TestIncompleteRollbackKeepsRecoveryData(t *testing.T) {
	tf := newTx(t)
	tf.run(t, t0)
	before := readFile(t, tf.svc.file)
	tf.svc.failApply = true
	tf.svc.failRestores = 1
	r := tf.run(t, t0.Add((4*24+6)*time.Hour))
	if r.Err == nil || r.RolledBack || !strings.Contains(r.Err.Error(), "INCOMPLETE") {
		t.Fatalf("an incomplete rollback must be reported: %+v", r)
	}
	txn := tf.st.Journal["web"]
	if txn == nil {
		t.Fatal("the journal entry must be kept")
	}
	if _, err := os.Stat(txn.SnapshotDir); err != nil {
		t.Fatalf("the snapshot must be kept: %v", err)
	}
	// The next run retries the recovery; with the service working again it
	// completes, and only then is the snapshot removed.
	tf.svc.failApply = false
	r = tf.run(t, t0.Add((4*24+6)*time.Hour+time.Minute))
	if tf.st.Journal["web"] != nil && tf.st.Journal["web"].Phase != state.PhaseStaged {
		t.Fatalf("recovery must finish: %+v %+v", r, tf.st.Journal["web"])
	}
	if _, err := os.Stat(txn.SnapshotDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the snapshot must be removed after a complete recovery: %v", err)
	}
	if !bytes.Equal(readFile(t, tf.svc.file), before) || r.Recovered == "" {
		t.Fatalf("the previous files must be back: %+v", r)
	}
}

// R13-02: a deployment interrupted after its files were in place is not
// committed when its candidate was recorded as compromised meanwhile; it is
// rolled back, and a fresh certificate is issued.
func TestRecoveryDoesNotCommitCompromisedCandidate(t *testing.T) {
	tf := newTx(t)
	tf.run(t, t0)
	crashPoint = func(p string) bool { return p == "after-apply" }
	r := tf.run(t, t0.Add(21*24*time.Hour))
	crashPoint = nil
	if !errors.Is(r.Err, errSimulatedCrash) {
		t.Fatalf("crash not simulated: %+v", r)
	}
	cand := tf.st.Journal["web"].Candidate
	if err := tf.led.Append(ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: cand.KeySPKISHA256, Reason: "test"}, t0); err != nil {
		t.Fatal(err)
	}
	tf.svc.load()
	r = tf.run(t, t0.Add(21*24*time.Hour+time.Minute))
	cur := tf.st.Certificates["web"]
	if cur.Serial == cand.Serial || cur.KeySPKISHA256 == cand.KeySPKISHA256 {
		t.Fatalf("the compromised candidate was committed: %+v", r)
	}
	if !strings.Contains(r.Recovered, "rolled back") {
		t.Fatalf("the interrupted deployment must be rolled back: %+v", r)
	}
}
