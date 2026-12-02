// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package renewal

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/state"
)

// ErrClock means the system clock is not trustworthy enough to issue.
var ErrClock = errors.New("the system clock looks wrong")

// clockSlack tolerates small backwards adjustments (NTP steps).
const clockSlack = 10 * time.Minute

// urgentWithin: a deployed certificate this close to expiry is deployed
// immediately, ignoring the restart window and any backoff.
const urgentWithin = 48 * time.Hour

// Backoff bounds for failed attempts.
const (
	backoffBase = 15 * time.Minute
	backoffMax  = 12 * time.Hour
)

// CheckClock refuses issuance when the clock is earlier than the last
// recorded run or than the binary's build time. Hosts without a real-time
// clock (Raspberry Pi) can boot with a stale date until NTP syncs, and
// certificates issued then would carry wrong validity dates.
func CheckClock(now, lastRun, built time.Time) error {
	if !built.IsZero() && now.Before(built.Add(-24*time.Hour)) {
		return fmt.Errorf("%w: %s is before this program was built (%s); wait for time synchronization", ErrClock, now.UTC().Format(time.RFC3339), built.Format("2006-01-02"))
	}
	if !lastRun.IsZero() && now.Before(lastRun.Add(-clockSlack)) {
		return fmt.Errorf("%w: %s is earlier than the previous run (%s); wait for time synchronization", ErrClock, now.UTC().Format(time.RFC3339), lastRun.UTC().Format(time.RFC3339))
	}
	return nil
}

// Logger receives progress messages.
type Logger interface {
	Info(msg string)
	Warn(msg string)
}

// Engine issues certificates and deploys them transactionally:
//
//	stage (new generation, journal "staged")
//	-> snapshot changed files and service settings (journal "installing")
//	-> write files (journal "applying") -> reload/restart services
//	-> verify with a real TLS handshake -> commit, or roll back.
//
// The journal is saved at each step, so an interrupted run is finished or
// rolled back by the next one. Material recorded in the compromise ledger
// is never reused or restored.
type Engine struct {
	Paths  platform.Paths
	Cfg    *config.Config
	State  *state.State
	Issuer *pki.Issuer
	// CompatIssuer signs certificates in compatibility mode (ADR 0012);
	// nil when none is configured or it is unavailable (CompatErr says why).
	CompatIssuer *pki.Issuer
	CompatErr    error
	Now          time.Time
	Force        bool
	DryRun       bool
	// ReadOnly decides without reading private keys (for --check and
	// --status run by unprivileged users); it implies DryRun.
	ReadOnly bool
	Runner   execx.Runner
	Getenv   func(string) string
	Log      Logger
	// Services returns the consumers of a certificate. When nil, the
	// certificate's reload command and health address are used.
	Services func(c *config.Certificate) []deploy.Service
	// Ledger is the loaded compromise ledger (nil means empty).
	Ledger *ledger.Ledger
	// LedgerDamaged is set when the ledger failed verification (edited,
	// truncated, unreadable). Old material is then never reused or
	// restored, but fresh issuance continues (ADR 0011).
	LedgerDamaged error
	// Save persists state at transaction boundaries.
	Save func() error
	// Location is used for the restart window (default time.Local).
	Location *time.Location

	PrivateSpec keystore.FileSpec
	PublicSpec  keystore.FileSpec
	DirSpec     keystore.DirSpec
	// OutputSpecHook lets tests relax Windows ACLs on outputs.
	OutputSpecHook func(*keystore.FileSpec)
}

// Decision explains whether a certificate is due.
type Decision struct {
	ID      string
	Due     bool
	Reasons []string
	Desired Desired
}

// Result is the outcome for one certificate.
type Result struct {
	Decision Decision
	Issued   bool
	Deployed bool
	// Deferred: a disruptive deployment waits for the restart window.
	Deferred bool
	// Skipped explains why nothing was attempted (backoff, deferral).
	Skipped          string
	Serial           string
	NotAfter         time.Time
	ChangedOutputs   []string
	Reports          []string
	RolledBack       bool
	RollbackVerified bool
	// Recovered describes how an interrupted deployment was resolved.
	Recovered string
	Err       error
}

// crashPoint lets tests (and the crashtest build) stop a run abruptly at a
// named step, leaving the journal exactly as a killed process would.
var crashPoint func(point string) bool

var errSimulatedCrash = errors.New("simulated crash")

func (e *Engine) crash(point string) bool { return crashPoint != nil && crashPoint(point) }

func (e *Engine) save() error {
	if e.Save == nil {
		return nil
	}
	return e.Save()
}

func (e *Engine) info(f string, a ...any) {
	if e.Log != nil {
		e.Log.Info(fmt.Sprintf(f, a...))
	}
}

func (e *Engine) warn(f string, a ...any) {
	if e.Log != nil {
		e.Log.Warn(fmt.Sprintf(f, a...))
	}
}

// ledgerCheck reports material known to be compromised.
func (e *Engine) ledgerCheck(spki, cert string) error {
	if e.Ledger == nil {
		return nil
	}
	return e.Ledger.Check(spki, cert)
}

// mayReuse refuses old material that is known compromised, and refuses
// all old material while the ledger cannot be trusted.
func (e *Engine) mayReuse(spki, cert string) error {
	if e.LedgerDamaged != nil {
		return fmt.Errorf("the compromise ledger cannot be trusted, so old keys and certificates are not reused or restored: %w", e.LedgerDamaged)
	}
	return e.ledgerCheck(spki, cert)
}

// issuerFor returns the intermediate that signs c: the compatibility
// intermediate for certificates in compatibility mode, otherwise the
// strict one. It never falls back from one to the other.
func (e *Engine) issuerFor(c *config.Certificate) *pki.Issuer {
	if c.Compatibility() {
		return e.CompatIssuer
	}
	return e.Issuer
}

func (e *Engine) scope() *pki.Scope {
	if e.Issuer != nil {
		return e.Issuer.Scope
	}
	return nil
}

func (e *Engine) services(c *config.Certificate) []deploy.Service {
	if e.Services != nil {
		return e.Services(c)
	}
	if len(c.Reload) == 0 && c.Health == nil {
		return nil
	}
	cs := deploy.CommandService{Runner: e.Runner, Argv: c.Reload}
	if c.Health != nil {
		cs.HealthAddr, cs.ServerName = c.Health.Address, c.Health.ServerName
		if cs.ServerName == "" {
			cs.ServerName = e.Cfg.Identity.Domain
		}
	}
	return []deploy.Service{cs}
}

// Decide computes the desired SANs and whether c needs a new certificate.
func (e *Engine) Decide(c *config.Certificate, h Host) Decision {
	d := Decision{ID: c.ID, Desired: Desire(e.Cfg, c, h, e.scope())}
	cur := e.State.Certificates[c.ID]
	switch {
	case len(d.Desired.DNS) == 0 && len(d.Desired.IPs) == 0:
		d.Reasons = append(d.Reasons, "no names or addresses are available for this certificate")
		return d
	case cur == nil:
		d.Due, d.Reasons = true, append(d.Reasons, "no certificate issued yet")
		return d
	}
	if e.Force {
		d.Due, d.Reasons = true, append(d.Reasons, "renewal forced")
	}
	if err := e.ledgerCheck(cur.KeySPKISHA256, cur.CertSHA256); err != nil {
		d.Due, d.Reasons = true, append(d.Reasons, "the current certificate or key is recorded as compromised")
	}
	if !e.ReadOnly {
		if _, _, _, err := e.loadGeneration(c.ID, cur); err != nil {
			d.Due, d.Reasons = true, append(d.Reasons, "stored certificate is missing or unreadable")
		}
	}
	renewAt := cur.NotAfter.Add(-e.Cfg.Policy.RenewBefore.Std())
	if !e.Now.Before(renewAt) {
		d.Due, d.Reasons = true, append(d.Reasons, "expires "+cur.NotAfter.UTC().Format("2006-01-02 15:04 MST"))
	}
	var curIPs []netip.Addr
	for _, s := range cur.IPs {
		if a, err := netip.ParseAddr(s); err == nil {
			curIPs = append(curIPs, a)
		}
	}
	if e.Cfg.Profile == config.ProfileLegacyV1 {
		// Migrated installations: v1 never reissued for address changes, and
		// v1's address list differs slightly from 2.0's (for example it
		// included temporary IPv6 addresses). Reissue only when the
		// certificate lacks a name or address the host now needs, so a
		// working certificate is kept (and Pi-hole is not restarted) after
		// migration.
		if missing := missingSANs(cur.DNSNames, curIPs, d.Desired.DNS, d.Desired.IPs); missing != "" {
			d.Due, d.Reasons = true, append(d.Reasons, "certificate does not cover "+missing)
		}
	} else if SANKey(cur.DNSNames, curIPs) != SANKey(d.Desired.DNS, d.Desired.IPs) {
		d.Due, d.Reasons = true, append(d.Reasons, "names or addresses changed")
	}
	if is := e.issuerFor(c); is != nil && cur.IssuerSerial != pki.SerialHex(is.Cert.SerialNumber) {
		d.Due, d.Reasons = true, append(d.Reasons, "issuing CA changed")
	}
	if !e.ReadOnly && cur.KeySPKISHA256 != "" {
		if _, _, key, err := e.loadGeneration(c.ID, cur); err == nil {
			if kt, _ := pki.KeyTypeOf(key.Public()); kt != d.Desired.KeyType {
				d.Due, d.Reasons = true, append(d.Reasons, "key type changed to "+string(d.Desired.KeyType))
			}
		}
	}
	return d
}

// Run processes every configured certificate (or only those in ids).
func (e *Engine) Run(ctx context.Context, h Host, ids []string) ([]Result, error) {
	if e.ReadOnly {
		e.DryRun = true
	}
	if !e.DryRun {
		if err := CheckClock(e.Now, e.State.LastRunAt, buildinfo.BuildTime()); err != nil {
			return nil, err
		}
	}
	for _, is := range []*pki.Issuer{e.Issuer, e.CompatIssuer} {
		if is == nil {
			continue
		}
		if err := e.ledgerCheck("", pki.FingerprintHex(is.Cert)); err != nil {
			return nil, fmt.Errorf("the issuing CA is recorded as compromised; run local-https --recover --intermediate: %w", err)
		}
		if err := e.ledgerCheck("", pki.FingerprintHex(is.Root)); err != nil {
			return nil, fmt.Errorf("the Root CA is recorded as compromised; run local-https --recover --root: %w", err)
		}
	}
	if e.State.Journal == nil {
		e.State.Journal = map[string]*state.Txn{}
	}
	if e.State.Failures == nil {
		e.State.Failures = map[string]*state.Failure{}
	}
	var results []Result
	for i := range e.Cfg.Certificates {
		c := &e.Cfg.Certificates[i]
		if len(ids) > 0 && !slices.Contains(ids, c.ID) {
			continue
		}
		results = append(results, e.runOne(ctx, c, h))
	}
	if !e.DryRun {
		e.State.LastRunAt = e.Now.UTC()
	}
	return results, nil
}

func (e *Engine) urgent(c *config.Certificate, cur *state.CertState) bool {
	if cur == nil || !e.Now.Add(urgentWithin).Before(cur.NotAfter) {
		return true
	}
	if e.ledgerCheck(cur.KeySPKISHA256, cur.CertSHA256) != nil {
		return true
	}
	for _, o := range c.Outputs {
		if _, err := os.Lstat(o.Path); err != nil {
			return true // a consumer is already broken
		}
	}
	return false
}

func (e *Engine) shouldDefer(services []deploy.Service, urgent bool) (bool, string) {
	if e.Force || urgent || e.Cfg.Policy.RestartWindow == "" {
		return false, ""
	}
	var disruptive []string
	for _, s := range services {
		if s.Disruptive() {
			disruptive = append(disruptive, s.Name())
		}
	}
	if len(disruptive) == 0 {
		return false, ""
	}
	w, err := config.ParseWindow(e.Cfg.Policy.RestartWindow)
	if err != nil {
		return false, ""
	}
	loc := e.Location
	if loc == nil {
		loc = time.Local
	}
	if w.Contains(e.Now.In(loc)) {
		return false, ""
	}
	return true, fmt.Sprintf("restarting %s interrupts service; deployment waits for the restart window %s", strings.Join(disruptive, ", "), e.Cfg.Policy.RestartWindow)
}

func (e *Engine) recordFailure(c *config.Certificate, err error) {
	f := e.State.Failures[c.ID]
	if f == nil {
		f = &state.Failure{}
		e.State.Failures[c.ID] = f
	}
	f.Count++
	f.LastError = err.Error()
	f.LastAt = e.Now.UTC()
	delay := backoffBase << (min(f.Count, 10) - 1)
	if delay > backoffMax || delay <= 0 {
		delay = backoffMax
	}
	f.NextAttemptAt = e.Now.Add(delay).UTC()
	e.State.AddEvent(e.Now, "failed", c.ID, err.Error())
}

func (e *Engine) fail(c *config.Certificate, r *Result, err error) Result {
	r.Err = err
	e.recordFailure(c, err)
	if serr := e.save(); serr != nil {
		r.Err = errors.Join(err, serr)
	}
	return *r
}

func sameSerial(a, b *state.CertState) bool {
	return a != nil && b != nil && a.Serial == b.Serial
}

func (e *Engine) runOne(ctx context.Context, c *config.Certificate, h Host) Result {
	r := Result{}
	services := e.services(c)
	cur := e.State.Certificates[c.ID]

	// 1. Finish or roll back a deployment interrupted by a previous run.
	if txn := e.State.Journal[c.ID]; txn != nil && !e.DryRun && (txn.Phase == state.PhaseInstalling || txn.Phase == state.PhaseApplying) {
		r.Recovered = e.recoverTxn(ctx, c, txn, services, cur)
		cur = e.State.Certificates[c.ID]
		if e.State.Journal[c.ID] != nil {
			// The rollback is still incomplete: nothing else may touch
			// these files until it succeeds (R3-01).
			msg := "an interrupted deployment could not be rolled back"
			if f := e.State.Failures[c.ID]; f != nil {
				msg = f.LastError
			}
			r.Err = errors.New(msg)
			return r
		}
	}

	r.Decision = e.Decide(c, h)
	if e.DryRun {
		return r
	}
	urgent := e.urgent(c, cur)
	if f := e.State.Failures[c.ID]; f != nil && e.Now.Before(f.NextAttemptAt) && !e.Force && !urgent {
		r.Skipped = fmt.Sprintf("previous attempt failed (%s); next attempt after %s", f.LastError, f.NextAttemptAt.Format(time.RFC3339))
		return r
	}

	// 2. Choose the candidate: a staged one from a deferred run, a new
	// issuance, or the current certificate (to repair drifted files).
	cand := cur
	txn := e.State.Journal[c.ID]
	if txn != nil && txn.Phase == state.PhaseStaged {
		if e.stagedUsable(c, txn.Candidate, r.Decision) {
			cand = txn.Candidate
		} else {
			if !sameSerial(txn.Candidate, cur) {
				e.dropGeneration(c.ID, txn.Candidate)
			}
			delete(e.State.Journal, c.ID)
			txn = nil
		}
	}
	if txn == nil && r.Decision.Due {
		if e.issuerFor(c) == nil {
			if c.Compatibility() {
				return e.fail(c, &r, fmt.Errorf("the compatibility-mode intermediate CA is not available: %v", e.CompatErr))
			}
			return e.fail(c, &r, errors.New("no issuer available"))
		}
		cs, err := e.issue(c, r.Decision.Desired, cur)
		if err != nil {
			return e.fail(c, &r, err)
		}
		cand, r.Issued = cs, true
		txn = &state.Txn{Phase: state.PhaseStaged, StartedAt: e.Now.UTC(), Candidate: cs, Reason: strings.Join(r.Decision.Reasons, "; ")}
		e.State.Journal[c.ID] = txn
		e.State.AddEvent(e.Now, "issued", c.ID, fmt.Sprintf("serial %s, expires %s", cs.Serial, cs.NotAfter.UTC().Format(time.RFC3339)))
		if err := e.save(); err != nil {
			return e.fail(c, &r, err)
		}
		if e.crash("after-stage") {
			r.Err = errSimulatedCrash
			return r
		}
	}
	if cand == nil {
		return r
	}
	r.Serial, r.NotAfter = cand.Serial, cand.NotAfter

	leaf, chain, key, err := e.loadGeneration(c.ID, cand)
	if err != nil {
		return e.fail(c, &r, fmt.Errorf("load certificate %s: %w", cand.Serial, err))
	}
	plans, err := e.planOutputs(c, leaf, chain, key)
	if err != nil {
		return e.fail(c, &r, err)
	}
	var changed []outputPlan
	for _, p := range plans {
		if p.Changed {
			changed = append(changed, p)
		}
	}
	drift := false
	for _, s := range services {
		d, err := s.Drift(ctx)
		if err != nil {
			return e.fail(c, &r, fmt.Errorf("%s: %w", s.Name(), err))
		}
		drift = drift || d
	}
	isNew := !sameSerial(cand, cur)
	if len(changed) == 0 && !drift {
		for _, p := range plans {
			if err := keystore.ApplySpec(p.Output.Path, p.Spec); err != nil {
				return e.fail(c, &r, fmt.Errorf("%s: %w", p.Output.Path, err))
			}
		}
		if isNew {
			e.commit(c, cand, cur, txn, nil, &r)
			return r
		}
		delete(e.State.Failures, c.ID)
		return r
	}

	// 3. Disruptive deployments wait for the restart window unless urgent.
	if deferIt, why := e.shouldDefer(services, urgent); deferIt {
		r.Deferred, r.Skipped = true, why
		if txn != nil && txn.DeferredAt.IsZero() {
			txn.DeferredAt = e.Now.UTC()
			e.State.AddEvent(e.Now, "deferred", c.ID, why)
		}
		if err := e.save(); err != nil {
			r.Err = err
		}
		return r
	}
	return e.deploy(ctx, c, cand, cur, txn, services, plans, changed, leaf, &r)
}

// stagedUsable reports whether a deferred candidate can still be deployed
// instead of issuing again (same names, not compromised, not near expiry).
func (e *Engine) stagedUsable(c *config.Certificate, cand *state.CertState, d Decision) bool {
	if cand == nil {
		return false
	}
	if e.mayReuse(cand.KeySPKISHA256, cand.CertSHA256) != nil {
		return false
	}
	if !e.Now.Before(cand.NotAfter.Add(-e.Cfg.Policy.RenewBefore.Std())) {
		return false
	}
	if is := e.issuerFor(c); is != nil && cand.IssuerSerial != pki.SerialHex(is.Cert.SerialNumber) {
		return false
	}
	var ips []netip.Addr
	for _, s := range cand.IPs {
		if a, err := netip.ParseAddr(s); err == nil {
			ips = append(ips, a)
		}
	}
	if SANKey(cand.DNSNames, ips) != SANKey(d.Desired.DNS, d.Desired.IPs) {
		return false
	}
	_, _, _, err := e.loadGeneration(c.ID, cand)
	return err == nil
}

func (e *Engine) snapshotDir(c *config.Certificate) string {
	return filepath.Join(e.Paths.SnapshotDir, e.Now.UTC().Format("20060102T150405.000Z")+"-"+c.ID)
}

func (e *Engine) deploy(ctx context.Context, c *config.Certificate, cand, cur *state.CertState, txn *state.Txn,
	services []deploy.Service, plans, changed []outputPlan, leaf *x509.Certificate, r *Result) Result {
	if txn == nil {
		txn = &state.Txn{StartedAt: e.Now.UTC(), Candidate: cand, Reason: "deployed files or service settings drifted"}
		e.State.Journal[c.ID] = txn
	}
	// Snapshot service settings, then the files about to change.
	txn.Services = map[string]map[string]string{}
	for _, s := range services {
		snap, err := s.Snapshot(ctx)
		if err != nil {
			delete(e.State.Journal, c.ID)
			return e.fail(c, r, fmt.Errorf("%s: snapshot: %w", s.Name(), err))
		}
		txn.Services[s.Name()] = snap
	}
	dir := e.snapshotDir(c)
	if err := keystore.EnsureDir(e.Paths.SnapshotDir, e.DirSpec); err != nil {
		return e.fail(c, r, err)
	}
	if err := keystore.EnsureDir(dir, e.DirSpec); err != nil {
		return e.fail(c, r, err)
	}
	txn.SnapshotDir, txn.Files = dir, nil
	for i, p := range changed {
		sf := state.SnapshotFile{Path: p.Output.Path, UID: -1, GID: -1}
		if b, err := keystore.ReadFileSafe(p.Output.Path, keystore.MaxSecretFile); err == nil {
			sf.Existed = true
			sf.Copy = fmt.Sprintf("%02d-%s", i, filepath.Base(p.Output.Path))
			if err := keystore.WriteFileAtomic(filepath.Join(dir, sf.Copy), b, e.PrivateSpec); err != nil {
				return e.fail(c, r, fmt.Errorf("snapshot %s: %w", p.Output.Path, err))
			}
			sf.Mode, sf.UID, sf.GID, _ = keystore.FileMeta(p.Output.Path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return e.fail(c, r, fmt.Errorf("snapshot %s: %w", p.Output.Path, err))
		}
		txn.Files = append(txn.Files, sf)
	}
	txn.Phase = state.PhaseInstalling
	if err := e.save(); err != nil {
		return e.fail(c, r, err)
	}
	if e.crash("after-snapshot") {
		r.Err = errSimulatedCrash
		return *r
	}

	for i, p := range changed {
		if err := keystore.WriteFileAtomic(p.Output.Path, p.Data, p.Spec); err != nil {
			e.rollback(ctx, c, cand, cur, txn, services, fmt.Errorf("write %s: %w", p.Output.Path, err), r)
			return *r
		}
		r.ChangedOutputs = append(r.ChangedOutputs, p.Output.Path)
		if i == 0 && e.crash("mid-install") {
			r.Err = errSimulatedCrash
			return *r
		}
	}
	for _, p := range plans {
		if !p.Changed {
			if err := keystore.ApplySpec(p.Output.Path, p.Spec); err != nil {
				e.rollback(ctx, c, cand, cur, txn, services, err, r)
				return *r
			}
		}
	}
	txn.Phase = state.PhaseApplying
	if err := e.save(); err != nil {
		e.rollback(ctx, c, cand, cur, txn, services, err, r)
		return *r
	}
	if e.crash("after-install") {
		r.Err = errSimulatedCrash
		return *r
	}

	var interruptions []string
	for _, s := range services {
		// Mark the service as possibly reloaded before calling Apply, and
		// persist it, so a rollback (even after a crash) reloads it again.
		if txn.Services[s.Name()] == nil {
			txn.Services[s.Name()] = map[string]string{}
		}
		txn.Services[s.Name()][deploy.AppliedKey] = "true"
		if err := e.save(); err != nil {
			e.rollback(ctx, c, cand, cur, txn, services, err, r)
			return *r
		}
		rep, err := s.Apply(ctx, len(changed) > 0)
		if err != nil {
			if !rep.Restarted && !rep.Reloaded {
				// The service reported it did not reload: it still serves the
				// previous files, so the rollback must not restart it.
				txn.Services[s.Name()][deploy.AppliedKey] = "false"
			}
			e.rollback(ctx, c, cand, cur, txn, services, fmt.Errorf("%s: %w", s.Name(), err), r)
			return *r
		}
		if rep.Restarted || rep.Reloaded {
			r.Reports = append(r.Reports, fmt.Sprintf("%s %s", s.Name(), map[bool]string{true: "restarted", false: "reloaded"}[rep.Restarted]))
		}
		if rep.Interruption != "" {
			interruptions = append(interruptions, s.Name()+": "+rep.Interruption)
		}
		if rep.Warning != "" {
			r.Reports = append(r.Reports, s.Name()+": "+rep.Warning)
		}
	}
	if e.crash("after-apply") {
		r.Err = errSimulatedCrash
		return *r
	}
	for _, s := range services {
		if err := s.Verify(ctx, leaf, e.Issuer.Root); err != nil {
			e.rollback(ctx, c, cand, cur, txn, services, fmt.Errorf("%s health check: %w", s.Name(), err), r)
			return *r
		}
	}
	e.commit(c, cand, cur, txn, interruptions, r)
	return *r
}

func (e *Engine) commit(c *config.Certificate, cand, cur *state.CertState, txn *state.Txn, interruptions []string, r *Result) {
	cand.LastDeploy = &state.DeployResult{
		At: e.Now.UTC(), OK: true, Message: fmt.Sprintf("%d file(s) updated", len(r.ChangedOutputs)),
		HealthChecked: len(e.services(c)) > 0, Interruption: strings.Join(interruptions, "; "),
	}
	e.State.Certificates[c.ID] = cand
	delete(e.State.Journal, c.ID)
	delete(e.State.Failures, c.ID)
	e.State.AddEvent(e.Now, "deployed", c.ID, fmt.Sprintf("serial %s; %s", cand.Serial, cand.LastDeploy.Message))
	if err := e.save(); err != nil {
		r.Err = err
		return
	}
	r.Deployed = true
	keep := []string{cand.Serial}
	if cur != nil && cur.Serial != cand.Serial {
		keep = append(keep, cur.Serial) // previous generation kept for one cycle
	}
	e.pruneGenerations(c.ID, keep...)
	if txn != nil {
		removeSnapshot(txn.SnapshotDir)
	}
}

// snapshotCompromised reports whether any snapshotted PEM file holds a key
// or certificate recorded in the ledger. PFX copies are covered by the
// check of the previous certificate, whose key they contain.
func (e *Engine) snapshotCompromised(txn *state.Txn) error {
	for _, f := range txn.Files {
		if !f.Existed {
			continue
		}
		b, err := keystore.ReadFileSafe(filepath.Join(txn.SnapshotDir, f.Copy), keystore.MaxSecretFile)
		if err != nil {
			continue
		}
		certs, key, err := formats.ParseBundle(b)
		if err != nil {
			continue
		}
		for _, cert := range certs {
			if err := e.ledgerCheck("", pki.FingerprintHex(cert)); err != nil {
				return err
			}
		}
		if key != nil {
			spki, _ := pki.SPKIHash(key.Public())
			if err := e.ledgerCheck(spki, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// rollback restores the snapshot and service settings and verifies that
// the previous certificate is served again. Material recorded as
// compromised is never restored: the new files stay in place instead.
func (e *Engine) rollback(ctx context.Context, c *config.Certificate, cand, cur *state.CertState, txn *state.Txn, services []deploy.Service, cause error, r *Result) {
	e.rollbackWith(ctx, c, cand, cur, txn, services, cause, r, true)
}

// rollbackWith implements rollback. countFailure is false when the cause
// was an interruption (power loss, kill): that is not a fault of the
// certificate or the service, so it must not delay the immediate retry.
func (e *Engine) rollbackWith(ctx context.Context, c *config.Certificate, cand, cur *state.CertState, txn *state.Txn, services []deploy.Service, cause error, r *Result, countFailure bool) {
	r.RolledBack = true
	var blocked error
	if cur != nil {
		blocked = e.mayReuse(cur.KeySPKISHA256, cur.CertSHA256)
	} else if e.LedgerDamaged != nil {
		blocked = e.mayReuse("", "")
	}
	if blocked == nil {
		blocked = e.snapshotCompromised(txn)
	}
	if blocked != nil {
		r.RolledBack = false
		cand.LastDeploy = &state.DeployResult{At: e.Now.UTC(), OK: false, Message: "deployment failed: " + cause.Error()}
		e.State.Certificates[c.ID] = cand
		delete(e.State.Journal, c.ID)
		removeSnapshot(txn.SnapshotDir)
		err := fmt.Errorf("%v; the previous certificate is recorded as compromised, so it was NOT restored and the new files stay in place: %w", cause, blocked)
		e.recordFailure(c, err)
		r.Err = err
		_ = e.save()
		return
	}

	var errs []error
	for _, f := range txn.Files {
		if !f.Existed {
			if err := keystore.RemoveFile(f.Path); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		b, err := keystore.ReadFileSafe(filepath.Join(txn.SnapshotDir, f.Copy), keystore.MaxSecretFile)
		if err != nil {
			errs = append(errs, fmt.Errorf("read snapshot of %s: %w", f.Path, err))
			continue
		}
		spec := keystore.FileSpec{Mode: os.FileMode(f.Mode), UID: f.UID, GID: f.GID, AllowGroupWritableParent: true}
		for _, o := range c.Outputs {
			if o.Path == f.Path {
				if os, err := e.outputSpec(o); err == nil {
					spec.WindowsReadSIDs, spec.WindowsIncludeCurrentUser, spec.WindowsInherit = os.WindowsReadSIDs, os.WindowsIncludeCurrentUser, os.WindowsInherit
				}
			}
		}
		if err := keystore.WriteFileAtomic(f.Path, b, spec); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", f.Path, err))
		}
	}
	for i := len(services) - 1; i >= 0; i-- {
		s := services[i]
		if err := s.Restore(ctx, txn.Services[s.Name()]); err != nil {
			errs = append(errs, fmt.Errorf("%s restore: %w", s.Name(), err))
		}
	}
	if len(errs) > 0 {
		// The previous state could not be put back completely: keep the
		// journal entry, the snapshot and the candidate, so the next run
		// retries the recovery instead of losing what it needs (R3-01).
		err := fmt.Errorf("deployment failed (%v) and the rollback is INCOMPLETE: %v; the snapshot is kept in %s and the next run retries", cause, errors.Join(errs...), txn.SnapshotDir)
		if cur != nil {
			cur.LastDeploy = &state.DeployResult{At: e.Now.UTC(), OK: false, RolledBack: false, Message: err.Error()}
		}
		r.RolledBack = false
		e.recordFailure(c, err)
		r.Err = err
		if serr := e.save(); serr != nil {
			r.Err = errors.Join(err, serr)
		}
		return
	}
	verified := true
	if cur != nil {
		if prevLeaf, _, _, err := e.loadGeneration(c.ID, cur); err == nil {
			for _, s := range services {
				if err := s.Verify(ctx, prevLeaf, e.Issuer.Root); err != nil {
					verified = false
					errs = append(errs, fmt.Errorf("%s still unhealthy after rollback: %w", s.Name(), err))
				}
			}
		} else {
			verified = false
		}
	}
	r.RollbackVerified = verified && cur != nil
	if !sameSerial(cand, cur) {
		e.dropGeneration(c.ID, cand)
	}
	delete(e.State.Journal, c.ID)
	removeSnapshot(txn.SnapshotDir)
	health := "service health after rollback was verified"
	if !r.RollbackVerified {
		health = "service health after rollback could NOT be verified"
	}
	err := fmt.Errorf("deployment failed (%v); previous files and settings were restored; %s", cause, health)
	if len(errs) > 0 {
		err = fmt.Errorf("%w: %v", err, errors.Join(errs...))
	}
	if cur != nil {
		cur.LastDeploy = &state.DeployResult{At: e.Now.UTC(), OK: r.RollbackVerified, RolledBack: true, Message: err.Error()}
	}
	if countFailure {
		e.recordFailure(c, err)
	} else {
		e.State.AddEvent(e.Now, "rolled-back", c.ID, err.Error())
	}
	r.Err = err
	if serr := e.save(); serr != nil {
		r.Err = errors.Join(err, serr)
	}
}

// recoverTxn resolves a deployment interrupted after files started to
// change: commit if the candidate is fully in place and healthy, otherwise
// roll back from the journal's snapshot.
func (e *Engine) recoverTxn(ctx context.Context, c *config.Certificate, txn *state.Txn, services []deploy.Service, cur *state.CertState) string {
	var tmp Result
	cand := txn.Candidate
	leaf, chain, key, err := e.loadGeneration(c.ID, cand)
	if err == nil {
		// A candidate recorded as compromised meanwhile is never committed,
		// even if it is fully in place (R13-02); the rollback below keeps it
		// out unless the previous one is listed too.
		err = e.mayReuse(cand.KeySPKISHA256, cand.CertSHA256)
	}
	if err == nil {
		plans, perr := e.planOutputs(c, leaf, chain, key)
		inPlace := perr == nil
		for _, p := range plans {
			inPlace = inPlace && !p.Changed
		}
		healthy := inPlace && e.Issuer != nil
		for _, s := range services {
			if !healthy {
				break
			}
			if drift, derr := s.Drift(ctx); derr != nil || drift {
				healthy = false
				break
			}
			if verr := s.Verify(ctx, leaf, e.Issuer.Root); verr != nil {
				healthy = false
			}
		}
		if healthy {
			e.commit(c, cand, cur, txn, nil, &tmp)
			e.info("%s: an interrupted deployment had completed; it was committed", c.ID)
			return "an interrupted deployment had completed and was committed"
		}
	}
	e.rollbackWith(ctx, c, cand, cur, txn, services, errors.New("the previous run was interrupted"), &tmp, false)
	e.warn("%s: an interrupted deployment was rolled back: %v", c.ID, tmp.Err)
	return "an interrupted deployment was rolled back"
}

func removeSnapshot(dir string) {
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err == nil {
		for _, en := range entries {
			_ = keystore.RemoveFile(filepath.Join(dir, en.Name()))
		}
	}
	_ = os.Remove(dir)
}

// missingSANs lists wanted names and addresses absent from the current set.
func missingSANs(haveDNS []string, haveIPs []netip.Addr, wantDNS []string, wantIPs []netip.Addr) string {
	var miss []string
	for _, n := range wantDNS {
		if !slices.Contains(haveDNS, n) {
			miss = append(miss, n)
		}
	}
	for _, a := range wantIPs {
		if !slices.Contains(haveIPs, a) {
			miss = append(miss, a.String())
		}
	}
	return strings.Join(miss, ", ")
}
