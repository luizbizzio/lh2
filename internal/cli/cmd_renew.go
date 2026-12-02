// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/backup"
	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/lock"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/renewal"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

type engineLog struct{ u *ui }

func (l engineLog) Info(m string) { l.u.Info("%s", m) }
func (l engineLog) Warn(m string) { l.u.Warn("%s", m) }

func (a *App) cmdRenew(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	ctx := context.Background()
	if j := o.value("--jitter"); j != "" {
		n, err := strconv.Atoi(j)
		if err != nil || n < 0 || n > 3600 {
			a.ui.Error("--jitter must be 0-3600 seconds")
			return ExitUsage
		}
		if n > 0 {
			d, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
			time.Sleep(time.Duration(d.Int64()) * time.Second)
		}
	}
	// A half-finished restore leaves files (even config.json) mixed: roll
	// it back before reading anything (R9-03).
	if _, err := os.Lstat(backup.JournalPath(a.Paths)); err == nil && !o.has("--dry-run") {
		if code := a.withLock(func() int {
			if _, err := backup.RecoverInterrupted(a.Paths, a.restoreApplyOptions()); err != nil {
				a.ui.Error("An interrupted restore could not be rolled back: %v. Nothing was renewed.", err)
				return ExitError
			}
			a.ui.Warn("An interrupted restore was rolled back first.")
			return ExitOK
		}); code != ExitOK {
			return code
		}
	}
	in := a.detect()
	switch {
	case in.kind == installNone:
		a.ui.Error("%v", errNotInstalled)
		return ExitError
	case in.kind == installV1:
		// First run of 2.0 on a v1 host (typically v1's own timer after the
		// binary was updated): adopt the installation without changing it.
		cfg, err := a.adoptV1(ctx, o.has("--dry-run"))
		if err != nil {
			a.ui.Error("%v. Your v1 files were not changed.", err)
			return ExitError
		}
		if cfg == nil {
			return ExitOK
		}
		in = installation{kind: installV2, cfg: cfg}
	case in.err != nil:
		a.ui.Error("%v", in.err)
		return ExitError
	}
	cfg := in.cfg
	// Validate the whole request before anything is saved (R35-01).
	if id := o.value("--only"); id != "" && cfg.Find(id) == nil {
		a.ui.Error("no certificate with id %q", id)
		return ExitError
	}
	if v := o.value("--domain"); v != "" {
		domain, _, err := a.resolveDomain(ctx, o, "")
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		if domain != cfg.Identity.Domain {
			// v1 remembers --domain across renewals; on a constrained
			// hierarchy the explicit flag also approves the new name.
			cfg.Identity.Domain = domain
			if err := cfg.Validate(); err != nil {
				a.ui.Error("%v", err)
				return ExitError
			}
			if !o.has("--dry-run") {
				if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
					a.ui.Error("save config: %v", err)
					return ExitError
				}
			}
			a.ui.Info("Domain set to %s", domain)
		}
	}
	var only []string
	if id := o.value("--only"); id != "" {
		if cfg.Find(id) == nil {
			a.ui.Error("no certificate with id %q", id)
			return ExitError
		}
		only = []string{id}
	}
	code := a.renew(cfg, only, o.has("--force-renew"), o.has("--dry-run"))
	if code == ExitOK && !o.has("--dry-run") {
		// A successful renewal shows that an updated binary works: only now
		// is the previous one, kept by --update or the installer, removed.
		a.cleanupAfterUpdate()
	}
	return code
}

func (a *App) ledgerStore() ledger.Store {
	return ledger.Store{Path: a.Paths.LedgerFile, AnchorPath: a.Paths.LedgerAnchor, Spec: a.PrivateSpec, AnchorSpec: a.PublicSpec}
}

// loadLedger loads the compromise ledger checked against both anchors. A
// damaged ledger is reported, never silently ignored.
func (a *App) loadLedger(st *state.State) (*ledger.Ledger, error) {
	var head ledger.Head
	if st.LedgerHead != nil {
		head = ledger.Head{Count: st.LedgerHead.Count, Hash: st.LedgerHead.Hash}
	}
	return a.ledgerStore().Load(head)
}

// renewArgs selects what a renewal run does.
type renewArgs struct {
	only  []string
	force bool
	dry   bool
	// skipKind is the integration being configured to use the files: it is
	// not reloaded or verified yet. Other services sharing the certificate
	// (a migrated v1 certificate can feed Pi-hole and Technitium) still are
	// (R83-01).
	skipKind config.Kind
}

// renew runs the engine under the global lock and saves state.
func (a *App) renew(cfg *config.Config, only []string, force, dry bool) int {
	return a.renewOpts(cfg, renewArgs{only: only, force: force, dry: dry})
}

func (a *App) renewOpts(cfg *config.Config, args renewArgs) int {
	only, force, dry := args.only, args.force, args.dry
	ctx := context.Background()
	if err := keystore.EnsureDir(a.Paths.StateDir, a.OpenDirSpec); err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	if !a.lockHeld {
		l, err := lock.Acquire(a.Paths.LockFile)
		if errors.Is(err, lock.ErrLocked) {
			// Only a standalone --renew gets here (every other command holds
			// the lock already): a scheduled run that overlaps exits quietly.
			a.ui.Warn("Another local-https run is in progress; nothing to do.")
			return ExitOK
		}
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		a.lockHeld = true
		defer func() { a.lockHeld = false; l.Release() }()
	}
	// An interrupted restore is rolled back before anything else touches
	// the files it was replacing (R9-03).
	if !dry {
		if rolled, err := backup.RecoverInterrupted(a.Paths, a.restoreApplyOptions()); err != nil {
			a.ui.Error("An interrupted restore could not be rolled back: %v. Nothing was renewed.", err)
			return ExitError
		} else if rolled {
			a.ui.Warn("An interrupted restore was rolled back first.")
		}
	}

	now := a.Now()
	st, err := state.LoadOrNew(a.Paths.StateFile, now)
	if err != nil {
		a.ui.Error("state: %v", err)
		return ExitError
	}
	// The clock is checked before anything can be written: the issuer
	// below may already renew the intermediate CA (R14-02).
	if !dry {
		if err := renewal.CheckClock(now, st.LastRunAt, buildinfo.BuildTime()); err != nil {
			a.ui.Error("%v. Nothing was changed.", err)
			return ExitError
		}
	}
	led, lerr := a.loadLedger(st)
	if lerr != nil {
		// Fail closed (R9-02): without an intact ledger it is unknown which
		// keys and CAs are recorded as compromised, so nothing is signed or
		// deployed. A dry run still shows what would happen.
		if !dry {
			a.ui.Error("%v.", lerr)
			a.ui.Error("The compromise ledger cannot be verified, so nothing is issued or deployed. Repair it: local-https --repair-ledger FILE (see --doctor). Certificates already deployed keep working until their own expiry date (local-https --status shows it); renew-before-expiry stops until the ledger is repaired.")
			return ExitError
		}
		a.ui.Warn("%v. Renewals are refused until the ledger is repaired (local-https --repair-ledger FILE).", lerr)
	} else if !dry {
		// A run interrupted after it wrote the ledger and before it wrote the
		// anchor leaves the anchor behind: catch it up now, so the heads that
		// protect the newest records are current within one renewal.
		if err := a.ledgerStore().SyncAnchor(led); err != nil {
			a.ui.Warn("ledger anchor: %v", err)
		}
	}
	// Never sign with a CA recorded as compromised (checked before the
	// root may sign a new intermediate below).
	if root, err := a.store().LoadRoot(cfg.Profile); err == nil && led != nil {
		if err := backup.CheckCert(led, root); err != nil {
			a.ui.Error("The Root CA is recorded as compromised (%v). Nothing was issued. Run: local-https --recover --root", err)
			return ExitError
		}
	}
	is, ist, err := a.store().Issuer(cfg, now, !dry)
	if err != nil {
		a.ui.Error("issuer: %v", err)
		return ExitError
	}
	if led != nil && is.Cert != is.Root {
		if err := backup.CheckCert(led, is.Cert); err != nil {
			a.ui.Error("The intermediate CA is recorded as compromised (%v). Nothing was issued. Run: local-https --recover --intermediate", err)
			return ExitError
		}
	}
	if ist.Reissued {
		a.ui.OK("Intermediate CA renewed (%s).", ist.Reason)
		st.AddEvent(now, "intermediate-renewed", "", ist.Reason)
		_ = a.store().PruneIntermediates()
	}
	for _, w := range ist.Warnings {
		a.ui.Warn("%s", w)
	}
	host := a.discoverHost(ctx, cfg.Identity.Tailscale)
	var compat *pki.Issuer
	var compatErr error
	if len(cfg.CompatibilityIDs()) > 0 {
		compat, compatErr = a.compatibilityIssuer(cfg, is, host, st, led, now, !dry)
	}
	save := func() error { return st.Save(a.Paths.StateFile, a.PublicSpec) }
	e := &renewal.Engine{
		Paths: a.Paths, Cfg: cfg, State: st, Issuer: is, CompatIssuer: compat, CompatErr: compatErr,
		Now: now, Force: force, DryRun: dry,
		Runner: a.Runner, Getenv: a.Getenv, Log: engineLog{a.ui},
		Services: a.serviceBuilder(ctx, cfg), Ledger: led, LedgerDamaged: lerr, Save: save,
		PrivateSpec: a.PrivateSpec, PublicSpec: a.PublicSpec, DirSpec: a.DirSpec,
		OutputSpecHook: a.OutputSpecHook,
	}
	if dry {
		// A dry run never writes state.
		e.Save = nil
	}
	if args.skipKind != "" {
		e.Services = withoutKind(e.Services, args.skipKind)
	}
	results, err := e.Run(ctx, host, only)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	code := ExitOK
	renewed := false
	if len(cfg.Certificates) == 0 {
		a.ui.Info("No certificates are configured yet. Add one with: local-https --add-cert <id> --out <format>:<path>")
	}
	for _, r := range results {
		d := r.Decision
		for _, s := range d.Desired.Skipped {
			a.ui.Warn("%s: %s", d.ID, s)
		}
		if r.Recovered != "" {
			a.ui.Warn("%s: %s", d.ID, r.Recovered)
		}
		switch {
		case r.Err != nil:
			a.ui.Fail("%s: %v", d.ID, r.Err)
			code = ExitError
		case dry && d.Due:
			a.ui.Info("%s: would renew (%s)", d.ID, strings.Join(d.Reasons, "; "))
		case dry:
			a.ui.OK("%s: no renewal needed", d.ID)
		case r.Deferred:
			a.ui.Info("%s: new certificate ready; %s", d.ID, r.Skipped)
		case r.Skipped != "":
			a.ui.Warn("%s: %s", d.ID, r.Skipped)
		case r.Issued && r.Deployed:
			a.ui.OK("%s: certificate issued and deployed (%s), expires %s", d.ID, strings.Join(d.Reasons, "; "), r.NotAfter.UTC().Format("2006-01-02"))
		case r.Deployed:
			a.ui.OK("%s: deployment repaired (%d file(s))", d.ID, len(r.ChangedOutputs))
		default:
			a.ui.OK("%s: still valid until %s. No renewal needed.", d.ID, r.NotAfter.UTC().Format("2006-01-02"))
		}
		renewed = renewed || (r.Issued && r.Deployed)
		for _, p := range r.ChangedOutputs {
			a.ui.Verbose("  wrote %s", p)
		}
		for _, rep := range r.Reports {
			a.ui.Info("%s: %s", d.ID, rep)
		}
		if cs := st.Certificates[d.ID]; r.Deployed && cs != nil && cs.LastDeploy != nil && cs.LastDeploy.Interruption != "" {
			a.ui.Info("%s: %s", d.ID, cs.LastDeploy.Interruption)
		}
	}
	if dry {
		a.ui.Info("Dry run: nothing was changed.")
		return code
	}
	if lerr == nil && led != nil {
		h := led.Head()
		st.LedgerHead = &state.LedgerHead{Count: h.Count, Hash: h.Hash}
	}
	a.retireUnusedCompatibility(cfg, st)
	if err := save(); err != nil {
		a.ui.Error("save state: %v", err)
		return ExitError
	}
	a.writeLegacyEnv(cfg, st, renewed, now)
	return code
}

// withoutKind builds the services of a certificate except those of kind
// skip (R83-01): a certificate that also feeds other services keeps them.
func withoutKind(build func(*config.Certificate) []deploy.Service, skip config.Kind) func(*config.Certificate) []deploy.Service {
	return func(c *config.Certificate) []deploy.Service {
		if c.Kind == skip {
			return nil
		}
		cc := *c
		cc.Services = slices.DeleteFunc(slices.Clone(c.Services), func(k config.Kind) bool { return k == skip })
		return build(&cc)
	}
}

func (a *App) cmdCheck(*opts) int {
	in := a.detect()
	switch {
	case in.kind == installNone:
		a.ui.Error("%v", errNotInstalled)
		return ExitError
	case in.kind == installV1:
		return a.checkLegacy()
	case in.err != nil:
		a.ui.Error("%v", in.err)
		return ExitError
	}
	cfg := in.cfg
	now := a.Now()
	st, err := state.LoadOrNew(a.Paths.StateFile, now)
	if err != nil {
		a.ui.Error("state: %v", err)
		return ExitError
	}
	is, err := a.store().PublicIssuer(cfg)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	e := &renewal.Engine{Paths: a.Paths, Cfg: cfg, State: st, Issuer: is, Now: now, ReadOnly: true}
	host := a.discoverHost(context.Background(), cfg.Identity.Tailscale)
	due := false
	type item struct {
		ID      string   `json:"id"`
		Due     bool     `json:"renewal_needed"`
		Reasons []string `json:"reasons,omitempty"`
	}
	var items []item
	for i := range cfg.Certificates {
		d := e.Decide(&cfg.Certificates[i], host)
		items = append(items, item{d.ID, d.Due, d.Reasons})
		if d.Due {
			due = true
			a.ui.Step("%s: renew needed (%s)", d.ID, strings.Join(d.Reasons, "; "))
		}
	}
	if a.ui.json {
		_ = a.ui.JSON(map[string]any{"renewal_needed": due, "certificates": items})
	}
	if due {
		return ExitRenewalDue
	}
	a.ui.OK("Certificates still valid. No renewal needed.")
	return ExitOK
}

// checkLegacy reproduces v1's --check (local-https.sh:2297-2313) on an
// installation that has not been migrated.
func (a *App) checkLegacy() int {
	p := a.Paths.Legacy(platform.LegacyServerCert)
	b, err := keystore.ReadFileSafe(p, keystore.MaxSecretFile)
	if errors.Is(err, os.ErrNotExist) {
		a.ui.Println("[!] server.crt missing. Run: local-https --install")
		return ExitRenewalDue
	}
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	c, err := formats.ParseCertificate(b)
	if err != nil {
		a.ui.Error("server.crt: %v", err)
		return ExitError
	}
	if !a.Now().Add(7 * 24 * time.Hour).Before(c.NotAfter) {
		a.ui.Println("[>] Renew needed.")
		return ExitRenewalDue
	}
	a.ui.Println("[✓] Certificate still valid. No renewal needed.")
	return ExitOK
}

// newPasswordReader returns a function reading a certificate's PFX
// password the same way the renewal engine does.
func (a *App) newPasswordReader(cfg *config.Config) func(c *config.Certificate) (secret.Value, error) {
	e := &renewal.Engine{Paths: a.Paths, Cfg: cfg, Getenv: a.Getenv, PrivateSpec: a.PrivateSpec, DirSpec: a.DirSpec}
	return e.PFXPassword
}

// currentLeaf returns the committed certificate of id, if any.
func (a *App) currentLeaf(cfg *config.Config, id string) *x509.Certificate {
	st, err := state.Load(a.Paths.StateFile)
	if err != nil || st.Certificates[id] == nil {
		return nil
	}
	b, err := keystore.ReadFileSafe(filepath.Join(a.Paths.CertDir(id), st.Certificates[id].Serial, "cert.pem"), keystore.MaxSecretFile)
	if err != nil {
		return nil
	}
	c, err := formats.ParseCertificate(b)
	if err != nil {
		return nil
	}
	return c
}

// compatibilityIssuer loads (creating or narrowing it when needed) the
// compatibility-mode intermediate for the certificates that opted in
// (ADR 0012). Errors affect only those certificates.
func (a *App) compatibilityIssuer(cfg *config.Config, strict *pki.Issuer, host renewal.Host, st *state.State, led *ledger.Ledger, now time.Time, allowReissue bool) (*pki.Issuer, error) {
	scope, err := renewal.CompatibilityScope(cfg, host, strict.Scope)
	if err != nil {
		return nil, err
	}
	if len(scope.DNS) == 0 && len(scope.IP) == 0 {
		return nil, errors.New("the certificates in compatibility mode have no approved names or addresses")
	}
	store := a.store()
	is, ist, err := store.CompatibilityIssuer(cfg, scope, now, allowReissue)
	if err != nil {
		a.ui.Warn("Compatibility mode: %v", err)
		return nil, err
	}
	if led != nil {
		if err := backup.CheckCert(led, is.Cert); err != nil {
			a.ui.Error("The compatibility-mode intermediate CA is recorded as compromised (%v). Run: local-https --recover --intermediate", err)
			return nil, err
		}
	}
	if ist.Reissued {
		a.ui.OK("Compatibility-mode intermediate CA issued (%s); its name constraints are non-critical and cover only %s.", ist.Reason, describeScope(is.Scope))
		st.AddEvent(now, "compat-intermediate-issued", "", ist.Reason)
		_ = store.PruneLine(ca.Compatibility)
	}
	for _, w := range ist.Warnings {
		a.ui.Warn("%s", w)
	}
	return is, nil
}

// retireUnusedCompatibility deletes the compatibility intermediate once no
// certificate is configured for it or still issued by it.
func (a *App) retireUnusedCompatibility(cfg *config.Config, st *state.State) {
	if cfg.Profile != config.ProfileStandard || len(cfg.CompatibilityIDs()) > 0 {
		return
	}
	store := a.store()
	cur, err := store.CurrentLine(ca.Compatibility)
	if err != nil {
		return
	}
	serial := pki.SerialHex(cur.SerialNumber)
	for _, cs := range st.Certificates {
		if cs != nil && cs.IssuerSerial == serial {
			return
		}
	}
	if err := store.RetireLine(ca.Compatibility); err != nil {
		a.ui.Warn("delete the unused compatibility-mode intermediate CA: %v", err)
		return
	}
	st.AddEvent(a.Now(), "compat-intermediate-retired", "", "no certificate uses compatibility mode")
	a.ui.OK("No certificate uses compatibility mode any more; its intermediate CA key was deleted.")
}

func describeScope(sc *pki.Scope) string {
	if sc == nil {
		return "nothing"
	}
	parts := append([]string{}, sc.DNS...)
	for _, p := range sc.IP {
		if p.Bits() == p.Addr().BitLen() {
			parts = append(parts, p.Addr().String())
		} else {
			parts = append(parts, p.String())
		}
	}
	return strings.Join(parts, ", ")
}
