// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/lock"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/renewal"
	"github.com/luizbizzio/local-https/internal/state"
)

type engineLog struct{ u *ui }

func (l engineLog) Info(m string) { l.u.Info("%s", m) }
func (l engineLog) Warn(m string) { l.u.Warn("%s", m) }

func (a *App) cmdRenew(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	in := a.detect()
	switch {
	case in.kind == installNone:
		a.ui.Error("%v", errNotInstalled)
		return ExitError
	case in.kind == installV1:
		a.ui.Error("A Local HTTPS 1.x installation was found. This development build cannot renew it yet (migration arrives in Phase 2). Your v1 files were not changed.")
		return ExitError
	case in.err != nil:
		a.ui.Error("%v", in.err)
		return ExitError
	}
	cfg := in.cfg
	if v := o.value("--domain"); v != "" {
		domain, _, err := a.resolveDomain(context.Background(), o, "")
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
	return a.renew(cfg, only, o.has("--force-renew"), o.has("--dry-run"))
}

// renew runs the engine under the global lock and saves state.
func (a *App) renew(cfg *config.Config, only []string, force, dry bool) int {
	ctx := context.Background()
	if err := keystore.EnsureDir(a.Paths.StateDir, a.OpenDirSpec); err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	l, err := lock.Acquire(a.Paths.LockFile)
	if errors.Is(err, lock.ErrLocked) {
		a.ui.Warn("Another local-https run is in progress; nothing to do.")
		return ExitOK
	}
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	defer l.Release()

	now := a.Now()
	st, err := state.LoadOrNew(a.Paths.StateFile, now)
	if err != nil {
		a.ui.Error("state: %v", err)
		return ExitError
	}
	is, ist, err := a.store().Issuer(cfg, now, !dry)
	if err != nil {
		a.ui.Error("issuer: %v", err)
		return ExitError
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
	e := &renewal.Engine{
		Paths: a.Paths, Cfg: cfg, State: st, Issuer: is, Now: now, Force: force, DryRun: dry,
		Runner: a.Runner, Getenv: a.Getenv, Log: engineLog{a.ui},
		PrivateSpec: a.PrivateSpec, PublicSpec: a.PublicSpec, DirSpec: a.DirSpec,
		OutputSpecHook: a.OutputSpecHook,
	}
	results, err := e.Run(ctx, host, only)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	code := ExitOK
	if len(cfg.Certificates) == 0 {
		a.ui.Info("No certificates are configured yet. Add one with: local-https --add-cert <id> --out <format>:<path>")
	}
	for _, r := range results {
		d := r.Decision
		for _, s := range d.Desired.Skipped {
			a.ui.Warn("%s: %s", d.ID, s)
		}
		switch {
		case r.Err != nil:
			a.ui.Fail("%s: %v", d.ID, r.Err)
			code = ExitError
		case dry && d.Due:
			a.ui.Info("%s: would renew (%s)", d.ID, strings.Join(d.Reasons, "; "))
		case dry:
			a.ui.OK("%s: no renewal needed", d.ID)
		case r.Issued:
			a.ui.OK("%s: certificate issued (%s), expires %s", d.ID, strings.Join(d.Reasons, "; "), r.NotAfter.UTC().Format("2006-01-02"))
		case len(r.ChangedOutputs) > 0:
			a.ui.OK("%s: %d deployed file(s) repaired", d.ID, len(r.ChangedOutputs))
		default:
			a.ui.OK("%s: still valid until %s. No renewal needed.", d.ID, r.NotAfter.UTC().Format("2006-01-02"))
		}
		for _, p := range r.ChangedOutputs {
			a.ui.Verbose("  wrote %s", p)
		}
		for _, rep := range r.Reports {
			a.ui.Info("%s: %s", d.ID, rep)
		}
	}
	if dry {
		a.ui.Info("Dry run: nothing was changed.")
		return code
	}
	if err := st.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
		a.ui.Error("save state: %v", err)
		return ExitError
	}
	return code
}

func (a *App) cmdCheck(*opts) int {
	in := a.detect()
	switch {
	case in.kind == installNone:
		a.ui.Error("%v", errNotInstalled)
		return ExitError
	case in.kind == installV1 || (in.cfg != nil && in.cfg.Profile == config.ProfileLegacyV1 && len(in.cfg.Certificates) == 0):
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
