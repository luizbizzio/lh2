// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/renewal"
	"github.com/luizbizzio/local-https/internal/state"
)

type caReport struct {
	Subject  string    `json:"subject"`
	SHA256   string    `json:"sha256"`
	NotAfter time.Time `json:"not_after"`
	// KeyOnline is nil when it could not be determined (not root).
	KeyOnline *bool    `json:"key_online,omitempty"`
	ScopeDNS  []string `json:"scope_dns,omitempty"`
	ScopeIP   []string `json:"scope_ip,omitempty"`
	// KeyBackup is the last verified backup holding the root key.
	KeyBackup *state.BackupRecord `json:"key_backup,omitempty"`
	OfflineAt time.Time           `json:"offline_since,omitzero"`
}

type certReport struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Constraints is "strict" or "compatibility" (standard profile).
	Constraints string    `json:"constraints,omitempty"`
	Serial      string    `json:"serial,omitempty"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	DaysLeft    int       `json:"days_left"`
	DNSNames    []string  `json:"dns_names,omitempty"`
	IPs         []string  `json:"ips,omitempty"`
	Outputs     []string  `json:"outputs,omitempty"`
	Due         bool      `json:"renewal_needed"`
	Reasons     []string  `json:"reasons,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	// LastDeploy is the time of the last successful deployment.
	LastDeploy   time.Time `json:"last_deploy,omitzero"`
	Interruption string    `json:"last_interruption,omitempty"`
	// Pending describes a staged or deferred deployment.
	Pending string `json:"pending,omitempty"`
}

type statusReport struct {
	Version      string    `json:"version"`
	Installed    bool      `json:"installed"`
	Profile      string    `json:"profile,omitempty"`
	Config       string    `json:"config,omitempty"`
	Hostname     string    `json:"hostname"`
	IPs          []string  `json:"ips"`
	Root         *caReport `json:"root_ca,omitempty"`
	Intermediate *caReport `json:"intermediate_ca,omitempty"`
	// SecurityMode describes strict or compatibility mode (ADR 0012) or
	// legacy-direct issuance.
	SecurityMode string `json:"security_mode,omitempty"`
	// HierarchyMove describes a move from the v1 root (ADR 0013).
	HierarchyMove string            `json:"hierarchy_move,omitempty"`
	Compat        *caReport         `json:"compatibility_intermediate_ca,omitempty"`
	Certificates  []certReport      `json:"certificates"`
	InstalledAt   time.Time         `json:"installed_at,omitzero"`
	LastRunAt     time.Time         `json:"last_run_at,omitzero"`
	LegacyState   map[string]string `json:"legacy_state,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
}

func (a *App) cmdStatus(*opts) int {
	now := a.Now()
	r := statusReport{Version: buildinfo.Version, Hostname: a.Hostname(), Certificates: []certReport{}}
	if addrs, err := a.addresses(); err == nil {
		for _, ad := range addrs {
			r.IPs = append(r.IPs, ad.IP.String())
		}
	}
	in := a.detect()
	r.Installed = in.kind != installNone
	if root, _, err := a.loadRoot(in); err == nil {
		r.Root = &caReport{Subject: root.Subject.CommonName, SHA256: pki.FingerprintColon(root), NotAfter: root.NotAfter}
	}
	switch {
	case in.kind == installV1:
		r.Profile = "v1 installation (not migrated yet)"
		if b, err := keystore.ReadFileSafe(a.Paths.LegacyStateEnv, 1<<16); err == nil {
			if env, err := state.ParseLegacyEnv(b); err == nil {
				r.LegacyState = map[string]string{}
				for _, k := range state.LegacyKeys {
					if v, ok := env.Get(k); ok {
						r.LegacyState[k] = v
					}
				}
			}
		}
	case in.kind == installV2 && in.err != nil:
		r.Warnings = append(r.Warnings, "configuration error: "+in.err.Error())
	case in.kind == installV2:
		a.statusV2(&r, in.cfg, now)
	}
	if a.ui.json {
		_ = a.ui.JSON(r)
		return ExitOK
	}
	a.printStatus(r)
	return ExitOK
}

func (a *App) statusV2(r *statusReport, cfg *config.Config, now time.Time) {
	r.Profile = string(cfg.Profile)
	r.Config = a.Paths.ConfigFile
	store := a.store()
	if r.Root != nil {
		if online, err := store.RootOnline(cfg.Profile); err == nil {
			r.Root.KeyOnline = &online
		}
	}
	var compatIssuer *pki.Issuer
	is, err := store.PublicIssuer(cfg)
	if err != nil {
		r.Warnings = append(r.Warnings, "issuer: "+err.Error())
	} else if is.Mode == pki.ModeIntermediate {
		ir := &caReport{Subject: is.Cert.Subject.CommonName, SHA256: pki.FingerprintColon(is.Cert), NotAfter: is.Cert.NotAfter}
		if is.Scope != nil {
			ir.ScopeDNS = is.Scope.DNS
			for _, p := range is.Scope.IP {
				ir.ScopeIP = append(ir.ScopeIP, p.String())
			}
		}
		r.Intermediate = ir
	}
	switch ids := cfg.CompatibilityIDs(); {
	case cfg.Profile != config.ProfileStandard:
		r.SecurityMode = "legacy-direct (migrated v1: the root signs certificates, no name constraints)"
	case len(ids) == 0:
		r.SecurityMode = "strict (critical name constraints)"
	default:
		r.SecurityMode = "strict, with compatibility mode (non-critical name constraints) for: " + strings.Join(ids, ", ")
	}
	if cfg.Profile == config.ProfileStandard && is != nil {
		if ci, err := store.PublicLineIssuer(cfg, ca.Compatibility, is.Root); err == nil {
			cr := &caReport{Subject: ci.Cert.Subject.CommonName, SHA256: pki.FingerprintColon(ci.Cert), NotAfter: ci.Cert.NotAfter}
			if ci.Scope != nil {
				cr.ScopeDNS = ci.Scope.DNS
				for _, p := range ci.Scope.IP {
					cr.ScopeIP = append(cr.ScopeIP, p.String())
				}
			}
			r.Compat = cr
			compatIssuer = ci
		} else if len(cfg.CompatibilityIDs()) > 0 {
			r.Warnings = append(r.Warnings, "compatibility mode is enabled but its intermediate CA does not exist yet; run local-https --renew")
		}
	}
	st, err := state.Load(a.Paths.StateFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			r.Warnings = append(r.Warnings, "state: "+err.Error())
		}
		st = state.New(now)
	}
	r.InstalledAt, r.LastRunAt = st.InstalledAt, st.LastRunAt
	switch mv := st.HierarchyMove; {
	case cfg.Profile == config.ProfileLegacyV1:
		if nr, err := store.LoadRoot(config.ProfileStandard); err == nil {
			r.HierarchyMove = "new hierarchy prepared (new root " + pki.FingerprintColon(nr) + "); install it on every device, then run: local-https --new-hierarchy activate"
		}
	case mv != nil && mv.ActivatedAt.IsZero():
		r.HierarchyMove = "activation did not finish; run: local-https --new-hierarchy activate"
		r.Warnings = append(r.Warnings, r.HierarchyMove)
	case mv != nil && mv.OldRootSHA256 != "":
		r.HierarchyMove = "moved from the v1 root on " + mv.ActivatedAt.UTC().Format("2006-01-02") + "; remove the v1 root (SHA-256 " + colonHex(mv.OldRootSHA256) + ") from your devices"
	}
	if r.Root != nil {
		r.Root.KeyBackup, r.Root.OfflineAt = st.RootBackup, st.RootOfflineAt
		if st.RootBackup == nil && r.Root.KeyOnline != nil && *r.Root.KeyOnline {
			r.Warnings = append(r.Warnings, "No verified backup of the Root CA key exists. Make one: local-https --backup-root")
		}
	}
	if r.Intermediate != nil && r.Root != nil && r.Root.KeyOnline != nil && !*r.Root.KeyOnline {
		if left := r.Intermediate.NotAfter.Sub(now); left < ca.IntermediateRenewBefore {
			r.Warnings = append(r.Warnings, fmt.Sprintf("The intermediate CA expires in %d days and the root key is offline: run local-https --renew-intermediate --root-backup FILE", int(left.Hours()/24)))
		}
	}
	e := &renewal.Engine{Paths: a.Paths, Cfg: cfg, State: st, Issuer: is, CompatIssuer: compatIssuer, Now: now, ReadOnly: true}
	host := a.discoverHost(context.Background(), false)
	for i := range cfg.Certificates {
		c := &cfg.Certificates[i]
		cr := certReport{ID: c.ID, Kind: string(c.Kind)}
		if cfg.Profile == config.ProfileStandard {
			cr.Constraints = config.ConstraintsStrict
			if c.Compatibility() {
				cr.Constraints = config.ConstraintsCompatibility
			}
		}
		for _, o := range c.Outputs {
			cr.Outputs = append(cr.Outputs, string(o.Format)+":"+o.Path)
		}
		if cs := st.Certificates[c.ID]; cs != nil {
			cr.Serial, cr.NotAfter, cr.DNSNames, cr.IPs = cs.Serial, cs.NotAfter, cs.DNSNames, cs.IPs
			cr.DaysLeft = int(cs.NotAfter.Sub(now).Hours() / 24)
			if ld := cs.LastDeploy; ld != nil {
				cr.LastDeploy = ld.At
				cr.Interruption = ld.Interruption
			}
		}
		if f := st.Failures[c.ID]; f != nil {
			cr.LastError = fmt.Sprintf("%s (attempt %d; next attempt after %s)", f.LastError, f.Count, f.NextAttemptAt.Format(time.RFC3339))
		}
		if txn := st.Journal[c.ID]; txn != nil {
			cr.Pending = txn.Phase
			if !txn.DeferredAt.IsZero() {
				cr.Pending = "waiting for the restart window " + cfg.Policy.RestartWindow
			}
		}
		if is != nil {
			d := e.Decide(c, host)
			cr.Due, cr.Reasons = d.Due, d.Reasons
		}
		r.Certificates = append(r.Certificates, cr)
	}
}

func (a *App) printStatus(r statusReport) {
	u := a.ui
	u.Println("")
	u.Println("==================== local-https status ====================")
	u.Section("Install")
	u.KV("Version", r.Version)
	if !r.Installed {
		u.KV("Installed", "no (run: local-https --install)")
	} else {
		u.KV("Installed", "yes")
		u.KV("Profile", r.Profile)
		if r.Config != "" {
			u.KV("Config", r.Config)
		}
	}
	u.Section("Host")
	u.KV("Hostname", r.Hostname)
	u.KV("IPs", strings.Join(r.IPs, " "))
	if r.Root != nil {
		u.Section("Root CA")
		u.KV("Subject", r.Root.Subject)
		u.KV("SHA-256", r.Root.SHA256)
		u.KV("Expires", r.Root.NotAfter.UTC().Format("2006-01-02"))
		switch {
		case r.Root.KeyOnline == nil:
			u.KV("Private key", "unknown (run as root to check)")
		case *r.Root.KeyOnline:
			u.KV("Private key", "ONLINE on this host")
		case !r.Root.OfflineAt.IsZero():
			u.KV("Private key", "OFFLINE since "+r.Root.OfflineAt.UTC().Format("2006-01-02"))
		default:
			u.KV("Private key", "OFFLINE (not on this host)")
		}
		if b := r.Root.KeyBackup; b != nil {
			u.KV("Key backup", "verified "+b.At.UTC().Format("2006-01-02")+" ("+b.Path+")")
		} else if r.Root.KeyOnline != nil {
			u.KV("Key backup", "none recorded")
		}
	}
	if r.Intermediate != nil {
		u.Section("Intermediate CA")
		u.KV("Subject", r.Intermediate.Subject)
		u.KV("Expires", r.Intermediate.NotAfter.UTC().Format("2006-01-02"))
		u.KV("Approved names", strings.Join(r.Intermediate.ScopeDNS, ", "))
		u.KV("Trusted networks", strings.Join(r.Intermediate.ScopeIP, ", "))
	}
	if r.Compat != nil {
		u.Section("Compatibility-mode intermediate CA (non-critical name constraints)")
		u.KV("Subject", r.Compat.Subject)
		u.KV("Expires", r.Compat.NotAfter.UTC().Format("2006-01-02"))
		u.KV("Names", strings.Join(r.Compat.ScopeDNS, ", "))
		u.KV("Addresses", strings.Join(r.Compat.ScopeIP, ", "))
	}
	if r.SecurityMode != "" {
		u.Section("Security mode")
		u.Println(r.SecurityMode)
		if r.HierarchyMove != "" {
			u.Println(r.HierarchyMove)
		}
	}
	if len(r.LegacyState) > 0 {
		u.Section("State (v1)")
		for _, k := range []string{"installed_at", "last_run_at", "domain", "applied_targets", "autorenew_method", "cert_renewed", "server_enddate_utc"} {
			if v, ok := r.LegacyState[k]; ok {
				u.KV(k, v)
			}
		}
	}
	if r.Profile != "" && r.Config != "" {
		u.Section("Certificates")
		if len(r.Certificates) == 0 {
			u.Println("- none configured (add one with: local-https --add-cert <id> ...)")
		}
		for _, c := range r.Certificates {
			exp := "not issued yet"
			if !c.NotAfter.IsZero() {
				exp = fmt.Sprintf("expires %s (%d days)", c.NotAfter.UTC().Format("2006-01-02"), c.DaysLeft)
			}
			mode := ""
			if c.Constraints == config.ConstraintsCompatibility {
				mode = ", compatibility mode"
			}
			u.Printf("- %s [%s%s]: %s\n", c.ID, c.Kind, mode, exp)
			if len(c.DNSNames)+len(c.IPs) > 0 {
				u.Printf("    names: %s\n", strings.Join(append(append([]string{}, c.DNSNames...), c.IPs...), ", "))
			}
			for _, o := range c.Outputs {
				u.Printf("    file: %s\n", o)
			}
			if c.Due {
				u.Printf("    renewal needed: %s\n", strings.Join(c.Reasons, "; "))
			}
			if c.LastError != "" {
				u.Printf("    last error: %s\n", c.LastError)
			}
		}
		u.Section("State")
		if !r.InstalledAt.IsZero() {
			u.KV("Installed at", r.InstalledAt.UTC().Format(time.RFC3339))
		}
		if !r.LastRunAt.IsZero() {
			u.KV("Last run at", r.LastRunAt.UTC().Format(time.RFC3339))
		} else {
			u.KV("Last run at", "never")
		}
	}
	for _, w := range r.Warnings {
		u.Warn("%s", w)
	}
	if r.Root != nil && r.Root.KeyOnline != nil && *r.Root.KeyOnline {
		u.Println("")
		u.Warn("%s", rootOnlineNotice)
	}
	u.Println("")
}

func (a *App) cmdList(*opts) int {
	in := a.detect()
	if in.kind != installV2 || in.err != nil {
		a.ui.Error("%v", firstErr(in.err, errNotInstalled))
		return ExitError
	}
	st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
	if err != nil {
		a.ui.Error("state %s: %v (see --doctor)", a.Paths.StateFile, err)
		return ExitError
	}
	type row struct {
		ID         string              `json:"id"`
		Kind       string              `json:"kind"`
		Services   []string            `json:"services,omitempty"`
		Mode       string              `json:"mode"` // strict, compatibility or legacy (no name constraints)
		NotAfter   time.Time           `json:"not_after,omitzero"`
		Names      []string            `json:"names,omitempty"`
		Outputs    int                 `json:"outputs"`
		LastDeploy *state.DeployResult `json:"last_deploy,omitempty"`
	}
	var rows []row
	for _, c := range in.cfg.Certificates {
		rw := row{ID: c.ID, Kind: string(c.Kind), Outputs: len(c.Outputs), Mode: config.ConstraintsStrict}
		for _, k := range serviceKinds(&c) {
			rw.Services = append(rw.Services, string(k))
		}
		switch {
		case in.cfg.Profile == config.ProfileLegacyV1 || c.Kind == config.KindLegacyV1:
			rw.Mode = "legacy"
		case c.Compatibility():
			rw.Mode = config.ConstraintsCompatibility
		}
		if cs := st.Certificates[c.ID]; cs != nil {
			rw.NotAfter = cs.NotAfter
			rw.Names = append(append(rw.Names, cs.DNSNames...), cs.IPs...)
			rw.LastDeploy = cs.LastDeploy
		}
		rows = append(rows, rw)
	}
	if a.ui.json {
		if rows == nil {
			rows = []row{}
		}
		_ = a.ui.JSON(rows)
		return ExitOK
	}
	if len(rows) == 0 {
		a.ui.Println("No certificates are configured.")
		return ExitOK
	}
	a.ui.Printf("%-16s %-16s %-13s %-11s %-16s %s\n", "ID", "SERVICE", "MODE", "EXPIRES", "LAST DEPLOY", "NAMES")
	for _, rw := range rows {
		exp := "-"
		if !rw.NotAfter.IsZero() {
			exp = rw.NotAfter.UTC().Format("2006-01-02")
		}
		svc := strings.Join(rw.Services, ",")
		if svc == "" {
			svc = rw.Kind
		}
		a.ui.Printf("%-16s %-16s %-13s %-11s %-16s %s\n", rw.ID, svc, rw.Mode, exp, deploySummary(rw.LastDeploy), strings.Join(rw.Names, ", "))
	}
	return ExitOK
}

// deploySummary is the LAST DEPLOY column of --list.
func deploySummary(d *state.DeployResult) string {
	switch {
	case d == nil:
		return "-"
	case d.RolledBack:
		return "rolled back"
	case !d.OK:
		return "failed"
	case d.HealthChecked:
		return "ok, served"
	}
	return "ok"
}
