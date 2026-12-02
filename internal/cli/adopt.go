// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/integrations/technitium"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/migration"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/state"
)

// legacyServerName returns a name v1's server certificate is valid for (its
// first DNS name, else its first IP address), or "".
func legacyServerName(path string) string {
	b, err := keystore.ReadFileSafe(path, 1<<20)
	if err != nil {
		return ""
	}
	c, err := formats.ParseCertificate(b)
	if err != nil {
		return ""
	}
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	if len(c.IPAddresses) > 0 {
		return c.IPAddresses[0].String()
	}
	return ""
}

// usedServices finds the integrations a v1 installation actually deployed
// to, from evidence rather than mere presence, so adoption never starts
// managing a service v1 did not manage.
func (a *App) usedServices(ctx context.Context, root *x509.Certificate) []config.Kind {
	var out []config.Kind
	svcs := platform.Services{Runner: a.Runner}
	pem := a.Paths.Legacy(platform.LegacyServerPEM)
	if info, err := pihole.Detect(ctx, a.Runner, func() bool { return svcs.IsActive(ctx, "lighttpd") }); err == nil && info.Present {
		switch info.Stack {
		case pihole.StackFTL:
			if info.TLSCert == pem {
				out = append(out, config.KindPiholeFTL)
			}
		case pihole.StackLighttpd:
			if b, err := keystore.ReadFileSafe(lighttpdConfig, 1<<20); err == nil && strings.Contains(string(b), pihole.BeginMarker) {
				out = append(out, config.KindLighttpd)
			}
		}
	}
	tech := technitium.Detect(ctx, svcs, a.unitDir())
	if tech.Present {
		used := tech.Dropin != ""
		if !used && tech.TLSAddr != "" && root != nil {
			// Evidence that Technitium serves v1's certificate: a handshake
			// fully verified against the v1 root, by a name from v1's own
			// server certificate.
			if name := legacyServerName(a.Paths.Legacy(platform.LegacyServerCert)); name != "" {
				if _, err := deploy.CheckTLS(ctx, tech.TLSAddr, name, root); err == nil {
					used = true
				}
			}
		}
		if used {
			out = append(out, config.KindTechnitium)
		}
	}
	return out
}

// adoptV1 converts a v1 installation in place (non-destructively). With
// dry it only prints what would happen.
func (a *App) adoptV1(ctx context.Context, dry bool) (*config.Config, error) {
	now := a.Now()
	f, err := migration.Inspect(a.Paths, now, a.unitDir())
	if err != nil {
		return nil, err
	}
	a.ui.Step("Local HTTPS 1.x installation found; adopting it without changing it")
	for _, line := range f.Summary() {
		a.ui.KV("Keep", line)
	}
	for _, n := range f.Notes {
		a.ui.Verbose("%s", n)
	}
	services := a.usedServices(ctx, f.Root)
	var names []string
	for _, s := range services {
		names = append(names, string(s))
	}
	a.ui.KV("Services using the certificate", firstNonEmpty(strings.Join(names, ", "), "none detected"))
	if dry {
		if len(f.Problems) > 0 {
			return nil, fmt.Errorf("%w: %s", migration.ErrBlocked, strings.Join(f.Problems, "; "))
		}
		a.ui.Info("Dry run: the installation would be adopted; nothing was changed.")
		return nil, nil
	}
	res, err := migration.Adopt(f, migration.Options{
		Paths: a.Paths, Now: now, Hostname: a.Hostname(), UnitDir: a.unitDir(), Services: services,
		PrivateSpec: a.PrivateSpec, PublicSpec: a.PublicSpec, DirSpec: a.DirSpec, OpenDirSpec: a.OpenDirSpec,
		LookupGroup: func(name string) (int, bool) {
			_, gid, err := platform.LookupIDs("", name)
			return gid, err == nil
		},
	})
	if err != nil {
		return nil, err
	}
	for _, n := range res.Notes {
		a.ui.Warn("%s", n)
	}
	a.ui.OK("Adopted. Pre-migration snapshot: %s", res.SnapshotDir)
	a.writeLegacyEnv(res.Config, res.State, false, now)
	return res.Config, nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// writeLegacyEnv keeps v1's state.env and installed marker up to date for
// migrated installations, so scripts that read them keep working.
func (a *App) writeLegacyEnv(cfg *config.Config, st *state.State, renewed bool, now time.Time) {
	// Also after a move to the new hierarchy: the v1 file set (and the
	// scripts reading state.env) stays.
	if c := cfg.Find(migration.LegacyCertID); c == nil || c.Kind != config.KindLegacyV1 {
		return
	}
	vals := map[string]string{}
	if b, err := keystore.ReadFileSafe(a.Paths.LegacyStateEnv, state.MaxLegacyEnvSize); err == nil {
		if env, err := state.ParseLegacyEnv(b); err == nil {
			for _, k := range state.LegacyKeys {
				if v, ok := env.Get(k); ok {
					vals[k] = v
				}
			}
		}
	}
	isoLocal := func(t time.Time) string { return t.Local().Format("2006-01-02T15:04:05-07:00") }
	if vals["installed_at"] == "" {
		vals["installed_at"] = isoLocal(st.InstalledAt)
	}
	vals["last_run_at"] = isoLocal(now)
	vals["hostname"] = a.Hostname()
	vals["domain"] = cfg.Identity.Domain
	var hasPi, hasTech bool
	for _, c := range cfg.Certificates {
		for _, k := range serviceKinds(&c) {
			hasPi = hasPi || k == config.KindPiholeFTL || k == config.KindLighttpd
			hasTech = hasTech || k == config.KindTechnitium
		}
	}
	vals["applied_targets"] = map[[2]bool]string{{true, true}: "pihole+technitium", {true, false}: "pihole", {false, true}: "technitium", {false, false}: "none"}[[2]bool{hasPi, hasTech}]
	vals["autorenew_method"] = firstNonEmpty(cfg.Scheduler.Method, vals["autorenew_method"], "none")
	vals["pihole_detected"] = map[bool]string{true: "1", false: "0"}[hasPi]
	vals["technitium_detected"] = map[bool]string{true: "1", false: "0"}[hasTech]
	if _, err := a.Runner.LookPath("tailscale"); err == nil {
		vals["tailscale_detected"] = "yes"
	} else {
		vals["tailscale_detected"] = "no"
	}
	if root, _, err := a.loadRoot(installation{kind: installV2, cfg: cfg}); err == nil {
		vals["rootca_fingerprint_sha256"] = pki.FingerprintColon(root)
	}
	if cs := st.Certificates[migration.LegacyCertID]; cs != nil {
		end := cs.NotAfter.UTC()
		vals["server_enddate_raw"] = end.Format("Jan _2 15:04:05 2006") + " GMT"
		vals["server_enddate_epoch"] = fmt.Sprint(end.Unix())
		vals["server_enddate_utc"] = end.Format("2006-01-02T15:04:05Z")
	}
	vals["cert_renewed"] = map[bool]string{true: "1", false: "0"}[renewed]
	b, err := state.FormatLegacyEnv(vals)
	if err != nil {
		a.ui.Warn("state.env: %v", err)
		return
	}
	if err := keystore.WriteFileAtomic(a.Paths.LegacyStateEnv, b, a.PublicSpec); err != nil {
		a.ui.Warn("state.env: %v", err)
	}
	if _, err := os.Lstat(a.Paths.InstallMarker); os.IsNotExist(err) {
		_ = keystore.WriteFileAtomic(a.Paths.InstallMarker, nil, a.PublicSpec)
	}
}
