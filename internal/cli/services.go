// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/x509"
	"os"
	"slices"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/integrations/adguard"
	"github.com/luizbizzio/local-https/internal/integrations/nginx"
	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/integrations/technitium"
	"github.com/luizbizzio/local-https/internal/platform"
)

// Linux locations of the services we integrate with.
const (
	lighttpdConfig   = "/etc/lighttpd/lighttpd.conf"
	lighttpdOpenSSL  = "/usr/lib/lighttpd/mod_openssl.so"
	defaultUnitDir   = "/etc/systemd/system"
	technitiumTLSDef = "127.0.0.1:53443"
	nginxConfDir     = "/etc/nginx"
)

func (a *App) unitDir() string {
	if a.UnitDir != "" {
		return a.UnitDir
	}
	return defaultUnitDir
}

// serviceKinds lists the integrations a certificate feeds.
func serviceKinds(c *config.Certificate) []config.Kind {
	switch c.Kind {
	case config.KindPiholeFTL, config.KindLighttpd, config.KindTechnitium, config.KindAdGuard, config.KindNginx:
		return []config.Kind{c.Kind}
	}
	return c.Services
}

func outputPath(c *config.Certificate, formats ...config.OutputFormat) string {
	for _, o := range c.Outputs {
		if slices.Contains(formats, o.Format) {
			return o.Path
		}
	}
	return ""
}

// serviceBuilder returns the deploy.Service list for each certificate.
func (a *App) serviceBuilder(ctx context.Context, cfg *config.Config) func(c *config.Certificate) []deploy.Service {
	svcs := platform.Services{Runner: a.Runner}
	var techInfo *technitium.Info
	tech := func() technitium.Info {
		if techInfo == nil {
			in := technitium.Detect(ctx, svcs, a.unitDir())
			techInfo = &in
		}
		return *techInfo
	}
	var agInfo *adguard.Info
	ag := func() adguard.Info {
		if agInfo == nil {
			in := adguard.Detect(ctx, svcs)
			agInfo = &in
		}
		return *agInfo
	}
	var rootCert *x509.Certificate
	rootLoaded := false
	root := func() *x509.Certificate {
		if !rootLoaded {
			rootLoaded = true
			rootCert, _, _ = a.loadRoot(installation{kind: installV2, cfg: cfg})
		}
		return rootCert
	}
	logf := func(m string) { a.ui.Info("%s", m) }
	return func(c *config.Certificate) []deploy.Service {
		var out []deploy.Service
		for _, k := range serviceKinds(c) {
			switch k {
			case config.KindPiholeFTL:
				out = append(out, pihole.FTL{Runner: a.Runner, Services: svcs, Root: root(),
					CertPath: outputPath(c, config.FormatLegacyPEM, config.FormatBundle), ServerName: cfg.Identity.Domain})
			case config.KindLighttpd:
				out = append(out, pihole.Lighttpd{Runner: a.Runner, Services: svcs, ConfigFile: lighttpdConfig,
					PEMPath: outputPath(c, config.FormatLegacyPEM, config.FormatBundle), PreferredHost: cfg.Identity.Domain,
					ServerName: cfg.Identity.Domain, ModuleCheck: func() bool { _, err := os.Stat(lighttpdOpenSSL); return err == nil }})
			case config.KindTechnitium:
				in := tech()
				pfx := outputPath(c, config.FormatPFX)
				addr := in.TLSAddr
				if c.Health != nil && c.Health.Address != "" {
					addr = c.Health.Address
				}
				out = append(out, technitium.Service{Services: svcs, Unit: in.Unit, Addr: addr, ServerName: cfg.Identity.Domain,
					RestartOnDeploy: in.NeedsRestartOnDeploy(pfx), Log: logf})
			case config.KindAdGuard:
				s := adguard.Service{Services: svcs, Unit: ag().Unit, ServerName: cfg.Identity.Domain, Log: logf}
				if c.Health != nil {
					s.Addr = c.Health.Address
				}
				out = append(out, s)
			case config.KindNginx:
				s := nginx.Service{Runner: a.Runner, Services: svcs, ServerName: cfg.Identity.Domain}
				if load, err := svcs.Show(ctx, "nginx.service", "LoadState"); err == nil && load == "loaded" {
					s.Unit = "nginx.service"
				}
				if c.Health != nil {
					s.Addr = c.Health.Address
				}
				out = append(out, s)
			}
		}
		if c.Kind == config.KindManual && (len(c.Reload) > 0 || c.Health != nil) {
			cs := deploy.CommandService{Runner: a.Runner, Argv: c.Reload}
			if c.Health != nil {
				cs.HealthAddr, cs.ServerName = c.Health.Address, c.Health.ServerName
				if cs.ServerName == "" {
					cs.ServerName = cfg.Identity.Domain
				}
			}
			out = append(out, cs)
		}
		return out
	}
}
