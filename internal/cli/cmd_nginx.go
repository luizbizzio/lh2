// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"net"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/integrations/nginx"
	"github.com/luizbizzio/local-https/internal/platform"
)

// configureNginx detects Nginx and, with the user's approval (or
// LOCAL_HTTPS_AUTO_NGINX=1), issues its certificate and writes the snippet.
// Once a server block includes the snippet, it reloads Nginx and enables
// the health check if the certificate is served on loopback.
func (a *App) configureNginx(ctx context.Context, cfg *config.Config, svcs platform.Services) int {
	ng := nginx.Detect(ctx, a.Runner, svcs, nginxConfDir)
	if !ng.Present {
		return ExitOK
	}
	if cfg.Profile == config.ProfileLegacyV1 {
		a.ui.Info("Nginx detected. Migrated v1 installations do not configure it automatically; it can keep using %s and %s, or move to the new hierarchy first (local-https --new-hierarchy).",
			a.Paths.Legacy(platform.LegacyServerCert), a.Paths.Legacy(platform.LegacyServerKey))
		return ExitOK
	}
	var c *config.Certificate
	for i := range cfg.Certificates {
		if cfg.Certificates[i].Kind == config.KindNginx {
			c = &cfg.Certificates[i]
		}
	}
	if c == nil {
		a.ui.OK("Nginx detected.")
		apply := truthy(a.Getenv("LOCAL_HTTPS_AUTO_NGINX"))
		if a.ui.interactive {
			apply = a.ui.Confirm("Create a certificate for Nginx now? (server blocks are not changed)", false)
		}
		if !apply {
			if !a.ui.interactive {
				a.ui.Info("Nginx detected. Skipping (set LOCAL_HTTPS_AUTO_NGINX=1 or run local-https --configure).")
			}
			return ExitOK
		}
		id, err := a.addServiceCert(cfg, config.KindNginx, "")
		if err != nil {
			a.ui.Error("Nginx: %v", err)
			return ExitError
		}
		if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
			a.ui.Error("save config: %v", err)
			return ExitError
		}
		// Nginx does not use the files yet: write them without reloading.
		if code := a.renewOpts(cfg, renewArgs{only: []string{id}, skipKind: config.KindNginx}); code != ExitOK {
			return code
		}
		c = cfg.Find(id)
	}
	if _, err := nginx.WriteSnippet(ng.Snippet, nginx.SnippetContent(outputPath(c, config.FormatFullChain), outputPath(c, config.FormatKey))); err != nil {
		a.ui.Error("Nginx: %v", err)
		return ExitError
	}
	if !ng.Included {
		a.ui.Info("To use the certificate, add this line to each Nginx server block that should use it (next to \"listen 443 ssl;\"):")
		a.ui.Println("    include " + ng.Snippet + ";")
		a.ui.Info("Then run: local-https --configure")
		return ExitOK
	}
	if err := nginx.Reload(ctx, a.Runner, svcs, ng.Unit); err != nil {
		a.ui.Error("Nginx: %v", err)
		return ExitError
	}
	addr := firstNonEmpty(a.Getenv("LOCAL_HTTPS_NGINX_HEALTH"), "127.0.0.1:443")
	if _, _, err := net.SplitHostPort(addr); err != nil {
		a.ui.Error("LOCAL_HTTPS_NGINX_HEALTH must be host:port: %v", err)
		return ExitError
	}
	root, _, _ := a.loadRoot(installation{kind: installV2, cfg: cfg})
	leaf := a.currentLeaf(cfg, c.ID)
	if root == nil || leaf == nil {
		return ExitOK
	}
	if err := deploy.WaitForCertificate(ctx, addr, cfg.Identity.Domain, root, leaf, 500*time.Millisecond, 15*time.Second); err != nil {
		if c.Health != nil {
			c.Health = nil
			_ = cfg.Save(a.Paths.ConfigFile, a.PublicSpec)
		}
		a.ui.Warn("Nginx includes the snippet, but %s does not serve this certificate for %s (%v). Renewals still test and reload Nginx; to enable the health check, set LOCAL_HTTPS_NGINX_HEALTH=host:port and run local-https --configure.", addr, cfg.Identity.Domain, err)
		return ExitOK
	}
	if c.Health == nil || c.Health.Address != addr {
		c.Health = &config.Health{Address: addr}
		if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
			a.ui.Warn("save config: %v", err)
		}
	}
	a.ui.OK("Nginx serves the Local HTTPS certificate on %s; renewals test, reload and check it.", addr)
	return ExitOK
}
