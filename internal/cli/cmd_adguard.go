// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/integrations/adguard"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
)

// prepareAdGuard detects AdGuard Home and, with the user's approval (or
// LOCAL_HTTPS_AUTO_ADGUARD=1), adds its certificate. It returns the
// certificate ID to configure, or "".
func (a *App) prepareAdGuard(ctx context.Context, cfg *config.Config, svcs platform.Services) (string, error) {
	ag := adguard.Detect(ctx, svcs)
	switch {
	case !ag.Present:
		return "", nil
	case ag.Snap:
		a.ui.Warn("AdGuard Home (snap) detected. The snap cannot read certificate files outside its own directory, so Local HTTPS does not configure it. See docs/integrations/adguard-home.md.")
		return "", nil
	case cfg.Profile == config.ProfileLegacyV1:
		a.ui.Info("AdGuard Home detected. Migrated v1 installations do not configure it automatically; move to the new hierarchy first (local-https --new-hierarchy).")
		return "", nil
	case hasService(cfg, config.KindAdGuard):
		a.ui.OK("AdGuard Home already uses Local HTTPS.")
		return "", nil
	}
	a.ui.OK("AdGuard Home detected (%s).", ag.ConfigFile)
	apply := truthy(a.Getenv("LOCAL_HTTPS_AUTO_ADGUARD"))
	if a.ui.interactive {
		apply = a.ui.Confirm("Apply HTTPS to AdGuard Home now?", false)
	}
	if !apply {
		if a.ui.interactive {
			a.ui.Info("Skipping AdGuard Home.")
		} else {
			a.ui.Info("AdGuard Home detected. Skipping automatic configuration (set LOCAL_HTTPS_AUTO_ADGUARD=1 or run local-https --configure).")
		}
		return "", nil
	}
	return a.addServiceCert(cfg, config.KindAdGuard, "")
}

func (a *App) adguardCredentials() (string, secret.Value, error) {
	user := a.Getenv("LOCAL_HTTPS_ADGUARD_USER")
	pass := secret.FromString(a.Getenv("LOCAL_HTTPS_ADGUARD_PASS"))
	if pass.IsZero() {
		if f := a.Getenv("LOCAL_HTTPS_ADGUARD_PASS_FILE"); f != "" {
			b, err := keystore.ReadFileSafe(f, 4096)
			if err != nil {
				return "", secret.Value{}, fmt.Errorf("LOCAL_HTTPS_ADGUARD_PASS_FILE: %w", err)
			}
			pass = secret.FromString(strings.TrimRight(string(b), "\r\n"))
			secret.Wipe(b)
		}
	}
	if a.ui.interactive {
		user = a.ui.Ask("AdGuard Home username", user)
		if pass.IsZero() {
			pass = a.readSecret("AdGuard Home password (hidden, required): ")
		}
	}
	if user == "" || pass.IsZero() {
		return "", secret.Value{}, fmt.Errorf("AdGuard Home credentials are required: set LOCAL_HTTPS_ADGUARD_USER and LOCAL_HTTPS_ADGUARD_PASS (or LOCAL_HTTPS_ADGUARD_PASS_FILE)")
	}
	return user, pass, nil
}

// configureAdGuardAPI writes the key and certificate, then points AdGuard
// Home at them through its API (which validates the pair and persists the
// setting), and verifies that the new certificate is served. If AdGuard
// Home refuses, its previous TLS settings are put back.
func (a *App) configureAdGuardAPI(ctx context.Context, cfg *config.Config, id string) int {
	ag := adguard.Detect(ctx, platform.Services{Runner: a.Runner})
	if ag.ConfigErr != nil {
		a.ui.Error("AdGuard Home: %v", ag.ConfigErr)
		return ExitError
	}
	base := firstNonEmpty(a.Getenv("LOCAL_HTTPS_ADGUARD_URL"), ag.APIURL)
	if base == "" {
		a.ui.Error("AdGuard Home's web interface is not bound to a loopback address; set LOCAL_HTTPS_ADGUARD_URL (for example http://127.0.0.1:3000)")
		return ExitError
	}
	user, pass, err := a.adguardCredentials()
	if err != nil {
		if !a.ui.interactive {
			a.ui.Warn("AdGuard Home detected but not configured: %v. Run local-https --configure later.", err)
			return ExitOK
		}
		a.ui.Error("%v", err)
		return ExitError
	}
	defer pass.Destroy()
	var client *adguard.Client
	var before adguard.TLS
	for try := 1; ; try++ {
		client, err = adguard.NewClient(base, user, pass)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		before, err = client.Status(ctx)
		if err == nil {
			break
		}
		if !a.ui.interactive || try >= 5 {
			a.ui.Error("AdGuard Home: %v", err)
			return ExitError
		}
		a.ui.Fail("AdGuard Home: %v (try %d/5)", err, try)
		pass.Destroy()
		pass = a.readSecret("AdGuard Home password (hidden, required): ")
	}

	port := 0
	if !before.Enabled() || before.HTTPSPort() <= 0 {
		port = 443
		if v := a.Getenv("LOCAL_HTTPS_ADGUARD_HTTPS_PORT"); v != "" {
			if port, err = strconv.Atoi(v); err != nil || port <= 0 || port > 65535 {
				a.ui.Error("LOCAL_HTTPS_ADGUARD_HTTPS_PORT must be a port number")
				return ExitError
			}
		}
		if adguard.PortInUse(port) {
			a.ui.Error("port %d is already in use on this host; choose AdGuard Home's HTTPS port with LOCAL_HTTPS_ADGUARD_HTTPS_PORT", port)
			return ExitError
		}
	}

	// Write the files first: AdGuard Home validates them when settings change.
	if code := a.renewOpts(cfg, renewArgs{only: []string{id}, skipKind: config.KindAdGuard}); code != ExitOK {
		return code
	}
	c := cfg.Find(id)
	settings := before.WithFiles(outputPath(c, config.FormatFullChain), outputPath(c, config.FormatKey), cfg.Identity.Domain, port)
	var after adguard.TLS
	gap, dnsBefore, dnsAfter := measureDNSDuring(ctx, "127.0.0.1:53", func() { after, err = client.Configure(ctx, settings) })
	if err != nil {
		a.ui.Error("%v", err)
		if _, rerr := client.Configure(ctx, before.Restorable()); rerr != nil {
			a.ui.Error("AdGuard Home: restoring its previous TLS settings failed too: %v", rerr)
		} else {
			a.ui.Info("AdGuard Home's previous TLS settings were restored.")
		}
		return ExitError
	}
	a.ui.OK("AdGuard Home TLS settings applied.")
	switch {
	case !dnsBefore:
	case !dnsAfter:
		a.ui.Warn("DNS on 127.0.0.1:53 did not answer within 5 s after AdGuard Home applied the settings.")
	case gap > 0:
		a.ui.Info("DNS unavailable for at most %.1f s while AdGuard Home applied the settings.", gap.Seconds())
	default:
		a.ui.Info("DNS answered throughout.")
	}
	addr := "127.0.0.1:" + strconv.Itoa(after.HTTPSPort())
	c.Health = &config.Health{Address: addr}
	if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
		a.ui.Warn("save config: %v", err)
	}
	root, _, _ := a.loadRoot(installation{kind: installV2, cfg: cfg})
	if leaf := a.currentLeaf(cfg, id); leaf != nil && root != nil {
		if err := deploy.WaitForCertificate(ctx, addr, cfg.Identity.Domain, root, leaf, time.Second, 60*time.Second); err != nil {
			a.ui.Warn("AdGuard Home does not serve the new certificate yet: %v", err)
		} else {
			a.ui.OK("AdGuard Home serves the Local HTTPS certificate on %s.", addr)
		}
	}
	a.ui.Info("On renew, local-https updates %s and %s; AdGuard Home reloads them by itself.", outputPath(c, config.FormatKey), outputPath(c, config.FormatFullChain))
	return ExitOK
}

// measureDNSDuring probes DNS on addr while fn runs and for 5 s after it,
// and returns the longest outage seen (an upper bound), whether DNS
// answered before, and whether it answered at the end.
func measureDNSDuring(ctx context.Context, addr string, fn func()) (gap time.Duration, before, after bool) {
	m := &deploy.OutageMeter{Addr: addr, Name: "localhost"}
	m.Probe(ctx)
	before = m.Up
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var end time.Time
		for {
			select {
			case <-stop:
				if end.IsZero() {
					end = time.Now().Add(5 * time.Second)
				}
			default:
			}
			if !end.IsZero() && time.Now().After(end) {
				return
			}
			m.Probe(ctx)
			time.Sleep(100 * time.Millisecond)
		}
	}()
	fn()
	close(stop)
	<-done
	return m.Max, before, m.Up
}
