// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/renewal"
)

// discoverHost reads the host identity. Tailscale is optional: a missing or
// logged-out Tailscale is not an error.
func (a *App) discoverHost(ctx context.Context, wantTailscale bool) renewal.Host {
	h := renewal.Host{Hostname: a.Hostname()}
	addrs, err := a.addresses()
	if err != nil {
		a.ui.Warn("Could not list network addresses: %v", err)
	}
	h.Addrs = addrs
	if wantTailscale {
		ts, err := discovery.DetectTailscale(ctx, a.Runner)
		switch {
		case err == nil:
			h.Tailscale = &ts
			a.ui.Verbose("Tailscale DNS: %s", ts.FQDN)
		case errors.Is(err, discovery.ErrNoTailscale):
			a.ui.Verbose("Tailscale not installed.")
		default:
			a.ui.Verbose("Tailscale present but no DNS name: %v", err)
		}
	}
	return h
}

// piholeDomain reads Pi-hole's webserver.domain through the official CLI,
// as v1 did first (local-https.sh:193-216). The TOML fallback is not used.
func (a *App) piholeDomain(ctx context.Context) (string, bool) {
	if _, err := a.Runner.LookPath("pihole"); err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res, err := a.Runner.Run(ctx, "pihole-FTL", "--config", "webserver.domain")
	if err != nil {
		return "", true
	}
	line := strings.TrimSpace(strings.SplitN(string(res.Stdout), "\n", 2)[0])
	d, err := pki.NormalizeDNSName(line)
	if err != nil {
		return "", true
	}
	return d, true
}

// resolveDomain applies v1's precedence (local-https.sh:218-246):
// --domain > LOCAL_HTTPS_DOMAIN > saved config > Pi-hole webserver.domain >
// default. New installations without Pi-hole default to
// <hostname>.home.arpa (RFC 8375) instead of pi.hole; with Pi-hole the
// default stays pi.hole.
func (a *App) resolveDomain(ctx context.Context, o *opts, saved string) (domain string, source string, err error) {
	if v := o.value("--domain"); v != "" {
		d, err := pki.NormalizeDNSName(v)
		if err != nil {
			return "", "", invalidDomain(v)
		}
		return d, "--domain", nil
	}
	if v := a.Getenv("LOCAL_HTTPS_DOMAIN"); v != "" {
		d, err := pki.NormalizeDNSName(v)
		if err != nil {
			return "", "", invalidDomain(v)
		}
		return d, "LOCAL_HTTPS_DOMAIN", nil
	}
	if saved != "" {
		if d, err := pki.NormalizeDNSName(saved); err == nil {
			return d, "saved configuration", nil
		}
	}
	d, present := a.piholeDomain(ctx)
	if d != "" {
		return d, "Pi-hole webserver.domain", nil
	}
	if present {
		return "pi.hole", "Pi-hole default", nil
	}
	host, _ := pki.NormalizeDNSName(strings.SplitN(a.Hostname(), ".", 2)[0])
	if host == "" {
		host = "localhost"
	}
	return host + ".home.arpa", "default", nil
}

func invalidDomain(v string) error {
	return errors.New("invalid domain: " + v + ". Use a DNS name like pi.hole, home.lan, or dns.home. Labels must start and end with a letter or digit.")
}

// scopeNames lists the names approved for the intermediate at install time.
func scopeNames(cfg *config.Config, h renewal.Host) []string {
	names := []string{}
	if host, err := pki.NormalizeDNSName(h.Hostname); err == nil && host != cfg.Identity.Domain {
		names = append(names, host)
	}
	if ts := h.Tailscale; ts != nil && cfg.Identity.Tailscale {
		if ts.Suffix != "" {
			names = append(names, ts.Suffix)
		}
		if ts.Short != "" {
			names = append(names, ts.Short)
		}
	}
	return names
}

func (a *App) addresses() ([]discovery.Addr, error) {
	if a.Addresses != nil {
		return a.Addresses()
	}
	return discovery.Addresses()
}
