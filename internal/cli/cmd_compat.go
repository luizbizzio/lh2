// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/renewal"
	"github.com/luizbizzio/local-https/internal/state"
)

// envCompatibility is the explicit non-interactive approval of
// compatibility mode (ADR 0012).
const envCompatibility = "LOCAL_HTTPS_COMPATIBILITY_MODE"

// compatibilityExplanation is shown before compatibility mode is enabled.
func compatibilityExplanation(service, why string) string {
	b := &strings.Builder{}
	b.WriteString(service + " cannot load certificates from the strict intermediate CA")
	if why != "" {
		b.WriteString(" (" + why + ")")
	}
	b.WriteString(".\n")
	b.WriteString(`Its TLS library cannot parse critical name constraints (Mbed-TLS/mbedtls#8759).
Compatibility mode gives this service certificates from a SEPARATE intermediate
CA, under the same Root CA, whose name constraints are marked non-critical and
cover only this service's own DNS names (and their subdomains, as X.509
DNS constraints always do) and its single addresses. Every client tested
(Chrome, Edge, Firefox, Safari/WebKit; Windows, macOS, Linux) still enforces
them. Clients that do not implement name constraints at all would accept any
name from that intermediate if its key were ever stolen. Your other services
keep the strict intermediate. You can switch back later without touching your
devices: local-https --configure --strict-mode
Details: docs/security/compatibility-mode.md`)
	return b.String()
}

// approveCompatibility asks for (or reads) explicit approval of
// compatibility mode. It never approves on its own.
func (a *App) approveCompatibility(o *opts, service, why string) bool {
	a.ui.Println("")
	a.ui.Warn("%s", compatibilityExplanation(service, why))
	if o.has("--compatibility-mode") || truthy(a.Getenv(envCompatibility)) {
		a.ui.Info("Compatibility mode approved explicitly (--compatibility-mode or %s=1).", envCompatibility)
		return true
	}
	if a.ui.interactive {
		return a.ui.Confirm("Enable compatibility mode for "+service+"?", false)
	}
	a.ui.Info("Not enabling HTTPS for %s. To enable it, run again with --compatibility-mode (or %s=1).", service, envCompatibility)
	return false
}

// piholeNeedsCompatibility reports whether this Pi-hole FTL build cannot
// load strict chains, and why.
func (a *App) piholeNeedsCompatibility(ctx context.Context, pi pihole.Info) (bool, string) {
	lib, why := pihole.TLSLibrary(ctx, a.Runner, pi.FTLVersion)
	return lib == pihole.TLSMbed, why
}

// switchToStrict moves certificates from compatibility mode back to the
// strict intermediate, under the same root (devices need no change). The
// deployment happens now; a certificate whose service rejects the strict
// chain is rolled back and returned to compatibility mode.
func (a *App) switchToStrict(ctx context.Context, cfg *config.Config) int {
	ids := cfg.CompatibilityIDs()
	if len(ids) == 0 {
		a.ui.OK("Every certificate already uses strict mode.")
		return ExitOK
	}
	for _, id := range ids {
		if c := cfg.Find(id); c != nil && slices.Contains(serviceKinds(c), config.KindPiholeFTL) {
			pi, _ := pihole.Detect(ctx, a.Runner, nil)
			if need, why := a.piholeNeedsCompatibility(ctx, pi); need {
				a.ui.Warn("Pi-hole FTL still seems unable to load strict chains (%s). If it refuses the new certificate, it is rolled back and %s stays in compatibility mode.", why, id)
			}
		}
	}
	for _, id := range ids {
		cfg.Find(id).Constraints = ""
	}
	if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
		a.ui.Error("save config: %v", err)
		return ExitError
	}
	a.ui.Step("Moving %s to strict mode", strings.Join(ids, ", "))
	code := a.renew(cfg, ids, true, false)

	// Keep strict mode only where the strict certificate is now deployed.
	st, err := state.Load(a.Paths.StateFile)
	strictInter, ierr := a.store().CurrentIntermediate()
	var back []string
	for _, id := range ids {
		cs := (*state.CertState)(nil)
		if err == nil {
			cs = st.Certificates[id]
		}
		ok := err == nil && ierr == nil && cs != nil && cs.LastDeploy != nil && cs.LastDeploy.OK &&
			cs.IssuerSerial == serialOf(strictInter)
		if !ok {
			cfg.Find(id).Constraints = config.ConstraintsCompatibility
			back = append(back, id)
		}
	}
	if len(back) > 0 {
		if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
			a.ui.Error("save config: %v", err)
			return ExitError
		}
		a.ui.Warn("%s could not use the strict chain and stays in compatibility mode (its previous certificate is still deployed).", strings.Join(back, ", "))
		return ExitError
	}
	a.ui.OK("All certificates use strict mode.")
	// The compatibility intermediate is deleted by the renewal once nothing
	// uses it; run one more pass now so it happens immediately.
	if st, err := state.Load(a.Paths.StateFile); err == nil {
		a.retireUnusedCompatibility(cfg, st)
		_ = st.Save(a.Paths.StateFile, a.PublicSpec)
	}
	return code
}

func serialOf(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	return pki.SerialHex(c.SerialNumber)
}

// renewCompatibilityLine issues a new compatibility-mode intermediate with
// rootKey when certificates use compatibility mode (ADR 0012); it returns
// nil when none does. Its scope is recomputed from those certificates.
func (a *App) renewCompatibilityLine(cfg *config.Config, rootKey crypto.Signer, now time.Time) (*x509.Certificate, error) {
	if len(cfg.CompatibilityIDs()) == 0 {
		return nil, nil
	}
	store := a.store()
	strict, err := store.PublicIssuer(cfg)
	if err != nil {
		return nil, err
	}
	host := a.discoverHost(context.Background(), cfg.Identity.Tailscale)
	scope, err := renewal.CompatibilityScope(cfg, host, strict.Scope)
	if err != nil {
		return nil, err
	}
	n, err := store.RenewLine(cfg, ca.Compatibility, scope, rootKey, now)
	if err != nil {
		return nil, fmt.Errorf("renew the compatibility-mode intermediate CA: %w", err)
	}
	_ = store.PruneLine(ca.Compatibility)
	a.ui.OK("New compatibility-mode intermediate CA issued (expires %s; covers %s).", n.NotAfter.UTC().Format("2006-01-02"), describeScope(scopeOf(n)))
	return n, nil
}

func scopeOf(c *x509.Certificate) *pki.Scope {
	sc, ok := pki.ScopeFromCertificate(c)
	if !ok {
		return nil
	}
	return &sc
}
