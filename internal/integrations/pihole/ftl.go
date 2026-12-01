// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/platform"
)

// FTL deploys to the Pi-hole 6+ built-in web server.
//
// Verified upstream behaviour (pi-hole/FTL v6.9): webserver.tls.cert is a
// PEM file holding the certificate (chain) and private key, readable by
// the FTL user; changing it, or the file, takes effect only after an FTL
// restart; there is no reload signal. FTL is also the DNS server, so each
// restart briefly stops DNS for the network. This adapter therefore
// restarts only when the file or settings changed, checks that FTL can read
// the file first, measures the DNS gap, and is marked Disruptive so the
// engine can schedule it in the restart window.
type FTL struct {
	Runner   execx.Runner
	Services platform.Services
	// CertPath is the PEM FTL must use (bundle or v1 server.pem).
	CertPath string
	// ServerName is the name checked during the TLS health check.
	ServerName string
	// User is the account FTL runs as (default "pihole").
	User string
	// Unit is the service name (default "pihole-FTL").
	Unit string
	// DNSAddr is where the DNS gap is measured (default 127.0.0.1:53).
	DNSAddr string
	// HealthTimeout bounds waiting for HTTPS after a restart (default 120 s).
	HealthTimeout time.Duration
	// DNSTimeout bounds waiting for DNS after a restart (default 120 s).
	DNSTimeout time.Duration
	// CheckReadable verifies file access for User (default platform.ReadableBy).
	CheckReadable func(user, path string) error
}

func (f FTL) unit() string {
	if f.Unit != "" {
		return f.Unit
	}
	return "pihole-FTL"
}

func (f FTL) user() string {
	if f.User != "" {
		return f.User
	}
	return "pihole"
}

func (f FTL) Name() string     { return "Pi-hole FTL" }
func (f FTL) Disruptive() bool { return true }

func (f FTL) settings(ctx context.Context) (cert, validity string, err error) {
	if cert, err = ftlConfig(ctx, f.Runner, "webserver.tls.cert"); err != nil {
		return "", "", err
	}
	validity, err = ftlConfig(ctx, f.Runner, "webserver.tls.validity")
	return cert, validity, err
}

// Drift reports whether FTL points at another certificate or would
// regenerate ours (validity must be 0, as v1 set it).
func (f FTL) Drift(ctx context.Context) (bool, error) {
	cert, validity, err := f.settings(ctx)
	if err != nil {
		return false, err
	}
	return cert != f.CertPath || validity != "0", nil
}

func (f FTL) Snapshot(ctx context.Context) (map[string]string, error) {
	cert, validity, err := f.settings(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]string{"webserver.tls.cert": cert, "webserver.tls.validity": validity}, nil
}

func (f FTL) restart(ctx context.Context) (deploy.Report, error) {
	dnsAddr := f.DNSAddr
	if dnsAddr == "" {
		dnsAddr = "127.0.0.1:53"
	}
	start := time.Now()
	if err := f.Services.Restart(ctx, f.unit()); err != nil {
		// A failed restart may have left FTL stopped: report it as
		// attempted so a rollback restarts it again.
		return deploy.Report{Restarted: true}, err
	}
	rep := deploy.Report{Restarted: true}
	timeout := f.DNSTimeout
	if timeout == 0 {
		timeout = 120 * time.Second
	}
	gap, err := deploy.WaitForDNS(ctx, dnsAddr, "pi.hole", start, timeout)
	if err != nil {
		return rep, fmt.Errorf("DNS did not come back after restarting %s: %w", f.unit(), err)
	}
	rep.Interruption = fmt.Sprintf("DNS unavailable for at most %.1f s during the FTL restart", gap.Seconds())
	return rep, nil
}

// Apply points FTL at CertPath (with validity 0) and restarts it when the
// file or a setting changed. Before restarting, it checks that FTL's user
// can read the file: an unreadable file would make FTL drop HTTPS.
func (f FTL) Apply(ctx context.Context, filesChanged bool) (deploy.Report, error) {
	check := f.CheckReadable
	if check == nil {
		check = platform.ReadableBy
	}
	if err := check(f.user(), f.CertPath); err != nil {
		return deploy.Report{}, fmt.Errorf("Pi-hole FTL could not read %s: %w", f.CertPath, err)
	}
	cert, validity, err := f.settings(ctx)
	if err != nil {
		return deploy.Report{}, err
	}
	changed := false
	if cert != f.CertPath {
		if err := ftlSet(ctx, f.Runner, "webserver.tls.cert", f.CertPath); err != nil {
			return deploy.Report{}, err
		}
		changed = true
	}
	if validity != "0" {
		if err := ftlSet(ctx, f.Runner, "webserver.tls.validity", "0"); err != nil {
			return deploy.Report{}, err
		}
		changed = true
	}
	if !filesChanged && !changed {
		return deploy.Report{}, nil
	}
	return f.restart(ctx)
}

// Verify checks every HTTPS listener in webserver.port.
func (f FTL) Verify(ctx context.Context, want, root *x509.Certificate) error {
	spec, err := ftlConfig(ctx, f.Runner, "webserver.port")
	if err != nil {
		return err
	}
	eps, err := TLSEndpoints(spec)
	if err != nil {
		return err
	}
	if len(eps) == 0 {
		return ErrNoTLSPort
	}
	timeout := f.HealthTimeout
	if timeout == 0 {
		timeout = 120 * time.Second
	}
	var errs []error
	for _, ep := range eps {
		if err := deploy.WaitForCertificate(ctx, ep.Addr, f.ServerName, root, want, 2*time.Second, timeout); err != nil {
			errs = append(errs, err)
		}
	}
	// A listener that is unreachable on loopback because it is bound to a
	// specific address is not a failure if another listener verified.
	if len(errs) == len(eps) {
		return errors.Join(errs...)
	}
	return nil
}

// Restore puts back the previous settings and restarts FTL so it reads
// the restored file.
func (f FTL) Restore(ctx context.Context, s map[string]string) error {
	cert, validity, err := f.settings(ctx)
	if err != nil {
		return err
	}
	changed := false
	if v, ok := s["webserver.tls.cert"]; ok && v != cert {
		if err := ftlSet(ctx, f.Runner, "webserver.tls.cert", v); err != nil {
			return err
		}
		changed = true
	}
	if v, ok := s["webserver.tls.validity"]; ok && v != validity {
		if err := ftlSet(ctx, f.Runner, "webserver.tls.validity", v); err != nil {
			return err
		}
		changed = true
	}
	// FTL keeps serving what it loaded at its last start. If it was never
	// restarted with the new files and no setting changed, the restored
	// files match what it serves: restarting would only interrupt DNS.
	if !changed && !deploy.Applied(s) {
		return nil
	}
	_, err = f.restart(ctx)
	return err
}

// Revert sets FTL back to its own default certificate path, used by
// uninstall --purge-certs so FTL never points at a deleted file (v1 left it
// pointing there; FTL then fails to start HTTPS).
func (f FTL) Revert(ctx context.Context) error {
	if err := ftlSet(ctx, f.Runner, "webserver.tls.cert", "/etc/pihole/tls.pem"); err != nil {
		return err
	}
	if err := ftlSet(ctx, f.Runner, "webserver.tls.validity", "47"); err != nil {
		return err
	}
	_, err := f.restart(ctx)
	return err
}
