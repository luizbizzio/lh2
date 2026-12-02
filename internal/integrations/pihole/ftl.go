// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
)

// FTL deploys to the Pi-hole 6+ built-in web server.
//
// Verified upstream behaviour (pi-hole/FTL v6.9): webserver.tls.cert is a
// PEM file holding the certificate (chain) and private key, readable by
// the FTL user. Changing webserver.tls.cert or webserver.tls.validity with
// "pihole-FTL --config" makes the running FTL restart itself in place
// within seconds and load the file (observed in CI). A new file at the same
// path is loaded only after a service restart; there is no reload signal.
// A "systemctl restart" right after FTL's own restart was measured to take
// about 60 s (the stop hangs), so it is avoided: after a setting change
// this adapter waits for FTL to serve the new certificate and restarts the
// service only as a fallback. FTL is also the DNS server, so every restart
// briefly stops DNS; the gap is measured and reported. FTL is restarted
// only when the file or settings changed, FTL's user must be able to read
// the file first, and the adapter is Disruptive so the engine can schedule
// it in the restart window.
type FTL struct {
	Runner   execx.Runner
	Services platform.Services
	// CertPath is the PEM FTL must use (bundle or v1 server.pem).
	CertPath string
	// ServerName is the name checked during the TLS health check.
	ServerName string
	// Root is the trust anchor used to recognise the new certificate while
	// FTL restarts itself. Every handshake is fully verified (chain and
	// name); without Root the adapter falls back to a service restart.
	Root *x509.Certificate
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
	// SelfRestartWait bounds waiting for FTL's own restart after a setting
	// change before falling back to a service restart (default 30 s).
	SelfRestartWait time.Duration
	// SelfRestartMin is how long a setting change is watched at least, so
	// a restart that keeps serving the same certificate is still measured
	// (default 5 s, at most half of SelfRestartWait).
	SelfRestartMin time.Duration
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

func (f FTL) dnsAddr() string {
	if f.DNSAddr != "" {
		return f.DNSAddr
	}
	return "127.0.0.1:53"
}

// changeAndAwait applies setting changes, which make FTL restart itself,
// and waits until FTL serves the certificate in certPath with DNS
// answering. It measures the DNS gap from just before the change. If FTL
// does not pick the change up within SelfRestartWait, the service is
// restarted instead.
func (f FTL) changeAndAwait(ctx context.Context, certPath string, change func() error) (deploy.Report, error) {
	want := pemLeafFingerprint(certPath)
	var addrs []string
	if spec, err := ftlConfig(ctx, f.Runner, "webserver.port"); err == nil {
		if eps, err := TLSEndpoints(spec); err == nil {
			for _, ep := range eps {
				addrs = append(addrs, ep.Addr)
			}
		}
	}
	m := &deploy.OutageMeter{Addr: f.dnsAddr(), Name: "pi.hole"}
	m.Probe(ctx)
	before := m.Up
	start := time.Now()
	if err := change(); err != nil {
		return deploy.Report{}, err
	}
	wait := f.SelfRestartWait
	if wait == 0 {
		wait = 30 * time.Second
	}
	minWatch := f.SelfRestartMin
	if minWatch == 0 {
		minWatch = 5 * time.Second
	}
	minWatch = min(minWatch, wait/2)
	for time.Since(start) < wait {
		m.Probe(ctx)
		if want != "" && m.Up && time.Since(start) >= minWatch && f.serving(ctx, addrs, want) {
			rep := deploy.Report{Restarted: true}
			switch {
			case !before:
				rep.Interruption = "DNS was not answering before the change"
			case m.Max == 0:
				rep.Interruption = "DNS answered throughout FTL's own restart"
			default:
				rep.Interruption = fmt.Sprintf("DNS unavailable for at most %.1f s while FTL restarted itself", m.Max.Seconds())
			}
			return rep, nil
		}
		select {
		case <-ctx.Done():
			return deploy.Report{Restarted: true}, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	rep, err := f.restart(ctx)
	rep.Warning = "Pi-hole FTL did not load the new settings by itself within " + wait.String() + "; it was restarted"
	return rep, err
}

// serving reports whether one of addrs serves the certificate whose
// SHA-256 is want, over a handshake verified against f.Root and
// f.ServerName (CheckTLS). A certificate that does not verify never counts.
func (f FTL) serving(ctx context.Context, addrs []string, want string) bool {
	if f.Root == nil || want == "" {
		return false
	}
	for _, a := range addrs {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		leaf, err := deploy.CheckTLS(c, a, f.ServerName, f.Root)
		cancel()
		if err != nil {
			continue
		}
		sum := sha256.Sum256(leaf.Raw)
		if hex.EncodeToString(sum[:]) == want {
			return true
		}
	}
	return false
}

// pemLeafFingerprint returns the SHA-256 (hex) of the first certificate in
// a PEM file, or "" when it cannot be read.
func pemLeafFingerprint(path string) string {
	b, err := keystore.ReadFileSafe(path, keystore.MaxSecretFile)
	if err != nil {
		return ""
	}
	defer secret.Wipe(b)
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return ""
		}
		if blk.Type == "CERTIFICATE" {
			sum := sha256.Sum256(blk.Bytes)
			return hex.EncodeToString(sum[:])
		}
	}
}

func (f FTL) restart(ctx context.Context) (deploy.Report, error) {
	dnsAddr := f.dnsAddr()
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
	if cert != f.CertPath || validity != "0" {
		// FTL restarts itself on these changes; validity first so the
		// certificate change is the last one.
		return f.changeAndAwait(ctx, f.CertPath, func() error {
			if validity != "0" {
				if err := ftlSet(ctx, f.Runner, "webserver.tls.validity", "0"); err != nil {
					return err
				}
			}
			if cert != f.CertPath {
				return ftlSet(ctx, f.Runner, "webserver.tls.cert", f.CertPath)
			}
			return nil
		})
	}
	if !filesChanged {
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
	wantCert, certOK := s["webserver.tls.cert"]
	wantValidity, validityOK := s["webserver.tls.validity"]
	setCert := certOK && wantCert != cert
	setValidity := validityOK && wantValidity != validity
	if setCert || setValidity {
		target := cert
		if setCert {
			target = wantCert
		}
		_, err := f.changeAndAwait(ctx, target, func() error {
			if setValidity {
				if err := ftlSet(ctx, f.Runner, "webserver.tls.validity", wantValidity); err != nil {
					return err
				}
			}
			if setCert {
				return ftlSet(ctx, f.Runner, "webserver.tls.cert", wantCert)
			}
			return nil
		})
		return err
	}
	// FTL keeps serving what it loaded at its last start. If it was never
	// restarted with the new files and no setting changed, the restored
	// files match what it serves: restarting would only interrupt DNS.
	if !deploy.Applied(s) {
		return nil
	}
	_, err = f.restart(ctx)
	return err
}

// Revert sets FTL back to its own default certificate path, used by
// uninstall --purge-certs so FTL never points at a deleted file (v1 left it
// pointing there; FTL then fails to start HTTPS).
func (f FTL) Revert(ctx context.Context) error {
	_, err := f.changeAndAwait(ctx, "/etc/pihole/tls.pem", func() error {
		if err := ftlSet(ctx, f.Runner, "webserver.tls.validity", "47"); err != nil {
			return err
		}
		return ftlSet(ctx, f.Runner, "webserver.tls.cert", "/etc/pihole/tls.pem")
	})
	return err
}
