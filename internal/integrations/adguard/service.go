// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package adguard

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/platform"
)

// Service is the renewal-time adapter. AdGuard Home reloads the files on
// its own; a restart is only a fallback (it briefly interrupts DNS).
type Service struct {
	Services platform.Services
	Unit     string
	// Addr is the HTTPS address checked after deployment ("" when AdGuard
	// Home's HTTPS is off: nothing to check).
	Addr           string
	ServerName     string
	ReloadTimeout  time.Duration // default 30 s (the file watcher reacts within a second)
	RestartTimeout time.Duration // default 90 s
	DNSAddr        string        // default 127.0.0.1:53
	Log            func(string)
}

func (s Service) Name() string { return "AdGuard Home" }

// Disruptive is true when a fallback restart is possible: AdGuard Home
// normally reloads the files itself, but a restart interrupts DNS, so the
// renewal waits for the restart window like other DNS servers.
func (s Service) Disruptive() bool                                    { return s.Unit != "" }
func (s Service) Drift(context.Context) (bool, error)                 { return false, nil }
func (s Service) Snapshot(context.Context) (map[string]string, error) { return nil, nil }

// Apply does nothing: AdGuard Home sees the new files itself.
func (s Service) Apply(context.Context, bool) (deploy.Report, error) { return deploy.Report{}, nil }

func (s Service) restart(ctx context.Context) error {
	if s.Unit == "" {
		return errors.New("AdGuard Home service unit not found; restart AdGuard Home manually")
	}
	dnsAddr := s.DNSAddr
	if dnsAddr == "" {
		dnsAddr = "127.0.0.1:53"
	}
	gap, warn, err := deploy.RestartDNSService(ctx, dnsAddr, 90*time.Second, func() error {
		return s.Services.Restart(ctx, s.Unit)
	})
	if err != nil {
		return err
	}
	if s.Log != nil {
		if warn != "" {
			s.Log(warn)
		} else {
			s.Log(fmt.Sprintf("DNS unavailable for at most %.1f s during the AdGuard Home restart", gap.Seconds()))
		}
	}
	return nil
}

// Verify waits for AdGuard Home to serve want; if its file watcher did not
// pick the files up, it restarts the service once.
func (s Service) Verify(ctx context.Context, want, root *x509.Certificate) error {
	if s.Addr == "" {
		return nil
	}
	rt := s.ReloadTimeout
	if rt == 0 {
		rt = 30 * time.Second
	}
	err := deploy.WaitForCertificate(ctx, s.Addr, s.ServerName, root, want, time.Second, rt)
	if err == nil || s.Unit == "" {
		return err
	}
	if s.Log != nil {
		s.Log("AdGuard Home did not reload the certificate by itself (versions before v0.107.72 do not); restarting it once")
	}
	if rerr := s.restart(ctx); rerr != nil {
		return errors.Join(err, rerr)
	}
	t := s.RestartTimeout
	if t == 0 {
		t = 90 * time.Second
	}
	return deploy.WaitForCertificate(ctx, s.Addr, s.ServerName, root, want, 2*time.Second, t)
}

// Restore needs no action: the engine puts the previous files back and the
// file watcher reloads them. A failed reload was already retried in Verify.
func (s Service) Restore(context.Context, map[string]string) error { return nil }
