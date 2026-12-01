// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package deploy

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/luizbizzio/local-https/internal/execx"
)

// Service is one consumer of a certificate's files (Pi-hole FTL, Lighttpd,
// Technitium, or a user-provided reload command). The renewal engine writes
// the files; a Service makes the consumer use them and proves it.
//
// Settings returned by Snapshot must be plain strings: they are stored in
// the transaction journal so that an interrupted deployment can still be
// rolled back by the next run.
type Service interface {
	Name() string
	// Disruptive reports whether Apply interrupts something users notice
	// (restarting Pi-hole FTL briefly stops DNS for the whole network).
	Disruptive() bool
	// Drift reports whether the service is not configured to use our files
	// (for example someone changed webserver.tls.cert). It changes nothing.
	Drift(ctx context.Context) (bool, error)
	// Snapshot captures the settings Apply may change.
	Snapshot(ctx context.Context) (map[string]string, error)
	// Apply points the service at our files if needed and reloads or
	// restarts it when filesChanged or settings changed.
	Apply(ctx context.Context, filesChanged bool) (Report, error)
	// Verify proves the service now serves want, trusting only root.
	Verify(ctx context.Context, want, root *x509.Certificate) error
	// Restore puts back snapshot settings and reloads the service so that it
	// picks up the files the engine restored.
	Restore(ctx context.Context, settings map[string]string) error
}

// AppliedKey is set to "true" in a service's snapshot settings once its
// Apply has run (and may have reloaded or restarted it). Restore uses it
// to avoid restarting a service that never loaded the new files: a
// needless Pi-hole FTL restart is a needless DNS interruption.
const AppliedKey = "local-https.applied"

// Applied reports whether Apply ran for these snapshot settings.
func Applied(settings map[string]string) bool { return settings[AppliedKey] == "true" }

// Report describes what Apply did.
type Report struct {
	Reloaded  bool
	Restarted bool
	// Interruption is a human description of measured downtime, if any.
	Interruption string
	// Warning is shown to the user without failing the deployment.
	Warning string
}

// CommandService runs a user-configured reload command (argv, no shell) and
// optionally checks a TLS endpoint.
type CommandService struct {
	Runner     execx.Runner
	Argv       []string
	HealthAddr string
	ServerName string
	// Timeout for the health check (default 30 s).
	Timeout time.Duration
}

func (c CommandService) Name() string                                        { return "reload command" }
func (c CommandService) Disruptive() bool                                    { return false }
func (c CommandService) Drift(context.Context) (bool, error)                 { return false, nil }
func (c CommandService) Snapshot(context.Context) (map[string]string, error) { return nil, nil }

func (c CommandService) run(ctx context.Context) error {
	if len(c.Argv) == 0 {
		return nil
	}
	res, err := c.Runner.Run(ctx, c.Argv[0], c.Argv[1:]...)
	if err != nil {
		return fmt.Errorf("reload command failed (exit %d): %w", res.ExitCode, err)
	}
	return nil
}

func (c CommandService) Apply(ctx context.Context, filesChanged bool) (Report, error) {
	if !filesChanged || len(c.Argv) == 0 {
		return Report{}, nil
	}
	return Report{Reloaded: true}, c.run(ctx)
}

func (c CommandService) Verify(ctx context.Context, want, root *x509.Certificate) error {
	if c.HealthAddr == "" {
		return nil
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	return WaitForCertificate(ctx, c.HealthAddr, c.ServerName, root, want, time.Second, timeout)
}

func (c CommandService) Restore(ctx context.Context, s map[string]string) error {
	if !Applied(s) {
		return nil
	}
	return c.run(ctx)
}
