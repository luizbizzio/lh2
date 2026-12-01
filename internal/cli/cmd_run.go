// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/rand"
	"math/big"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// cmdRun is the foreground renewal loop used as the container's schedule:
// a renewal now, then every --interval (default 12h) with up to 10%
// jitter. SIGTERM or Ctrl+C stops it after the current renewal.
func (a *App) cmdRun(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	interval := 12 * time.Hour
	if v := o.value("--interval"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Hour || d > 24*time.Hour {
			a.ui.Error("--interval must be between 1h and 24h")
			return ExitUsage
		}
		interval = d
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if a.RunContext != nil {
		ctx = a.RunContext(ctx)
	}
	a.ui.Info("Renewal loop started (every %s with jitter); stop with SIGTERM or Ctrl+C.", interval)
	for {
		in := a.detect()
		switch {
		case in.kind == installNone:
			a.ui.Warn("Not installed yet. Initialize the data volume first, for example: docker run --rm -v DATA:/data IMAGE --install --domain home.lan --yes")
		case in.err != nil:
			a.ui.Error("%v", in.err)
		default:
			cfg, ok := a.installedConfig(ctx)
			if ok {
				a.renew(cfg, nil, false, false)
			}
		}
		wait := interval
		if j, err := rand.Int(rand.Reader, big.NewInt(int64(interval/10)+1)); err == nil {
			wait += time.Duration(j.Int64()) - interval/20
		}
		a.ui.Info("Next renewal check at %s.", a.Now().Add(wait).UTC().Format(time.RFC3339))
		select {
		case <-ctx.Done():
			a.ui.Info("Stopping the renewal loop.")
			return ExitOK
		case <-time.After(wait):
		}
	}
}
