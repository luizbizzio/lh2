// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/integrations/technitium"
	"github.com/luizbizzio/local-https/internal/platform"
)

// Wait runs fn while it shows that something is happening: a spinner with
// the elapsed seconds on a terminal, one plain line otherwise (scripts,
// logs, JSON). It returns fn's error.
func (u *ui) Wait(msg string, fn func() error) error {
	if u.json || !u.interactive || !u.color {
		u.Info("%s ...", msg)
		return fn()
	}
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	if u.ascii {
		frames = []string{"|", "/", "-", "\\"}
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	start := time.Now()
	go func() {
		defer close(stopped)
		t := time.NewTicker(120 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			fmt.Fprintf(u.out, "\r%s %s (%ds)", frames[i%len(frames)], msg, int(time.Since(start).Seconds()))
			select {
			case <-done:
				return
			case <-t.C:
			}
		}
	}()
	err := fn()
	close(done)
	<-stopped
	fmt.Fprintf(u.out, "\r%s\r", strings.Repeat(" ", len(msg)+16))
	return err
}

// waitPort reports whether addr accepts a connection within d.
func waitPort(ctx context.Context, addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = c.Close()
			return true
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}

// confirmTechnitium asks before Local HTTPS touches a detected Technitium:
// it restarts the service and needs its admin login. A host already set up
// for it, and a non-interactive run that was given its credentials, go on
// without a question; any other non-interactive run leaves it alone.
func (a *App) confirmTechnitium(cfg *config.Config) bool {
	if hasService(cfg, config.KindTechnitium) {
		return true
	}
	if a.ui.interactive {
		if a.ui.Confirm("Use Local HTTPS for Technitium's web interface? It restarts Technitium once (DNS pauses for about 2 seconds) and asks for its admin login.", false) {
			return true
		}
		a.ui.Info("Technitium keeps its own certificate. To change that later: local-https --configure")
		return false
	}
	if a.Getenv("LOCAL_HTTPS_TECH_PASS") != "" || a.Getenv("LOCAL_HTTPS_TECH_PASS_FILE") != "" {
		return true
	}
	a.ui.Info("Technitium detected; left alone (no LOCAL_HTTPS_TECH_PASS). To set it up: local-https --configure")
	return false
}

// waitForTechnitium waits until Technitium serves the new certificate on
// its HTTPS port. If that port is closed (HTTPS was off before, and Technitium
// only opens it after a restart), it restarts the service once, which the
// user agreed to, instead of waiting for something that cannot happen.
func (a *App) waitForTechnitium(ctx context.Context, addr, serverName string, root, leaf *x509.Certificate) {
	open := false
	_ = a.ui.Wait("Waiting for Technitium's HTTPS port "+addr, func() error {
		open = waitPort(ctx, addr, 20*time.Second)
		return nil
	})
	if !open {
		in := technitium.Detect(ctx, platform.Services{Runner: a.Runner}, a.unitDir())
		if in.Unit == "" {
			a.ui.Warn("Technitium's HTTPS port %s is closed. Restart Technitium, then run: local-https --doctor", addr)
			return
		}
		a.ui.Info("The HTTPS port is closed; Technitium needs one restart to open it (DNS pauses for about 2 seconds).")
		if err := (platform.Services{Runner: a.Runner}).Restart(ctx, in.Unit); err != nil {
			a.ui.Warn("restart %s: %v. Restart it by hand, then run: local-https --doctor", in.Unit, err)
			return
		}
		_ = a.ui.Wait("Waiting for Technitium to restart", func() error {
			open = waitPort(ctx, addr, 40*time.Second)
			return nil
		})
		if !open {
			a.ui.Warn("Technitium still does not listen on %s. In its web console check Settings > Web Service (Enable HTTPS, port), then run: local-https --doctor", addr)
			return
		}
	}
	err := a.ui.Wait("Waiting for Technitium to load the new certificate (it checks once a minute)", func() error {
		return deploy.WaitForCertificate(ctx, addr, serverName, root, leaf, 2*time.Second, 90*time.Second)
	})
	if err != nil {
		a.ui.Warn("Technitium does not serve the new certificate yet: %v", err)
		return
	}
	a.ui.OK("Technitium serves the Local HTTPS certificate on %s.", addr)
}
