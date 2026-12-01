// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package scheduler installs the periodic renewal job on Linux: a systemd
// timer, or a cron.d entry where systemd is not running. The unit names
// are v1's, so `systemctl status local-https-renew.timer` keeps working.
// A migrated v1 schedule is never modified here.
package scheduler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
)

// Unit names (v1 local-https.sh:104-105).
const (
	ServiceUnit = "local-https-renew.service"
	TimerUnit   = "local-https-renew.timer"
	CronName    = "local-https"
	marker      = "# Managed by Local HTTPS 2"
)

// ServiceContent is the oneshot renewal service. Hardening is limited to
// options that cannot break Pi-hole or Technitium operations, which need
// to write their own configuration and restart services.
func ServiceContent(binary string) string {
	return marker + `
[Unit]
Description=Local HTTPS certificate renewal
Documentation=https://local-https.luizbizzio.com
Wants=network-online.target time-sync.target
After=network-online.target time-sync.target

[Service]
Type=oneshot
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Environment=LOCAL_HTTPS_NONINTERACTIVE=1
ExecStart=` + binary + ` --renew
PrivateTmp=yes
ProtectHome=yes
NoNewPrivileges=yes
Nice=10
IOSchedulingClass=idle
`
}

// TimerContent runs twice a day. The 03:00 run (plus up to one hour of
// jitter) falls inside the default restart window (02:00-05:00), so
// disruptive deployments such as a Pi-hole FTL restart happen at night.
// Persistent=true catches up after downtime.
func TimerContent() string {
	return marker + `
[Unit]
Description=Local HTTPS certificate renewal (twice daily)

[Timer]
OnCalendar=*-*-* 03,15:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
`
}

// CronContent is the cron.d fallback; --jitter spreads the start time.
func CronContent(binary string, haveLogger bool) string {
	out := ">> /var/log/local-https-renew.log 2>&1"
	if haveLogger {
		out = "2>&1 | logger -t local-https"
	}
	return marker + "\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" +
		"0 3,15 * * * root LOCAL_HTTPS_NONINTERACTIVE=1 " + binary + " --renew --jitter 3600 " + out + "\n"
}

// Linux manages the schedule.
type Linux struct {
	Runner   execx.Runner
	Services platform.Services
	UnitDir  string // /etc/systemd/system
	CronDir  string // /etc/cron.d
	Binary   string
	// SystemdRunning reports whether PID 1 is systemd (default: /run/systemd/system exists).
	SystemdRunning func() bool
}

func (l Linux) systemd() bool {
	if l.SystemdRunning != nil {
		return l.SystemdRunning()
	}
	fi, err := os.Stat("/run/systemd/system")
	return err == nil && fi.IsDir()
}

func writeIfChanged(path, content string, mode os.FileMode) (bool, error) {
	if b, err := keystore.ReadFileSafe(path, 1<<16); err == nil && bytes.Equal(b, []byte(content)) {
		return false, nil
	}
	return true, keystore.WriteFileAtomic(path, []byte(content), keystore.FileSpec{Mode: mode, UID: -1, GID: -1})
}

// Install sets up the renewal schedule and returns the method used.
func (l Linux) Install(ctx context.Context) (string, error) {
	if l.systemd() {
		c1, err := writeIfChanged(filepath.Join(l.UnitDir, ServiceUnit), ServiceContent(l.Binary), 0o644)
		if err != nil {
			return "", err
		}
		c2, err := writeIfChanged(filepath.Join(l.UnitDir, TimerUnit), TimerContent(), 0o644)
		if err != nil {
			return "", err
		}
		if c1 || c2 {
			if err := l.Services.DaemonReload(ctx); err != nil {
				return "", err
			}
		}
		if _, err := l.Runner.Run(ctx, "systemctl", "enable", "--now", TimerUnit); err != nil {
			return "", fmt.Errorf("enable %s: %w", TimerUnit, err)
		}
		if !l.Services.IsActive(ctx, TimerUnit) {
			return "", fmt.Errorf("%s is not active after enabling it", TimerUnit)
		}
		return "systemd", nil
	}
	if fi, err := os.Stat(l.CronDir); err == nil && fi.IsDir() {
		_, haveLogger := l.Runner.LookPath("logger")
		if _, err := writeIfChanged(filepath.Join(l.CronDir, CronName), CronContent(l.Binary, haveLogger == nil), 0o644); err != nil {
			return "", err
		}
		return "cron", nil
	}
	return "", errors.New("neither systemd nor a cron.d directory is available; run local-https --renew periodically yourself")
}

// Remove deletes the schedule, including v1's units and crontab line (as
// v1's uninstall did, local-https.sh:2261-2272).
func (l Linux) Remove(ctx context.Context) error {
	var errs []error
	if _, err := l.Runner.LookPath("systemctl"); err == nil {
		_, _ = l.Runner.Run(ctx, "systemctl", "disable", "--now", TimerUnit)
		_, _ = l.Runner.Run(ctx, "systemctl", "stop", ServiceUnit)
	}
	for _, u := range []string{TimerUnit, ServiceUnit} {
		p := filepath.Join(l.UnitDir, u)
		if b, err := keystore.ReadFileSafe(p, 1<<16); err == nil {
			if strings.Contains(string(b), marker) || strings.Contains(string(b), "Local HTTPS certificate renew") {
				errs = append(errs, keystore.RemoveFile(p))
			}
		}
	}
	_ = l.Services.DaemonReload(ctx)
	p := filepath.Join(l.CronDir, CronName)
	if b, err := keystore.ReadFileSafe(p, 1<<16); err == nil && strings.Contains(string(b), marker) {
		errs = append(errs, keystore.RemoveFile(p))
	}
	errs = append(errs, l.removeV1Crontab(ctx))
	return errors.Join(errs...)
}

// removeV1Crontab drops v1's root crontab line ("... local-https --renew ...").
func (l Linux) removeV1Crontab(ctx context.Context) error {
	if _, err := l.Runner.LookPath("crontab"); err != nil {
		return nil
	}
	res, err := l.Runner.Run(ctx, "crontab", "-l")
	if err != nil {
		return nil // no crontab
	}
	var keep []string
	removed := false
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if strings.Contains(line, "--renew") && (strings.Contains(line, l.Binary) || strings.Contains(line, "local-https")) {
			removed = true
			continue
		}
		keep = append(keep, line)
	}
	if !removed {
		return nil
	}
	return writeCrontab(ctx, l.Runner, strings.Join(keep, "\n"))
}

// writeCrontab installs content as root's crontab through a temporary file
// (the runner has no stdin).
func writeCrontab(ctx context.Context, r execx.Runner, content string) error {
	f, err := os.CreateTemp("", "local-https-crontab-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(strings.TrimRight(content, "\n") + "\n"); err != nil {
		f.Close()
		return err
	}
	f.Close()
	_, err = r.Run(ctx, "crontab", f.Name())
	return err
}

// Detect reports the schedule currently installed.
func (l Linux) Detect(ctx context.Context) string {
	if _, err := os.Stat(filepath.Join(l.UnitDir, TimerUnit)); err == nil {
		return "systemd"
	}
	if _, err := os.Stat(filepath.Join(l.CronDir, CronName)); err == nil {
		return "cron"
	}
	if _, err := l.Runner.LookPath("crontab"); err == nil {
		if res, err := l.Runner.Run(ctx, "crontab", "-l"); err == nil && strings.Contains(string(res.Stdout), "local-https --renew") {
			return "cron"
		}
	}
	return ""
}
