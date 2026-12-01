// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package scheduler

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/platform"
)

type fakeSys struct{ calls []string }

func (f *fakeSys) LookPath(n string) (string, error) { return "/usr/bin/" + n, nil }
func (f *fakeSys) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	return execx.Result{}, nil
}

func TestTimerAlignsWithRestartWindow(t *testing.T) {
	w, err := config.ParseWindow(config.DefaultRestartWindow)
	if err != nil {
		t.Fatal(err)
	}
	// The nightly run starts between 03:00 and 04:00 (RandomizedDelaySec=1h).
	for _, minute := range []int{0, 30, 59} {
		at := timeAt(3, minute)
		if !w.Contains(at) {
			t.Fatalf("nightly run at 03:%02d is outside the restart window", minute)
		}
	}
	if !strings.Contains(TimerContent(), "OnCalendar=*-*-* 03,15:00:00") || !strings.Contains(TimerContent(), "RandomizedDelaySec=1h") {
		t.Fatal("timer schedule changed; keep it aligned with the restart window")
	}
	svc := ServiceContent("/usr/local/sbin/local-https")
	for _, want := range []string{"After=network-online.target time-sync.target", "ExecStart=/usr/local/sbin/local-https --renew", "Type=oneshot"} {
		if !strings.Contains(svc, want) {
			t.Fatalf("service unit lacks %q", want)
		}
	}
}

func TestInstallSystemdAndRemove(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux scheduler")
	}
	dir := t.TempDir()
	f := &fakeSys{}
	l := Linux{Runner: f, Services: platform.Services{Runner: f}, UnitDir: dir, CronDir: filepath.Join(dir, "cron.d"), Binary: "/usr/local/sbin/local-https", SystemdRunning: func() bool { return true }}
	m, err := l.Install(context.Background())
	if err != nil || m != "systemd" {
		t.Fatalf("install: %s %v", m, err)
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "systemctl daemon-reload") || !strings.Contains(joined, "systemctl enable --now local-https-renew.timer") {
		t.Fatalf("calls: %s", joined)
	}
	f.calls = nil
	if _, err := l.Install(context.Background()); err != nil || strings.Contains(strings.Join(f.calls, "\n"), "daemon-reload") {
		t.Fatal("unchanged units must not trigger daemon-reload")
	}
	if l.Detect(context.Background()) != "systemd" {
		t.Fatal("detect")
	}
	if err := l.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, TimerUnit)); !os.IsNotExist(err) {
		t.Fatal("timer not removed")
	}
}

func TestCronFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux scheduler")
	}
	dir := t.TempDir()
	cron := filepath.Join(dir, "cron.d")
	_ = os.Mkdir(cron, 0o755)
	f := &fakeSys{}
	l := Linux{Runner: f, Services: platform.Services{Runner: f}, UnitDir: dir, CronDir: cron, Binary: "/usr/local/sbin/local-https", SystemdRunning: func() bool { return false }}
	m, err := l.Install(context.Background())
	if err != nil || m != "cron" {
		t.Fatalf("cron install: %s %v", m, err)
	}
	b, _ := os.ReadFile(filepath.Join(cron, CronName))
	if !strings.Contains(string(b), "0 3,15 * * * root") || !strings.Contains(string(b), "--renew --jitter 3600") {
		t.Fatalf("cron content:\n%s", b)
	}
}
