// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

// Regression tests for the findings fixed before 2.0.0-beta.1 (the IDs
// refer to docs/security/review-2.0-triage.md).

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/lock"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/scheduler"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
	"github.com/luizbizzio/local-https/internal/updater"
)

// R17-06: the binary kept by an update is removed only by a successful
// renewal, never by --update --check or by a failed or dry-run renewal.
func TestUpdateBackupKeptUntilSuccessfulRenewal(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	exe := filepath.Join(h.root, "local-https")
	bak := exe + ".bak"
	h.upd = func() (*updater.Updater, error) {
		// No keys: Check fails after the point where cleanup used to run.
		return &updater.Updater{Base: "https://127.0.0.1:1", Client: updater.NewClient(), Exe: exe, Current: "2.0.0"}, nil
	}
	if err := os.WriteFile(bak, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept := func(what string) {
		t.Helper()
		if _, err := os.Stat(bak); err != nil {
			t.Fatalf("%s removed the previous binary: %v", what, err)
		}
	}
	h.run("--update", "--check")
	kept("--update --check")
	h.run("--update", "--yes")
	kept("a failed --update")
	if code, _, _ := h.run("--renew"); code == ExitOK {
		t.Fatal("renew without an installation must fail")
	}
	kept("a failed renewal")
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	if code, _, _ := h.run("--renew", "--dry-run"); code != ExitOK {
		t.Fatal("dry run")
	}
	kept("a dry-run renewal")
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew: %s %s", o, e)
	}
	if _, err := os.Stat(bak); !os.IsNotExist(err) {
		t.Fatal("a successful renewal must remove the previous binary")
	}
}

// adoptedV1 is a migrated v1 installation (v1 files, then 2.0's adoption).
func adoptedV1(t *testing.T) (*harness, platform.Paths) {
	t.Helper()
	h := newHarness(t)
	p, _ := writeFullV1(t, h.root, 30*24*time.Hour, h.now)
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("adoption: %s %s", o, e)
	}
	return h, p
}

// R12-01: rotating the PFX password of a migrated v1 installation keeps
// v1's shared directory traversable by the certs group (0750), and the
// new PFX opens with the new password.
func TestLegacyPFXRotationKeepsSharedDirectory(t *testing.T) {
	h, p := adoptedV1(t)
	old := mustReadT(t, p.Legacy(platform.LegacyPFXPass))
	if code, o, e := h.run("--rotate-pfx-pass"); code != ExitOK {
		t.Fatalf("rotate: %s %s", o, e)
	}
	newPass := mustReadT(t, p.Legacy(platform.LegacyPFXPass))
	if bytes.Equal(old, newPass) {
		t.Fatal("password unchanged")
	}
	if _, _, _, err := formats.DecodePFX(mustReadT(t, p.Legacy(platform.LegacyServerPFX)), secret.New(newPass)); err != nil {
		t.Fatalf("PFX must open with the new password: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p.LegacyCertDir)
		if err != nil || fi.Mode().Perm() != 0o750 {
			t.Fatalf("%s must stay 0750 for the certs group, got %v %v", p.LegacyCertDir, fi.Mode().Perm(), err)
		}
	}
}

// R7-02: when Technitium uses the PFX, a failed API login changes nothing:
// not the password, not the PFX.
func TestPFXRotationLogsInBeforeChangingAnything(t *testing.T) {
	h, p := adoptedV1(t)
	cfg, err := config.Load(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates[0].Services = append(cfg.Certificates[0].Services, config.KindTechnitium)
	if err := cfg.Save(p.ConfigFile, h.app(new(bytes.Buffer), new(bytes.Buffer)).PublicSpec); err != nil {
		t.Fatal(err)
	}
	h.env["LOCAL_HTTPS_TECH_PASS"] = "dummy-password"
	pass := mustReadT(t, p.Legacy(platform.LegacyPFXPass))
	pfx := mustReadT(t, p.Legacy(platform.LegacyServerPFX))
	code, _, errOut := h.run("--rotate-pfx-pass")
	if code == ExitOK || !strings.Contains(errOut, "not changed") {
		t.Fatalf("rotation without a working Technitium login must fail: %d %s", code, errOut)
	}
	if !bytes.Equal(pass, mustReadT(t, p.Legacy(platform.LegacyPFXPass))) || !bytes.Equal(pfx, mustReadT(t, p.Legacy(platform.LegacyServerPFX))) {
		t.Fatal("a failed login changed the password or the PFX")
	}
}

// dirDigest maps every file under dir to its content.
func dirDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			m[p] = string(b)
		}
		return nil
	})
	return m
}

// R14-02: with a clock earlier than the last run, renewal stops before
// the CA can be touched (an intermediate due for rotation would otherwise
// be replaced first).
func TestClockCheckedBeforeCAWrites(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	if code, o, e := h.run("--renew"); code != ExitOK {
		t.Fatalf("renew: %s %s", o, e)
	}
	// The previous run is recorded 400 days ahead, and the clock now reads
	// a date at which the intermediate CA is due for rotation: the clock
	// check must come first.
	st, err := state.Load(h.paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	st.LastRunAt = h.now.Add(400 * 24 * time.Hour)
	if err := st.Save(h.paths.StateFile, h.app(new(bytes.Buffer), new(bytes.Buffer)).PublicSpec); err != nil {
		t.Fatal(err)
	}
	before := dirDigest(t, h.paths.CADir)
	h.now = h.now.Add(330 * 24 * time.Hour)
	code, _, errOut := h.run("--renew")
	if code == ExitOK || !strings.Contains(errOut, "Nothing was changed") {
		t.Fatalf("a clock earlier than the last run must stop the renewal: %d %s", code, errOut)
	}
	after := dirDigest(t, h.paths.CADir)
	if len(after) != len(before) {
		t.Fatalf("the CA directory changed: %d -> %d files", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("%s changed although the clock was wrong", p)
		}
	}
}

// countingScheduler records Remove calls.
type countingScheduler struct{ removes int }

func (c *countingScheduler) Install(context.Context) (string, error) { return "test", nil }
func (c *countingScheduler) Remove(context.Context) error            { c.removes++; return nil }
func (c *countingScheduler) Detect(context.Context) string           { return "" }

// R30-01, R28-02, R6-01, R6-02: --dry-run is refused by uninstall; the
// uninstall waits for the lock and keeps the lock file; it removes the
// schedule on every system; an incomplete uninstall exits non-zero.
func TestUninstallSafety(t *testing.T) {
	h := newHarness(t).withFakeScheduler()
	cs := &countingScheduler{}
	h.hsched = func() scheduler.Installer { return cs }
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitOK {
		t.Fatal("install")
	}
	bin := h.paths.Binary
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--uninstall", "--dry-run", "--yes"); code != ExitUsage || !strings.Contains(errOut, "no --dry-run") {
		t.Fatalf("--uninstall --dry-run must be refused: %d %s", code, errOut)
	}
	if _, err := os.Stat(bin); err != nil || cs.removes != 0 {
		t.Fatal("a refused dry run changed something")
	}
	// Another run holds the lock: nothing happens.
	l, err := lock.Acquire(h.paths.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.run("--uninstall", "--yes"); code == ExitOK {
		t.Fatal("uninstall must not run while another run holds the lock")
	}
	l.Release()
	if _, err := os.Stat(bin); err != nil || cs.removes != 0 {
		t.Fatal("uninstall changed something while the lock was held")
	}
	if code, o, e := h.run("--uninstall", "--yes"); code != ExitOK {
		t.Fatalf("uninstall: %s %s", o, e)
	}
	if cs.removes != 1 {
		t.Fatalf("the schedule must be removed on %s too", runtime.GOOS)
	}
	if _, err := os.Stat(h.paths.LockFile); err != nil {
		t.Fatal("the lock file must never be deleted")
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Fatal("binary not removed")
	}
	// Something that cannot be removed (the binary path is a directory):
	// the uninstall says so and exits non-zero.
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("--uninstall", "--yes"); code == ExitOK || !strings.Contains(errOut, "incomplete") {
		t.Fatalf("an incomplete uninstall must exit non-zero: %d %s", code, errOut)
	}
	// Commands without a dry run refuse it; the ones with one accept it.
	if code, _, _ := h.run("--rotate-pfx-pass", "--dry-run"); code != ExitUsage {
		t.Fatal("--rotate-pfx-pass --dry-run must be refused")
	}
	if code, _, _ := h.run("--install", "--dry-run"); code != ExitOK {
		t.Fatal("--install --dry-run must stay available")
	}
}
