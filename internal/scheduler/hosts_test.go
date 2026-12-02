// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package scheduler

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/platform"
)

func TestTaskXMLAndPlist(t *testing.T) {
	bin := `C:\Program Files\Local HTTPS & Co\local-https.exe`
	x := TaskXML(bin)
	var task struct {
		Triggers []struct {
			Start string `xml:"StartBoundary"`
			Delay string `xml:"RandomDelay"`
		} `xml:"Triggers>CalendarTrigger"`
		User    string `xml:"Principals>Principal>UserId"`
		Command string `xml:"Actions>Exec>Command"`
		Args    string `xml:"Actions>Exec>Arguments"`
		Catchup bool   `xml:"Settings>StartWhenAvailable"`
	}
	// encoding/xml refuses the UTF-16 declaration; the body is what matters.
	if err := xml.Unmarshal([]byte(strings.Replace(x, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)), &task); err != nil {
		t.Fatalf("task XML is not well formed: %v", err)
	}
	if len(task.Triggers) != 2 || task.Triggers[0].Delay != "PT1H" || task.User != "S-1-5-18" ||
		task.Command != bin || task.Args != "--renew" || !task.Catchup {
		t.Fatalf("task: %+v", task)
	}
	if got := decodeMaybeUTF16(utf16File(x)); got != x {
		t.Fatal("UTF-16 encoding does not round-trip")
	}

	p := PlistContent("/usr/local/bin/local-https")
	var plist struct {
		Strings []string `xml:"dict>array>string"`
	}
	if err := xml.Unmarshal([]byte(p), &plist); err != nil {
		t.Fatalf("plist is not well formed: %v", err)
	}
	if strings.Join(plist.Strings, " ") != "/usr/local/bin/local-https --renew --jitter 3600" {
		t.Fatalf("program arguments: %v", plist.Strings)
	}
	if !strings.Contains(p, "<integer>3</integer>") || !strings.Contains(p, "<integer>15</integer>") {
		t.Fatal("the daemon must run twice a day")
	}
}

func TestForHost(t *testing.T) {
	r := execx.System{}
	svcs := platform.Services{Runner: r}
	if _, ok := ForHost("darwin", r, svcs, "", "/usr/local/bin/local-https").(Darwin); !ok {
		t.Fatal("darwin")
	}
	if _, ok := ForHost("windows", r, svcs, "", `C:\x.exe`).(Windows); !ok {
		t.Fatal("windows")
	}
	if l, ok := ForHost("freebsd", r, svcs, "", "/usr/local/sbin/local-https").(Linux); !ok || l.CronDir != "/usr/local/etc/cron.d" || l.systemd() {
		t.Fatal("freebsd uses cron.d")
	}
	if l, ok := ForHost("linux", r, svcs, "/etc/systemd/system", "/usr/local/sbin/local-https").(Linux); !ok || l.CronDir != "/etc/cron.d" {
		t.Fatal("linux")
	}
}

// TestRealTaskScheduler creates, checks and deletes the real task on a
// disposable Windows runner (elevated, LOCAL_HTTPS_TEST_ADMIN=1).
func TestRealTaskScheduler(t *testing.T) {
	if runtime.GOOS != "windows" || os.Getenv("LOCAL_HTTPS_TEST_ADMIN") != "1" {
		t.Skip("disposable elevated Windows runner only")
	}
	ctx := context.Background()
	w := Windows{Runner: execx.System{}, Binary: `C:\Program Files\Local HTTPS\local-https.exe`}
	if m, err := w.Install(ctx); err != nil || m != "task-scheduler" {
		t.Fatalf("install: %q %v", m, err)
	}
	if _, err := w.Install(ctx); err != nil {
		t.Fatalf("installing again must be harmless: %v", err)
	}
	res, err := w.Runner.Run(ctx, "schtasks.exe", "/Query", "/TN", TaskName, "/XML")
	if err != nil {
		t.Fatal(err)
	}
	got := decodeMaybeUTF16(res.Stdout)
	for _, want := range []string{"S-1-5-18", "PT1H", "<StartWhenAvailable>true", "--renew"} {
		if !strings.Contains(got, want) {
			t.Fatalf("registered task lacks %q:\n%s", want, got)
		}
	}
	if err := w.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if w.Detect(ctx) != "" {
		t.Fatal("the task must be gone")
	}
}

// TestRealLaunchd loads, checks and removes the real daemon on a
// disposable macOS runner (root, LOCAL_HTTPS_TEST_ROOT=1).
func TestRealLaunchd(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("LOCAL_HTTPS_TEST_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable macOS runner as root only")
	}
	ctx := context.Background()
	d := Darwin{Runner: execx.System{}, Dir: "/Library/LaunchDaemons", Binary: "/usr/local/bin/local-https"}
	if m, err := d.Install(ctx); err != nil || m != "launchd" {
		t.Fatalf("install: %q %v", m, err)
	}
	if _, err := d.Install(ctx); err != nil {
		t.Fatalf("installing again must be harmless: %v", err)
	}
	if err := d.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if d.Detect(ctx) != "" {
		t.Fatal("the daemon must be gone")
	}
	if _, err := os.Stat(d.plist()); !os.IsNotExist(err) {
		t.Fatal("the plist must be removed")
	}
}

// taskRunner records where schtasks was asked to read the task XML.
type taskRunner struct {
	xmlPath string
	content []byte
	created bool
}

func (r *taskRunner) LookPath(name string) (string, error) { return name, nil }

func (r *taskRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	if len(args) > 0 && args[0] == "/Create" {
		r.xmlPath = args[len(args)-2]
		r.content, _ = os.ReadFile(r.xmlPath)
		r.created = true
		return execx.Result{}, nil
	}
	if r.created && len(args) > 0 && args[0] == "/Query" {
		return execx.Result{Stdout: []byte("Local HTTPS certificate renewal")}, nil
	}
	return execx.Result{}, nil
}

// R19-04: the XML of the SYSTEM task is staged in the protected directory
// given (the state directory), never in the user's temporary directory,
// and removed afterwards.
func TestTaskXMLStagedInProtectedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The protected DACL excludes an unelevated test user; the real
		// task test covers Windows on the elevated CI runner.
		t.Skip("covered by TestRealTaskScheduler on Windows")
	}
	dir := filepath.Join(t.TempDir(), "state")
	r := &taskRunner{}
	w := Windows{Runner: r, Binary: `C:\Program Files\Local HTTPS\local-https.exe`, TempDir: dir}
	if _, err := w.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(r.xmlPath) != dir {
		t.Fatalf("task XML staged in %s, want %s", r.xmlPath, dir)
	}
	if !strings.Contains(decodeMaybeUTF16(r.content), "local-https.exe") {
		t.Fatal("schtasks did not get the task XML")
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("staging directory must be private: %v %v", fi, err)
	}
	if _, err := os.Stat(r.xmlPath); !os.IsNotExist(err) {
		t.Fatal("the task XML must be removed after registration")
	}
}

// R19-04: unless told otherwise, the task XML is staged under the state
// directory, never in the temporary directory of the user.
func TestWindowsDefaultStagingIsNotTemp(t *testing.T) {
	got := Windows{}.stagingDir()
	if want := filepath.Join(platform.Default().StateDir, "task"); got != want {
		t.Fatalf("default staging directory %q, want %q", got, want)
	}
	if strings.HasPrefix(strings.ToLower(got), strings.ToLower(os.TempDir())) {
		t.Fatalf("%q is inside the temporary directory", got)
	}
	if (Windows{TempDir: "/x"}).stagingDir() != "/x" {
		t.Fatal("an explicit directory wins")
	}
}
