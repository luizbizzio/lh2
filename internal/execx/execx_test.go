// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package execx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLookPathRefusesRelativeAndUntrusted(t *testing.T) {
	s := System{}
	for _, n := range []string{"../evil", "sub/evil", `sub\evil`, "./evil", ""} {
		if _, err := s.LookPath(n); err == nil {
			t.Errorf("LookPath(%q) must fail", n)
		}
	}
	if _, err := s.LookPath("definitely-not-a-command-7f3a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing command: %v", err)
	}
	// A command that exists only in the caller's PATH must not be found.
	dir := t.TempDir()
	name := "lh-test-only-cmd"
	p := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := s.LookPath(name); err == nil {
		t.Fatal("commands must not be resolved from the caller's PATH")
	}
	if got, err := (System{ExtraDirs: []string{dir}}).LookPath(name); err != nil || got != p {
		t.Fatalf("explicit extra dir: %q %v", got, err)
	}
}

// R22-01: a relative extra directory is resolved against the working
// directory, which may belong to another user; it is never searched.
func TestLookPathIgnoresRelativeExtraDirs(t *testing.T) {
	wd := t.TempDir()
	t.Chdir(wd)
	rel := `C:\Program Files\Tailscale`
	if runtime.GOOS == "windows" {
		rel = `Program Files\Tailscale`
	}
	name := "lh-test-planted-cmd"
	if err := os.MkdirAll(filepath.Join(wd, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(wd, rel, name)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := (System{ExtraDirs: []string{rel}}).LookPath(name); err == nil {
		t.Fatalf("a command planted under a relative directory was found: %s", got)
	}
}

func TestEnvIsMinimal(t *testing.T) {
	t.Setenv("LOCAL_HTTPS_TECH_PASS", "should-not-leak")
	for _, kv := range Env() {
		if strings.Contains(kv, "should-not-leak") {
			t.Fatal("secrets from the parent environment must not reach child processes")
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	var name string
	var ok, fail []string
	if runtime.GOOS == "windows" {
		name, ok, fail = "cmd", []string{"/c", "exit", "0"}, []string{"/c", "exit", "3"}
	} else {
		name, ok, fail = "sh", []string{"-c", "exit 0"}, []string{"-c", "echo out; echo err >&2; exit 3"}
	}
	if _, err := (System{}).Run(context.Background(), name, ok...); err != nil {
		t.Fatalf("success case: %v", err)
	}
	res, err := (System{}).Run(context.Background(), name, fail...)
	if err == nil || res.ExitCode != 3 {
		t.Fatalf("exit code: %d %v", res.ExitCode, err)
	}
}

func TestLimitedBuffer(t *testing.T) {
	b := &limitedBuffer{max: 4}
	n, err := b.Write([]byte("abcdef"))
	if n != 6 || err != nil || b.String() != "abcd" || !b.truncated {
		t.Fatalf("limitedBuffer: %d %v %q %v", n, err, b.String(), b.truncated)
	}
}
