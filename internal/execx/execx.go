// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package execx runs external commands safely. Commands are resolved only
// from fixed system directories (never from the caller's PATH, which sudo
// may have inherited from an unprivileged user), arguments are passed
// directly with no shell, the environment is minimal, run time is bounded,
// and captured output is size-limited.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// MaxOutput bounds captured stdout and stderr per command.
const MaxOutput = 32 << 20

// DefaultTimeout bounds each command unless the caller's context is shorter.
const DefaultTimeout = 2 * time.Minute

// ErrNotFound means the command is not installed in the trusted directories.
var ErrNotFound = errors.New("command not found in trusted system directories")

// Result is the outcome of a command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner runs commands; tests substitute a fake.
type Runner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, name string, args ...string) (Result, error)
}

// System is the real Runner.
type System struct {
	// ExtraDirs are searched after the built-in trusted directories.
	ExtraDirs []string
}

// TrustedDirs returns the directories searched for bare command names.
// They match the PATH v1 forced at startup (local-https.sh:9).
func TrustedDirs() []string {
	switch runtime.GOOS {
	case "windows":
		sys := os.Getenv("SystemRoot")
		if sys == "" {
			sys = `C:\Windows`
		}
		return []string{filepath.Join(sys, "System32")}
	case "darwin":
		return []string{"/usr/local/sbin", "/usr/local/bin", "/opt/homebrew/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	default:
		return []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	}
}

// LookPath resolves name. An absolute path is accepted as-is if it is a
// regular executable file; a bare name is searched in TrustedDirs and
// ExtraDirs only. Relative paths are refused.
func (s System) LookPath(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty command name")
	}
	if filepath.IsAbs(name) {
		if err := checkExecutable(name); err != nil {
			return "", err
		}
		return name, nil
	}
	if strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("relative command path %q is not allowed", name)
	}
	for _, d := range append(TrustedDirs(), s.ExtraDirs...) {
		// A relative directory would be resolved against the working
		// directory, which may belong to another user (R22-01).
		if !filepath.IsAbs(d) {
			continue
		}
		for _, candidate := range candidates(filepath.Join(d, name)) {
			if checkExecutable(candidate) == nil {
				return candidate, nil
			}
		}
	}
	return "", fmt.Errorf("%s: %w", name, ErrNotFound)
}

func candidates(p string) []string {
	if runtime.GOOS == "windows" && filepath.Ext(p) == "" {
		return []string{p + ".exe", p + ".com"}
	}
	return []string{p}
}

func checkExecutable(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", p)
	}
	return nil
}

// Env is the environment given to child processes: a fixed PATH and the C
// locale, so output parsing is stable and no secrets leak through env vars.
func Env() []string {
	if runtime.GOOS == "windows" {
		env := []string{"PATH=" + strings.Join(TrustedDirs(), ";")}
		for _, k := range []string{"SystemRoot", "SystemDrive", "ProgramData", "ProgramFiles", "windir", "TEMP", "TMP"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		return env
	}
	return []string{"PATH=" + strings.Join(TrustedDirs(), ":"), "LANG=C", "LC_ALL=C"}
}

// Run executes name with args and captures bounded output. A non-zero exit
// status is returned as an *exec.ExitError together with the Result.
func (s System) Run(ctx context.Context, name string, args ...string) (Result, error) {
	path, err := s.LookPath(name)
	if err != nil {
		return Result{ExitCode: -1}, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = Env()
	cmd.Stdin = nil
	stdout := &limitedBuffer{max: MaxOutput}
	stderr := &limitedBuffer{max: MaxOutput}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: cmd.ProcessState.ExitCode()}
	if stdout.truncated || stderr.truncated {
		return res, fmt.Errorf("%s produced more than %d bytes of output", name, MaxOutput)
	}
	if ctx.Err() != nil {
		return res, fmt.Errorf("%s: %w", name, ctx.Err())
	}
	return res, err
}

type limitedBuffer struct {
	bytes.Buffer
	max       int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); len(p) > room {
		b.truncated = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}
