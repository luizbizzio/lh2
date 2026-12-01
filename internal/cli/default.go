// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"os"
	"time"

	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
	"golang.org/x/term"
)

// NewDefault returns an App wired to the real process environment.
func NewDefault() *App {
	paths, privileged := platform.Default(), platform.IsPrivileged
	dir := platform.DataDir()
	if dir != "" {
		// Container mode: everything under the data volume, owned by the
		// unprivileged container user.
		exe, _ := os.Executable()
		paths = platform.ContainerPaths(dir, exe)
		privileged = func() bool { return platform.IsPrivileged() || platform.OwnsDir(dir) }
	}
	return &App{
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Stdin:       os.Stdin,
		Getenv:      os.Getenv,
		Paths:       paths,
		Now:         time.Now,
		Runner:      execx.System{},
		Privileged:  privileged,
		StdinTTY:    term.IsTerminal(int(os.Stdin.Fd())),
		StdoutTTY:   term.IsTerminal(int(os.Stdout.Fd())),
		Hostname:    discovery.Hostname,
		PrivateSpec: keystore.Private(),
		PublicSpec:  keystore.Public(),
		DirSpec:     keystore.PrivateDir(),
		OpenDirSpec: keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1},
		Container:   dir != "",
	}
}
