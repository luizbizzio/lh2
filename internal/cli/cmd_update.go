// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"

	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/release"
	"github.com/luizbizzio/local-https/internal/updater"
)

// newUpdater builds the updater for this binary (tests replace it).
func (a *App) newUpdater() (*updater.Updater, error) {
	if a.Updater != nil {
		return a.Updater()
	}
	keys, err := release.TrustedKeys()
	if err != nil {
		return nil, err
	}
	exe, err := updater.Exe()
	if err != nil {
		return nil, err
	}
	base := a.Getenv("LOCAL_HTTPS_RELEASE_BASE")
	if base == "" {
		base = updater.DefaultBase(buildinfo.DistRepo)
	}
	osName, arch := release.CurrentPlatform()
	return &updater.Updater{Base: base, Client: updater.NewClient(), Keys: keys, Exe: exe,
		Current: buildinfo.Version, OS: osName, Arch: arch,
		AllowPrerelease: a.Getenv("LOCAL_HTTPS_RELEASE_BASE") != ""}, nil
}

// cleanupAfterUpdate removes the binary an update kept aside. It runs only
// after a successful renewal: that, not merely starting, shows the new
// version works.
func (a *App) cleanupAfterUpdate() {
	exe := updater.Exe
	if a.Executable != nil {
		exe = a.Executable
	}
	if p, err := exe(); err == nil {
		updater.Cleanup(p)
	}
}

// cmdUpdate installs a newer signed release (v1: --update [--yes]). It
// never runs automatically.
func (a *App) cmdUpdate(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	if a.Container {
		a.ui.Error("--update is disabled in the container image; pull a newer image instead.")
		return ExitError
	}
	ctx := context.Background()
	u, err := a.newUpdater()
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	// The previous binary (u.BackupPath) is not removed here: --check
	// changes nothing, and the next successful renewal removes it.
	a.ui.Info("Checking %s", u.Base)
	p, err := u.Check(ctx)
	if err != nil {
		a.ui.Error("Update check failed: %v", err)
		return ExitError
	}
	a.ui.OK("Release manifest %s verified (signing key %s).", p.Manifest.Version, p.KeyID)
	if !p.Newer {
		a.ui.OK("local-https %s is up to date (latest release: %s).", u.Current, p.Manifest.Version)
		return ExitOK
	}
	if o.has("--check") {
		a.ui.Info("Update available: %s -> %s. Install it with: local-https --update", u.Current, p.Manifest.Version)
		return ExitOK
	}
	switch {
	case o.has("--yes"):
	case !a.ui.interactive:
		a.ui.Error("Update %s -> %s needs confirmation: run interactively or add --yes.", u.Current, p.Manifest.Version)
		return ExitError
	case !a.ui.Confirm("Update local-https "+u.Current+" -> "+p.Manifest.Version+"?", true):
		a.ui.Fail("Aborted. Nothing was changed.")
		return ExitError
	}
	if err := u.Apply(ctx, p); err != nil {
		a.ui.Error("Update failed: %v", err)
		return ExitError
	}
	a.ui.OK("Updated to local-https %s (%s). The previous binary is kept as %s until the next successful renewal.", p.Manifest.Version, u.Exe, u.BackupPath())
	return ExitOK
}
