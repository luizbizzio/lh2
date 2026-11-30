// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package buildinfo holds values that identify a build. Release builds set
// them with -ldflags "-X"; the defaults describe a development build of the
// temporary lh2 repository. Keeping the distribution repository and website
// here means the project can move back to the original repository without
// touching any other code.
package buildinfo

import (
	"strings"
	"time"
)

const (
	// ProductName is the human-readable product name.
	ProductName = "Local HTTPS"
	// Command is the executable name users type.
	Command = "local-https"
)

// Set at build time with -ldflags "-X github.com/luizbizzio/local-https/internal/buildinfo.Version=2.0.0".
var (
	// Version is the semantic version without a leading "v".
	Version = "2.0.0-dev"
	// Commit is the source commit, if known.
	Commit = ""
	// BuildDate is the build time in RFC 3339 (UTC), if known.
	BuildDate = ""
	// DistRepo is the GitHub "owner/name" that publishes releases.
	DistRepo = "luizbizzio/lh2"
	// WebsiteBase is the optional documentation and /connect website.
	WebsiteBase = "https://local-https.luizbizzio.com"
)

// VersionLine returns the exact line printed by --version. Its last
// whitespace-separated field must be the bare version: the v1 updater
// compares it with the remote version (v1 local-https.sh:936-938).
func VersionLine() string {
	return Command + " " + Version
}

// RepoURL returns the human-facing repository URL.
func RepoURL() string {
	return "https://github.com/" + DistRepo
}

// BuildTime parses BuildDate. A zero time means unknown. It feeds the clock
// sanity check: a host clock earlier than the build time is certainly wrong.
func BuildTime() time.Time {
	s := strings.TrimSpace(BuildDate)
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
