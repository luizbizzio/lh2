// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package platform holds operating-system specific locations and checks.
package platform

import (
	"os"
	"path/filepath"
	"runtime"
)

// Paths lists every location Local HTTPS uses on a host.
type Paths struct {
	// ConfigDir holds config.json, the public root copy, and the ca/,
	// private/ and deploy/ subdirectories. Keys live here (not under
	// StateDir) so that a v1-style `rm -rf /var/lib/local-https` can never
	// remove a CA key.
	ConfigDir  string
	ConfigFile string
	PublicRoot string
	CADir      string
	PrivateDir string
	DeployDir  string

	StateDir       string
	StateFile      string
	LockFile       string
	SnapshotDir    string
	LedgerFile     string // compromise ledger (ADR 0011)
	LedgerAnchor   string // ledger head kept in the config directory
	LegacyStateEnv string // v1 state.env (kept updated for compatibility)
	InstallMarker  string // v1 "installed" marker

	// LegacyCertDir is v1's certificate directory.
	LegacyCertDir string

	// Binary is where the installer places the executable.
	Binary string
}

// Default returns the locations for the running operating system.
func Default() Paths {
	switch runtime.GOOS {
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		base := filepath.Join(pd, "local-https")
		return build(base, filepath.Join(base, "state"), "", filepath.Join(pf, "Local HTTPS", "local-https.exe"))
	case "darwin":
		base := "/Library/Application Support/local-https"
		return build(base, filepath.Join(base, "state"), "", "/usr/local/bin/local-https")
	case "freebsd":
		return build("/usr/local/etc/local-https", "/var/db/local-https", "", "/usr/local/sbin/local-https")
	default:
		// Linux: v1 locations are kept wherever v1 had them.
		return build("/etc/local-https", "/var/lib/local-https", "/etc/ssl/servercerts", "/usr/local/sbin/local-https")
	}
}

func build(configDir, stateDir, legacyCertDir, binary string) Paths {
	return Paths{
		ConfigDir:      configDir,
		ConfigFile:     filepath.Join(configDir, "config.json"),
		PublicRoot:     filepath.Join(configDir, "rootCA.crt"),
		CADir:          filepath.Join(configDir, "ca"),
		PrivateDir:     filepath.Join(configDir, "private"),
		DeployDir:      filepath.Join(configDir, "deploy"),
		StateDir:       stateDir,
		StateFile:      filepath.Join(stateDir, "state.json"),
		LockFile:       filepath.Join(stateDir, "lock"),
		SnapshotDir:    filepath.Join(stateDir, "snapshots"),
		LedgerFile:     filepath.Join(stateDir, "compromise-ledger.json"),
		LedgerAnchor:   filepath.Join(configDir, "ledger.head"),
		LegacyStateEnv: filepath.Join(stateDir, "state.env"),
		InstallMarker:  filepath.Join(stateDir, "installed"),
		LegacyCertDir:  legacyCertDir,
		Binary:         binary,
	}
}

// Under returns paths rooted at root (for tests and fixtures only).
func Under(root string) Paths {
	p := build(filepath.Join(root, "etc", "local-https"), filepath.Join(root, "var", "lib", "local-https"),
		filepath.Join(root, "etc", "ssl", "servercerts"), filepath.Join(root, "usr", "local", "sbin", "local-https"))
	return p
}

// Legacy v1 file names inside LegacyCertDir (local-https.sh:71-81).
const (
	LegacyRootCert   = "rootCA.crt"
	LegacyRootKey    = "rootCA.key"
	LegacyServerCert = "server.crt"
	LegacyServerKey  = "server.key"
	LegacyServerPEM  = "server.pem"
	LegacyServerPFX  = "server.pfx"
	LegacyPFXPass    = ".pfx-pass"
)

// Legacy returns the path of a v1 file.
func (p Paths) Legacy(name string) string {
	if p.LegacyCertDir == "" {
		return ""
	}
	return filepath.Join(p.LegacyCertDir, name)
}

// CertDir is the master-copy directory of one managed certificate.
func (p Paths) CertDir(id string) string { return filepath.Join(p.PrivateDir, "certs", id) }

// SecretFile is the PFX password file of one managed certificate.
func (p Paths) SecretFile(id string) string {
	return filepath.Join(p.PrivateDir, "secrets", id+".pfx-pass")
}
