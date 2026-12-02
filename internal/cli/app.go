// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package cli implements the local-https command line. It keeps v1's flag
// style (the first argument selects the command, e.g. --renew) and adds
// subcommand aliases (local-https renew). Exit codes: 0 success, 1 error,
// 2 usage error (new commands only), 10 renewal needed (--check, as in v1).
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/scheduler"
	"github.com/luizbizzio/local-https/internal/updater"
)

// Exit codes.
const (
	ExitOK         = 0
	ExitError      = 1
	ExitUsage      = 2
	ExitRenewalDue = 10 // v1 --check (local-https.sh:2297-2313)
)

// App holds the process environment so commands are testable.
type App struct {
	Stdout     io.Writer
	Stderr     io.Writer
	Stdin      io.Reader
	Getenv     func(string) string
	Paths      platform.Paths
	Now        func() time.Time
	Runner     execx.Runner
	Privileged func() bool
	// lockHeld is true while this process holds the global lock, so nested
	// operations (a configure that renews) do not try to take it again.
	lockHeld bool
	// StdinTTY and StdoutTTY report whether the streams are terminals.
	StdinTTY, StdoutTTY bool
	// Hostname and Addresses are injectable for tests.
	Hostname  func() string
	Addresses func() ([]discovery.Addr, error)

	// File protections (tests relax Windows ACLs).
	PrivateSpec keystore.FileSpec
	PublicSpec  keystore.FileSpec
	DirSpec     keystore.DirSpec
	OpenDirSpec keystore.DirSpec
	// OutputSpecHook adjusts output file protections (tests only).
	OutputSpecHook func(*keystore.FileSpec)
	// UnitDir is the systemd unit directory (tests only; default /etc/systemd/system).
	UnitDir string
	// Scheduler replaces the real schedule installation (tests only).
	Scheduler func(ctx context.Context) (string, error)
	// HostScheduler replaces this system's schedule installer (tests only).
	HostScheduler func() scheduler.Installer
	// Updater replaces the release updater (tests only).
	Updater func() (*updater.Updater, error)
	// Executable is set by tests so scheduled-run housekeeping (removing an
	// update's backup) never touches the test binary.
	Executable func() (string, error)
	// Container is set in container mode (LOCAL_HTTPS_DATA_DIR): the run
	// loop is the schedule and the image, not --update, brings new versions.
	Container bool
	// RunContext lets tests stop the run loop.
	RunContext func(context.Context) context.Context

	ui *ui
}

func truthy(s string) bool {
	switch s {
	case "1", "true", "TRUE", "yes", "YES":
		return true
	}
	return false
}

// opts is the parsed option list of one command.
type opts struct {
	values  map[string][]string
	flags   map[string]bool
	unknown []string
	args    []string
}

func (o *opts) has(name string) bool     { return o.flags[name] }
func (o *opts) all(name string) []string { return o.values[name] }
func (o *opts) value(name string) string {
	v := o.values[name]
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}

// spec lists the options a command accepts: flags take no value, values do.
type spec struct {
	flags  []string
	values []string
	// lenient ignores unknown options (v1 behaviour for its own commands,
	// local-https.sh:2563, 2587, 2630, 2643).
	lenient bool
	// positional is the number of positional arguments allowed.
	positional int
}

var globalFlags = []string{"--json", "--no-color", "--verbose", "--yes", "--dry-run"}

func parseOpts(args []string, sp spec) (*opts, error) {
	o := &opts{values: map[string][]string{}, flags: map[string]bool{}}
	isFlag := func(n string) bool {
		for _, f := range append(sp.flags, globalFlags...) {
			if f == n {
				return true
			}
		}
		return false
	}
	isValue := func(n string) bool {
		for _, v := range sp.values {
			if v == n {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasEq := strings.Cut(a, "=")
		switch {
		case isFlag(name) && !hasEq:
			o.flags[name] = true
		case isValue(name):
			if !hasEq {
				// v1: "Missing value for --domain" when absent or another flag.
				if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
					return nil, fmt.Errorf("missing value for %s. Use: %s <value>", name, name)
				}
				i++
				val = args[i]
			} else if val == "" {
				return nil, fmt.Errorf("missing value for %s. Use: %s <value>", name, name)
			}
			o.values[name] = append(o.values[name], val)
		case !strings.HasPrefix(a, "-") && len(o.args) < sp.positional:
			o.args = append(o.args, a)
		default:
			if !sp.lenient {
				return nil, fmt.Errorf("unknown option %q", a)
			}
			o.unknown = append(o.unknown, a)
		}
	}
	return o, nil
}

// lockedCommands change state and run under the global lock. --renew takes
// it itself (a busy scheduled run exits quietly).
var lockedCommands = map[string]bool{
	"--install": true, "--configure": true, "--add-cert": true, "--remove-cert": true,
	"--rotate-pfx-pass": true, "--update": true, "--uninstall": true, "--dns-record": true,
	"--recover": true, "--revoke": true, "--new-hierarchy": true, "--offline-root": true,
	"--online-root": true, "--renew-intermediate": true, "--restore": true,
}

// dryRunCommands implement --dry-run (no change at all).
var dryRunCommands = map[string]bool{
	"--install": true, "--renew": true, "--add-cert": true, "--remove-cert": true, "--restore": true, "--dns-record": true,
}

// command is one CLI command.
type command struct {
	names []string // first is canonical (v1 style), others are aliases
	help  string
	usage string
	spec  spec
	run   func(a *App, o *opts) int
	// hidden commands are not listed in --help.
	hidden bool
}

func (a *App) commands() []command {
	return []command{
		{names: []string{"--help", "-h", "help"}, help: "Show this help", run: (*App).cmdHelp},
		{names: []string{"--version", "--v", "-V", "version"}, help: "Print the installed version", run: (*App).cmdVersion},
		{names: []string{"--install", "install"}, usage: "[--domain <name>] [--compatibility-mode] [--yes] [--dry-run]", help: "Create the private CA and configuration on this host",
			spec: spec{flags: []string{"--compatibility-mode"}, values: []string{"--domain"}, lenient: true}, run: (*App).cmdInstall},
		{names: []string{"--renew", "renew"}, usage: "[--force-renew] [--domain <name>] [--only <id>] [--dry-run]", help: "Renew certificates that are due and repair deployed files",
			spec: spec{flags: []string{"--force-renew"}, values: []string{"--domain", "--only", "--jitter"}, lenient: true}, run: (*App).cmdRenew},
		{names: []string{"--check", "check"}, help: "Exit 10 if a renewal is needed, 0 otherwise", spec: spec{lenient: true}, run: (*App).cmdCheck},
		{names: []string{"--status", "status"}, help: "Show version, CA, certificates and last run", spec: spec{lenient: true}, run: (*App).cmdStatus},
		{names: []string{"--list", "list"}, help: "List managed certificates", run: (*App).cmdList},
		{names: []string{"--add-cert", "add-cert"}, usage: "<id> [--name <dns>]... [--ip <addr>]... [--out <format>:<path>]... [--owner <user>] [--group <group>] [--mode <octal>] [--reload <command>] [--key-type <type>] [--no-host-identity] [--no-key-rotation] [--compatibility-mode]",
			help: "Add a certificate for a service and issue it",
			spec: spec{positional: 1, flags: []string{"--no-host-identity", "--no-key-rotation", "--compatibility-mode"}, values: []string{"--name", "--ip", "--out", "--owner", "--group", "--mode", "--reload", "--key-type", "--health"}},
			run:  (*App).cmdAddCert},
		{names: []string{"--remove-cert", "remove-cert"}, usage: "<id> [--dry-run]", help: "Stop managing a certificate (files are kept)", spec: spec{positional: 1}, run: (*App).cmdRemoveCert},
		{names: []string{"--print-ca", "print-ca"}, help: "Print the Root CA certificate (PEM)", spec: spec{lenient: true}, run: (*App).cmdPrintCA},
		{names: []string{"--export-ca", "export-ca"}, usage: "[--out <file>] [--der]", help: "Export only the public Root CA certificate",
			spec: spec{flags: []string{"--der"}, values: []string{"--out"}}, run: (*App).cmdExportCA},
		{names: []string{"--fingerprint", "fingerprint"}, help: "Print the Root CA SHA-256 fingerprint", run: (*App).cmdFingerprint},
		{names: []string{"--print-pfx-pass", "print-pfx-pass"}, usage: "[--target <id>]", help: "Print a PFX password (root only)",
			spec: spec{values: []string{"--target"}, lenient: true}, run: (*App).cmdPrintPFXPass},

		{names: []string{"--configure", "configure"}, usage: "[--domain <name>] [--compatibility-mode | --strict-mode]",
			help: "Re-detect Pi-hole and Technitium and apply HTTPS to them; --strict-mode leaves compatibility mode",
			spec: spec{flags: []string{"--compatibility-mode", "--strict-mode"}, values: []string{"--domain"}, lenient: true}, run: (*App).cmdConfigure},
		{names: []string{"--uninstall", "uninstall"}, usage: "[--yes] [--purge-certs]", help: "Remove the program and schedule (keys and certificates are kept unless --purge-certs)",
			spec: spec{flags: []string{"--purge-certs"}, lenient: true}, run: (*App).cmdUninstall},
		{names: []string{"--rotate-pfx-pass", "rotate-pfx-pass"}, usage: "[--target <id>]", help: "Rotate a PFX password, rebuild the PFX and update Technitium",
			spec: spec{values: []string{"--target"}, lenient: true}, run: (*App).cmdRotatePFXPass},
		{names: []string{"--backup", "backup"}, usage: "[--out <file>] [--passphrase-file <file>] [--exclude-root]",
			help: "Write an encrypted, verified backup (configuration, CA, keys, compromise ledger)",
			spec: spec{flags: []string{"--exclude-root"}, values: []string{"--out", "--passphrase-file"}}, run: (*App).cmdBackup},
		{names: []string{"--restore", "restore"}, usage: "<file> [--passphrase-file <file>] [--ledger <file>] [--no-deploy] [--dry-run] [--yes]",
			help: "Restore an encrypted backup; material recorded as compromised is never restored",
			spec: spec{positional: 1, flags: []string{"--no-deploy"}, values: []string{"--passphrase-file", "--ledger"}}, run: (*App).cmdRestore},
		{names: []string{"--repair-ledger", "repair-ledger"}, usage: "<file> [--passphrase-file <file>]",
			help: "Replace a damaged compromise ledger with a copy (a ledger or a backup) proven to hold every record of this host",
			spec: spec{positional: 1, values: []string{"--passphrase-file"}}, run: (*App).cmdRepairLedger},
		{names: []string{"--backup-root", "backup-root"}, usage: "[--out <file>] [--passphrase-file <file>]",
			help: "Write an encrypted, verified backup of the Root CA key",
			spec: spec{values: []string{"--out", "--passphrase-file"}}, run: (*App).cmdBackupRoot},
		{names: []string{"--offline-root", "offline-root"}, usage: "[--root-backup <file>] [--out <file>] [--passphrase-file <file>] [--yes]",
			help: "Take the Root CA key off this host (guided, verified backup first)",
			spec: spec{values: []string{"--root-backup", "--out", "--passphrase-file"}}, run: (*App).cmdOfflineRoot},
		{names: []string{"--online-root", "online-root"}, usage: "--root-backup <file> [--passphrase-file <file>]",
			help: "Put the Root CA key back on this host from a root backup",
			spec: spec{values: []string{"--root-backup", "--passphrase-file"}}, run: (*App).cmdOnlineRoot},
		{names: []string{"--renew-intermediate", "renew-intermediate"}, usage: "[--root-backup <file>] [--passphrase-file <file>]",
			help: "Issue a new intermediate CA (an offline root key is used in memory only)",
			spec: spec{values: []string{"--root-backup", "--passphrase-file"}}, run: (*App).cmdRenewIntermediate},
		{names: []string{"--recover", "recover"}, usage: "--cert <id> | --all | --intermediate | --root [--root-backup <file>] [--reason <text>] [--yes]",
			help: "Replace compromised keys or CAs and record them so they are never used again",
			spec: spec{flags: []string{"--all", "--intermediate", "--root"}, values: []string{"--cert", "--root-backup", "--passphrase-file", "--reason"}}, run: (*App).cmdRecover},
		{names: []string{"--revoke", "revoke"}, usage: "<serial>", help: "Record a certificate as revoked and replace it if it is in use",
			spec: spec{positional: 1}, run: (*App).cmdRevoke},
		{names: []string{"run"}, usage: "[--interval 12h]", help: "Renew in a foreground loop (the schedule inside the Docker image)",
			spec: spec{values: []string{"--interval"}}, run: (*App).cmdRun},
		{names: []string{"--new-hierarchy", "new-hierarchy"}, usage: "[prepare | activate] [--compatibility-mode] [--yes]",
			help: "Migrated v1 installations: move to a new root with a name-constrained intermediate CA (prepare first, activate once devices trust it)",
			spec: spec{positional: 1, flags: []string{"--compatibility-mode"}}, run: (*App).cmdNewHierarchy},
		{names: []string{"--selftest-server", "selftest-server"}, usage: "[--listen <address>] [--minutes <n>]",
			help: "Serve throwaway test pages to check that your phones and other devices enforce name constraints",
			spec: spec{values: []string{"--listen", "--minutes"}}, run: (*App).cmdSelftestServer},
		{names: []string{"--doctor", "doctor"}, usage: "[--report] [--json]", help: "Diagnose certificates, keys, permissions, services and schedule (--report masks names for sharing)",
			spec: spec{flags: []string{"--report"}}, run: (*App).cmdDoctor},
		{names: []string{"--update", "update"}, usage: "[--yes] [--check]", help: "Install a newer signed release (verified; downgrades refused; never automatic)",
			spec: spec{flags: []string{"--check"}, lenient: true}, run: (*App).cmdUpdate},
		{names: []string{"--dns-record", "dns-record"}, usage: "[--name <dns>] [--ip <address>] [--dry-run] [--yes]",
			help: "Add a Pi-hole local DNS record for this host's name (other records are never changed)",
			spec: spec{values: []string{"--name", "--ip"}}, run: (*App).cmdDNSRecord},
		{names: []string{"--connect", "connect"}, usage: "[--base <url>]", help: "Print a link that installs the public Root CA on a phone or computer, and its fingerprint",
			spec: spec{values: []string{"--base"}}, run: (*App).cmdConnect},
	}
}

func (a *App) find(name string) *command {
	for _, c := range a.commands() {
		for _, n := range c.names {
			if n == name {
				cc := c
				return &cc
			}
		}
	}
	return nil
}

// Run executes the command line and returns the exit code.
func (a *App) Run(args []string) int {
	a.setupUI(args)
	if len(args) == 0 {
		return a.cmdHelp(nil)
	}
	c := a.find(args[0])
	if c == nil {
		// v1 prints help for unknown commands and exits 0 (local-https.sh:2650-2653).
		return a.cmdHelp(nil)
	}
	o, err := parseOpts(args[1:], c.spec)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitUsage
	}
	// A safety flag is never ignored: a command without a dry run refuses
	// --dry-run before it changes anything (R30-01).
	if o.has("--dry-run") && !dryRunCommands[c.names[0]] {
		a.ui.Error("%s has no --dry-run; nothing was changed", c.names[0])
		return ExitUsage
	}
	// Every command that changes configuration, state, keys or the binary
	// runs under the global lock, so it never interleaves with a scheduled
	// renewal or another command (R8-01, R8-02, R2-04). Without root the
	// command reports that itself.
	// A dry run or a check changes nothing, so it takes no lock and creates
	// no state directory.
	if lockedCommands[c.names[0]] && !o.has("--dry-run") && !o.has("--check") && a.Privileged != nil && a.Privileged() && !a.lockHeld {
		return a.withLock(func() int { return c.run(a, o) })
	}
	for _, u := range o.unknown {
		a.ui.Warn("Ignoring unknown option %s", u)
	}
	return c.run(a, o)
}

func (a *App) setupUI(args []string) {
	has := func(f string) bool {
		for _, x := range args {
			if x == f {
				return true
			}
		}
		return false
	}
	color := a.StdoutTTY && a.Getenv("NO_COLOR") == "" && !has("--no-color") && a.Getenv("TERM") != "dumb"
	if color {
		if f, ok := a.Stdout.(*os.File); ok {
			color = platform.EnableColor(f)
		}
	}
	nonInteractive := truthy(a.Getenv("LOCAL_HTTPS_NONINTERACTIVE")) || !a.StdinTTY
	var in *bufio.Reader
	if a.Stdin != nil {
		in = bufio.NewReader(a.Stdin)
	}
	a.ui = &ui{
		out: a.Stdout, err: a.Stderr, in: in, color: color,
		json: has("--json"), verbose: has("--verbose") || truthy(a.Getenv("LOCAL_HTTPS_VERBOSE")),
		interactive: !nonInteractive,
	}
}

func (a *App) requirePrivileged() bool {
	if a.Privileged() {
		return true
	}
	a.ui.Error("%s", platform.PrivilegeHint())
	return false
}

func (a *App) cmdVersion(*opts) int {
	fmt.Fprintln(a.Stdout, buildinfo.VersionLine())
	return ExitOK
}

func (a *App) cmdHelp(*opts) int {
	w := a.Stdout
	fmt.Fprintf(w, "%s %s\n\nUsage:\n", buildinfo.ProductName, buildinfo.Version)
	for _, c := range a.commands() {
		if c.hidden {
			continue
		}
		fmt.Fprintf(w, "  %s %s\n", buildinfo.Command, strings.TrimSpace(c.names[0]+" "+c.usage))
		fmt.Fprintf(w, "      %s\n", c.help)
	}
	fmt.Fprintln(w, "\nGlobal options: --json, --no-color (or NO_COLOR=1), --verbose, --yes")
	fmt.Fprintln(w, "--dry-run is accepted only by the commands that list it, and changes nothing.")
	fmt.Fprintln(w, "Subcommand form also works, for example: local-https status")
	fmt.Fprintf(w, "\nDocumentation and source: %s\n", buildinfo.RepoURL())
	return ExitOK
}

var errNotInstalled = errors.New("not installed. Run: local-https --install")
