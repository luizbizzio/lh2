// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/integrations/technitium"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/migration"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/scheduler"
	"github.com/luizbizzio/local-https/internal/secret"
	"golang.org/x/term"
)

// ensureScheduler installs the renewal schedule for installations that own
// it. A kept v1 schedule is left as it is, but only if it is really there:
// a configuration restored on a replacement host says "v1" although that
// host has no schedule (R63-01). It reports false, after saying so loudly,
// when no schedule could be set up (R10-03).
func (a *App) ensureScheduler(cfg *config.Config) bool {
	if a.Container {
		a.ui.Info("Container mode: the image's \"run\" loop renews certificates (no host schedule is installed).")
		return true
	}
	if cfg.Scheduler.Origin == "v1" {
		if a.hostScheduler().Detect(context.Background()) != "" {
			return true
		}
		a.ui.Info("The 1.x renewal schedule is not on this host; installing Local HTTPS's own (same 40-day certificates).")
	}
	var method string
	var err error
	switch {
	case a.Scheduler != nil:
		method, err = a.Scheduler(context.Background())
	default:
		method, err = a.hostScheduler().Install(context.Background())
	}
	if err != nil {
		a.ui.Error("Automatic renewal is NOT set up: %v", err)
		a.ui.Error("Certificates expire unless \"local-https --renew\" runs regularly. Fix the cause and run \"local-https --install\" again (it repairs the schedule), or schedule --renew yourself.")
		return false
	}
	if cfg.Scheduler.Method != method || cfg.Scheduler.Origin != "local-https" {
		cfg.Scheduler = config.Scheduler{Method: method, Origin: "local-https"}
		if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
			a.ui.Warn("save config: %v", err)
		}
	}
	a.ui.OK("Automatic renewal enabled (%s, twice daily; disruptive restarts only in %s).", method, firstNonEmpty(cfg.Policy.RestartWindow, "any window"))
	return true
}

func hasService(cfg *config.Config, k config.Kind) bool {
	for i := range cfg.Certificates {
		if slices.Contains(serviceKinds(&cfg.Certificates[i]), k) {
			return true
		}
	}
	return false
}

func (a *App) cmdConfigure(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	ctx := context.Background()
	in := a.detect()
	switch {
	case in.kind == installNone:
		a.ui.Error("%v", errNotInstalled)
		return ExitError
	case in.kind == installV1:
		cfg, err := a.adoptV1(ctx, false)
		if err != nil {
			a.ui.Error("%v. Your v1 files were not changed.", err)
			return ExitError
		}
		in = installation{kind: installV2, cfg: cfg}
	case in.err != nil:
		a.ui.Error("%v", in.err)
		return ExitError
	}
	cfg := in.cfg
	if o.has("--strict-mode") {
		return a.switchToStrict(ctx, cfg)
	}
	if o.value("--domain") != "" || (a.ui.interactive && a.Getenv("LOCAL_HTTPS_DOMAIN") == "") {
		domain, _, err := a.resolveDomain(ctx, o, cfg.Identity.Domain)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		if o.value("--domain") == "" {
			for {
				d, err := normalizeDomainAnswer(a.ui.Ask("Certificate domain name (e.g. pi.hole, home.lan)", domain))
				if err == nil {
					domain = d
					break
				}
				a.ui.Warn("Invalid domain. Use letters, digits, dots, and hyphens.")
			}
		}
		if domain != cfg.Identity.Domain {
			cfg.Identity.Domain = domain
			if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
				a.ui.Error("save config: %v", err)
				return ExitError
			}
			a.ui.OK("Using domain: %s", domain)
		}
	}
	if code := a.configureIntegrations(ctx, cfg, o); code != ExitOK {
		return code
	}
	a.ui.OK("Configure completed.")
	return ExitOK
}

// configureIntegrations detects Pi-hole and Technitium and applies HTTPS to
// them (v1 configure flow, local-https.sh:2438-2467).
func (a *App) configureIntegrations(ctx context.Context, cfg *config.Config, o *opts) int {
	svcs := platform.Services{Runner: a.Runner}
	var touched []string
	pi, err := pihole.Detect(ctx, a.Runner, func() bool { return svcs.IsActive(ctx, "lighttpd") })
	if err != nil {
		a.ui.Warn("Pi-hole: %v", err)
	}
	if pi.Present && pi.Stack != pihole.StackNone {
		kind := config.KindPiholeFTL
		if pi.Stack == pihole.StackLighttpd {
			kind = config.KindLighttpd
		}
		a.ui.OK("Pi-hole detected (%s).", pi.Stack)
		if hasService(cfg, kind) {
			a.ui.OK("Pi-hole already uses Local HTTPS.")
		} else {
			apply := truthy(a.Getenv("LOCAL_HTTPS_AUTO_PIHOLE"))
			if a.ui.interactive {
				apply = a.ui.Confirm("Apply HTTPS to Pi-hole now?", false)
			}
			constraints := ""
			if apply && kind == config.KindPiholeFTL && cfg.Profile == config.ProfileStandard {
				// Strict by default; compatibility mode only with explicit
				// approval (ADR 0012). Never falls back to root signing.
				if need, why := a.piholeNeedsCompatibility(ctx, pi); need {
					if a.approveCompatibility(o, "Pi-hole FTL", why) {
						constraints = config.ConstraintsCompatibility
					} else {
						apply = false
						a.ui.Info("Pi-hole keeps its own certificate. Everything else is unchanged.")
					}
				}
			}
			if apply && kind == config.KindLighttpd {
				if err := a.ensureLighttpdOpenSSL(ctx); err != nil {
					a.ui.Error("%v", err)
					return ExitError
				}
			}
			switch {
			case !apply && a.ui.interactive:
				a.ui.Info("Skipping Pi-hole deploy.")
			case !apply && !truthy(a.Getenv("LOCAL_HTTPS_AUTO_PIHOLE")):
				a.ui.Info("Pi-hole detected. Skipping automatic configuration (set LOCAL_HTTPS_AUTO_PIHOLE=1 or run local-https --configure).")
			case !apply:
			default:
				id, err := a.addServiceCert(cfg, kind, constraints)
				if err != nil {
					a.ui.Error("%v", err)
					return ExitError
				}
				touched = append(touched, id)
			}
		}
	}
	var techID string
	tech := technitium.Detect(ctx, svcs, a.unitDir())
	if tech.Present {
		a.ui.OK("Technitium detected.")
		id, err := a.prepareTechnitium(ctx, cfg, tech)
		if err != nil {
			a.ui.Error("Technitium: %v", err)
			return ExitError
		}
		techID = id
	}
	agID, err := a.prepareAdGuard(ctx, cfg, svcs)
	if err != nil {
		a.ui.Error("AdGuard Home: %v", err)
		return ExitError
	}
	if len(touched) > 0 || techID != "" || agID != "" {
		if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
			a.ui.Error("save config: %v", err)
			return ExitError
		}
	}
	if len(touched) > 0 {
		if code := a.renew(cfg, touched, false, false); code != ExitOK {
			return code
		}
	}
	if techID != "" {
		if code := a.configureTechnitiumAPI(ctx, cfg, techID, tech); code != ExitOK {
			return code
		}
	}
	if agID != "" {
		if code := a.configureAdGuardAPI(ctx, cfg, agID); code != ExitOK {
			return code
		}
	}
	return a.configureNginx(ctx, cfg, svcs)
}

func normalizeDomainAnswer(s string) (string, error) {
	return pki.NormalizeDNSName(s)
}

// ensureLighttpdOpenSSL installs lighttpd-mod-openssl like v1 did, but only
// during an explicit configure (never during renewal).
func (a *App) ensureLighttpdOpenSSL(ctx context.Context) error {
	if _, err := os.Stat(lighttpdOpenSSL); err == nil {
		return nil
	}
	if _, err := a.Runner.LookPath("apt-get"); err != nil {
		return fmt.Errorf("lighttpd mod_openssl is missing and apt-get is not available; install it manually")
	}
	if a.ui.interactive && !a.ui.Confirm("Install lighttpd-mod-openssl with apt-get (needs internet)?", true) {
		return fmt.Errorf("lighttpd mod_openssl is required for HTTPS")
	}
	a.ui.Info("Installing: lighttpd-mod-openssl")
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if _, err := a.Runner.Run(ctx, "apt-get", "update"); err != nil {
		return fmt.Errorf("apt-get update failed: %w", err)
	}
	if _, err := a.Runner.Run(ctx, "apt-get", "install", "-y", "lighttpd-mod-openssl"); err != nil {
		return fmt.Errorf("apt-get install failed: lighttpd-mod-openssl: %w", err)
	}
	return nil
}

// addServiceCert wires a service to a certificate. Migrated installations
// keep v1's single certificate and add the service to it; new installations
// get a separate certificate and key per service, readable only by that
// service's account.
func (a *App) addServiceCert(cfg *config.Config, kind config.Kind, constraints string) (string, error) {
	if cfg.Profile == config.ProfileLegacyV1 {
		c := cfg.Find(migration.LegacyCertID)
		if c == nil {
			return "", fmt.Errorf("legacy certificate entry missing")
		}
		if !slices.Contains(c.Services, kind) {
			c.Services = append(c.Services, kind)
		}
		return c.ID, cfg.Validate()
	}
	var id, file, group string
	var format config.OutputFormat
	switch kind {
	case config.KindPiholeFTL:
		id, file, group, format = "pihole", "tls.pem", "pihole", config.FormatBundle
	case config.KindLighttpd:
		id, file, group, format = "pihole", "server.pem", "www-data", config.FormatBundle
	case config.KindAdGuard:
		// AdGuard Home runs as root. The key is listed first: AdGuard Home
		// reloads when the certificate file changes and reads both files
		// then, so the key must already be the new one.
		id, group = "adguard", "root"
	case config.KindNginx:
		// The Nginx master process reads certificates as root.
		id, group = "nginx", "root"
	default:
		return "", fmt.Errorf("unsupported service %s", kind)
	}
	if c := cfg.Find(id); c != nil {
		if constraints != "" {
			c.Constraints = constraints
		}
		return id, cfg.Validate()
	}
	dir := filepath.Join(a.Paths.DeployDir, id)
	if err := a.ensureServiceDir(dir, group); err != nil {
		return "", err
	}
	outputs := []config.Output{{Format: format, Path: filepath.Join(dir, file), Owner: "root", Group: group, Mode: "0640"}}
	if kind == config.KindAdGuard || kind == config.KindNginx {
		outputs = []config.Output{
			{Format: config.FormatKey, Path: filepath.Join(dir, "key.pem"), Owner: "root", Group: group, Mode: "0600"},
			{Format: config.FormatFullChain, Path: filepath.Join(dir, "fullchain.pem"), Owner: "root", Group: group, Mode: "0644"},
		}
	}
	cfg.Certificates = append(cfg.Certificates, config.Certificate{ID: id, Kind: kind, HostIdentity: true, Constraints: constraints, Outputs: outputs})
	return id, cfg.Validate()
}

// ensureServiceDir creates a per-service deployment directory, 0750
// root:<group>, so only that service can read its key.
func (a *App) ensureServiceDir(dir, group string) error {
	if err := keystore.EnsureDir(a.Paths.DeployDir, a.OpenDirSpec); err != nil {
		return err
	}
	spec := keystore.DirSpec{Mode: 0o750, UID: -1, GID: -1, WindowsIncludeCurrentUser: a.DirSpec.WindowsIncludeCurrentUser}
	if runtime.GOOS != "windows" {
		uid, gid, err := platform.LookupIDs("root", group)
		if err != nil {
			return err
		}
		spec.UID, spec.GID = uid, gid
	}
	return keystore.EnsureDir(dir, spec)
}

// prepareTechnitium sets up file access for the Technitium service account
// and the certificate entry. It returns the certificate ID.
func (a *App) prepareTechnitium(ctx context.Context, cfg *config.Config, tech technitium.Info) (string, error) {
	svcs := platform.Services{Runner: a.Runner}
	restartNeeded := false
	if cfg.Profile == config.ProfileLegacyV1 {
		// v1: Technitium's account joins the shared certs group, and a
		// sandboxed (non-root) service gets a ReadOnlyPaths drop-in.
		c := cfg.Find(migration.LegacyCertID)
		if c == nil {
			return "", fmt.Errorf("legacy certificate entry missing")
		}
		for _, u := range []string{"dns-server", tech.User} {
			if u == "" || u == "root" {
				continue
			}
			if _, _, err := platform.LookupIDs(u, ""); err != nil {
				continue
			}
			if err := technitium.EnsureGroupMember(ctx, a.Runner, u, "certs"); err != nil {
				return "", err
			}
		}
		if tech.Unit != "" && tech.User != "root" {
			content := technitium.DropinContent(a.Paths.LegacyCertDir)
			if tech.Dropin != "" && tech.NeedsRestartOnDeploy(a.Paths.Legacy(platform.LegacyServerPFX)) {
				// v1's per-file drop-in forces a restart (DNS gap) on every
				// renewal. Converting it is offered, never forced.
				if !a.ui.interactive || !a.ui.Confirm("Switch Technitium to automatic certificate reload (one restart now, no restarts on future renewals)?", true) {
					content = ""
				}
			}
			if content != "" {
				changed, err := technitium.WriteDropin(ctx, svcs, a.unitDir(), tech.Unit, content)
				if err != nil {
					return "", err
				}
				restartNeeded = restartNeeded || changed
			}
		}
		if !slices.Contains(c.Services, config.KindTechnitium) {
			c.Services = append(c.Services, config.KindTechnitium)
		}
		if restartNeeded {
			a.ui.Info("Restarting Technitium DNS to activate certificate access...")
			if err := svcs.Restart(ctx, tech.Unit); err != nil {
				return "", err
			}
			if !technitium.WaitReachable(ctx, 90*time.Second) {
				return "", fmt.Errorf("Technitium did not become reachable after the restart")
			}
		}
		return c.ID, cfg.Validate()
	}

	id := "technitium"
	group := "root"
	if tech.User != "" && tech.User != "root" {
		group = tech.User
		if _, _, err := platform.LookupIDs("", group); err != nil {
			group = "root"
		}
	}
	dir := filepath.Join(a.Paths.DeployDir, id)
	if err := a.ensureServiceDir(dir, group); err != nil {
		return "", err
	}
	if cfg.Find(id) == nil {
		cfg.Certificates = append(cfg.Certificates, config.Certificate{ID: id, Kind: config.KindTechnitium, HostIdentity: true,
			Outputs: []config.Output{{Format: config.FormatPFX, Path: filepath.Join(dir, "server.pfx"), Owner: "root", Group: group, Mode: "0640"}}})
	}
	if tech.Unit != "" && tech.User != "root" {
		changed, err := technitium.WriteDropin(ctx, svcs, a.unitDir(), tech.Unit, technitium.DropinContent(dir))
		if err != nil {
			return "", err
		}
		if changed {
			a.ui.Info("Restarting Technitium DNS to activate certificate access...")
			if err := svcs.Restart(ctx, tech.Unit); err != nil {
				return "", err
			}
			if !technitium.WaitReachable(ctx, 90*time.Second) {
				return "", fmt.Errorf("Technitium did not become reachable after the restart")
			}
		}
	}
	return id, cfg.Validate()
}

// readSecret reads a hidden line from the terminal, or a plain line when
// stdin is not a terminal.
func (a *App) readSecret(prompt string) secret.Value {
	fmt.Fprint(a.Stdout, prompt)
	if f, ok := a.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.Stdout)
		if err != nil {
			return secret.Value{}
		}
		v := secret.New(b)
		secret.Wipe(b)
		return v
	}
	line, _ := a.ui.in.ReadString('\n')
	return secret.FromString(strings.TrimRight(line, "\r\n"))
}

// technitiumCredentials returns user, password and TOTP from v1's
// environment variables or prompts (local-https.sh:1747-1775).
func (a *App) technitiumCredentials() (string, secret.Value, string, error) {
	user := firstNonEmpty(a.Getenv("LOCAL_HTTPS_TECH_USER"), "admin")
	pass := secret.FromString(a.Getenv("LOCAL_HTTPS_TECH_PASS"))
	if pass.IsZero() {
		if f := a.Getenv("LOCAL_HTTPS_TECH_PASS_FILE"); f != "" {
			b, err := keystore.ReadFileSafe(f, 4096)
			if err != nil {
				return "", secret.Value{}, "", fmt.Errorf("LOCAL_HTTPS_TECH_PASS_FILE: %w", err)
			}
			pass = secret.FromString(strings.TrimRight(string(b), "\r\n"))
			secret.Wipe(b)
		}
	}
	totp := a.Getenv("LOCAL_HTTPS_TECH_TOTP")
	if a.ui.interactive {
		user = a.ui.Ask("Technitium username", user)
		if pass.IsZero() {
			pass = a.readSecret("Technitium password (hidden, required): ")
		}
		if totp == "" {
			totp = a.ui.Ask("TOTP (2FA) code if enabled (optional)", "")
		}
	}
	if pass.IsZero() {
		return "", secret.Value{}, "", fmt.Errorf("a Technitium password is required: set LOCAL_HTTPS_TECH_PASS or LOCAL_HTTPS_TECH_PASS_FILE")
	}
	return user, pass, totp, nil
}

func (a *App) technitiumClient(cfg *config.Config, tech technitium.Info) (*technitium.Client, error) {
	root, _, err := a.loadRoot(installation{kind: installV2, cfg: cfg})
	if err != nil {
		return nil, err
	}
	if tech.HTTPURL != "" {
		return technitium.NewClient(tech.HTTPURL, nil, "", false)
	}
	if tech.TLSAddr == "" {
		return nil, fmt.Errorf("the Technitium web service is not reachable on 127.0.0.1:5380 or :53443")
	}
	insecure := truthy(a.Getenv("LOCAL_HTTPS_TECH_INSECURE_TLS"))
	if insecure {
		a.ui.Warn("LOCAL_HTTPS_TECH_INSECURE_TLS=1: the Technitium certificate is not verified for this loopback connection.")
	}
	return technitium.NewClient("https://"+tech.TLSAddr, root, cfg.Identity.Domain, insecure)
}

// configureTechnitiumAPI deploys the PFX (without health checks, since
// Technitium does not use it yet), points Technitium's web service at it,
// and then verifies that the new certificate is served.
func (a *App) configureTechnitiumAPI(ctx context.Context, cfg *config.Config, id string, tech technitium.Info) int {
	sess, code := a.technitiumLogin(ctx, cfg, tech, false)
	if sess == nil {
		return code
	}
	defer sess.Logout(ctx)
	return a.applyTechnitiumTLS(ctx, cfg, id, sess)
}

// technitiumLogin opens an API session. Without credentials in a
// non-interactive run it returns (nil, ExitOK) with a warning, unless
// required, in which case that is an error.
func (a *App) technitiumLogin(ctx context.Context, cfg *config.Config, tech technitium.Info, required bool) (*technitium.Session, int) {
	user, pass, totp, err := a.technitiumCredentials()
	if err != nil {
		if !a.ui.interactive && !required {
			a.ui.Warn("Technitium detected but not configured: %v. Run local-https --configure later.", err)
			return nil, ExitOK
		}
		a.ui.Error("%v", err)
		return nil, ExitError
	}
	defer pass.Destroy()
	client, err := a.technitiumClient(cfg, tech)
	if err != nil {
		a.ui.Error("Technitium: %v", err)
		return nil, ExitError
	}
	for try := 1; ; try++ {
		sess, err := client.Login(ctx, user, pass, totp)
		if err == nil {
			return sess, ExitOK
		}
		if !a.ui.interactive || try >= 5 {
			a.ui.Error("Technitium login failed: %v", err)
			return nil, ExitError
		}
		a.ui.Fail("Technitium login failed (try %d/5): %v", try, err)
		pass = a.readSecret("Technitium password (hidden, required): ")
		totp = a.ui.Ask("TOTP (2FA) code if enabled (optional)", "")
	}
}

// applyTechnitiumTLS writes the PFX of id and points Technitium at it.
func (a *App) applyTechnitiumTLS(ctx context.Context, cfg *config.Config, id string, sess *technitium.Session) int {
	// Write the PFX first: Technitium validates the file when settings change.
	if code := a.renewOpts(cfg, renewArgs{only: []string{id}, skipKind: config.KindTechnitium}); code != ExitOK {
		return code
	}
	c := cfg.Find(id)
	pfxPath := outputPath(c, config.FormatPFX)
	e := a.newPasswordReader(cfg)
	pfxPass, err := e(c)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	if err := sess.SetWebTLS(ctx, pfxPath, pfxPass); err != nil {
		a.ui.Error("Technitium settings/set failed: %v", err)
		return ExitError
	}
	a.ui.OK("Technitium TLS settings applied.")
	if w, err := sess.GetWebTLS(ctx); err == nil && w.TLSPort > 0 {
		addr := "127.0.0.1:" + strconv.Itoa(w.TLSPort)
		if c.Kind != config.KindLegacyV1 {
			c.Health = &config.Health{Address: addr}
			if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
				a.ui.Warn("save config: %v", err)
			}
		}
		root, _, _ := a.loadRoot(installation{kind: installV2, cfg: cfg})
		if leaf := a.currentLeaf(cfg, id); leaf != nil && root != nil {
			if err := deploy.WaitForCertificate(ctx, addr, cfg.Identity.Domain, root, leaf, 2*time.Second, 90*time.Second); err != nil {
				a.ui.Warn("Technitium does not serve the new certificate yet: %v", err)
			} else {
				a.ui.OK("Technitium serves the Local HTTPS certificate on %s.", addr)
			}
		}
	}
	a.ui.Info("On renew, local-https updates: %s (Technitium reloads it automatically).", pfxPath)
	return ExitOK
}

// hostScheduler returns the renewal scheduler of this operating system.
func (a *App) hostScheduler() scheduler.Installer {
	if a.HostScheduler != nil {
		return a.HostScheduler()
	}
	inst := scheduler.ForHost(runtime.GOOS, a.Runner, platform.Services{Runner: a.Runner}, a.unitDir(), a.Paths.Binary)
	if w, ok := inst.(scheduler.Windows); ok {
		// The task XML is staged in a private directory under the state
		// directory, never in the user's %TEMP% (R19-04).
		ds, fs := a.DirSpec, a.PrivateSpec
		w.TempDir, w.DirSpec, w.FileSpec = filepath.Join(a.Paths.StateDir, "task"), &ds, &fs
		return w
	}
	return inst
}
