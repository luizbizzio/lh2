// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/state"
)

// rootOnlineNotice is shown whenever the Root CA key is on this host.
const rootOnlineNotice = `Root CA key: ONLINE. The Root CA private key is stored on this host in a
root-only file. Anyone who gains root access to this host can copy it and
issue certificates that your devices will trust for ANY website or IP
address. The intermediate CA's name constraints do NOT limit the root key.
Keep this host secure. Make an encrypted copy of the key with
"local-https --backup-root", and take it off this host entirely with
"local-https --offline-root" (see docs/security/root-key.md).`

func (a *App) cmdInstall(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	ctx := context.Background()
	in := a.detect()
	switch in.kind {
	case installV1:
		// v1 would say "Already installed"; 2.0 adopts the installation
		// first (non-destructively) and then reports the same.
		if _, err := a.adoptV1(ctx, o.has("--dry-run")); err != nil {
			a.ui.Error("%v. Your v1 files were not changed.", err)
			return ExitError
		}
		fallthrough
	case installV2:
		if in.err != nil {
			a.ui.Error("Local HTTPS is installed, but its configuration cannot be used: %v", in.err)
			a.ui.Error("Nothing was changed (the Root CA and keys are kept). Run local-https --doctor, or restore the configuration from a backup.")
			return ExitError
		}
		// v1 prints this and exits 0 (local-https.sh:2472-2490). The
		// schedule is repaired if it is missing (for example after an
		// uninstall that kept the keys).
		a.ui.Println("")
		a.ui.OK("Already installed.")
		a.ui.KV("Config", a.Paths.ConfigFile)
		if !o.has("--dry-run") {
			if cfg, err := config.Load(a.Paths.ConfigFile); err == nil && cfg.Scheduler.Origin != "v1" {
				if !a.ensureScheduler(cfg) {
					return ExitError
				}
			}
		}
		a.ui.Println("\nUse:\n  local-https --renew\n  local-https --status\n  local-https --configure\n  local-https --add-cert <id> ...")
		return ExitOK
	}

	domain, source, err := a.resolveDomain(ctx, o, "")
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	if o.value("--domain") == "" && a.Getenv("LOCAL_HTTPS_DOMAIN") == "" {
		for {
			ans := a.ui.Ask("Certificate domain name (e.g. pi.hole, home.lan)", domain)
			d, err := pki.NormalizeDNSName(ans)
			if err == nil {
				if d != domain {
					source = "prompt"
				}
				domain = d
				break
			}
			a.ui.Warn("Invalid domain. Use letters, digits, dots, and hyphens.")
		}
	}

	cfg := config.NewStandard(domain)
	host := a.discoverHost(ctx, cfg.Identity.Tailscale)
	cfg.Issuer.ScopeDNS = scopeNames(cfg, host)

	for _, p := range discovery.GlobalIPv6Prefixes(host.Addrs, cfg.TrustedPrefixes()) {
		if a.ui.Confirm(fmt.Sprintf("Trust the global IPv6 prefix %s for certificate addresses?", p), false) {
			cfg.Network.TrustedPrefixes = append(cfg.Network.TrustedPrefixes, p.String())
		} else {
			a.ui.Info("Not trusting %s; add it later in %s (network.trusted_prefixes).", p, a.Paths.ConfigFile)
		}
	}
	if err := cfg.Validate(); err != nil {
		a.ui.Error("invalid configuration: %v", err)
		return ExitError
	}

	scope, _ := pki.Scope{DNS: append([]string{cfg.Identity.Domain}, cfg.Issuer.ScopeDNS...), IP: cfg.TrustedPrefixes()}.Normalize()
	a.ui.Println("")
	a.ui.Step("Planned changes")
	a.ui.KV("Domain", fmt.Sprintf("%s (from %s)", domain, source))
	a.ui.KV("New Root CA", "ECDSA P-256, valid 10 years, stays on this host (see notice below)")
	a.ui.KV("Intermediate CA", "ECDSA P-256, valid 1 year, renewed automatically")
	a.ui.KV("Approved names", strings.Join(scope.DNS, ", ")+" (and their subdomains)")
	var pfx []string
	for _, p := range scope.IP {
		pfx = append(pfx, p.String())
	}
	a.ui.KV("Trusted networks", strings.Join(pfx, ", "))
	a.ui.KV("Certificate policy", fmt.Sprintf("leaf %s, renew %s before expiry, check every %s", cfg.Policy.LeafValidity, cfg.Policy.RenewBefore, cfg.Policy.CheckInterval))
	a.ui.KV("Files", fmt.Sprintf("%s (config, CA, keys), %s (state)", a.Paths.ConfigDir, a.Paths.StateDir))
	a.ui.Println("")
	a.ui.Warn("%s", rootOnlineNotice)
	a.ui.Println("")
	if o.has("--dry-run") {
		a.ui.Info("Dry run: nothing was changed.")
		return ExitOK
	}
	if !o.has("--yes") && !a.ui.Confirm("Continue?", false) {
		if a.ui.interactive {
			a.ui.Fail("Aborted.")
			return ExitError
		}
		// Non-interactive runs without --yes keep v1's behaviour of proceeding
		// (v1 confirm_start returns success when non-interactive).
	}

	for _, d := range []struct {
		path string
		spec keystore.DirSpec
	}{
		{a.Paths.ConfigDir, a.OpenDirSpec}, {a.Paths.CADir, a.DirSpec}, {a.Paths.PrivateDir, a.DirSpec},
		{a.Paths.DeployDir, a.OpenDirSpec}, {a.Paths.StateDir, a.OpenDirSpec}, {a.Paths.SnapshotDir, a.DirSpec},
	} {
		if err := keystore.EnsureDir(d.path, d.spec); err != nil {
			a.ui.Error("create %s: %v", d.path, err)
			return ExitError
		}
	}
	now := a.Now()
	is, err := a.store().Initialize(cfg, host.Hostname, now)
	if err != nil {
		a.ui.Error("create CA: %v", err)
		return ExitError
	}
	a.ui.OK("Root CA created: %s", is.Root.Subject.CommonName)
	a.ui.OK("Intermediate CA created (expires %s)", is.Cert.NotAfter.UTC().Format("2006-01-02"))
	if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
		a.ui.Error("save config: %v", err)
		return ExitError
	}
	st := state.New(now)
	st.AddEvent(now, "installed", "", "new standard installation")
	if err := st.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
		a.ui.Error("save state: %v", err)
		return ExitError
	}

	a.ui.Println("")
	a.ui.Step("Install the Root CA on your devices (one-time trust decision)")
	a.ui.KV("Root CA file", a.Paths.PublicRoot)
	a.ui.KV("SHA-256 fingerprint", pki.FingerprintColon(is.Root))
	a.ui.Println("Compare this fingerprint with the one your device shows before trusting it.")
	a.ui.Println("")
	a.ui.Printf("%s", formats.EncodeCertificatesPEM(is.Root))
	a.ui.Println("")
	a.ui.Info("Next: add a certificate for a service, for example:")
	a.ui.Println("  local-https --add-cert web --out bundle:/etc/myservice/tls.pem --owner root --mode 0640")
	scheduled := a.ensureScheduler(cfg)
	if code := a.configureIntegrations(context.Background(), cfg, o); code != ExitOK {
		return code
	}
	a.offerRootBackup(cfg)
	a.recommendOfflineRoot()
	if !scheduled {
		a.ui.Error("Installed, but without automatic renewal (see above).")
		return ExitError
	}
	a.ui.OK("Done.")
	return ExitOK
}

// recommendOfflineRoot recommends keeping the Root CA key off this host
// (ADR 0004) and, interactively, offers to start the guided procedure. It is
// never required: an online root keeps everything working.
func (a *App) recommendOfflineRoot() {
	a.ui.Println("")
	a.ui.Step("Recommended: keep the Root CA key offline")
	a.ui.Println("Service certificates renew with the intermediate CA, so the Root CA key is not")
	a.ui.Println("needed day to day. Kept on removable storage instead of this host, it cannot be")
	a.ui.Println("copied by someone who breaks into the host. About once a year you renew the")
	a.ui.Println("intermediate CA with it (local-https --renew-intermediate); Local HTTPS warns you")
	a.ui.Println("weeks ahead. This is optional.")
	if !a.ui.interactive {
		a.ui.Info("To do it later: sudo local-https --offline-root")
		return
	}
	if !a.ui.Confirm("Take the Root CA key offline now (guided, a verified backup comes first)?", false) {
		a.ui.Info("You can do it any time: sudo local-https --offline-root")
		return
	}
	if code := a.cmdOfflineRoot(&opts{values: map[string][]string{}, flags: map[string]bool{}}); code != ExitOK {
		a.ui.Warn("The Root CA key is still on this host. You can try again: sudo local-https --offline-root")
	}
}

// offerRootBackup offers an encrypted Root CA key backup right after a
// new installation (interactive only); non-interactive installations get
// the reminder from --status and --doctor.
func (a *App) offerRootBackup(cfg *config.Config) {
	if !a.ui.interactive {
		a.ui.Info("Make an encrypted backup of the Root CA key: local-https --backup-root")
		return
	}
	a.ui.Println("")
	a.ui.Step("Root CA key backup")
	a.ui.Println("If this host is lost, the backup lets you keep the root your devices trust.")
	if !a.ui.Confirm("Write an encrypted backup of the Root CA key now?", true) {
		a.ui.Info("You can do it later: local-https --backup-root")
		return
	}
	a.withLock(func() int {
		if rec, _ := a.backupRoot(cfg, &opts{values: map[string][]string{}, flags: map[string]bool{}}); rec != nil {
			a.printRootBackupAdvice(rec)
		}
		return ExitOK
	})
}

// parseOutput parses "<format>:<path>". The first colon separates them, so
// Windows paths such as bundle:C:\certs\tls.pem work.
func parseOutput(s string) (config.Output, error) {
	f, p, ok := strings.Cut(s, ":")
	if !ok || f == "" || p == "" {
		return config.Output{}, fmt.Errorf("--out must be <format>:<path> (formats: cert, chain, fullchain, key, bundle, legacy-pem, pfx, der)")
	}
	return config.Output{Format: config.OutputFormat(f), Path: p}, nil
}

// parseReload accepts a JSON array (["systemctl","reload","nginx"]) or a
// whitespace-separated command without quoting. No shell is ever involved.
func parseReload(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		var argv []string
		if err := json.Unmarshal([]byte(s), &argv); err != nil {
			return nil, fmt.Errorf("--reload: invalid JSON array: %w", err)
		}
		return argv, nil
	}
	if strings.ContainsAny(s, `"'`+"`$|&;<>\\") {
		return nil, fmt.Errorf(`--reload: quoting and shell syntax are not supported; use a JSON array such as '["systemctl","reload","nginx"]'`)
	}
	return strings.Fields(s), nil
}

func (a *App) cmdAddCert(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	if len(o.args) != 1 {
		a.ui.Error("usage: local-https --add-cert <id> [options]")
		return ExitUsage
	}
	in := a.detect()
	if in.kind != installV2 || in.err != nil {
		a.ui.Error("%v", firstErr(in.err, errNotInstalled))
		return ExitError
	}
	cfg := in.cfg
	id := o.args[0]
	if cfg.Find(id) != nil {
		a.ui.Error("a certificate with id %q already exists", id)
		return ExitError
	}
	c := config.Certificate{ID: id, Kind: config.KindManual, HostIdentity: !o.has("--no-host-identity"),
		DNSNames: o.all("--name"), IPs: o.all("--ip"), KeyType: o.value("--key-type")}
	if o.has("--no-key-rotation") {
		f := false
		c.RotateKey = &f
	}
	for _, s := range o.all("--out") {
		out, err := parseOutput(s)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitUsage
		}
		out.Owner, out.Group, out.Mode = o.value("--owner"), o.value("--group"), o.value("--mode")
		c.Outputs = append(c.Outputs, out)
	}
	if r := o.value("--reload"); r != "" {
		argv, err := parseReload(r)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitUsage
		}
		c.Reload = argv
	}
	if h := o.value("--health"); h != "" {
		c.Health = &config.Health{Address: h}
	}
	if o.has("--compatibility-mode") {
		if cfg.Profile != config.ProfileStandard {
			a.ui.Error("compatibility mode exists only for new installations (migrated v1 installations have no name constraints)")
			return ExitError
		}
		if !a.approveCompatibility(o, "Certificate "+id, "requested with --compatibility-mode") {
			return ExitError
		}
		c.Constraints = config.ConstraintsCompatibility
	}
	cfg.Certificates = append(cfg.Certificates, c)
	if err := cfg.Validate(); err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	if o.has("--dry-run") {
		a.ui.Info("Dry run: certificate %q is valid; nothing was changed.", id)
		return ExitOK
	}
	if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
		a.ui.Error("save config: %v", err)
		return ExitError
	}
	a.ui.OK("Added certificate %q.", id)
	return a.renew(cfg, []string{id}, false, false)
}

func (a *App) cmdRemoveCert(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	if len(o.args) != 1 {
		a.ui.Error("usage: local-https --remove-cert <id>")
		return ExitUsage
	}
	in := a.detect()
	if in.kind != installV2 || in.err != nil {
		a.ui.Error("%v", firstErr(in.err, errNotInstalled))
		return ExitError
	}
	cfg, id := in.cfg, o.args[0]
	idx := -1
	for i, c := range cfg.Certificates {
		if c.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		a.ui.Error("no certificate with id %q", id)
		return ExitError
	}
	if cfg.Certificates[idx].Kind != config.KindManual {
		a.ui.Error("%q is managed by a service integration; remove it with --configure", id)
		return ExitError
	}
	outs := cfg.Certificates[idx].Outputs
	// A deployment of this certificate that was interrupted must finish or
	// roll back first: removing the definition would leave its journal to a
	// later certificate with the same ID (R56-01).
	st, serr := state.Load(a.Paths.StateFile)
	if serr != nil && !errors.Is(serr, os.ErrNotExist) {
		a.ui.Error("state: %v", serr)
		return ExitError
	}
	if st != nil {
		if txn := st.Journal[id]; txn != nil && txn.Phase != state.PhaseStaged {
			a.ui.Error("A deployment of %q was interrupted; run local-https --renew first so it is finished or rolled back. Nothing was changed.", id)
			return ExitError
		}
	}
	cfg.Certificates = append(cfg.Certificates[:idx], cfg.Certificates[idx+1:]...)
	if o.has("--dry-run") {
		a.ui.Info("Dry run: would stop managing %q.", id)
		return ExitOK
	}
	if err := cfg.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
		a.ui.Error("save config: %v", err)
		return ExitError
	}
	if st != nil {
		// Its state goes with it: the committed certificate record, a
		// staged candidate that was never deployed, and its failure backoff.
		delete(st.Certificates, id)
		delete(st.Journal, id)
		delete(st.Failures, id)
		st.AddEvent(a.Now(), "removed", id, "certificate no longer managed")
		if err := st.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
			a.ui.Warn("save state: %v", err)
		}
	}
	a.ui.OK("Stopped managing %q. No files were deleted.", id)
	for _, out := range outs {
		a.ui.Info("Deployed file kept: %s", out.Path)
	}
	a.ui.Info("Stored keys kept: %s", a.Paths.CertDir(id))
	return ExitOK
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
