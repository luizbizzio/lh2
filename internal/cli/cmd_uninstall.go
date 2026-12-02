// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/integrations/adguard"
	"github.com/luizbizzio/local-https/internal/integrations/nginx"
	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/integrations/technitium"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
)

// v1 cron log and logrotate files (local-https.sh:107-108).
const (
	v1CronLog   = "/var/log/local-https-renew.log"
	v1Logrotate = "/etc/logrotate.d/local-https-renew"
)

func (a *App) typed(word, prompt string) bool {
	if !a.ui.interactive {
		return false
	}
	return strings.TrimSpace(a.ui.Ask(prompt, "")) == word
}

// cmdUninstall removes the program and its schedule. Keys, certificates,
// the Root CA and the compromise ledger are kept unless --purge-certs is
// given and confirmed (v1 local-https.sh:2231-2295, with v1's gaps fixed:
// Pi-hole FTL and Technitium are never left pointing at deleted files).
func (a *App) cmdUninstall(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	ctx := context.Background()
	purge := o.has("--purge-certs")
	in := a.detect()
	var cfg *config.Config
	if in.kind == installV2 && in.err == nil {
		cfg = in.cfg
	}
	u := a.ui
	u.Println("")
	u.Println("==================== local-https uninstall ====================")
	u.Println("\nThis will remove:")
	u.Println("- " + a.Paths.Binary)
	u.Println("- the renewal schedule (local-https-renew.service and .timer, or the cron entry)")
	u.Println("- " + v1CronLog + " and " + v1Logrotate + " (if present)")
	u.Println("- runtime state in " + a.Paths.StateDir + " (the compromise ledger is kept)")
	u.Println("- the Lighttpd block (# BEGIN local-https) (if present)")
	if purge {
		u.Println("\nAlso requested (--purge-certs):")
		u.Println("- Root CA, keys and certificates: " + strings.Join(a.purgeTargets(cfg), ", "))
		u.Println("- Pi-hole FTL is switched back to its own certificate; the Technitium drop-in is removed")
	} else {
		u.Println("\nKept: Root CA, keys, certificates and configuration. Certificates will no longer be renewed.")
	}
	u.Println("")
	if purge && runtime.GOOS == "linux" {
		// Deleting the files an included snippet points at would make the
		// next Nginx reload or start fail.
		if ng := nginx.Detect(ctx, a.Runner, platform.Services{Runner: a.Runner}, nginxConfDir); ng.MayInclude() {
			why := "Nginx includes"
			if !ng.Included {
				why = "\"nginx -T\" could not run to check whether Nginx includes"
			}
			u.Error("%s %s, which points at certificates --purge-certs would delete; Nginx would then fail to start. Remove the include lines (or, if nothing includes it, delete the snippet), reload Nginx, and run the uninstall again. Nothing was changed.", why, ng.Snippet)
			return ExitError
		}
	}
	if !o.has("--yes") {
		if !a.typed("UNINSTALL", "Type UNINSTALL to continue") {
			u.Error("Cancelled.")
			return ExitError
		}
		if purge && !a.typed("PURGE", "Type PURGE to delete keys and certificates too") {
			u.Error("Cancelled (purge).")
			return ExitError
		}
	}
	// Uninstall changes the state like any other operation: it holds the
	// global lock, so it never runs while a renewal does (R28-02, R8-01).
	return a.withLock(func() int { return a.uninstallLocked(ctx, cfg, purge) })
}

func (a *App) uninstallLocked(ctx context.Context, cfg *config.Config, purge bool) int {
	u := a.ui
	// Services are unhooked before anything is deleted. If one still points
	// at the files and cannot be switched away, nothing is deleted (R6-02).
	if purge && runtime.GOOS == "linux" {
		if err := errors.Join(a.unhookServicesForPurge(ctx)...); err != nil {
			u.Error("A service could not be switched away from the Local HTTPS certificates: %v", err)
			u.Error("Nothing was deleted, so no service is left pointing at missing files. Fix the service (see --doctor) and run the uninstall again.")
			return ExitError
		}
	}
	var errs []error
	// The schedule is removed on every system (systemd/cron, launchd, Task
	// Scheduler), so nothing keeps starting a deleted binary (R6-01).
	errs = append(errs, a.hostScheduler().Remove(ctx))
	if runtime.GOOS == "linux" {
		svcs := platform.Services{Runner: a.Runner}
		for _, f := range []string{v1CronLog, v1Logrotate} {
			errs = append(errs, keystore.RemoveFile(f))
		}
		if b, err := keystore.ReadFileSafe(lighttpdConfig, 1<<20); err == nil && strings.Contains(string(b), pihole.BeginMarker) {
			if out := pihole.Remove(b); !bytes.Equal(out, b) {
				mode, uid, gid, _ := keystore.FileMeta(lighttpdConfig)
				errs = append(errs, keystore.WriteFileAtomic(lighttpdConfig, out, keystore.FileSpec{Mode: os.FileMode(mode), UID: uid, GID: gid}))
				errs = append(errs, svcs.Restart(ctx, "lighttpd"))
			}
		}
	}
	// Runtime state: everything except the ledger (and its anchor, in the
	// config directory) unless purging. The lock file is never deleted: it
	// is held right now, and a lock protects an open file, not a name.
	if entries, err := os.ReadDir(a.Paths.StateDir); err == nil {
		for _, en := range entries {
			p := filepath.Join(a.Paths.StateDir, en.Name())
			if (!purge && p == a.Paths.LedgerFile) || p == a.Paths.LockFile {
				continue
			}
			errs = append(errs, os.RemoveAll(p))
		}
	}
	if purge {
		for _, p := range a.purgeTargets(cfg) {
			errs = append(errs, os.RemoveAll(p))
		}
	}
	errs = append(errs, keystore.RemoveFile(a.Paths.Binary))
	u.Println("")
	if err := errors.Join(errs...); err != nil {
		u.Error("Uninstall incomplete; these items remain: %v", err)
		return ExitError
	}
	u.OK("Uninstall completed.")
	if purge {
		u.Info("Remove the old Root CA from your devices if you no longer use it.")
		u.Info("%s is kept (an empty lock file); delete it once no local-https process runs.", a.Paths.LockFile)
	}
	return ExitOK
}

// purgeTargets lists the directories --purge-certs deletes.
func (a *App) purgeTargets(cfg *config.Config) []string {
	var out []string
	if a.Paths.LegacyCertDir != "" {
		if _, err := os.Stat(a.Paths.Legacy(platform.LegacyRootCert)); err == nil {
			out = append(out, a.Paths.LegacyCertDir)
		}
	}
	if _, err := os.Stat(a.Paths.ConfigDir); err == nil {
		out = append(out, a.Paths.ConfigDir)
	}
	return out
}

// unhookServicesForPurge makes sure no service keeps pointing at files that
// are about to be deleted.
func (a *App) unhookServicesForPurge(ctx context.Context) []error {
	var errs []error
	svcs := platform.Services{Runner: a.Runner}
	if info, err := pihole.Detect(ctx, a.Runner, nil); err == nil && info.Stack == pihole.StackFTL {
		ours := strings.HasPrefix(info.TLSCert, a.Paths.ConfigDir+string(filepath.Separator)) ||
			(a.Paths.LegacyCertDir != "" && strings.HasPrefix(info.TLSCert, a.Paths.LegacyCertDir+string(filepath.Separator)))
		if ours {
			a.ui.Info("Switching Pi-hole FTL back to its own certificate...")
			errs = append(errs, pihole.FTL{Runner: a.Runner, Services: svcs}.Revert(ctx))
		}
	}
	tech := technitium.Detect(ctx, svcs, a.unitDir())
	if tech.Unit != "" {
		errs = append(errs, technitium.RemoveDropin(ctx, svcs, a.unitDir(), tech.Unit))
	}
	if tech.Present {
		a.ui.Warn("Technitium still points at the deleted PFX. In its web console, choose Settings > Web Service and enable the self-signed certificate (or set another certificate).")
	}
	// Changing AdGuard Home's settings needs its password, which is never
	// stored; it keeps serving the loaded certificate until it restarts and
	// then turns HTTPS off by itself.
	if ng := nginx.Detect(ctx, a.Runner, svcs, nginxConfDir); ng.Snippet != "" {
		if b, err := keystore.ReadFileSafe(ng.Snippet, 1<<16); err == nil && strings.HasPrefix(string(b), nginx.Marker) {
			errs = append(errs, keystore.RemoveFile(ng.Snippet))
		}
	}
	if ag := adguard.Detect(ctx, svcs); strings.HasPrefix(ag.CertPath, a.Paths.ConfigDir+string(filepath.Separator)) {
		a.ui.Warn("AdGuard Home still points at the deleted certificate and turns HTTPS off at its next start. In its web interface, open Settings > Encryption settings and choose another certificate or turn encryption off.")
	}
	return errs
}

func (a *App) cmdRotatePFXPass(o *opts) int {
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
	id := o.value("--target")
	if id == "" {
		var pfx []string
		for _, c := range cfg.Certificates {
			if outputPath(&c, config.FormatPFX) != "" {
				pfx = append(pfx, c.ID)
			}
		}
		if len(pfx) != 1 {
			a.ui.Error("choose a certificate with --target <id> (PFX certificates: %s)", strings.Join(pfx, ", "))
			return ExitUsage
		}
		id = pfx[0]
	}
	c := cfg.Find(id)
	if c == nil || outputPath(c, config.FormatPFX) == "" {
		a.ui.Error("certificate %q has no PFX output", id)
		return ExitError
	}
	feedsTech := false
	for _, k := range serviceKinds(c) {
		feedsTech = feedsTech || k == config.KindTechnitium
	}
	if feedsTech && !a.ui.interactive && a.Getenv("LOCAL_HTTPS_TECH_PASS") == "" && a.Getenv("LOCAL_HTTPS_TECH_PASS_FILE") == "" {
		a.ui.Error("Technitium uses this PFX. For a non-interactive rotation, set LOCAL_HTTPS_TECH_PASS or LOCAL_HTTPS_TECH_PASS_FILE.")
		return ExitError
	}
	// Technitium must accept the new password through its API: log in
	// before anything changes, so a failed login leaves the password, the
	// PFX and Technitium's settings as they were (R7-02).
	var sess *technitium.Session
	if feedsTech {
		tech := technitium.Detect(ctx, platform.Services{Runner: a.Runner}, a.unitDir())
		s, _ := a.technitiumLogin(ctx, cfg, tech, true)
		if s == nil {
			a.ui.Error("The PFX password was not changed.")
			return ExitError
		}
		defer s.Logout(ctx)
		sess = s
	}
	// Replace the password file; the deployment below rewrites the PFX.
	path := a.Paths.SecretFile(id)
	if c.Kind == config.KindLegacyV1 {
		path = a.Paths.Legacy(platform.LegacyPFXPass)
	}
	old, err := keystore.ReadFileSafe(path, 4096)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		a.ui.Error("%v", err)
		return ExitError
	}
	defer secret.Wipe(old)
	// restore puts the previous password back and rewrites the PFX with it.
	restore := func() int {
		if len(old) > 0 {
			if err := keystore.WriteFileAtomic(path, old, a.PrivateSpec); err != nil {
				a.ui.Error("Could not put the previous PFX password back (%v); the new one is in %s.", err, path)
				return ExitError
			}
			skip := config.Kind("")
			if feedsTech {
				skip = config.KindTechnitium
			}
			a.renewOpts(cfg, renewArgs{only: []string{id}, skipKind: skip})
			a.ui.Warn("The previous PFX password and PFX were put back.")
		}
		return ExitError
	}
	if err := keystore.RemoveFile(path); err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	if _, err := a.newPasswordReader(cfg)(c); err != nil {
		a.ui.Error("%v", err)
		return restore()
	}
	if feedsTech {
		if code := a.applyTechnitiumTLS(ctx, cfg, id, sess); code != ExitOK {
			return restore()
		}
	} else if code := a.renewOpts(cfg, renewArgs{only: []string{id}}); code != ExitOK {
		return restore()
	}
	a.ui.OK("PFX password rotated: %s", path)
	a.ui.Info("To print it: local-https --print-pfx-pass%s", map[bool]string{true: "", false: " --target " + id}[c.Kind == config.KindLegacyV1])
	a.ui.OK("PFX password rotation completed.")
	return ExitOK
}
