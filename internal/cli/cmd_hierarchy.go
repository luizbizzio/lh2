// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/integrations/pihole"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/migration"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

// Moving a migrated v1 installation to the new hierarchy (ADR 0013):
//
//	local-https --new-hierarchy            prepare: create the new root and
//	                                       intermediate; nothing served changes
//	local-https --new-hierarchy activate   issue from the new hierarchy, keep
//	                                       v1's file paths, delete the old key
//
// Devices must trust the new root before activation. The v1 root keeps
// signing until then, so nothing breaks while devices are updated.

// standardFrom builds the standard configuration a v1 installation moves
// to: same domain, names, files and services; the standard policy (30/10
// days, twice-daily schedule, restart window); the v1 certificate entry
// keeps its paths and PFX password, but its files now carry the chain.
func (a *App) standardFrom(legacy *config.Config) (*config.Config, error) {
	next := config.NewStandard(legacy.Identity.Domain)
	next.Identity = legacy.Identity
	if len(legacy.Network.TrustedPrefixes) > 0 {
		next.Network.TrustedPrefixes = slices.Clone(legacy.Network.TrustedPrefixes)
	}
	next.Issuer.KeyType = legacy.Issuer.KeyType
	host := a.discoverHost(context.Background(), next.Identity.Tailscale)
	next.Issuer.ScopeDNS = scopeNames(next, host)
	for _, c := range legacy.Certificates {
		c := c
		if c.Kind == config.KindLegacyV1 {
			c.Outputs = slices.Clone(c.Outputs)
			for i := range c.Outputs {
				switch c.Outputs[i].Format {
				case config.FormatCert:
					// Consumers of server.crt now need the intermediate too.
					c.Outputs[i].Format = config.FormatFullChain
				case config.FormatLegacyPEM:
					c.Outputs[i].Format = config.FormatBundle
				}
			}
			c.Services = slices.Clone(c.Services)
		}
		next.Certificates = append(next.Certificates, c)
	}
	return next, next.Validate()
}

func (a *App) cmdNewHierarchy(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	step := "prepare"
	if len(o.args) == 1 {
		step = o.args[0]
	}
	if step != "prepare" && step != "activate" {
		a.ui.Error("usage: local-https --new-hierarchy [prepare | activate] [--compatibility-mode] [--yes]")
		return ExitUsage
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
	if err != nil {
		a.ui.Error("state: %v", err)
		return ExitError
	}
	mv := st.HierarchyMove
	if cfg.Profile == config.ProfileStandard && (mv == nil || !mv.ActivatedAt.IsZero()) {
		a.ui.OK("This installation already uses the root, intermediate and leaf hierarchy.")
		return ExitOK
	}
	if step == "prepare" {
		return a.prepareHierarchy(cfg)
	}
	return a.activateHierarchy(cfg, o)
}

func (a *App) prepareHierarchy(legacy *config.Config) int {
	store := a.store()
	var newRoot *x509.Certificate
	code := a.withLock(func() int {
		if r, err := store.LoadRoot(config.ProfileStandard); err == nil {
			newRoot = r
			a.ui.Info("The new hierarchy was already prepared.")
			return ExitOK
		}
		next, err := a.standardFrom(legacy)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		for _, d := range []struct {
			path string
			spec keystore.DirSpec
		}{{a.Paths.ConfigDir, a.OpenDirSpec}, {a.Paths.CADir, a.DirSpec}} {
			if err := keystore.EnsureDir(d.path, d.spec); err != nil {
				a.ui.Error("%v", err)
				return ExitError
			}
		}
		is, err := store.Initialize(next, a.Hostname(), a.Now())
		if err != nil {
			a.ui.Error("create the new Root CA: %v", err)
			return ExitError
		}
		newRoot = is.Root
		st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
		if err == nil {
			st.HierarchyMove = &state.HierarchyMove{PreparedAt: a.Now().UTC(), NewRootSHA256: pki.FingerprintHex(newRoot)}
			st.AddEvent(a.Now(), "hierarchy-prepared", "", pki.FingerprintColon(newRoot))
			err = st.Save(a.Paths.StateFile, a.PublicSpec)
		}
		if err != nil {
			a.ui.Error("save state: %v", err)
			return ExitError
		}
		a.ui.OK("New Root CA and intermediate CA created. Nothing that is served has changed.")
		return ExitOK
	})
	if code != ExitOK {
		return code
	}
	a.ui.Println("")
	a.ui.Step("Install the NEW Root CA on every device, next to the current one")
	a.ui.KV("Root CA file", a.Paths.PublicRoot)
	a.ui.KV("SHA-256 fingerprint", pki.FingerprintColon(newRoot))
	a.ui.Println("")
	a.ui.Printf("%s", formats.EncodeCertificatesPEM(newRoot))
	a.ui.Println("")
	a.ui.Println("Your services keep using certificates from the current v1 root until you")
	a.ui.Println("activate the new hierarchy. Once every device trusts the new root, run:")
	a.ui.Println("  local-https --new-hierarchy activate")
	return ExitOK
}

func (a *App) activateHierarchy(cfg *config.Config, o *opts) int {
	ctx := context.Background()
	store := a.store()
	newRoot, err := store.LoadRoot(config.ProfileStandard)
	if err != nil {
		a.ui.Error("Prepare the new hierarchy first: local-https --new-hierarchy")
		return ExitError
	}
	if !a.rootNotCompromised(newRoot) {
		return ExitError
	}
	resuming := cfg.Profile == config.ProfileStandard
	var oldRoot *x509.Certificate
	if !resuming {
		if oldRoot, err = store.LoadRoot(config.ProfileLegacyV1); err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		a.ui.Section("Activate the new hierarchy")
		a.ui.KV("New Root CA", pki.FingerprintColon(newRoot))
		a.ui.KV("v1 Root CA", pki.FingerprintColon(oldRoot))
		a.ui.Println("- Every certificate is reissued from the new intermediate CA and deployed now.")
		a.ui.Println("- Devices that do not trust the new root will show certificate errors.")
		a.ui.Println("- File paths, owners and the PFX password stay the same; server.crt and")
		a.ui.Println("  server.pem now also contain the intermediate CA.")
		a.ui.Println("- Once everything is deployed, the v1 root's private key is deleted, so it can")
		a.ui.Println("  never sign again. Remove the v1 root from your devices afterwards.")
		switch {
		case o.has("--yes"):
		case !a.ui.interactive:
			a.ui.Error("Activation needs confirmation: run interactively or add --yes.")
			return ExitError
		case !a.typed("ACTIVATE", "Type ACTIVATE once every device trusts the new root"):
			a.ui.Fail("Aborted. Nothing was changed.")
			return ExitError
		}
		next, err := a.standardFrom(cfg)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		// Pi-hole FTL built with mbed TLS cannot load the strict chain: it
		// gets its own certificate in compatibility mode (explicit approval)
		// instead of weakening the v1 files other services use.
		if c := next.Find(migration.LegacyCertID); c != nil && slices.Contains(c.Services, config.KindPiholeFTL) {
			pi, _ := pihole.Detect(ctx, a.Runner, nil)
			if need, why := a.piholeNeedsCompatibility(ctx, pi); need {
				if !a.approveCompatibility(o, "Pi-hole FTL", why) {
					a.ui.Fail("Activation stopped: Pi-hole FTL needs compatibility mode. Nothing was changed.")
					return ExitError
				}
				c.Services = slices.DeleteFunc(c.Services, func(k config.Kind) bool { return k == config.KindPiholeFTL })
				if _, err := a.addServiceCert(next, config.KindPiholeFTL, config.ConstraintsCompatibility); err != nil {
					a.ui.Error("%v", err)
					return ExitError
				}
			}
		}
		next.Scheduler = config.Scheduler{}
		if err := next.Save(a.Paths.ConfigFile, a.PublicSpec); err != nil {
			a.ui.Error("save config: %v", err)
			return ExitError
		}
		if st, err := state.LoadOrNew(a.Paths.StateFile, a.Now()); err == nil {
			if st.HierarchyMove == nil {
				st.HierarchyMove = &state.HierarchyMove{NewRootSHA256: pki.FingerprintHex(newRoot)}
			}
			st.HierarchyMove.OldRootSHA256 = pki.FingerprintHex(oldRoot)
			st.AddEvent(a.Now(), "hierarchy-activating", "", pki.FingerprintColon(newRoot))
			_ = st.Save(a.Paths.StateFile, a.PublicSpec)
		}
		cfg = next
		a.ensureScheduler(cfg)
	}
	a.ui.Step("Issuing and deploying certificates from the new hierarchy")
	code := a.renew(cfg, nil, true, false)
	if pending := a.notOnNewHierarchy(cfg); len(pending) > 0 {
		a.ui.Warn("Not deployed yet: %v. They keep their v1-root certificates, which devices still trust.", pending)
		a.ui.Info("Fix the problem shown above, then finish with: local-https --new-hierarchy activate")
		return ExitError
	}
	return max(code, a.finishHierarchy(newRoot))
}

// notOnNewHierarchy lists certificates whose deployed certificate was not
// issued by one of the new intermediates.
func (a *App) notOnNewHierarchy(cfg *config.Config) []string {
	st, err := state.Load(a.Paths.StateFile)
	if err != nil {
		return []string{"(state unreadable)"}
	}
	store := a.store()
	serials := []string{}
	for _, l := range []ca.Line{ca.Strict, ca.Compatibility} {
		if c, err := store.CurrentLine(l); err == nil {
			serials = append(serials, pki.SerialHex(c.SerialNumber))
		}
	}
	var out []string
	for _, c := range cfg.Certificates {
		cs := st.Certificates[c.ID]
		if cs == nil || cs.LastDeploy == nil || !cs.LastDeploy.OK || !slices.Contains(serials, cs.IssuerSerial) {
			out = append(out, c.ID)
		}
	}
	return out
}

// finishHierarchy deletes the v1 root key, puts the new root at v1's
// rootCA.crt path (scripts that hand it out keep working) and keeps the v1
// certificate as rootCA-v1.crt for reference.
func (a *App) finishHierarchy(newRoot *x509.Certificate) int {
	return a.withLock(func() int {
		legacyKey := a.Paths.Legacy(platform.LegacyRootKey)
		legacyCert := a.Paths.Legacy(platform.LegacyRootCert)
		var oldSPKI string
		if b, err := keystore.ReadFileSafe(legacyCert, keystore.MaxSecretFile); err == nil {
			if old, err := formats.ParseCertificate(b); err == nil && !old.Equal(newRoot) {
				oldSPKI, _ = pki.SPKIHash(old.PublicKey)
				spec := a.PublicSpec
				if mode, uid, gid, err := keystore.FileMeta(legacyCert); err == nil {
					spec.Mode, spec.UID, spec.GID = os.FileMode(mode), uid, gid
				}
				if err := keystore.WriteFileAtomic(a.Paths.Legacy("rootCA-v1.crt"), b, spec); err != nil {
					a.ui.Error("%v", err)
					return ExitError
				}
				if err := keystore.WriteFileAtomic(legacyCert, formats.EncodeCertificatesPEM(newRoot), spec); err != nil {
					a.ui.Error("%v", err)
					return ExitError
				}
			}
		}
		if err := keystore.RemoveFile(legacyKey); err != nil {
			a.ui.Error("delete the v1 root key: %v", err)
			return ExitError
		}
		// The migration snapshot holds a copy of the v1 root key: it goes
		// too, or the key is not really retired (R1-01).
		if n, err := a.removeSnapshotKeyCopies(oldSPKI); err != nil {
			a.ui.Warn("The copy of the v1 root key in %s could not be deleted (%v); delete it by hand.", a.Paths.SnapshotDir, err)
		} else if n > 0 {
			a.ui.OK("Deleted %d copy(ies) of the v1 root key kept by the migration snapshot.", n)
		}
		st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
		if err == nil {
			if st.HierarchyMove == nil {
				st.HierarchyMove = &state.HierarchyMove{NewRootSHA256: pki.FingerprintHex(newRoot)}
			}
			st.HierarchyMove.ActivatedAt = a.Now().UTC()
			st.AddEvent(a.Now(), "hierarchy-activated", "", pki.FingerprintColon(newRoot))
			err = st.Save(a.Paths.StateFile, a.PublicSpec)
		}
		if err != nil {
			a.ui.Warn("save state: %v", err)
		}
		a.ui.OK("All certificates now come from the new hierarchy; the v1 root's private key was deleted.")
		old := ""
		if st != nil && st.HierarchyMove != nil {
			old = st.HierarchyMove.OldRootSHA256
		}
		if old != "" {
			a.ui.Info("Remove the v1 root from your devices (SHA-256 %s; a copy is in %s).", fmt.Sprint(colonHex(old)), a.Paths.Legacy("rootCA-v1.crt"))
		}
		a.ui.Info("Consider an encrypted root backup and an offline root: local-https --backup-root, then --offline-root")
		return ExitOK
	})
}

// removeSnapshotKeyCopies deletes the copies of the key whose SPKI hash is
// spki that v1 adoption saved in pre-migration-* snapshots. Other files of
// the snapshot (certificates, configuration) are kept.
func (a *App) removeSnapshotKeyCopies(spki string) (int, error) {
	if spki == "" {
		return 0, nil
	}
	dirs, err := filepath.Glob(filepath.Join(a.Paths.SnapshotDir, "pre-migration-*"))
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, d := range dirs {
		files, _ := filepath.Glob(filepath.Join(d, "*-"+platform.LegacyRootKey))
		for _, f := range files {
			b, err := keystore.ReadFileSafe(f, keystore.MaxSecretFile)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			k, err := formats.ParsePrivateKeyPEM(b)
			secret.Wipe(b)
			if err != nil {
				continue
			}
			if h, _ := pki.SPKIHash(k.Public()); h != spki {
				continue
			}
			if err := keystore.RemoveFile(f); err != nil {
				errs = append(errs, err)
				continue
			}
			n++
		}
	}
	return n, errors.Join(errs...)
}

// colonHex formats a hex fingerprint as AA:BB:... A value that is not
// hexadecimal is shown as it is, never altered (R53-01: digits used to be
// turned into control characters).
func colonHex(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) == 0 {
		return h
	}
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, ":")
}
