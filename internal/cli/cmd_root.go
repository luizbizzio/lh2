// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/backup"
	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/state"
)

// offlineMinIntermediate is how long the intermediate must still be valid
// before the root goes offline; otherwise it is renewed first, so the root
// backup is not needed again for about a year.
const offlineMinIntermediate = 300 * 24 * time.Hour

// rootFromBackupFile decrypts a root (or full) backup and returns the
// Root CA key, checked against this host's root and the compromise ledger.
// The key exists only in memory.
func (a *App) rootFromBackupFile(o *opts, cfg *config.Config) (*x509.Certificate, crypto.Signer, bool) {
	file := o.value("--root-backup")
	pass, err := a.existingPassphrase(o)
	if err != nil {
		a.ui.Error("%v", err)
		return nil, nil, false
	}
	ar, _, err := readArchive(file, pass)
	pass.Destroy()
	if err != nil {
		a.ui.Error("%s: %v", file, err)
		return nil, nil, false
	}
	defer ar.Wipe()
	root, key, err := backup.RootFromArchive(ar)
	if err != nil {
		a.ui.Error("%s: %v", file, err)
		return nil, nil, false
	}
	host, err := a.store().LoadRoot(cfg.Profile)
	if err != nil {
		a.ui.Error("%v", err)
		return nil, nil, false
	}
	if pki.FingerprintHex(host) != pki.FingerprintHex(root) {
		a.ui.Error("%s holds Root CA %s, but this host uses %s.", file, pki.FingerprintColon(root), pki.FingerprintColon(host))
		return nil, nil, false
	}
	if !a.rootNotCompromised(root) {
		return nil, nil, false
	}
	return root, key, true
}

// rootNotCompromised checks the root against the compromise ledger and
// fails closed when the ledger cannot be trusted.
func (a *App) rootNotCompromised(root *x509.Certificate) bool {
	st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
	if err != nil {
		a.ui.Error("state: %v", err)
		return false
	}
	led, err := a.loadLedger(st)
	if err != nil {
		a.ui.Error("%v. The root key is not used while the ledger cannot be trusted; see local-https --doctor.", err)
		return false
	}
	if err := backup.CheckCert(led, root); err != nil {
		a.ui.Error("The Root CA is recorded as compromised (%v). It is never used again; run: local-https --recover --root", err)
		return false
	}
	return true
}

func (a *App) cmdOfflineRoot(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	if cfg.Profile == config.ProfileLegacyV1 {
		a.ui.Error("This installation was migrated from v1: its Root CA signs certificates directly (v1 design), so the root key must stay on this host for renewals.")
		a.ui.Info("You can still keep an encrypted copy off the host: local-https --backup-root")
		return ExitError
	}
	store := a.store()
	if online, err := store.RootOnline(cfg.Profile); err != nil {
		a.ui.Error("%v", err)
		return ExitError
	} else if !online {
		a.ui.OK("The Root CA key is already offline.")
		return ExitOK
	}
	if !o.has("--yes") && !a.ui.interactive {
		a.ui.Error("Removing the root key needs confirmation: run interactively, or add --yes with --root-backup FILE (a verified copy you keep off this host).")
		return ExitError
	}
	if o.has("--yes") && !a.ui.interactive && o.value("--root-backup") == "" {
		a.ui.Error("Non-interactive use needs --root-backup FILE: an existing, verified copy you keep off this host.")
		return ExitError
	}
	reissued := false
	code := a.withLock(func() int {
		root, err := store.LoadRoot(cfg.Profile)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		if !a.rootNotCompromised(root) {
			return ExitError
		}
		a.ui.Section("Take the Root CA key offline")
		a.ui.Println("1. Write an encrypted backup of the root key and verify it.")
		a.ui.Println("2. You copy it off this host and confirm.")
		a.ui.Println("3. The root key is deleted from this host. Certificates keep renewing with the")
		a.ui.Println("   intermediate CA; about once a year you renew the intermediate with the backup.")
		a.ui.Println("")

		// The intermediate should last long before the root is needed again.
		inter, err := store.CurrentIntermediate()
		if err != nil {
			a.ui.Error("intermediate CA: %v", err)
			return ExitError
		}
		if a.Now().Add(offlineMinIntermediate).After(inter.NotAfter) {
			key, err := store.RootKey(cfg.Profile).Signer()
			if err != nil {
				a.ui.Error("%v", err)
				return ExitError
			}
			n, err := store.RenewIntermediate(cfg, key, a.Now())
			if err != nil {
				a.ui.Error("renew intermediate CA: %v", err)
				return ExitError
			}
			_ = store.PruneIntermediates()
			reissued = true
			a.ui.OK("Intermediate CA renewed first; it now expires on %s.", n.NotAfter.UTC().Format("2006-01-02"))
			inter = n
		}
		// The compatibility-mode intermediate (ADR 0012) must also exist and
		// last before the root key leaves the host.
		if len(cfg.CompatibilityIDs()) > 0 {
			cur, err := store.CurrentLine(ca.Compatibility)
			if err != nil || a.Now().Add(offlineMinIntermediate).After(cur.NotAfter) {
				key, err := store.RootKey(cfg.Profile).Signer()
				if err != nil {
					a.ui.Error("%v", err)
					return ExitError
				}
				if _, err := a.renewCompatibilityLine(cfg, key, a.Now()); err != nil {
					a.ui.Error("%v", err)
					return ExitError
				}
				reissued = true
			}
		}

		var rec *state.BackupRecord
		if f := o.value("--root-backup"); f != "" {
			if _, _, ok := a.rootFromBackupFile(o, cfg); !ok {
				return ExitError
			}
			abs, _ := filepath.Abs(f)
			sum, _ := fileSHA256(abs)
			rec = &state.BackupRecord{At: a.Now().UTC(), Path: abs, SHA256: sum, RootFingerprint: pki.FingerprintColon(root), IncludesRootKey: true}
			a.ui.OK("Verified the root backup %s.", abs)
		} else {
			var code int
			if rec, code = a.backupRoot(cfg, o); rec == nil {
				return code
			}
			a.ui.OK("Root CA key backup written and verified: %s", rec.Path)
		}

		if !o.has("--yes") {
			a.ui.Println("")
			a.ui.Println("Now copy the backup to a safe place OFF this host (USB drive, another")
			a.ui.Println("computer, password manager), and keep the passphrase separately.")
			if p := strings.TrimSpace(a.ui.Ask("Path of the copy to verify (for example on a USB drive; empty to skip)", "")); p != "" {
				ro := &opts{values: map[string][]string{"--root-backup": {p}}, flags: map[string]bool{}}
				if v := o.value("--passphrase-file"); v != "" {
					ro.values["--passphrase-file"] = []string{v}
				}
				if _, _, ok := a.rootFromBackupFile(ro, cfg); !ok {
					a.ui.Error("The copy could not be verified. The root key was NOT removed.")
					return ExitError
				}
				a.ui.OK("Copy verified: %s", p)
			}
			if !a.typed("OFFLINE", "Type OFFLINE to delete the Root CA key from this host") {
				a.ui.Fail("Aborted. The root key is still on this host.")
				return ExitError
			}
		}
		if err := keystore.RemoveFile(store.RootKey(cfg.Profile).Path); err != nil {
			a.ui.Error("remove root key: %v", err)
			return ExitError
		}
		st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
		if err == nil {
			st.RootBackup = rec
			st.RootOfflineAt = a.Now().UTC()
			st.AddEvent(a.Now(), "root-offline", "", rec.Path)
			err = st.Save(a.Paths.StateFile, a.PublicSpec)
		}
		if err != nil {
			a.ui.Warn("save state: %v", err)
		}
		a.ui.OK("Root CA key: OFFLINE. It was deleted from this host (the filesystem may keep old blocks; see docs/security/root-key.md).")
		a.ui.KV("Intermediate CA expires", inter.NotAfter.UTC().Format("2006-01-02"))
		a.ui.Info("Before then, renew it with: local-https --renew-intermediate --root-backup FILE")
		a.ui.Info("Reminders start 60 days before expiry in --status, --doctor and every renewal log.")
		a.ui.Info("If %s is on this host, delete it once you have the off-host copy.", rec.Path)
		return ExitOK
	})
	if code == ExitOK && reissued {
		a.ui.Step("Reissuing certificates under the new intermediate CA")
		return a.renew(cfg, nil, false, false)
	}
	return code
}

// fileSHA256 returns the SHA-256 of a backup file without decrypting it.
func fileSHA256(path string) (string, error) {
	b, err := keystore.ReadFileSafe(path, backup.MaxTotal+(4<<20))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (a *App) cmdOnlineRoot(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	if o.value("--root-backup") == "" {
		a.ui.Error("usage: local-https --online-root --root-backup FILE [--passphrase-file FILE]")
		return ExitUsage
	}
	store := a.store()
	if online, _ := store.RootOnline(cfg.Profile); online {
		a.ui.OK("The Root CA key is already on this host.")
		return ExitOK
	}
	return a.withLock(func() int {
		_, key, ok := a.rootFromBackupFile(o, cfg)
		if !ok {
			return ExitError
		}
		if err := store.RootKey(cfg.Profile).Store(key); err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		if st, err := state.LoadOrNew(a.Paths.StateFile, a.Now()); err == nil {
			st.RootOfflineAt = time.Time{}
			st.AddEvent(a.Now(), "root-online", "", "")
			_ = st.Save(a.Paths.StateFile, a.PublicSpec)
		}
		a.ui.OK("The Root CA key is back on this host.")
		a.ui.Warn("%s", rootOnlineNotice)
		return ExitOK
	})
}

func (a *App) cmdRenewIntermediate(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	if cfg.Profile != config.ProfileStandard {
		a.ui.Error("Migrated v1 installations have no intermediate CA (their root signs certificates directly).")
		return ExitError
	}
	code := a.withLock(func() int {
		key, ok := a.rootSigner(o, cfg)
		if !ok {
			return ExitError
		}
		store := a.store()
		inter, err := store.RenewIntermediate(cfg, key, a.Now())
		if err != nil {
			a.ui.Error("renew intermediate CA: %v", err)
			return ExitError
		}
		_ = store.PruneIntermediates()
		if _, err := a.renewCompatibilityLine(cfg, key, a.Now()); err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		if st, err := state.LoadOrNew(a.Paths.StateFile, a.Now()); err == nil {
			st.AddEvent(a.Now(), "intermediate-renewed", "", "renewed by command")
			_ = st.Save(a.Paths.StateFile, a.PublicSpec)
		}
		a.ui.OK("New intermediate CA issued; it expires on %s.", inter.NotAfter.UTC().Format("2006-01-02"))
		return ExitOK
	})
	if code != ExitOK {
		return code
	}
	a.ui.Step("Reissuing certificates under the new intermediate CA")
	return a.renew(cfg, nil, false, false)
}

// rootSigner returns the root key from --root-backup or from this host.
func (a *App) rootSigner(o *opts, cfg *config.Config) (crypto.Signer, bool) {
	if o.value("--root-backup") != "" {
		_, key, ok := a.rootFromBackupFile(o, cfg)
		return key, ok
	}
	store := a.store()
	root, err := store.LoadRoot(cfg.Profile)
	if err != nil {
		a.ui.Error("%v", err)
		return nil, false
	}
	key, err := store.RootKey(cfg.Profile).Signer()
	if errors.Is(err, os.ErrNotExist) {
		a.ui.Error("The Root CA key is offline. Pass your root backup: --root-backup FILE")
		return nil, false
	}
	if err != nil {
		a.ui.Error("%v", err)
		return nil, false
	}
	if !a.rootNotCompromised(root) {
		return nil, false
	}
	return key, true
}
