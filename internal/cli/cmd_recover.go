// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/luizbizzio/local-https/internal/backup"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

const defaultRecoverReason = "reported compromised by the administrator"

// generationRecords returns ledger records for every stored generation of
// a certificate plus the current one from state (in case its files are
// gone).
func (a *App) generationRecords(id string, cs *state.CertState, reason string) []ledger.Record {
	var recs []ledger.Record
	add := func(spki, cert, serial string) {
		if spki != "" {
			recs = append(recs, ledger.Record{Kind: ledger.KindLeafKey, SPKISHA256: spki, Serial: serial, Reason: reason})
		}
		if cert != "" {
			recs = append(recs, ledger.Record{Kind: ledger.KindCertificate, CertSHA256: cert, Serial: serial, Reason: reason})
		}
	}
	if cs != nil {
		add(cs.KeySPKISHA256, cs.CertSHA256, cs.Serial)
	}
	gens, _ := os.ReadDir(a.Paths.CertDir(id))
	for _, g := range gens {
		dir := filepath.Join(a.Paths.CertDir(id), g.Name())
		if b, err := keystore.ReadFileSafe(filepath.Join(dir, "cert.pem"), keystore.MaxSecretFile); err == nil {
			if c, err := formats.ParseCertificate(b); err == nil {
				spki, _ := pki.SPKIHash(c.PublicKey)
				add(spki, pki.FingerprintHex(c), pki.SerialHex(c.SerialNumber))
			}
		}
		if k, err := (keystore.FileKey{Path: filepath.Join(dir, "key.pem")}).Signer(); err == nil {
			spki, _ := pki.SPKIHash(k.Public())
			add(spki, "", "")
		}
	}
	return recs
}

// interruptedRootRecovery returns the root of the newest retired standard
// CA directory when it is recorded as compromised: the sign of a root
// recovery that stopped after the retirement.
func (a *App) interruptedRootRecovery() (*x509.Certificate, bool) {
	dirs, _ := filepath.Glob(a.Paths.CADir + ".retired-*")
	if len(dirs) == 0 {
		return nil, false
	}
	slices.Sort(dirs)
	b, err := keystore.ReadFileSafe(filepath.Join(dirs[len(dirs)-1], "root.crt"), keystore.MaxSecretFile)
	if err != nil {
		return nil, false
	}
	r, err := formats.ParseCertificate(b)
	if err != nil {
		return nil, false
	}
	st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
	if err != nil {
		return nil, false
	}
	led, err := a.loadLedger(st)
	if err != nil || led.Check("", pki.FingerprintHex(r)) == nil {
		return nil, false
	}
	return r, true
}

func (a *App) cmdRecover(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	ids, all, inter, root := o.all("--cert"), o.has("--all"), o.has("--intermediate"), o.has("--root")
	if len(ids) == 0 && !all && !inter && !root {
		a.ui.Error("Say what was compromised:")
		a.ui.Println("  --cert <id>       one certificate key (repeatable)")
		a.ui.Println("  --all             every certificate key on this host")
		a.ui.Println("  --intermediate    the intermediate CA key (needs the root key or --root-backup FILE)")
		a.ui.Println("  --root            the Root CA key: creates a new root that every device must trust")
		return ExitUsage
	}
	if root {
		// Whoever had the root key had root on this host and every key on it.
		all, inter = true, cfg.Profile == config.ProfileStandard
	}
	if inter && cfg.Profile != config.ProfileStandard {
		a.ui.Error("Migrated v1 installations have no intermediate CA; use --root to replace their Root CA.")
		return ExitError
	}
	for _, id := range ids {
		if cfg.Find(id) == nil {
			a.ui.Error("no certificate with id %q", id)
			return ExitError
		}
	}
	if all {
		ids = nil
		for _, c := range cfg.Certificates {
			ids = append(ids, c.ID)
		}
	}
	reason := strings.TrimSpace(o.value("--reason"))
	if reason == "" {
		reason = defaultRecoverReason
	}
	store := a.store()
	oldRoot, err := store.LoadRoot(cfg.Profile)
	resume := false
	if err != nil && root && cfg.Profile == config.ProfileStandard {
		// A root recovery that stopped after retiring the old CA left no
		// root here: finish it instead of being stuck (R17-02). The old
		// root is in the retired directory and already in the ledger, so
		// it can never sign again.
		if r, ok := a.interruptedRootRecovery(); ok {
			oldRoot, resume, err = r, true, nil
			a.ui.Warn("A previous root recovery was interrupted after the old CA was retired; it is finished now.")
		}
	}
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}

	a.ui.Section("Recovery plan")
	if root {
		a.ui.Println("- The Root CA " + pki.FingerprintColon(oldRoot) + " is recorded as compromised and never used again.")
		a.ui.Println("- A NEW Root CA is created. Every device must trust the new root, and you must")
		a.ui.Println("  REMOVE the old root from every device: until then, whoever holds the old key")
		a.ui.Println("  can issue certificates those devices trust for ANY website.")
	}
	if inter {
		a.ui.Println("- The intermediate CA (and the compatibility-mode one, if used) is recorded as compromised and replaced;")
		a.ui.Println("  every certificate it signed is reissued and deployed.")
	}
	if len(ids) > 0 {
		a.ui.Println("- New keys and certificates for: " + strings.Join(ids, ", ") + "; the old ones are recorded and deleted.")
	}
	a.ui.Println("- Recorded material can never be restored from a backup or by a rollback.")
	switch {
	case o.has("--yes"):
	case !a.ui.interactive:
		a.ui.Error("Recovery needs confirmation: run interactively or add --yes.")
		return ExitError
	case root:
		if !a.typed("NEW ROOT", "Type NEW ROOT to continue") {
			a.ui.Fail("Aborted. Nothing was changed.")
			return ExitError
		}
	case !a.ui.Confirm("Continue?", true):
		a.ui.Fail("Aborted. Nothing was changed.")
		return ExitError
	}

	var newRoot *x509.Certificate
	code := a.withLock(func() int {
		now := a.Now()
		st, err := state.LoadOrNew(a.Paths.StateFile, now)
		if err != nil {
			a.ui.Error("state: %v", err)
			return ExitError
		}
		led, err := a.loadLedger(st)
		if err != nil {
			a.ui.Error("%v. Recovery cannot record anything until the ledger is repaired; repair it with local-https --repair-ledger FILE (see docs/security/ledger-repair.md).", err)
			return ExitError
		}
		// Get the root signer first, so nothing is recorded when the new
		// intermediate cannot be issued.
		var signer crypto.Signer
		if inter && !root {
			var ok bool
			if signer, ok = a.rootSigner(o, cfg); !ok {
				return ExitError
			}
		}
		var recs []ledger.Record
		recordIDs := append([]string(nil), ids...)
		if all {
			// "Every certificate key on this host" includes the keys that
			// --remove-cert left on disk (R18-05). They are recorded, not
			// redeployed.
			if dirs, err := os.ReadDir(filepath.Join(a.Paths.PrivateDir, "certs")); err == nil {
				for _, d := range dirs {
					if d.IsDir() && !slices.Contains(recordIDs, d.Name()) {
						recordIDs = append(recordIDs, d.Name())
					}
				}
			}
		}
		for _, id := range recordIDs {
			recs = append(recs, a.generationRecords(id, st.Certificates[id], reason)...)
		}
		if inter && !resume {
			ims, err := store.Intermediates()
			if err != nil {
				a.ui.Error("%v", err)
				return ExitError
			}
			for _, m := range ims {
				recs = append(recs, ledger.Record{Kind: ledger.KindIntermediate, SPKISHA256: m.SPKISHA256, CertSHA256: m.CertSHA256, Serial: pki.SerialHex(m.Cert.SerialNumber), Reason: reason})
			}
		}
		if root && !resume {
			m, err := store.RootMaterial(cfg.Profile)
			if err != nil {
				a.ui.Error("%v", err)
				return ExitError
			}
			recs = append(recs, ledger.Record{Kind: ledger.KindRoot, SPKISHA256: m.SPKISHA256, CertSHA256: m.CertSHA256, Serial: pki.SerialHex(m.Cert.SerialNumber), Reason: reason})
		}
		for _, r := range recs {
			if err := led.Append(r, now); err != nil {
				a.ui.Error("ledger: %v", err)
				return ExitError
			}
		}
		h, err := a.ledgerStore().Save(led)
		if err != nil {
			a.ui.Error("save the compromise ledger: %v", err)
			return ExitError
		}
		st.LedgerHead = &state.LedgerHead{Count: h.Count, Hash: h.Hash}
		st.AddEvent(now, "compromise-recorded", "", fmt.Sprintf("%d record(s): %s", len(recs), reason))
		if err := st.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
			a.ui.Error("save state: %v", err)
			return ExitError
		}
		a.ui.OK("Recorded %d compromised item(s) in the ledger.", len(recs))

		switch {
		case root && cfg.Profile == config.ProfileStandard:
			if _, err := os.Stat(a.Paths.CADir); err == nil || !resume {
				// On a resumed recovery the CA directory, if any, holds only
				// what the interrupted run started; it was never trusted.
				retired, err := store.RetireStandardHierarchy(now)
				if err != nil {
					a.ui.Error("retire the old CA: %v", err)
					return ExitError
				}
				a.ui.Info("Old CA keys deleted; old public certificates kept in %s", retired)
			}
			if _, err := store.Initialize(cfg, a.Hostname(), now); err != nil {
				a.ui.Error("create the new Root CA: %v", err)
				return ExitError
			}
		case root:
			kt, err := pki.ParseKeyType(cfg.Issuer.KeyType)
			if err != nil {
				kt = pki.KeyECDSAP256
			}
			if _, err := store.ReplaceLegacyRoot(a.Hostname(), kt, now); err != nil {
				a.ui.Error("create the new Root CA: %v", err)
				return ExitError
			}
		case inter:
			n, err := store.RenewIntermediate(cfg, signer, now)
			if err != nil {
				a.ui.Error("issue a new intermediate CA: %v", err)
				return ExitError
			}
			if err := store.PruneIntermediates(); err != nil {
				a.ui.Warn("delete old intermediate keys: %v", err)
			}
			a.ui.OK("New intermediate CA issued (expires %s).", n.NotAfter.UTC().Format("2006-01-02"))
			if _, err := a.renewCompatibilityLine(cfg, signer, now); err != nil {
				a.ui.Error("%v", err)
				return ExitError
			}
		}
		if root {
			if newRoot, err = store.LoadRoot(cfg.Profile); err != nil {
				a.ui.Error("%v", err)
				return ExitError
			}
			if cfg.Profile == config.ProfileStandard {
				_ = store.PruneIntermediates()
			}
			a.ui.OK("New Root CA created: %s", newRoot.Subject.CommonName)
		}
		return ExitOK
	})
	if code != ExitOK {
		return code
	}
	// Certificates signed by a replaced CA are reissued too (their keys are
	// not recorded unless they were named).
	// A replaced CA affects every certificate it signed, not only the ones
	// named with --cert (R17-01): they are all reissued now.
	reissue := ids
	if inter || root {
		reissue = nil
		for _, c := range cfg.Certificates {
			reissue = append(reissue, c.ID)
		}
	}
	if len(reissue) > 0 {
		a.ui.Step("Issuing and deploying replacement certificates")
		code = a.renew(cfg, reissue, true, false)
	}
	if n := a.purgeCompromised(); n > 0 {
		a.ui.OK("Deleted %d stored file(s) holding recorded material (best effort; see docs/security/root-key.md about SSDs).", n)
	}
	if newRoot != nil {
		a.ui.Section("Trust the new Root CA on every device")
		a.ui.KV("New Root CA SHA-256", pki.FingerprintColon(newRoot))
		a.ui.KV("Remove old Root CA", pki.FingerprintColon(oldRoot))
		a.ui.Info("Export it with: local-https --export-ca --out rootCA.crt")
		a.ui.Info("Make a new root backup now: local-https --backup-root")
	}
	return code
}

// purgeCompromised deletes stored generations and snapshot files that hold
// material recorded in the ledger, so nothing can bring them back. It
// returns the number of files removed.
func (a *App) purgeCompromised() int {
	st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
	if err != nil {
		return 0
	}
	led, err := a.loadLedger(st)
	if err != nil {
		return 0
	}
	listed := func(b []byte) bool {
		if certs, err := formats.ParseCertificatesPEM(b); err == nil {
			for _, c := range certs {
				if backup.CheckCert(led, c) != nil {
					return true
				}
			}
		}
		if k, err := formats.ParsePrivateKeyPEM(b); err == nil {
			if spki, err := pki.SPKIHash(k.Public()); err == nil && led.Check(spki, "") != nil {
				return true
			}
		}
		return false
	}
	current := map[string]bool{}
	for id, cs := range st.Certificates {
		current[filepath.Join(a.Paths.CertDir(id), cs.Serial)] = true
	}
	removed := 0
	fileListed := func(p string) bool {
		b, err := keystore.ReadFileSafe(p, keystore.MaxSecretFile)
		if err != nil {
			return false
		}
		defer secret.Wipe(b)
		return listed(b)
	}
	// Stored generations: a listed key or certificate removes the whole
	// generation (its chain file is useless without them).
	gens, _ := filepath.Glob(filepath.Join(a.Paths.PrivateDir, "certs", "*", "*"))
	for _, g := range gens {
		if current[g] {
			continue
		}
		if !fileListed(filepath.Join(g, "cert.pem")) && !fileListed(filepath.Join(g, "key.pem")) {
			continue
		}
		files, _ := os.ReadDir(g)
		for _, f := range files {
			if keystore.RemoveFile(filepath.Join(g, f.Name())) == nil {
				removed++
			}
		}
		_ = os.Remove(g)
	}
	// Snapshots (pre-migration, interrupted deployments): remove listed files.
	_ = filepath.WalkDir(a.Paths.SnapshotDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && fileListed(p) && keystore.RemoveFile(p) == nil {
			removed++
		}
		return nil
	})
	return removed
}

func (a *App) cmdRevoke(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	if len(o.args) != 1 {
		a.ui.Error("usage: local-https --revoke <serial>")
		return ExitUsage
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	serial := strings.TrimLeft(strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimPrefix(o.args[0], "0x"))), "0")
	var id string
	var cert *x509.Certificate
	for _, c := range cfg.Certificates {
		b, err := keystore.ReadFileSafe(filepath.Join(a.Paths.CertDir(c.ID), serial, "cert.pem"), keystore.MaxSecretFile)
		if err != nil {
			continue
		}
		if cert, err = formats.ParseCertificate(b); err == nil {
			id = c.ID
			break
		}
	}
	if cert == nil {
		a.ui.Error("No stored certificate has serial %s.", serial)
		return ExitError
	}
	inUse := false
	code := a.withLock(func() int {
		now := a.Now()
		st, err := state.LoadOrNew(a.Paths.StateFile, now)
		if err != nil {
			a.ui.Error("state: %v", err)
			return ExitError
		}
		led, err := a.loadLedger(st)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		if err := led.Append(ledger.Record{Kind: ledger.KindCertificate, CertSHA256: pki.FingerprintHex(cert), Serial: serial, Reason: "revoked by the administrator"}, now); err != nil {
			a.ui.Error("ledger: %v", err)
			return ExitError
		}
		h, err := a.ledgerStore().Save(led)
		if err != nil {
			a.ui.Error("save the compromise ledger: %v", err)
			return ExitError
		}
		st.LedgerHead = &state.LedgerHead{Count: h.Count, Hash: h.Hash}
		st.AddEvent(now, "revoked", id, serial)
		if err := st.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
			a.ui.Error("save state: %v", err)
			return ExitError
		}
		inUse = st.Certificates[id] != nil && st.Certificates[id].Serial == serial
		return ExitOK
	})
	if code != ExitOK {
		return code
	}
	a.ui.OK("Certificate %s (%s) is recorded as revoked and will never be deployed again.", serial, id)
	a.ui.Info("Clients do not check revocation for private CAs; the certificate stays valid until %s for anyone who has it.", cert.NotAfter.UTC().Format("2006-01-02"))
	if inUse {
		a.ui.Step("Replacing it")
		code = a.renew(cfg, []string{id}, false, false)
	}
	a.purgeCompromised()
	return code
}
