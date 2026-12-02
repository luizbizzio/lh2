// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/backup"
	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/ids"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/lock"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

// minPassphrase is enforced by backup.Write as well.
const minPassphrase = 12

// withLock runs fn while holding the global lock (at once if this process
// already holds it).
func (a *App) withLock(fn func() int) int {
	if a.lockHeld {
		return fn()
	}
	if err := keystore.EnsureDir(a.Paths.StateDir, a.OpenDirSpec); err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	l, err := lock.Acquire(a.Paths.LockFile)
	if errors.Is(err, lock.ErrLocked) {
		a.ui.Error("Another local-https run is in progress. Try again in a minute.")
		return ExitError
	}
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	a.lockHeld = true
	defer func() { a.lockHeld = false; l.Release() }()
	return fn()
}

// installedConfig returns the configuration, adopting a v1 installation
// first (without changing its files) like --renew does.
func (a *App) installedConfig(ctx context.Context) (*config.Config, bool) {
	in := a.detect()
	switch {
	case in.kind == installNone:
		a.ui.Error("%v", errNotInstalled)
		return nil, false
	case in.kind == installV1:
		cfg, err := a.adoptV1(ctx, false)
		if err != nil {
			a.ui.Error("%v. Your v1 files were not changed.", err)
			return nil, false
		}
		return cfg, cfg != nil
	case in.err != nil:
		a.ui.Error("%v", in.err)
		return nil, false
	}
	return in.cfg, true
}

// generatePassphrase returns 160 random bits as eight groups of four
// base32 characters, easy to copy into a password manager.
func generatePassphrase() (secret.Value, error) {
	raw, err := secret.Random(20)
	if err != nil {
		return secret.Value{}, err
	}
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw.Bytes()))
	raw.Destroy()
	var b strings.Builder
	for i := 0; i < len(enc); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(enc[i:min(i+4, len(enc))])
	}
	return secret.FromString(b.String()), nil
}

func readPassphraseFile(path string) (secret.Value, error) {
	b, err := keystore.ReadFileSafe(path, 4096)
	if err != nil {
		return secret.Value{}, fmt.Errorf("--passphrase-file: %w", err)
	}
	defer secret.Wipe(b)
	line, _, _ := bytes.Cut(b, []byte("\n"))
	line = bytes.TrimRight(line, "\r")
	if len(line) == 0 {
		return secret.Value{}, errors.New("--passphrase-file is empty")
	}
	return secret.New(line), nil
}

// newPassphrase asks for a new backup passphrase twice, or generates one.
func (a *App) newPassphrase(o *opts) (secret.Value, error) {
	if f := o.value("--passphrase-file"); f != "" {
		p, err := readPassphraseFile(f)
		if err == nil && p.Len() < minPassphrase {
			err = fmt.Errorf("the passphrase must have at least %d characters", minPassphrase)
		}
		return p, err
	}
	if !a.ui.interactive {
		return secret.Value{}, errors.New("a passphrase is required: run interactively or use --passphrase-file FILE")
	}
	a.ui.Info("The backup is encrypted with a passphrase (age, scrypt). Without it the backup cannot be restored.")
	p1 := a.readSecret(fmt.Sprintf("Passphrase (at least %d characters; leave empty to generate a strong one): ", minPassphrase))
	if p1.IsZero() {
		gen, err := generatePassphrase()
		if err != nil {
			return secret.Value{}, err
		}
		a.ui.Println("")
		a.ui.Println("Generated passphrase (shown only now; store it in a password manager or on paper):")
		a.ui.Println("    " + gen.Reveal())
		a.ui.Println("")
		if !a.ui.Confirm("Have you stored the passphrase?", false) {
			return secret.Value{}, errors.New("aborted: the passphrase was not stored")
		}
		return gen, nil
	}
	if p1.Len() < minPassphrase {
		return secret.Value{}, fmt.Errorf("the passphrase must have at least %d characters", minPassphrase)
	}
	p2 := a.readSecret("Repeat the passphrase: ")
	if !p1.Equal(p2) {
		return secret.Value{}, errors.New("the passphrases do not match")
	}
	return p1, nil
}

// existingPassphrase reads the passphrase of an existing backup.
func (a *App) existingPassphrase(o *opts) (secret.Value, error) {
	if f := o.value("--passphrase-file"); f != "" {
		return readPassphraseFile(f)
	}
	if !a.ui.interactive {
		return secret.Value{}, errors.New("a passphrase is required: run interactively or use --passphrase-file FILE")
	}
	p := a.readSecret("Backup passphrase: ")
	if p.IsZero() {
		return secret.Value{}, errors.New("no passphrase given")
	}
	return p, nil
}

// readArchive decrypts and verifies a backup file.
func readArchive(path string, pass secret.Value) (*backup.Archive, []byte, error) {
	b, err := keystore.ReadFileSafe(path, backup.MaxTotal+(4<<20))
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(b)
	ar, err := backup.Read(bytes.NewReader(b), pass)
	return ar, sum[:], err
}

// outputPath returns the absolute output path: --out, or a name in the
// current directory.
func (a *App) backupOutput(o *opts, name string) (string, error) {
	out := o.value("--out")
	if out == "" {
		out = name
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
		abs = filepath.Join(abs, name)
	}
	return abs, nil
}

// writeBackupFile encrypts slots to a new file, then reads it back from
// disk and verifies it with the same passphrase before reporting success.
func (a *App) writeBackupFile(path string, kind backup.Kind, slots []string, pass secret.Value, root *x509.Certificate) (*state.BackupRecord, error) {
	now := a.Now()
	m := backup.Manifest{Product: buildinfo.ProductName, Version: buildinfo.Version, CreatedAt: now.UTC(), RootFingerprint: pki.FingerprintColon(root)}
	var buf bytes.Buffer
	if _, err := backup.Write(&buf, a.Paths, kind, slots, pass, backup.WorkFactor(), m); err != nil {
		return nil, err
	}
	uid, gid := -1, -1
	if runtime.GOOS != "windows" {
		// Under sudo, hand the encrypted file to the administrator who ran
		// the command so it can be copied off the host without root.
		if u, err := ids.Parse(a.Getenv("SUDO_UID")); err == nil && u > 0 {
			uid = u
		}
		if g, err := ids.Parse(a.Getenv("SUDO_GID")); err == nil && g > 0 {
			gid = g
		}
	}
	if err := keystore.CreateNewFile(path, buf.Bytes(), uid, gid); err != nil {
		return nil, err
	}
	ar, sum, err := readArchive(path, pass)
	if err != nil {
		return nil, fmt.Errorf("verification of %s failed: %w", path, err)
	}
	defer ar.Wipe()
	if len(ar.Files) != len(slots) {
		return nil, fmt.Errorf("verification of %s failed: %d of %d files", path, len(ar.Files), len(slots))
	}
	rec := &state.BackupRecord{At: now.UTC(), Path: path, SHA256: hex.EncodeToString(sum), RootFingerprint: pki.FingerprintColon(root)}
	if r, k, err := backup.RootFromArchive(ar); err == nil && k != nil {
		if pki.FingerprintHex(r) != pki.FingerprintHex(root) {
			return nil, fmt.Errorf("verification of %s failed: wrong Root CA", path)
		}
		rec.IncludesRootKey = true
	} else if kind == backup.KindRoot {
		return nil, fmt.Errorf("verification of %s failed: %v", path, err)
	}
	return rec, nil
}

func hostLabel(h string) string {
	n, err := pki.NormalizeDNSName(h)
	if err != nil || n == "" {
		return "host"
	}
	if i := strings.IndexByte(n, '.'); i > 0 {
		n = n[:i]
	}
	return n
}

// cmdBackup writes an encrypted full backup.
func (a *App) cmdBackup(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	return a.withLock(func() int {
		st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
		if err != nil {
			a.ui.Error("state: %v", err)
			return ExitError
		}
		if _, err := a.loadLedger(st); err != nil {
			a.ui.Error("%v. A backup must carry an intact compromise ledger; run local-https --doctor.", err)
			return ExitError
		}
		root, err := a.store().LoadRoot(cfg.Profile)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		slots, err := backup.Collect(a.Paths, backup.KindFull)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		if o.has("--exclude-root") {
			// Every root private key is left out, of both hierarchies: a
			// move to the new hierarchy in progress has two (R16-02).
			_, legacyKey := rootSlotNames(config.ProfileLegacyV1)
			_, stdKey := rootSlotNames(config.ProfileStandard)
			kept := slots[:0]
			for _, s := range slots {
				if s != legacyKey && s != stdKey {
					kept = append(kept, s)
				}
			}
			slots = kept
		}
		path, err := a.backupOutput(o, fmt.Sprintf("local-https-backup-%s-%s.age", hostLabel(a.Hostname()), a.Now().UTC().Format("20060102-150405")))
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		pass, err := a.newPassphrase(o)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		defer pass.Destroy()
		rec, err := a.writeBackupFile(path, backup.KindFull, slots, pass, root)
		if err != nil {
			a.ui.Error("%v", err)
			return ExitError
		}
		st.LastBackup = rec
		if rec.IncludesRootKey {
			st.RootBackup = rec
		}
		st.AddEvent(a.Now(), "backup", "", path)
		if err := st.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
			a.ui.Warn("save state: %v", err)
		}
		a.ui.OK("Encrypted backup written and verified: %s (%d files)", path, len(slots))
		a.ui.KV("Root CA SHA-256", rec.RootFingerprint)
		if rec.IncludesRootKey {
			a.ui.Warn("This backup contains the Root CA private key. Store it off this host, like the key itself.")
		} else {
			a.ui.Info("The Root CA private key is not in this backup.")
		}
		a.ui.Info("Restore with: local-https --restore %s", path)
		return ExitOK
	})
}

func rootSlotNames(p config.Profile) (cert, key string) {
	if p == config.ProfileLegacyV1 {
		return "legacy/" + platform.LegacyRootCert, "legacy/" + platform.LegacyRootKey
	}
	return "ca/root.crt", "ca/root.key"
}

// cmdBackupRoot writes an encrypted backup of the Root CA key only.
func (a *App) cmdBackupRoot(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	cfg, ok := a.installedConfig(context.Background())
	if !ok {
		return ExitError
	}
	return a.withLock(func() int {
		rec, code := a.backupRoot(cfg, o)
		if rec == nil {
			return code
		}
		a.printRootBackupAdvice(rec)
		return ExitOK
	})
}

// backupRoot creates and verifies a root key backup and records it in
// state. The caller holds the lock.
func (a *App) backupRoot(cfg *config.Config, o *opts) (*state.BackupRecord, int) {
	store := a.store()
	root, err := store.LoadRoot(cfg.Profile)
	if err != nil {
		a.ui.Error("%v", err)
		return nil, ExitError
	}
	if online, err := store.RootOnline(cfg.Profile); err != nil || !online {
		a.ui.Error("The Root CA private key is not on this host (offline root); your existing root backup is the copy.")
		return nil, ExitError
	}
	certSlot, keySlot := rootSlotNames(cfg.Profile)
	fp := pki.FingerprintHex(root)
	path, err := a.backupOutput(o, fmt.Sprintf("local-https-root-%s-%s.age", fp[:8], a.Now().UTC().Format("20060102-150405")))
	if err != nil {
		a.ui.Error("%v", err)
		return nil, ExitError
	}
	pass, err := a.newPassphrase(o)
	if err != nil {
		a.ui.Error("%v", err)
		return nil, ExitError
	}
	defer pass.Destroy()
	rec, err := a.writeBackupFile(path, backup.KindRoot, []string{certSlot, keySlot}, pass, root)
	if err != nil {
		a.ui.Error("%v", err)
		return nil, ExitError
	}
	st, err := state.LoadOrNew(a.Paths.StateFile, a.Now())
	if err == nil {
		st.RootBackup = rec
		st.AddEvent(a.Now(), "root-backup", "", path)
		err = st.Save(a.Paths.StateFile, a.PublicSpec)
	}
	if err != nil {
		a.ui.Warn("save state: %v", err)
	}
	return rec, ExitOK
}

func (a *App) printRootBackupAdvice(rec *state.BackupRecord) {
	a.ui.OK("Root CA key backup written and verified: %s", rec.Path)
	a.ui.KV("Root CA SHA-256", rec.RootFingerprint)
	a.ui.Println("")
	a.ui.Println("Keep this file and its passphrase OFF this host and apart from each other,")
	a.ui.Println("for example the file on a USB drive in a drawer and the passphrase in a")
	a.ui.Println("password manager. Anyone with both can issue certificates your devices")
	a.ui.Println("trust for any website. After copying it, delete it from this host.")
	a.ui.Println("To take the root key off this host entirely, run: local-https --offline-root")
}

// cmdRestore restores a full backup with ledger checks and a transactional
// apply, then redeploys certificates.
func (a *App) cmdRestore(o *opts) int {
	if !a.requirePrivileged() {
		return ExitError
	}
	if len(o.args) != 1 {
		a.ui.Error("usage: local-https --restore FILE [--passphrase-file FILE] [--ledger FILE] [--dry-run] [--yes]")
		return ExitUsage
	}
	var cfg *config.Config
	code := a.withLock(func() int {
		var c int
		cfg, c = a.restoreLocked(o)
		return c
	})
	if code != ExitOK || cfg == nil || o.has("--dry-run") {
		return code
	}
	if o.has("--no-deploy") {
		a.ui.Info("Run local-https --renew to deploy the restored certificates.")
		return ExitOK
	}
	scheduled := a.ensureScheduler(cfg)
	a.ui.Step("Deploying the restored certificates")
	if code := a.renew(cfg, nil, false, false); code != ExitOK || !scheduled {
		return ExitError
	}
	return ExitOK
}

func (a *App) restoreApplyOptions() backup.ApplyOptions {
	legacy := keystore.DirSpec{Mode: 0o750, UID: -1, GID: -1, WindowsReadSIDs: a.DirSpec.WindowsReadSIDs, WindowsIncludeCurrentUser: a.DirSpec.WindowsIncludeCurrentUser}
	if _, gid, err := platform.LookupIDs("", "certs"); err == nil && gid >= 0 {
		legacy.GID = gid
	}
	store := a.ledgerStore()
	return backup.ApplyOptions{
		PrivateSpec: a.PrivateSpec, PublicSpec: a.PublicSpec, DirSpec: a.DirSpec, OpenDirSpec: a.OpenDirSpec,
		LegacyDirSpec: legacy, Now: a.Now(),
		SaveLedger: func(l *ledger.Ledger) error {
			if err := keystore.EnsureDir(a.Paths.ConfigDir, a.OpenDirSpec); err != nil {
				return err
			}
			_, err := store.Save(l)
			return err
		},
	}
}

func (a *App) restoreLocked(o *opts) (*config.Config, int) {
	if o.has("--dry-run") {
		// A dry run changes nothing, not even an interrupted restore's
		// recovery: it reports it instead (R17-04).
		if _, err := os.Lstat(backup.JournalPath(a.Paths)); err == nil {
			a.ui.Error("An earlier restore was interrupted (%s). Run the restore without --dry-run to roll it back first. Nothing was changed.", backup.JournalPath(a.Paths))
			return nil, ExitError
		}
	} else if rolled, err := backup.RecoverInterrupted(a.Paths, a.restoreApplyOptions()); err != nil {
		a.ui.Error("An interrupted restore could not be rolled back: %v", err)
		return nil, ExitError
	} else if rolled {
		a.ui.Warn("An interrupted restore was rolled back.")
	}
	now := a.Now()
	st, err := state.LoadOrNew(a.Paths.StateFile, now)
	if err != nil {
		a.ui.Error("state: %v", err)
		return nil, ExitError
	}
	hostLedger, err := a.loadLedger(st)
	if err != nil {
		a.ui.Error("%v.", err)
		a.ui.Error("The compromise ledger on this host cannot be trusted, so it is unknown which keys must never come back. Restore is refused. Repair the ledger first: local-https --repair-ledger FILE (see docs/security/ledger-repair.md).")
		return nil, ExitError
	}
	if f := o.value("--ledger"); f != "" {
		// An explicitly named ledger must exist: a typo or an unplugged
		// disk must not turn into "0 records imported" (R60-01).
		imported, err := ledger.LoadExisting(f)
		if err != nil {
			a.ui.Error("--ledger %s: %v", f, err)
			return nil, ExitError
		}
		if hostLedger, err = ledger.Merge(hostLedger, imported); err != nil {
			a.ui.Error("--ledger: %v", err)
			return nil, ExitError
		}
		a.ui.Info("Imported %d compromise record(s) from %s.", len(imported.Entries), f)
	}
	var hostRoot *x509.Certificate
	if in := a.detect(); in.kind != installNone {
		if hostRoot, _, err = a.loadRoot(in); err != nil {
			a.ui.Error("Cannot read this host's Root CA (%v); restore is refused so it cannot be replaced by mistake.", err)
			return nil, ExitError
		}
	}
	pass, err := a.existingPassphrase(o)
	if err != nil {
		a.ui.Error("%v", err)
		return nil, ExitError
	}
	ar, _, err := readArchive(o.args[0], pass)
	pass.Destroy()
	if err != nil {
		a.ui.Error("%v", err)
		return nil, ExitError
	}
	defer ar.Wipe()
	plan, err := backup.PlanRestore(ar, hostLedger, hostRoot, a.Paths)
	if err != nil {
		a.ui.Error("Restore refused: %v", err)
		if errors.Is(err, ledger.ErrCompromised) {
			a.ui.Error("Material recorded as compromised is never restored. Create a new installation instead.")
		}
		return nil, ExitError
	}

	m := ar.Manifest
	a.ui.Section("Backup")
	a.ui.KV("Created", m.CreatedAt.UTC().Format("2006-01-02 15:04 MST")+" by "+m.Product+" "+m.Version)
	a.ui.KV("Profile", string(plan.Config.Profile))
	a.ui.KV("Domain", plan.Config.Identity.Domain)
	a.ui.KV("Root CA", plan.Root.Subject.CommonName)
	a.ui.KV("Root CA SHA-256", pki.FingerprintColon(plan.Root))
	a.ui.KV("Root CA created", plan.Root.NotBefore.UTC().Format("2006-01-02"))
	a.ui.KV("Root CA key", map[bool]string{true: "included (the root will be ONLINE on this host)", false: "not included"}[plan.RootKeyIncluded])
	a.ui.KV("Files to restore", strconv.Itoa(len(plan.Files)))
	for _, s := range plan.Skipped {
		a.ui.Warn("Not restored: %s", s)
	}
	if plan.RootKnown {
		a.ui.Info("This host already uses this Root CA.")
	} else {
		a.ui.Warn("This host has no record of this Root CA. Restore only a backup you made yourself.")
		a.ui.Warn("If this root's private key may ever have been exposed, do not restore it: install a new root instead.")
		a.ui.Warn("If you have the compromise ledger of the original host, import it first: --ledger FILE")
	}
	if o.has("--dry-run") {
		a.ui.Info("Dry run: nothing was changed.")
		return plan.Config, ExitOK
	}
	switch {
	case o.has("--yes"):
	case !a.ui.interactive:
		a.ui.Error("Restore needs confirmation: run interactively or add --yes.")
		return nil, ExitError
	case !plan.RootKnown:
		if !a.typed("RESTORE", "Type RESTORE to restore this Root CA on this host") {
			a.ui.Fail("Aborted. Nothing was changed.")
			return nil, ExitError
		}
	case !a.ui.Confirm("Restore these files?", true):
		a.ui.Fail("Aborted. Nothing was changed.")
		return nil, ExitError
	}
	if err := backup.Apply(plan, a.Paths, a.restoreApplyOptions()); err != nil {
		a.ui.Error("Restore failed: %v", err)
		return nil, ExitError
	}
	if st2, err := state.Load(a.Paths.StateFile); err == nil {
		st2.AddEvent(now, "restored", "", fmt.Sprintf("from a backup created %s", m.CreatedAt.UTC().Format(time.RFC3339)))
		if err := st2.Save(a.Paths.StateFile, a.PublicSpec); err != nil {
			a.ui.Warn("save state: %v", err)
		}
	}
	a.ui.OK("Restored %d files.", len(plan.Files))
	a.warnMissingGroups(plan.Config)
	if !plan.RootKnown {
		a.ui.Info("Devices that already trust Root CA %s need no change.", pki.FingerprintColon(plan.Root))
	}
	return plan.Config, ExitOK
}

// warnMissingGroups reports output groups that do not exist on this host
// (for example the v1 "certs" group on a new machine).
func (a *App) warnMissingGroups(cfg *config.Config) {
	seen := map[string]bool{}
	for _, c := range cfg.Certificates {
		for _, out := range c.Outputs {
			if out.Group == "" || seen[out.Group] {
				continue
			}
			seen[out.Group] = true
			if _, _, err := platform.LookupIDs("", out.Group); err != nil {
				a.ui.Warn("Group %q used by certificate %s does not exist on this host; create it before deploying.", out.Group, c.ID)
			}
		}
	}
}
