// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package backup

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/ledger"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

// ErrDifferentRoot means the backup belongs to another Root CA than the
// one this host already has. Restoring it would replace the root that
// devices trust, so it is refused.
var ErrDifferentRoot = errors.New("this backup belongs to a different Root CA than the one on this host")

// ErrRootBackup means a Root CA key backup was given where a full backup
// is expected.
var ErrRootBackup = errors.New("this is a Root CA key backup, not a full backup; use: local-https --online-root --root-backup FILE")

// RestoreFile is one file a restore writes.
type RestoreFile struct {
	Slot   string
	Path   string
	Data   []byte
	Secret bool
}

// RestorePlan is a validated restore: what will be written and what was
// refused.
type RestorePlan struct {
	Config          *config.Config
	Root            *x509.Certificate
	RootKeyIncluded bool
	// RootKnown is set when this host already has the same Root CA.
	RootKnown bool
	// Ledger is the union of the host's and the backup's compromise
	// ledgers. It is saved before any file is written.
	Ledger  *ledger.Ledger
	Files   []RestoreFile
	Skipped []string
}

// Root slots per profile.
func rootSlots(profile config.Profile) (cert, key string) {
	if profile == config.ProfileLegacyV1 {
		return "legacy/" + platform.LegacyRootCert, "legacy/" + platform.LegacyRootKey
	}
	return "ca/root.crt", "ca/root.key"
}

// legacyOutputs are rendered again by the next renewal from the restored
// master copies, so they are never written from a backup.
var legacyOutputs = []string{platform.LegacyServerCert, platform.LegacyServerKey, platform.LegacyServerPEM, platform.LegacyServerPFX}

// RootFromArchive returns the Root CA certificate and key in an archive
// (either kind). The key must match the certificate.
func RootFromArchive(a *Archive) (*x509.Certificate, crypto.Signer, error) {
	for _, profile := range []config.Profile{config.ProfileStandard, config.ProfileLegacyV1} {
		cs, ks := rootSlots(profile)
		cb, ok := a.Files[cs]
		if !ok {
			continue
		}
		root, err := parseRoot(cb)
		if err != nil {
			return nil, nil, err
		}
		kb, ok := a.Files[ks]
		if !ok {
			return root, nil, errors.New("this backup does not contain the Root CA private key")
		}
		key, err := formats.ParsePrivateKeyPEM(kb)
		if err != nil {
			return nil, nil, fmt.Errorf("Root CA key in the backup: %w", err)
		}
		if !pki.PublicKeysEqual(root.PublicKey, key.Public()) {
			return nil, nil, errors.New("the Root CA key in the backup does not match its certificate")
		}
		return root, key, nil
	}
	return nil, nil, errors.New("this backup does not contain a Root CA")
}

func parseRoot(b []byte) (*x509.Certificate, error) {
	root, err := formats.ParseCertificate(b)
	if err != nil {
		return nil, fmt.Errorf("Root CA certificate in the backup: %w", err)
	}
	if !root.IsCA || !pki.IsSelfSigned(root) {
		return nil, errors.New("the Root CA certificate in the backup is not a self-signed CA")
	}
	return root, nil
}

// CheckCert returns the ledger error for a certificate and its key.
func CheckCert(l *ledger.Ledger, c *x509.Certificate) error {
	spki, err := pki.SPKIHash(c.PublicKey)
	if err != nil {
		return err
	}
	return l.Check(spki, pki.FingerprintHex(c))
}

func checkKey(l *ledger.Ledger, k crypto.Signer) error {
	spki, err := pki.SPKIHash(k.Public())
	if err != nil {
		return err
	}
	return l.Check(spki, "")
}

// PlanRestore validates a full backup for this host. hostLedger must be
// the host's verified ledger (an empty one when the host has none); a
// damaged host ledger must stop the restore before this is called, because
// the material it lists is unknown. hostRoot is this host's Root CA, or
// nil when it has none.
//
// Anything recorded as compromised in either ledger is never restored: a
// compromised root or current intermediate refuses the whole backup, and
// a compromised leaf generation or older intermediate is left out (the
// next renewal issues a replacement). There is no override.
func PlanRestore(a *Archive, hostLedger *ledger.Ledger, hostRoot *x509.Certificate, p platform.Paths) (*RestorePlan, error) {
	if a.Manifest.Kind != KindFull {
		return nil, ErrRootBackup
	}
	cfgData, ok := a.Files["config.json"]
	if !ok {
		return nil, errors.New("the backup has no configuration")
	}
	cfg, err := config.Parse(cfgData)
	if err != nil {
		return nil, fmt.Errorf("configuration in the backup: %w", err)
	}
	plan := &RestorePlan{Config: cfg}

	backupLedger := ledger.New()
	if b, ok := a.Files["compromise-ledger.json"]; ok {
		if backupLedger, err = ledger.Parse(b); err != nil {
			return nil, fmt.Errorf("compromise ledger in the backup: %w", err)
		}
	}
	if plan.Ledger, err = ledger.Merge(hostLedger, backupLedger); err != nil {
		return nil, err
	}
	led := plan.Ledger

	certSlot, keySlot := rootSlots(cfg.Profile)
	cb, ok := a.Files[certSlot]
	if !ok {
		return nil, errors.New("the backup has no Root CA certificate")
	}
	if plan.Root, err = parseRoot(cb); err != nil {
		return nil, err
	}
	if err := CheckCert(led, plan.Root); err != nil {
		return nil, fmt.Errorf("the Root CA in this backup: %w", err)
	}
	if kb, ok := a.Files[keySlot]; ok {
		key, err := formats.ParsePrivateKeyPEM(kb)
		if err != nil {
			return nil, fmt.Errorf("Root CA key in the backup: %w", err)
		}
		if !pki.PublicKeysEqual(plan.Root.PublicKey, key.Public()) {
			return nil, errors.New("the Root CA key in the backup does not match its certificate")
		}
		plan.RootKeyIncluded = true
	}
	if pub, ok := a.Files["rootCA.crt"]; ok && string(pub) != string(cb) {
		return nil, errors.New("backup is damaged: the public Root CA copy differs from the CA certificate")
	}
	if hostRoot != nil {
		if pki.FingerprintHex(hostRoot) != pki.FingerprintHex(plan.Root) {
			return nil, fmt.Errorf("%w (host %s, backup %s)", ErrDifferentRoot, pki.FingerprintColon(hostRoot), pki.FingerprintColon(plan.Root))
		}
		plan.RootKnown = true
	}

	skip := map[string]bool{}
	if cfg.Profile == config.ProfileStandard {
		if err := planIntermediates(a, plan, skip, "", true); err != nil {
			return nil, err
		}
		// The compatibility-mode line (ADR 0012) exists only when a
		// certificate opted in.
		_, hasCompat := a.Files["ca/compat-intermediate.json"]
		if err := planIntermediates(a, plan, skip, "compat-", hasCompat); err != nil {
			return nil, err
		}
	}
	planCAKeys(a, plan, skip)
	planGenerations(a, plan, skip)
	for _, n := range legacyOutputs {
		if _, ok := a.Files["legacy/"+n]; ok {
			skip["legacy/"+n] = true
		}
	}

	slots := make([]string, 0, len(a.Files))
	for s := range a.Files {
		slots = append(slots, s)
	}
	sort.Strings(slots)
	for _, slot := range slots {
		if skip[slot] || slot == "compromise-ledger.json" || slot == "config.json" {
			continue
		}
		data := a.Files[slot]
		if slot == "state.json" {
			if data, err = sanitizeState(data, led); err != nil {
				return nil, err
			}
		}
		dst, err := Destination(p, slot)
		if err != nil {
			return nil, err
		}
		plan.Files = append(plan.Files, RestoreFile{Slot: slot, Path: dst, Data: data, Secret: IsSecret(slot)})
	}
	// config.json last: until it exists the host does not look installed.
	plan.Files = append(plan.Files, RestoreFile{Slot: "config.json", Path: p.ConfigFile, Data: cfgData})
	return plan, nil
}

// planIntermediates checks one intermediate line ("" strict, "compat-"
// compatibility). required means the line's pointer must exist.
func planIntermediates(a *Archive, plan *RestorePlan, skip map[string]bool, line string, required bool) error {
	var ptr struct {
		Serial string `json:"serial"`
	}
	name := "intermediate CA"
	if line != "" {
		name = "compatibility-mode intermediate CA"
	}
	pb, ok := a.Files["ca/"+line+"intermediate.json"]
	if !ok && !required {
		return nil
	}
	if !ok || json.Unmarshal(pb, &ptr) != nil || ptr.Serial == "" {
		return fmt.Errorf("backup is damaged: the %s pointer is missing", name)
	}
	seen := false
	for slot := range a.Files {
		if !reInter.MatchString(slot) || !strings.HasSuffix(slot, ".crt") || !strings.HasPrefix(slot, "ca/"+line+"intermediate-") {
			continue
		}
		serial := strings.TrimSuffix(strings.TrimPrefix(slot, "ca/"+line+"intermediate-"), ".crt")
		keySlot := "ca/" + line + "intermediate-" + serial + ".key"
		current := serial == ptr.Serial
		seen = seen || current
		reason := ""
		c, err := formats.ParseCertificate(a.Files[slot])
		switch {
		case err != nil:
			reason = "unreadable certificate"
		case c.CheckSignatureFrom(plan.Root) != nil:
			reason = "not issued by this Root CA"
		case CheckCert(plan.Ledger, c) != nil:
			reason = CheckCert(plan.Ledger, c).Error()
		}
		if kb, ok := a.Files[keySlot]; ok && reason == "" {
			k, err := formats.ParsePrivateKeyPEM(kb)
			switch {
			case err != nil:
				reason = "unreadable key"
			case !pki.PublicKeysEqual(c.PublicKey, k.Public()):
				reason = "key does not match its certificate"
			case checkKey(plan.Ledger, k) != nil:
				reason = checkKey(plan.Ledger, k).Error()
			}
		} else if !ok && current {
			reason = "its private key is missing"
		}
		if reason == "" {
			continue
		}
		if current {
			return fmt.Errorf("the current %s in this backup cannot be restored: %s", name, reason)
		}
		skip[slot], skip[keySlot] = true, true
		plan.Skipped = append(plan.Skipped, fmt.Sprintf("older %s %s: %s", name, serial, reason))
	}
	if !seen {
		return fmt.Errorf("backup is damaged: the current %s is missing", name)
	}
	return nil
}

// planCAKeys checks every intermediate key in the archive, whatever its
// line or profile: a key without its certificate (left by an interrupted
// creation) or a pair that is unreadable, not from this root or recorded as
// compromised is never restored by the generic file loop (R16-01,
// Review 127). The current intermediates were already checked by
// planIntermediates, which refuses the whole restore if they are bad.
func planCAKeys(a *Archive, plan *RestorePlan, skip map[string]bool) {
	for slot, kb := range a.Files {
		if skip[slot] || !reInter.MatchString(slot) || !strings.HasSuffix(slot, ".key") {
			continue
		}
		certSlot := strings.TrimSuffix(slot, ".key") + ".crt"
		reason := ""
		cb, ok := a.Files[certSlot]
		if !ok {
			reason = "a private key without its certificate"
		} else if c, err := formats.ParseCertificate(cb); err != nil {
			reason = "unreadable certificate"
		} else if k, err := formats.ParsePrivateKeyPEM(kb); err != nil {
			reason = "unreadable key"
		} else if !pki.PublicKeysEqual(c.PublicKey, k.Public()) {
			reason = "key does not match its certificate"
		} else if plan.Root != nil && c.CheckSignatureFrom(plan.Root) != nil {
			reason = "not issued by this Root CA"
		} else if err := CheckCert(plan.Ledger, c); err != nil {
			reason = err.Error()
		} else if err := checkKey(plan.Ledger, k); err != nil {
			reason = err.Error()
		}
		if reason == "" {
			continue
		}
		skip[slot], skip[certSlot] = true, true
		plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", strings.TrimPrefix(slot, "ca/"), reason))
	}
}

// planGenerations leaves out leaf generations that are compromised or
// inconsistent; the renewal engine issues a new certificate when the
// current generation is missing.
func planGenerations(a *Archive, plan *RestorePlan, skip map[string]bool) {
	gens := map[string]bool{}
	for slot := range a.Files {
		if reGen.MatchString(slot) {
			gens[path.Dir(slot)] = true
		}
	}
	dirs := make([]string, 0, len(gens))
	for d := range gens {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		reason := ""
		cb, hasCert := a.Files[dir+"/cert.pem"]
		kb, hasKey := a.Files[dir+"/key.pem"]
		var c *x509.Certificate
		var err error
		switch {
		case !hasCert || !hasKey:
			reason = "incomplete"
		default:
			if c, err = formats.ParseCertificate(cb); err != nil {
				reason = "unreadable certificate"
			} else if e := CheckCert(plan.Ledger, c); e != nil {
				reason = e.Error()
			}
		}
		if reason == "" {
			k, err := formats.ParsePrivateKeyPEM(kb)
			switch {
			case err != nil:
				reason = "unreadable key"
			case !pki.PublicKeysEqual(c.PublicKey, k.Public()):
				reason = "key does not match its certificate"
			case checkKey(plan.Ledger, k) != nil:
				reason = checkKey(plan.Ledger, k).Error()
			}
		}
		if reason == "" {
			continue
		}
		for _, f := range []string{"cert.pem", "key.pem", "chain.pem"} {
			skip[dir+"/"+f] = true
		}
		plan.Skipped = append(plan.Skipped, fmt.Sprintf("certificate %s: %s (a new one will be issued)", strings.TrimPrefix(dir, "private/certs/"), reason))
	}
}

// sanitizeState drops in-flight work that refers to the original host's
// snapshots and points the ledger head at the merged ledger.
func sanitizeState(b []byte, l *ledger.Ledger) ([]byte, error) {
	st, err := state.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("state in the backup: %w", err)
	}
	st.Journal, st.Failures = nil, nil
	h := l.Head()
	st.LedgerHead = nil
	if h.Count > 0 {
		st.LedgerHead = &state.LedgerHead{Count: h.Count, Hash: h.Hash}
	}
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ApplyOptions controls how a restore writes files.
type ApplyOptions struct {
	PrivateSpec keystore.FileSpec
	PublicSpec  keystore.FileSpec
	// DirSpec protects CA and private directories; OpenDirSpec the
	// configuration and state directories; LegacyDirSpec v1's certificate
	// directory when it has to be created.
	DirSpec       keystore.DirSpec
	OpenDirSpec   keystore.DirSpec
	LegacyDirSpec keystore.DirSpec
	// SaveLedger stores the merged ledger and its anchors.
	SaveLedger func(*ledger.Ledger) error
	Now        time.Time
}

type journalFile struct {
	Path    string `json:"path"`
	Secret  bool   `json:"secret"`
	Existed bool   `json:"existed"`
	Copy    string `json:"copy,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
}

type restoreJournal struct {
	StartedAt   time.Time     `json:"started_at"`
	SnapshotDir string        `json:"snapshot_dir"`
	Files       []journalFile `json:"files"`
}

// JournalPath is where an in-progress restore is recorded.
func JournalPath(p platform.Paths) string { return filepath.Join(p.StateDir, "restore-journal.json") }

// Apply writes a plan. The merged ledger is saved first (it only ever
// gains entries), then every file that will be replaced is copied to a
// snapshot and recorded in a journal before it is written. Any error rolls
// everything back; an interruption is rolled back by RecoverInterrupted.
func Apply(plan *RestorePlan, p platform.Paths, o ApplyOptions) error {
	if err := o.SaveLedger(plan.Ledger); err != nil {
		return fmt.Errorf("save the compromise ledger: %w", err)
	}
	for _, d := range []struct {
		dir  string
		spec keystore.DirSpec
	}{{p.ConfigDir, o.OpenDirSpec}, {p.StateDir, o.OpenDirSpec}, {p.SnapshotDir, o.DirSpec}} {
		if err := keystore.EnsureDir(d.dir, d.spec); err != nil {
			return err
		}
	}
	j := &restoreJournal{StartedAt: o.Now.UTC(), SnapshotDir: filepath.Join(p.SnapshotDir, "pre-restore-"+o.Now.UTC().Format("20060102T150405Z"))}
	if err := keystore.EnsureDir(j.SnapshotDir, o.DirSpec); err != nil {
		return err
	}
	if err := writeJournal(p, j, o); err != nil {
		return err
	}
	for i, f := range plan.Files {
		if err := ensureParents(p, f.Path, o); err != nil {
			return rollbackWith(p, j, o, err)
		}
		jf := journalFile{Path: f.Path, Secret: f.Secret, UID: -1, GID: -1}
		if b, err := keystore.ReadFileSafe(f.Path, MaxEntrySize); err == nil {
			jf.Existed = true
			jf.Copy = filepath.Join(j.SnapshotDir, fmt.Sprintf("%04d", i))
			if jf.Mode, jf.UID, jf.GID, err = keystore.FileMeta(f.Path); err != nil {
				return rollbackWith(p, j, o, err)
			}
			err = keystore.WriteFileAtomic(jf.Copy, b, o.PrivateSpec)
			secret.Wipe(b)
			if err != nil {
				return rollbackWith(p, j, o, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return rollbackWith(p, j, o, err)
		}
		j.Files = append(j.Files, jf)
		if err := writeJournal(p, j, o); err != nil {
			return rollbackWith(p, j, o, err)
		}
		if crashHook != nil {
			crashHook(i)
		}
		spec := o.PublicSpec
		if f.Secret {
			spec = o.PrivateSpec
		}
		if err := keystore.WriteFileAtomic(f.Path, f.Data, spec); err != nil {
			return rollbackWith(p, j, o, fmt.Errorf("write %s: %w", f.Path, err))
		}
	}
	if err := keystore.RemoveFile(JournalPath(p)); err != nil {
		return err
	}
	return os.RemoveAll(j.SnapshotDir)
}

// crashHook lets tests stop Apply after a number of files.
var crashHook func(i int)

func writeJournal(p platform.Paths, j *restoreJournal, o ApplyOptions) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return keystore.WriteFileAtomic(JournalPath(p), append(b, '\n'), o.PrivateSpec)
}

func ensureParents(p platform.Paths, file string, o ApplyOptions) error {
	dir := filepath.Dir(file)
	switch {
	case p.LegacyCertDir != "" && dir == p.LegacyCertDir:
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			return keystore.EnsureDir(dir, o.LegacyDirSpec)
		}
		return nil
	case dir == p.ConfigDir || dir == p.StateDir:
		return nil
	}
	// CA and private directories: create every level with the private spec.
	if rel, err := filepath.Rel(p.ConfigDir, dir); err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return fmt.Errorf("unexpected restore destination %s", file)
	}
	var chain []string
	for d := dir; d != p.ConfigDir && d != filepath.Dir(d); d = filepath.Dir(d) {
		chain = append(chain, d)
	}
	slices.Reverse(chain)
	for _, d := range chain {
		if err := keystore.EnsureDir(d, o.DirSpec); err != nil {
			return err
		}
	}
	return nil
}

func rollbackWith(p platform.Paths, j *restoreJournal, o ApplyOptions, cause error) error {
	if err := rollback(p, j, o); err != nil {
		return fmt.Errorf("%w; rollback also failed: %v (snapshot kept in %s)", cause, err, j.SnapshotDir)
	}
	return fmt.Errorf("%w; nothing was changed", cause)
}

func rollback(p platform.Paths, j *restoreJournal, o ApplyOptions) error {
	var errs []error
	for i := len(j.Files) - 1; i >= 0; i-- {
		f := j.Files[i]
		if !f.Existed {
			errs = append(errs, keystore.RemoveFile(f.Path))
			continue
		}
		b, err := keystore.ReadFileSafe(f.Copy, MaxEntrySize)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		spec := o.PublicSpec
		if f.Secret {
			spec = o.PrivateSpec
		}
		if f.Mode != 0 {
			spec.Mode = os.FileMode(f.Mode)
		}
		spec.UID, spec.GID = f.UID, f.GID
		errs = append(errs, keystore.WriteFileAtomic(f.Path, b, spec))
		secret.Wipe(b)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := keystore.RemoveFile(JournalPath(p)); err != nil {
		return err
	}
	return os.RemoveAll(j.SnapshotDir)
}

// RecoverInterrupted rolls back a restore that stopped part-way (power
// loss, kill). It reports whether there was one.
func RecoverInterrupted(p platform.Paths, o ApplyOptions) (bool, error) {
	b, err := keystore.ReadFileSafe(JournalPath(p), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	var j restoreJournal
	if err := json.Unmarshal(b, &j); err != nil {
		return true, fmt.Errorf("restore journal is corrupt: %w", err)
	}
	if rel, err := filepath.Rel(p.SnapshotDir, j.SnapshotDir); err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return true, errors.New("restore journal points outside the snapshot directory")
	}
	return true, rollback(p, &j, o)
}
