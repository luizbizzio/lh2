// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package backup writes and reads encrypted backups (ADR 0006): an age v1
// file (scrypt passphrase recipient, ChaCha20-Poly1305) containing a tar
// stream whose first entry is a manifest with the SHA-256 of every entry.
// Entry names are "slots" from a fixed allowlist; each slot maps to a fixed
// destination, so restore never takes a path from the archive.
package backup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
)

// FormatVersion is the manifest format.
const FormatVersion = 1

// Limits applied when reading.
const (
	MaxEntries   = 4096
	MaxEntrySize = 4 << 20
	MaxTotal     = 64 << 20
	// MaxWorkFactor is the highest scrypt log2(N) accepted when reading
	// (2^20 needs about 1 GiB of memory).
	MaxWorkFactor = 20
)

// Kind of backup.
type Kind string

const (
	// KindFull holds configuration, state, ledger, CA and leaf material.
	KindFull Kind = "full"
	// KindRoot holds only the Root CA certificate and key (offline root).
	KindRoot Kind = "root"
)

const manifestName = "manifest.json"

// Entry describes one archived file.
type Entry struct {
	Slot   string `json:"slot"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the first tar entry.
type Manifest struct {
	Format          int       `json:"format"`
	Kind            Kind      `json:"kind"`
	Product         string    `json:"product"`
	Version         string    `json:"version"`
	CreatedAt       time.Time `json:"created_at"`
	RootFingerprint string    `json:"root_fingerprint_sha256"`
	Entries         []Entry   `json:"entries"`
}

var v1Files = []string{platform.LegacyRootCert, platform.LegacyRootKey, platform.LegacyServerCert, platform.LegacyServerKey,
	platform.LegacyServerPEM, platform.LegacyServerPFX, platform.LegacyPFXPass}

var (
	reInter   = regexp.MustCompile(`^ca/(compat-)?intermediate-[0-9a-f]{1,40}\.(crt|key)$`)
	reGen     = regexp.MustCompile(`^private/certs/[a-z0-9][a-z0-9-]{0,62}/[0-9a-f]{1,40}/(key|cert|chain)\.pem$`)
	reSecret  = regexp.MustCompile(`^private/secrets/[a-z0-9][a-z0-9-]{0,62}\.pfx-pass$`)
	fixedSlot = map[string]func(platform.Paths) string{
		"config.json":            func(p platform.Paths) string { return p.ConfigFile },
		"state.json":             func(p platform.Paths) string { return p.StateFile },
		"compromise-ledger.json": func(p platform.Paths) string { return p.LedgerFile },
		"rootCA.crt":             func(p platform.Paths) string { return p.PublicRoot },
		"ca/root.crt":            func(p platform.Paths) string { return filepath.Join(p.CADir, "root.crt") },
		"ca/root.key":            func(p platform.Paths) string { return filepath.Join(p.CADir, "root.key") },
		"ca/intermediate.json":   func(p platform.Paths) string { return filepath.Join(p.CADir, "intermediate.json") },
		"ca/compat-intermediate.json": func(p platform.Paths) string {
			return filepath.Join(p.CADir, "compat-intermediate.json")
		},
		"legacy/state.env": func(p platform.Paths) string { return p.LegacyStateEnv },
	}
)

// Destination maps a slot to its path. Anything not on the allowlist is
// rejected, including traversal attempts.
func Destination(p platform.Paths, slot string) (string, error) {
	if strings.Contains(slot, "..") || strings.Contains(slot, "\\") || strings.HasPrefix(slot, "/") {
		return "", fmt.Errorf("illegal entry name %q", slot)
	}
	if f, ok := fixedSlot[slot]; ok {
		return f(p), nil
	}
	if name, ok := strings.CutPrefix(slot, "legacy/"); ok && slices.Contains(v1Files, name) {
		if p.LegacyCertDir == "" {
			return "", fmt.Errorf("v1 files are not supported on this platform")
		}
		return p.Legacy(name), nil
	}
	switch {
	case reInter.MatchString(slot):
		return filepath.Join(p.CADir, filepath.FromSlash(strings.TrimPrefix(slot, "ca/"))), nil
	case reGen.MatchString(slot), reSecret.MatchString(slot):
		return filepath.Join(p.PrivateDir, filepath.FromSlash(strings.TrimPrefix(slot, "private/"))), nil
	}
	return "", fmt.Errorf("entry %q is not part of a Local HTTPS backup", slot)
}

// IsSecret reports whether a slot holds private key material or a password.
func IsSecret(slot string) bool {
	return strings.HasSuffix(slot, ".key") || strings.HasSuffix(slot, "key.pem") || strings.HasSuffix(slot, ".pfx-pass") ||
		strings.HasSuffix(slot, ".pfx") || slot == "legacy/server.pem"
}

// Collect lists the slots that exist on this host for kind. A file or
// directory that is absent is simply not backed up; any other error (no
// permission, I/O error) fails the collection, so a backup is never
// described as complete while it silently lacks files (R16-05).
func Collect(p platform.Paths, kind Kind) ([]string, error) {
	var slots []string
	var errs []error
	seen := map[string]bool{}
	add := func(slot string) {
		if seen[slot] {
			return
		}
		seen[slot] = true
		d, err := Destination(p, slot)
		if err != nil {
			return
		}
		fi, err := os.Lstat(d)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			errs = append(errs, err)
		case fi.Mode().IsRegular():
			slots = append(slots, slot)
		}
	}
	readDir := func(dir string) []os.DirEntry {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		return entries
	}
	if kind == KindRoot {
		for _, s := range []string{"ca/root.crt", "ca/root.key", "legacy/" + platform.LegacyRootCert, "legacy/" + platform.LegacyRootKey} {
			add(s)
		}
		return slots, nil
	}
	for s := range fixedSlot {
		add(s)
	}
	for _, n := range v1Files {
		add("legacy/" + n)
	}
	for _, e := range readDir(p.CADir) {
		add("ca/" + e.Name())
	}
	certs := filepath.Join(p.PrivateDir, "certs")
	for _, id := range readDir(certs) {
		for _, g := range readDir(filepath.Join(certs, id.Name())) {
			for _, f := range []string{"key.pem", "cert.pem", "chain.pem"} {
				add("private/certs/" + id.Name() + "/" + g.Name() + "/" + f)
			}
		}
	}
	for _, s := range readDir(filepath.Join(p.PrivateDir, "secrets")) {
		add("private/secrets/" + s.Name())
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("cannot read everything to back up: %w", err)
	}
	sort.Strings(slots)
	return slots, nil
}

// WorkFactor picks the scrypt cost from available memory: 2^18 (256 MiB)
// normally, 2^16 (64 MiB) on small devices such as a Pi Zero.
func WorkFactor() int {
	if avail, ok := availableMemory(); ok && avail < 1<<30 {
		return 16
	}
	return 18
}

// Write encrypts the given slots of host p to w.
func Write(w io.Writer, p platform.Paths, kind Kind, slots []string, pass secret.Value, logN int, m Manifest) (Manifest, error) {
	if pass.Len() < 12 {
		return Manifest{}, errors.New("the backup passphrase must have at least 12 characters")
	}
	files := map[string][]byte{}
	var total int64
	for _, slot := range slots {
		dst, err := Destination(p, slot)
		if err != nil {
			return Manifest{}, err
		}
		b, err := keystore.ReadFileSafe(dst, MaxEntrySize)
		if err != nil {
			return Manifest{}, fmt.Errorf("read %s: %w", dst, err)
		}
		total += int64(len(b))
		if total > MaxTotal {
			return Manifest{}, errors.New("backup would exceed the size limit")
		}
		files[slot] = b
		sum := sha256.Sum256(b)
		m.Entries = append(m.Entries, Entry{Slot: slot, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))})
	}
	m.Format, m.Kind = FormatVersion, kind
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	r, err := age.NewScryptRecipient(pass.Reveal())
	if err != nil {
		return Manifest{}, err
	}
	r.SetWorkFactor(logN)
	aw, err := age.Encrypt(w, r)
	if err != nil {
		return Manifest{}, err
	}
	tw := tar.NewWriter(aw)
	put := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: m.CreatedAt, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := put(manifestName, mb); err != nil {
		return Manifest{}, err
	}
	for _, e := range m.Entries {
		if err := put(e.Slot, files[e.Slot]); err != nil {
			return Manifest{}, err
		}
	}
	for _, b := range files {
		secret.Wipe(b)
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	return m, aw.Close()
}

// Archive is a decrypted, verified backup.
type Archive struct {
	Manifest Manifest
	Files    map[string][]byte
}

// Wipe overwrites the decrypted contents (best effort).
func (a *Archive) Wipe() {
	for _, b := range a.Files {
		secret.Wipe(b)
	}
}

// ErrWrongPassphrase is returned when decryption fails.
var ErrWrongPassphrase = errors.New("wrong passphrase, or not a Local HTTPS backup")

// Read decrypts and verifies an archive: manifest first, only allowlisted
// regular entries, no duplicates, bounded sizes, every SHA-256 matching,
// every manifest entry present.
func Read(r io.Reader, pass secret.Value) (*Archive, error) {
	id, err := age.NewScryptIdentity(pass.Reveal())
	if err != nil {
		return nil, err
	}
	id.SetMaxWorkFactor(MaxWorkFactor)
	ar, err := age.Decrypt(r, id)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWrongPassphrase, err)
	}
	tr := tar.NewReader(io.LimitReader(ar, MaxTotal+(1<<20)))
	hdr, err := tr.Next()
	if err != nil || hdr.Name != manifestName || hdr.Typeflag != tar.TypeReg || hdr.Size > 1<<20 {
		return nil, errors.New("backup is damaged: the manifest is missing")
	}
	mb, err := io.ReadAll(io.LimitReader(tr, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("backup is damaged: %w", err)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(mb))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || m.Format != FormatVersion || (m.Kind != KindFull && m.Kind != KindRoot) {
		return nil, errors.New("backup is damaged or from an unsupported version")
	}
	if len(m.Entries) > MaxEntries {
		return nil, errors.New("backup has too many entries")
	}
	want := map[string]Entry{}
	probe := platform.Under("/x")
	for _, e := range m.Entries {
		if _, err := Destination(probe, e.Slot); err != nil {
			return nil, fmt.Errorf("backup is damaged: %w", err)
		}
		if _, dup := want[e.Slot]; dup {
			return nil, fmt.Errorf("backup is damaged: duplicate entry %q", e.Slot)
		}
		want[e.Slot] = e
	}
	a := &Archive{Manifest: m, Files: map[string][]byte{}}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("backup is damaged or truncated: %w", err)
		}
		e, ok := want[hdr.Name]
		if !ok || hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("backup is damaged: unexpected entry %q", hdr.Name)
		}
		if _, dup := a.Files[hdr.Name]; dup {
			return nil, fmt.Errorf("backup is damaged: duplicate entry %q", hdr.Name)
		}
		if hdr.Size > MaxEntrySize || hdr.Size != e.Size {
			return nil, fmt.Errorf("backup is damaged: entry %q has an unexpected size", hdr.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, MaxEntrySize+1))
		if err != nil || int64(len(b)) != e.Size {
			return nil, fmt.Errorf("backup is damaged or truncated at %q", hdr.Name)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			return nil, fmt.Errorf("backup is damaged: %q does not match its checksum", hdr.Name)
		}
		a.Files[hdr.Name] = b
	}
	if len(a.Files) != len(want) {
		return nil, errors.New("backup is damaged or truncated: entries are missing")
	}
	return a, nil
}
