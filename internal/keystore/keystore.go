// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package keystore writes and reads sensitive files safely: atomic
// replacement, no symlink following, permissions applied before any content
// is written, size-bounded reads, and safe-directory checks. It also defines
// the key handle used by the PKI code, so that future TPM or hardware
// backends can replace file-held keys (ADR 0004, ADR 0009).
package keystore

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/ids"
	"github.com/luizbizzio/local-https/internal/pki"
)

// MaxSecretFile bounds reads of keys, certificates, config and state.
const MaxSecretFile = 4 << 20

// ErrUnsafePath reports a path that could be redirected or modified by an
// untrusted user (symlink, wrong owner, group/world-writable directory).
var ErrUnsafePath = errors.New("unsafe path")

// FileSpec describes the protection of a file we write.
type FileSpec struct {
	// Mode holds the Unix permission bits (ignored on Windows).
	Mode os.FileMode
	// UID and GID set ownership on Unix; -1 keeps the creating process's.
	UID, GID int
	// WindowsReadSIDs grants read access to these SIDs in addition to
	// SYSTEM and Administrators (Windows only).
	WindowsReadSIDs []string
	// WindowsIncludeCurrentUser also grants the current user full access.
	// Tests use it; production code must not, because a non-elevated
	// process of an administrator would otherwise gain access.
	WindowsIncludeCurrentUser bool
	// WindowsInherit keeps the parent directory's inherited ACL instead of
	// applying a protected DACL (used for user-chosen export locations).
	WindowsInherit bool
	// AllowGroupWritableParent accepts a group-writable (never
	// world-writable) parent directory, for user-chosen service locations.
	AllowGroupWritableParent bool
}

// Private is the spec for CA keys, leaf master keys and passwords.
func Private() FileSpec { return FileSpec{Mode: 0o600, UID: -1, GID: -1} }

// Public is the spec for certificates and other public material.
func Public() FileSpec { return FileSpec{Mode: 0o644, UID: -1, GID: -1} }

// DirSpec describes the protection of a directory we create.
type DirSpec struct {
	Mode                      os.FileMode
	UID, GID                  int
	WindowsReadSIDs           []string
	WindowsIncludeCurrentUser bool
}

// PrivateDir is the spec for directories holding private material.
func PrivateDir() DirSpec { return DirSpec{Mode: 0o700, UID: -1, GID: -1} }

// WriteFileAtomic replaces path with data. The data is written to a new
// temporary file in the same directory that already carries the final
// permissions and ownership, fsynced, and renamed over the target. A
// symlink or non-regular file at path is refused, never followed.
func WriteFileAtomic(path string, data []byte, spec FileSpec) error {
	if err := ids.Check(spec.UID, spec.GID); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return writeFileAtomic(path, data, spec)
}

// ReadFileSafe reads a regular file without following a final symlink and
// refuses files larger than limit bytes.
func ReadFileSafe(path string, limit int64) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafePath, path)
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("%s is too large (%d bytes, limit %d)", path, fi.Size(), limit)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s grew beyond %d bytes while reading", path, limit)
	}
	return b, nil
}

// EnsureDir creates dir (and missing parents with mode 0755) and applies
// spec to dir itself. Existing directories get their mode corrected. The
// result is checked with CheckSafeDir.
func EnsureDir(dir string, spec DirSpec) error {
	if err := ids.Check(spec.UID, spec.GID); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return ensureDir(dir, spec)
}

// CheckSafeDir verifies that no untrusted user can replace or redirect dir
// or any of its parents. See the platform files for the exact rules.
func CheckSafeDir(dir string) error {
	return checkSafeDir(dir, 0, false)
}

// RemoveFile deletes a regular file if it exists (best effort for secrets:
// the filesystem may keep old blocks, especially on SSDs).
func RemoveFile(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: refusing to remove non-regular file %s", ErrUnsafePath, path)
	}
	return os.Remove(path)
}

// KeyHandle provides a signer for a CA or leaf key. The file backend is the
// only implementation in 2.0; TPM/PKCS#11 backends would implement the same
// interface and may refuse Export.
type KeyHandle interface {
	Signer() (crypto.Signer, error)
	Exists() (bool, error)
	String() string
}

// FileKey is a private key stored as unencrypted PKCS#8 PEM in a protected file.
type FileKey struct {
	Path string
	Spec FileSpec
}

// String describes the key location (never the key).
func (k FileKey) String() string { return "file:" + k.Path }

// Exists reports whether the key file exists (as a regular file).
func (k FileKey) Exists() (bool, error) {
	fi, err := os.Lstat(k.Path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %s is not a regular file", ErrUnsafePath, k.Path)
	}
	return true, nil
}

// Signer loads the key.
func (k FileKey) Signer() (crypto.Signer, error) {
	b, err := ReadFileSafe(k.Path, MaxSecretFile)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", k.Path, err)
	}
	s, err := formats.ParsePrivateKeyPEM(b)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", k.Path, err)
	}
	return s, nil
}

// Store writes signer to the file, replacing any existing key atomically.
func (k FileKey) Store(signer crypto.Signer) error {
	p, err := formats.EncodePrivateKeyPEM(signer)
	if err != nil {
		return err
	}
	return WriteFileAtomic(k.Path, p, k.Spec)
}

// Generate creates and stores a new key, refusing to overwrite an existing one.
func (k FileKey) Generate(kt pki.KeyType) (crypto.Signer, error) {
	ok, err := k.Exists()
	if err != nil {
		return nil, err
	}
	if ok {
		return nil, fmt.Errorf("refusing to overwrite existing key %s", k.Path)
	}
	s, err := pki.GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	if err := k.Store(s); err != nil {
		return nil, err
	}
	return s, nil
}

// ApplySpec corrects the ownership, mode (Unix) or ACL (Windows) of an
// existing regular file without rewriting its content. It operates on an
// open descriptor obtained without following symlinks.
func ApplySpec(path string, spec FileSpec) error {
	if err := ids.Check(spec.UID, spec.GID); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return applySpec(path, spec)
}
