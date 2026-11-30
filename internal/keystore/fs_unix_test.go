// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !windows

package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnsafeDirectoriesRefused(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "worldwritable")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil { // defeat umask
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(open, "k"), []byte("x"), Private()); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("writing into a world-writable directory must fail with ErrUnsafePath, got %v", err)
	}

	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(sticky, "mine")
	if err := os.Mkdir(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckSafeDir(inner); err != nil {
		t.Fatalf("own directory under a sticky world-writable parent should be safe: %v", err)
	}
	if err := CheckSafeDir(sticky); err == nil {
		t.Fatal("a world-writable final directory must be unsafe even with the sticky bit")
	}

	// A symlinked directory component pointing at a safe directory is fine
	// when the link itself is ours.
	link := filepath.Join(base, "linkdir")
	if err := os.Symlink(inner, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckSafeDir(link); err != nil {
		t.Fatalf("trusted symlink to safe dir: %v", err)
	}
	// ...but not when it points into an unsafe directory.
	badLink := filepath.Join(base, "badlink")
	if err := os.Symlink(open, badLink); err != nil {
		t.Fatal(err)
	}
	if err := CheckSafeDir(badLink); err == nil {
		t.Fatal("symlink into a world-writable directory must be unsafe")
	}
}

func TestEnsureDirMode(t *testing.T) {
	d := filepath.Join(t.TempDir(), "a", "b")
	if err := EnsureDir(d, PrivateDir()); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(d)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(d, PrivateDir()); err != nil {
		t.Fatal(err)
	}
	fi, _ = os.Stat(d)
	if fi.Mode().Perm() != 0o700 {
		t.Fatal("EnsureDir must correct the mode of an existing directory")
	}
}

func TestGroupWritableParentOnlyWhenAllowed(t *testing.T) {
	base := t.TempDir()
	grp := filepath.Join(base, "grafana")
	if err := os.Mkdir(grp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(grp, 0o775); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(grp, "tls.pem")
	if err := WriteFileAtomic(target, []byte("x"), Public()); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("strict spec must refuse a group-writable parent, got %v", err)
	}
	relaxed := Public()
	relaxed.AllowGroupWritableParent = true
	if err := WriteFileAtomic(target, []byte("x"), relaxed); err != nil {
		t.Fatalf("relaxed spec should accept a group-writable parent: %v", err)
	}
	if err := os.Chmod(grp, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(target, []byte("y"), relaxed); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("a world-writable parent must still be refused, got %v", err)
	}
}
