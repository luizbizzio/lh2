// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package keystore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/pki"
)

// testSpec keeps the current user's access on Windows so the test process can
// clean up; production specs never do that.
func testSpec(mode os.FileMode) FileSpec {
	return FileSpec{Mode: mode, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
}

func testDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "store")
	if err := EnsureDir(d, DirSpec{Mode: 0o700, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWriteAtomicReplacesAndProtects(t *testing.T) {
	d := testDir(t)
	p := filepath.Join(d, "secret.txt")
	if err := WriteFileAtomic(p, []byte("one"), testSpec(0o600)); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("two"), testSpec(0o640)); err != nil {
		t.Fatal(err)
	}
	b, err := ReadFileSafe(p, 100)
	if err != nil || string(b) != "two" {
		t.Fatalf("read back %q, %v", b, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("mode = %v, want 0640", fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(d)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestReadFileSafeLimits(t *testing.T) {
	d := testDir(t)
	p := filepath.Join(d, "big")
	if err := WriteFileAtomic(p, bytes.Repeat([]byte("x"), 200), testSpec(0o600)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileSafe(p, 100); err == nil {
		t.Fatal("oversize file must be refused")
	}
	if _, err := ReadFileSafe(d, 100); err == nil {
		t.Fatal("a directory must be refused")
	}
}

func TestSymlinksRefused(t *testing.T) {
	d := testDir(t)
	target := filepath.Join(d, "target")
	if err := WriteFileAtomic(target, []byte("original"), testSpec(0o600)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if _, err := ReadFileSafe(link, 100); err == nil {
		t.Fatal("reading through a symlink must be refused")
	}
	if err := WriteFileAtomic(link, []byte("evil"), testSpec(0o600)); err == nil {
		t.Fatal("writing to a symlink must be refused")
	}
	if b, _ := os.ReadFile(target); string(b) != "original" {
		t.Fatal("symlink target was modified")
	}
	if err := RemoveFile(link); err == nil {
		t.Fatal("RemoveFile must refuse a symlink")
	}
}

func TestFileKeyLifecycle(t *testing.T) {
	d := testDir(t)
	k := FileKey{Path: filepath.Join(d, "ca.key"), Spec: testSpec(0o600)}
	if ok, err := k.Exists(); ok || err != nil {
		t.Fatalf("Exists before create: %v %v", ok, err)
	}
	s, err := k.Generate(pki.KeyECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Generate(pki.KeyECDSAP256); err == nil {
		t.Fatal("Generate must not overwrite an existing key")
	}
	loaded, err := k.Signer()
	if err != nil || !pki.PublicKeysEqual(loaded.Public(), s.Public()) {
		t.Fatalf("reload: %v", err)
	}
	if strings.Contains(k.String(), "PRIVATE") {
		t.Fatal("String must not reveal key material")
	}
}

func TestCreateNewFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "backup.age")
	if err := CreateNewFile(p, []byte("one"), -1, -1); err != nil {
		t.Fatal(err)
	}
	if err := CreateNewFile(p, []byte("two"), -1, -1); !errors.Is(err, ErrExists) {
		t.Fatalf("an existing file must never be replaced: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one" {
		t.Fatalf("content changed: %q", b)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
		link := filepath.Join(dir, "link.age")
		if err := os.Symlink(filepath.Join(dir, "target"), link); err != nil {
			t.Fatal(err)
		}
		if err := CreateNewFile(link, []byte("x"), -1, -1); err == nil {
			t.Fatal("a dangling symlink must not be followed")
		}
		if _, err := os.Stat(filepath.Join(dir, "target")); !os.IsNotExist(err) {
			t.Fatal("symlink target was created")
		}
	}
}

// TestRefusesOutOfRangeOwners guards CodeQL go/incorrect-integer-conversion
// (alerts #1, #2): an owner ID that cannot be a real uid_t is refused
// before anything is written, instead of being truncated (2^32 would become
// root's uid 0) or wrapped on 32-bit platforms.
func TestRefusesOutOfRangeOwners(t *testing.T) {
	dir := t.TempDir()
	bad := []int{-2}
	if strconv.IntSize == 64 {
		shift := 32
		bad = append(bad, int(int64(1)<<shift), int(int64(1)<<shift)-1) // 2^32 and (uid_t)-1
	}
	for i, id := range bad {
		p := filepath.Join(dir, "f"+strconv.Itoa(i))
		spec := Private()
		spec.UID = id
		if err := WriteFileAtomic(p, []byte("x"), spec); err == nil {
			t.Errorf("uid %d accepted", id)
		}
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("uid %d: a file was written before the check", id)
		}
		spec = Private()
		spec.GID = id
		if err := WriteFileAtomic(p, []byte("x"), spec); err == nil {
			t.Errorf("gid %d accepted", id)
		}
		if err := CreateNewFile(p, []byte("x"), -1, id); err == nil {
			t.Errorf("CreateNewFile gid %d accepted", id)
		}
		if err := EnsureDir(filepath.Join(dir, "d"+strconv.Itoa(i)), DirSpec{Mode: 0o700, UID: id, GID: -1}); err == nil {
			t.Errorf("EnsureDir uid %d accepted", id)
		}
	}
}
