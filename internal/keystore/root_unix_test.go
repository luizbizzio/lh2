// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !windows

package keystore

// Production ownership and permission tests. They need root and two
// throwaway accounts, so they run only on disposable CI VMs:
//
//	sudo groupadd lhtestgrp; sudo useradd -M -s /usr/sbin/nologin -G lhtestgrp lhtestsvc
//	sudo useradd -M -s /usr/sbin/nologin lhtestother
//	sudo -E LOCAL_HTTPS_TEST_ROOT=1 go test -run Root ./internal/...

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func requireRoot(t *testing.T) (svcUID, grpGID, otherUID int) {
	t.Helper()
	if os.Getenv("LOCAL_HTTPS_TEST_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root and LOCAL_HTTPS_TEST_ROOT=1 (disposable CI only)")
	}
	u, err := user.Lookup("lhtestsvc")
	if err != nil {
		t.Fatalf("test account missing: %v", err)
	}
	g, err := user.LookupGroup("lhtestgrp")
	if err != nil {
		t.Fatalf("test group missing: %v", err)
	}
	o, err := user.Lookup("lhtestother")
	if err != nil {
		t.Fatalf("test account missing: %v", err)
	}
	svcUID, _ = strconv.Atoi(u.Uid)
	grpGID, _ = strconv.Atoi(g.Gid)
	otherUID, _ = strconv.Atoi(o.Uid)
	return
}

func ownerOf(t *testing.T, p string) (uint32, uint32, os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid, fi.Mode().Perm()
}

func TestRootOwnershipAndModes(t *testing.T) {
	_, gid, _ := requireRoot(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "server.key")
	if err := WriteFileAtomic(key, []byte("k"), FileSpec{Mode: 0o640, UID: 0, GID: gid}); err != nil {
		t.Fatal(err)
	}
	if uid, g, m := ownerOf(t, key); uid != 0 || int(g) != gid || m != 0o640 {
		t.Fatalf("owner %d:%d mode %#o, want 0:%d 0640", uid, g, m, gid)
	}
	priv := filepath.Join(dir, "root.key")
	if err := WriteFileAtomic(priv, []byte("k"), Private()); err != nil {
		t.Fatal(err)
	}
	if uid, _, m := ownerOf(t, priv); uid != 0 || m != 0o600 {
		t.Fatalf("private key owner %d mode %#o", uid, m)
	}
	// Drift repair restores ownership and mode without rewriting content.
	if err := os.Chown(key, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ApplySpec(key, FileSpec{Mode: 0o640, UID: 0, GID: gid}); err != nil {
		t.Fatal(err)
	}
	if _, g, m := ownerOf(t, key); int(g) != gid || m != 0o640 {
		t.Fatalf("ApplySpec did not repair: gid %d mode %#o", g, m)
	}
}

func TestRootRefusesDirectoriesOwnedByOtherUsers(t *testing.T) {
	svc, _, other := requireRoot(t)
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	owned := filepath.Join(base, "owned-by-service")
	if err := os.Mkdir(owned, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(owned, svc, svc); err != nil {
		t.Fatal(err)
	}
	// Root must not write keys into a directory another account controls:
	// that account could swap the directory's contents.
	if err := WriteFileAtomic(filepath.Join(owned, "k"), []byte("x"), Private()); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath, got %v", err)
	}
	// A symlink created by another account in a sticky directory is not followed.
	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sticky, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(link, other, other); err != nil {
		t.Fatal(err)
	}
	if err := CheckSafeDir(link); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("a symlink owned by another account must be refused, got %v", err)
	}
}
