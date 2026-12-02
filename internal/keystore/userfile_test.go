// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// R115-01: the directory of a new file is synced, and a failure to do so
// fails the write (and removes the file) instead of claiming durability.
func TestCreateNewFileSyncsDirectory(t *testing.T) {
	dir := t.TempDir()
	var synced string
	old := syncParentFn
	t.Cleanup(func() { syncParentFn = old })
	syncParentFn = func(d string) error { synced = d; return nil }
	p := filepath.Join(dir, "backup.age")
	if err := CreateNewFile(p, []byte("x"), -1, -1); err != nil {
		t.Fatal(err)
	}
	if synced != dir {
		t.Fatalf("synced %q, want %q", synced, dir)
	}
	syncParentFn = func(string) error { return errors.New("sync failed") }
	p2 := filepath.Join(dir, "backup2.age")
	if err := CreateNewFile(p2, []byte("x"), -1, -1); err == nil {
		t.Fatal("a failed directory sync must fail the write")
	}
	if _, err := os.Stat(p2); !os.IsNotExist(err) {
		t.Fatal("the unsynced file must be removed")
	}
}
