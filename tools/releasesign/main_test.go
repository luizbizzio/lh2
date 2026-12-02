// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/release"
)

// release signs a directory of fake binaries with a throwaway key (never a
// real one) and returns the directory, the manifest and the public key.
func signedRelease(t *testing.T, names []string) (dir, manifestPath, pub string) {
	t.Helper()
	dir = t.TempDir()
	keys := t.TempDir()
	if err := testkey([]string{"-out", keys}); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("binary "+n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	manifestPath = filepath.Join(dir, "manifest.json")
	if err := manifest([]string{"-version", "2.0.0-beta.1", "-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if err := sign([]string{"-test", "-key", filepath.Join(keys, "test.key.pem"), "-in", manifestPath}); err != nil {
		t.Fatal(err)
	}
	return dir, manifestPath, filepath.Join(keys, "test.pub.pem")
}

func allNames() []string {
	var n []string
	for _, p := range releasePlatforms {
		n = append(n, release.AssetName(p[0], p[1]))
	}
	return n
}

// R29-01: manifest -all refuses a release with a missing binary.
func TestManifestAllNeedsEveryBinary(t *testing.T) {
	dir := t.TempDir()
	names := allNames()
	for _, n := range names[:len(names)-1] {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := manifest([]string{"-all", "-version", "2.0.0-beta.1", "-dir", dir}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("a missing binary must fail -all: %v", err)
	}
	if err := manifest([]string{"-version", "2.0.0-beta.1", "-dir", dir}); err != nil {
		t.Fatalf("without -all a partial set stays possible (test fixtures): %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, names[len(names)-1]), []byte("last"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := manifest([]string{"-all", "-version", "2.0.0-beta.1", "-dir", dir}); err != nil {
		t.Fatalf("a full set: %v", err)
	}
}

// R29-01: verify -dir rehashes the real files; a changed, missing or extra
// file is an error; without -dir the output says only the signature was
// checked.
func TestVerifyChecksTheBinaries(t *testing.T) {
	dir, mf, pub := signedRelease(t, allNames())
	if err := verify([]string{"-pub", pub, "-in", mf, "-dir", dir, "-all"}); err != nil {
		t.Fatalf("an intact release: %v", err)
	}
	// Changed after signing, same size.
	victim := filepath.Join(dir, allNames()[3])
	orig, _ := os.ReadFile(victim)
	changed := append([]byte(nil), orig...)
	changed[len(changed)-1] ^= 0xff
	if err := os.WriteFile(victim, changed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verify([]string{"-pub", pub, "-in", mf, "-dir", dir}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a changed binary must be refused: %v", err)
	}
	if err := verify([]string{"-pub", pub, "-in", mf}); err != nil {
		t.Fatalf("signature-only verification stays available: %v", err)
	}
	if err := os.WriteFile(victim, orig, 0o755); err != nil {
		t.Fatal(err)
	}
	// Missing.
	if err := os.Remove(victim); err != nil {
		t.Fatal(err)
	}
	if err := verify([]string{"-pub", pub, "-in", mf, "-dir", dir}); err == nil {
		t.Fatal("a missing binary must be refused")
	}
	if err := os.WriteFile(victim, orig, 0o755); err != nil {
		t.Fatal(err)
	}
	// SBOMs (*.cdx.json) next to the binaries are part of a release.
	if err := os.WriteFile(filepath.Join(dir, allNames()[0]+".cdx.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verify([]string{"-pub", pub, "-in", mf, "-dir", dir, "-all"}); err != nil {
		t.Fatalf("an SBOM must not be refused: %v", err)
	}
	// An extra binary that is not in the manifest.
	if err := os.WriteFile(filepath.Join(dir, "local-https-plan9-amd64"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verify([]string{"-pub", pub, "-in", mf, "-dir", dir, "-all"}); err == nil || !strings.Contains(err.Error(), "not in the manifest") {
		t.Fatalf("an extra binary must be refused with -all: %v", err)
	}
	// A partial release (3 binaries) is refused with -all.
	pdir, pmf, ppub := signedRelease(t, allNames()[:3])
	if err := verify([]string{"-pub", ppub, "-in", pmf, "-dir", pdir, "-all"}); err == nil || !strings.Contains(err.Error(), "full release") {
		t.Fatalf("a partial release must be refused with -all: %v", err)
	}
}
