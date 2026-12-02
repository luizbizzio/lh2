// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package backup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
)

var pass = secret.FromString("correct horse battery staple")

func host(t *testing.T) platform.Paths {
	t.Helper()
	p := platform.Under(t.TempDir())
	ds := keystore.DirSpec{Mode: 0o700, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	fs := keystore.FileSpec{Mode: 0o600, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	write := func(path, content string) {
		if err := keystore.EnsureDir(filepath.Dir(path), ds); err != nil {
			t.Fatal(err)
		}
		if err := keystore.WriteFileAtomic(path, []byte(content), fs); err != nil {
			t.Fatal(err)
		}
	}
	_ = keystore.EnsureDir(p.ConfigDir, ds)
	_ = keystore.EnsureDir(p.PrivateDir, ds)
	_ = keystore.EnsureDir(filepath.Join(p.PrivateDir, "certs"), ds)
	write(p.ConfigFile, `{"schema":1}`)
	write(filepath.Join(p.CADir, "root.crt"), "ROOT CERT")
	write(filepath.Join(p.CADir, "root.key"), "ROOT KEY")
	write(filepath.Join(p.CADir, "intermediate-ab12.crt"), "INTER")
	write(filepath.Join(p.PrivateDir, "certs", "web", "ab", "key.pem"), "LEAF KEY")
	write(filepath.Join(p.PrivateDir, "secrets", "web.pfx-pass"), "pw")
	return p
}

func TestRoundTripAndKinds(t *testing.T) {
	p := host(t)
	slots, err := Collect(p, KindFull)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Write(&buf, p, KindFull, slots, pass, 10, Manifest{CreatedAt: time.Unix(0, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	a, err := Read(bytes.NewReader(buf.Bytes()), pass)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Files["ca/root.key"]) != "ROOT KEY" || string(a.Files["private/certs/web/ab/key.pem"]) != "LEAF KEY" || len(a.Files) != len(slots) {
		t.Fatalf("contents: %v", a.Manifest.Entries)
	}
	rootSlots, _ := Collect(p, KindRoot)
	if len(rootSlots) != 2 {
		t.Fatalf("root backup must hold only the root certificate and key: %v", rootSlots)
	}
	if bytes.Contains(buf.Bytes(), []byte("ROOT KEY")) {
		t.Fatal("plaintext key material found in the encrypted file")
	}
}

func TestReadRejectsWrongPassphraseAndDamage(t *testing.T) {
	p := host(t)
	slots, _ := Collect(p, KindFull)
	var buf bytes.Buffer
	if _, err := Write(&buf, p, KindFull, slots, pass, 10, Manifest{}); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	if _, err := Read(bytes.NewReader(data), secret.FromString("wrong passphrase!!")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	flipped := append([]byte{}, data...)
	flipped[len(flipped)/2] ^= 0x40
	if _, err := Read(bytes.NewReader(flipped), pass); err == nil {
		t.Fatal("a corrupted archive must be rejected (authenticated encryption)")
	}
	for _, n := range []int{len(data) - 1, len(data) / 2, 100} {
		if _, err := Read(bytes.NewReader(data[:n]), pass); err == nil {
			t.Fatalf("an archive truncated to %d bytes must be rejected", n)
		}
	}
	if _, err := Write(&buf, p, KindFull, slots, secret.FromString("short"), 10, Manifest{}); err == nil {
		t.Fatal("short passphrases must be refused")
	}
}

// craft builds an encrypted archive with arbitrary tar entries, as an
// attacker would, to check the reader's allowlist.
func craft(t *testing.T, manifest Manifest, entries map[string][]byte, order []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	r, _ := age.NewScryptRecipient(pass.Reveal())
	r.SetWorkFactor(10)
	aw, _ := age.Encrypt(&buf, r)
	tw := tar.NewWriter(aw)
	mb, _ := json.Marshal(manifest)
	_ = tw.WriteHeader(&tar.Header{Name: manifestName, Mode: 0o600, Size: int64(len(mb)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(mb)
	for _, name := range order {
		b := entries[name]
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(b)
	}
	_ = tw.Close()
	_ = aw.Close()
	return buf.Bytes()
}

func entry(slot string, b []byte) Entry {
	s := sha256.Sum256(b)
	return Entry{Slot: slot, SHA256: hex.EncodeToString(s[:]), Size: int64(len(b))}
}

func TestReadRejectsMaliciousEntries(t *testing.T) {
	evil := []byte("x")
	cases := map[string][]byte{
		"traversal in manifest": craft(t, Manifest{Format: 1, Kind: KindFull, Entries: []Entry{entry("../../etc/passwd", evil)}}, map[string][]byte{"../../etc/passwd": evil}, []string{"../../etc/passwd"}),
		"absolute path":         craft(t, Manifest{Format: 1, Kind: KindFull, Entries: []Entry{entry("/etc/shadow", evil)}}, map[string][]byte{"/etc/shadow": evil}, []string{"/etc/shadow"}),
		"unlisted entry":        craft(t, Manifest{Format: 1, Kind: KindFull}, map[string][]byte{"ca/root.key": evil}, []string{"ca/root.key"}),
		"checksum mismatch": craft(t, Manifest{Format: 1, Kind: KindFull, Entries: []Entry{entry("ca/root.key", []byte("y"))}},
			map[string][]byte{"ca/root.key": evil}, []string{"ca/root.key"}),
		"missing entry": craft(t, Manifest{Format: 1, Kind: KindFull, Entries: []Entry{entry("ca/root.key", evil), entry("ca/root.crt", evil)}},
			map[string][]byte{"ca/root.key": evil}, []string{"ca/root.key"}),
		"duplicate entry": craft(t, Manifest{Format: 1, Kind: KindFull, Entries: []Entry{entry("ca/root.key", evil)}},
			map[string][]byte{"ca/root.key": evil}, []string{"ca/root.key", "ca/root.key"}),
		"unknown slot": craft(t, Manifest{Format: 1, Kind: KindFull, Entries: []Entry{entry("private/certs/web/ab/../../../x.pem", evil)}},
			map[string][]byte{"private/certs/web/ab/../../../x.pem": evil}, []string{"private/certs/web/ab/../../../x.pem"}),
		"bad version": craft(t, Manifest{Format: 99, Kind: KindFull}, nil, nil),
	}
	for name, data := range cases {
		if _, err := Read(bytes.NewReader(data), pass); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDestinationAllowlist(t *testing.T) {
	p := platform.Under(t.TempDir())
	ok := []string{"config.json", "ca/root.key", "ca/intermediate-0a1b.key", "private/certs/web/0a/key.pem", "private/secrets/web.pfx-pass", "legacy/rootCA.key", "legacy/.pfx-pass"}
	for _, s := range ok {
		d, err := Destination(p, s)
		if err != nil {
			t.Errorf("%s: %v", s, err)
			continue
		}
		rel, _ := filepath.Rel(filepath.Dir(filepath.Dir(p.ConfigDir)), d)
		if filepath.IsAbs(rel) || rel == ".." || len(rel) >= 2 && rel[:2] == ".." {
			t.Errorf("%s escapes the installation: %s", s, d)
		}
	}
	for _, s := range []string{"", "ca/../../x", "legacy/passwd", "private/certs/Web/0a/key.pem", "private/certs/web/zz/key.pem", "ca\\root.key", "state.json/../x"} {
		if _, err := Destination(p, s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	_ = os.Remove
}

// R16-05: an unreadable directory fails the collection instead of being
// silently left out of a backup that is then called verified.
func TestCollectReportsUnreadableDirectories(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix permissions and a non-root user")
	}
	p := host(t)
	certs := filepath.Join(p.PrivateDir, "certs")
	if err := os.MkdirAll(filepath.Join(certs, "web"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(certs, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(certs, 0o700) })
	if _, err := Collect(p, KindFull); err == nil {
		t.Fatal("an unreadable directory must fail the collection")
	}
}
