// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package updater

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/release"
)

type fixture struct {
	key   *ecdsa.PrivateKey
	files map[string][]byte
	srv   *httptest.Server
}

func newFixture(t *testing.T, version string, bin []byte) *fixture {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fixture{key: k, files: map[string][]byte{}}
	f.publish(t, version, bin, k)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := f.files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) publish(t *testing.T, version string, bin []byte, signer *ecdsa.PrivateKey) {
	t.Helper()
	sum := sha256.Sum256(bin)
	name := release.AssetName("linux", "amd64")
	m := release.Manifest{Schema: release.Schema, Product: release.Product, Version: version, Date: time.Now().UTC().Truncate(time.Second),
		Assets: []release.Asset{{OS: "linux", Arch: "amd64", Name: name, Size: int64(len(bin)), SHA256: hex.EncodeToString(sum[:])}}}
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(data)
	sig, _ := ecdsa.SignASN1(rand.Reader, signer, h[:])
	f.files["manifest.json"], f.files["manifest.json.sig"], f.files[name] = data, sig, bin
}

func (f *fixture) updater(t *testing.T, current string) *Updater {
	exe := filepath.Join(t.TempDir(), "local-https")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Updater{Base: f.srv.URL, Client: NewClient(), Keys: []*ecdsa.PublicKey{&f.key.PublicKey},
		Exe: exe, Current: current, OS: "linux", Arch: "amd64"}
}

// probeVersion answers --version like a binary whose content is
// "binary <version>".
func probeVersion(_ context.Context, path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v, ok := strings.CutPrefix(string(b), "binary ")
	if !ok {
		return "", errors.New("exec format error")
	}
	return "local-https " + v, nil
}

func TestCheckAndApply(t *testing.T) {
	f := newFixture(t, "2.0.1", []byte("binary 2.0.1"))
	u := f.updater(t, "2.0.0")
	u.Probe = probeVersion
	ctx := context.Background()
	p, err := u.Check(ctx)
	if err != nil || !p.Newer || p.KeyID != release.KeyID(&f.key.PublicKey) {
		t.Fatalf("check: %+v %v", p, err)
	}
	if err := u.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(u.Exe); string(b) != "binary 2.0.1" {
		t.Fatalf("not replaced: %q", b)
	}
	if b, _ := os.ReadFile(u.BackupPath()); string(b) != "old binary" {
		t.Fatal("the previous binary must be kept until the next healthy run")
	}
	Cleanup(u.Exe)
	if _, err := os.Stat(u.BackupPath()); !os.IsNotExist(err) {
		t.Fatal("Cleanup must remove the backup")
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "2.0.1", []byte("binary 2.0.1"))

	u := f.updater(t, "2.0.1")
	if p, err := u.Check(ctx); err != nil || p.Newer {
		t.Fatalf("same version must not be newer: %+v %v", p, err)
	} else if err := u.Apply(ctx, p); err == nil {
		t.Fatal("applying a release that is not newer must fail")
	}
	if p, _ := f.updater(t, "2.1.0").Check(ctx); p == nil || p.Newer {
		t.Fatal("an older release must not be offered (no downgrade)")
	}

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u = f.updater(t, "2.0.0")
	u.Keys = []*ecdsa.PublicKey{&other.PublicKey}
	if _, err := u.Check(ctx); !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("untrusted signature: %v", err)
	}
	u.Keys = nil
	if _, err := u.Check(ctx); err == nil || !strings.Contains(err.Error(), "no trusted release keys") {
		t.Fatalf("no keys: %v", err)
	}
	u = f.updater(t, "2.0.0")
	u.Base = "http://example.com"
	if _, err := u.Check(ctx); err == nil {
		t.Fatal("non-https bases must be refused")
	}
	u = f.updater(t, "2.0.0")
	u.Arch = "arm64"
	if _, err := u.Check(ctx); err == nil || !strings.Contains(err.Error(), "no build for") {
		t.Fatalf("missing platform: %v", err)
	}
}

// TestPrereleaseNeedsExplicitBase (R2-01): a pre-release served at the
// default location is refused; an explicitly chosen one is accepted, and
// pre-releases order numerically (beta.10 after beta.2, R2-02).
func TestPrereleaseNeedsExplicitBase(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "2.0.0-beta.10", []byte("binary 2.0.0-beta.10"))
	u := f.updater(t, "2.0.0-beta.2")
	u.Probe = probeVersion
	if _, err := u.Check(ctx); err == nil || !strings.Contains(err.Error(), "pre-release") {
		t.Fatalf("a pre-release must need an explicit choice: %v", err)
	}
	u.AllowPrerelease = true
	p, err := u.Check(ctx)
	if err != nil || !p.Newer {
		t.Fatalf("beta.10 must be newer than beta.2: %+v %v", p, err)
	}
	if err := u.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	// A stable installation is never offered an older pre-release.
	if p, err := f.updater(t, "2.0.0").Check(ctx); err != nil || p.Newer {
		t.Fatalf("2.0.0-beta.10 is older than 2.0.0: %+v %v", p, err)
	}
}

func TestApplyFailuresLeaveTheBinary(t *testing.T) {
	ctx := context.Background()
	unchanged := func(u *Updater) {
		t.Helper()
		if b, _ := os.ReadFile(u.Exe); string(b) != "old binary" {
			t.Fatalf("installed binary changed: %q", b)
		}
		if _, err := os.Stat(u.Exe + ".new"); !os.IsNotExist(err) {
			t.Fatal(".new left behind")
		}
	}

	// Tampered after signing (same size).
	f := newFixture(t, "2.0.1", []byte("binary 2.0.1"))
	u := f.updater(t, "2.0.0")
	u.Probe = probeVersion
	p, err := u.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.files[p.Asset.Name] = []byte("binary 2.0.X")
	if err := u.Apply(ctx, p); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tampered asset: %v", err)
	}
	unchanged(u)

	// The new binary does not run.
	f = newFixture(t, "2.0.1", []byte("garbage 2.0.1"))
	u = f.updater(t, "2.0.0")
	u.Probe = probeVersion
	p, _ = u.Check(ctx)
	if err := u.Apply(ctx, p); err == nil || !strings.Contains(err.Error(), "did not run correctly") {
		t.Fatalf("broken binary: %v", err)
	}
	unchanged(u)

	// It runs before the swap but not after it: the old one is restored.
	f = newFixture(t, "2.0.1", []byte("binary 2.0.1"))
	u = f.updater(t, "2.0.0")
	calls := 0
	u.Probe = func(ctx context.Context, path string) (string, error) {
		calls++
		if calls == 1 {
			return probeVersion(ctx, path)
		}
		return "", errors.New("crash")
	}
	p, _ = u.Check(ctx)
	if err := u.Apply(ctx, p); err == nil || !strings.Contains(err.Error(), "previous version was restored") {
		t.Fatalf("post-install failure: %v", err)
	}
	unchanged(u)
}

// TestTamperedManifestAndSignature: a manifest or signature changed after
// signing, a signature moved to another manifest, and an older signed
// release served as the latest are all refused.
func TestTamperedManifestAndSignature(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "2.0.1", []byte("binary 2.0.1"))
	signed := f.files["manifest.json"]
	sig := f.files["manifest.json.sig"]

	// The version raised after signing (to win the downgrade check).
	f.files["manifest.json"] = []byte(strings.Replace(string(signed), `"version": "2.0.1"`, `"version": "2.0.9"`, 1))
	if _, err := f.updater(t, "2.0.0").Check(ctx); !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("modified manifest: %v", err)
	}
	// The hash of the binary replaced after signing.
	f.files["manifest.json"] = []byte(strings.Replace(string(signed), `"sha256": "`, `"sha256": "0`, 1)[:len(signed)])
	if _, err := f.updater(t, "2.0.0").Check(ctx); !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("modified hash: %v", err)
	}
	f.files["manifest.json"] = signed
	for name, bad := range map[string][]byte{
		"truncated": sig[:len(sig)-2],
		"garbage":   []byte("not a signature"),
		"empty":     {},
	} {
		f.files["manifest.json.sig"] = bad
		if _, err := f.updater(t, "2.0.0").Check(ctx); err == nil {
			t.Errorf("%s signature accepted", name)
		}
	}
	// A valid signature of another release does not cover this manifest.
	g := newFixture(t, "2.0.2", []byte("binary 2.0.2"))
	f.files["manifest.json.sig"] = g.files["manifest.json.sig"]
	u := f.updater(t, "2.0.0")
	u.Keys = append(u.Keys, &g.key.PublicKey)
	if _, err := u.Check(ctx); !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("signature of another manifest: %v", err)
	}
	// An older, correctly signed release served as "latest" is not offered.
	f.files["manifest.json.sig"] = sig
	if p, err := f.updater(t, "2.0.5").Check(ctx); err != nil || p.Newer {
		t.Fatalf("an older signed release must not be offered: %+v %v", p, err)
	}
}

// TestKeyRotationAndCompromiseRecovery follows docs/release/signing.md with
// three keys: primary P, backup B and a new key N.
func TestKeyRotationAndCompromiseRecovery(t *testing.T) {
	ctx := context.Background()
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	P, B, N := key(), key(), key()
	trust := func(ks ...*ecdsa.PrivateKey) []*ecdsa.PublicKey {
		var out []*ecdsa.PublicKey
		for _, k := range ks {
			out = append(out, &k.PublicKey)
		}
		return out
	}
	f := newFixture(t, "2.0.0", []byte("binary 2.0.0"))
	check := func(installed string, keys []*ecdsa.PublicKey) (*Plan, error) {
		u := f.updater(t, installed)
		u.Keys = keys
		return u.Check(ctx)
	}

	// Normal operation: 2.0.0 trusts P and B; releases are signed with P.
	f.publish(t, "2.0.1", []byte("binary 2.0.1"), P)
	if p, err := check("2.0.0", trust(P, B)); err != nil || !p.Newer || p.KeyID != release.KeyID(&P.PublicKey) {
		t.Fatalf("release signed by the primary: %+v %v", p, err)
	}
	// A key not yet shipped in a release is not trusted, however it signs.
	f.publish(t, "2.0.2", []byte("binary 2.0.2"), N)
	if _, err := check("2.0.1", trust(P, B)); !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("a key no installed binary knows must be refused: %v", err)
	}

	// Primary compromised: the recovery release is signed with the backup
	// key, and its binary trusts B and a new key N, no longer P.
	f.publish(t, "2.0.2", []byte("binary 2.0.2"), B)
	if p, err := check("2.0.1", trust(P, B)); err != nil || !p.Newer || p.KeyID != release.KeyID(&B.PublicKey) {
		t.Fatalf("recovery release signed by the backup key: %+v %v", p, err)
	}
	// After that update, anything signed with the stolen primary is refused.
	f.publish(t, "2.0.3", []byte("binary 2.0.3"), P)
	if _, err := check("2.0.2", trust(B, N)); !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("a release signed with the revoked primary must be refused: %v", err)
	}
	// Known limit (documented): a binary that has not updated yet still
	// trusts P, so an attacker who controls the download location could
	// serve it a P-signed release. Users must update promptly.
	if p, err := check("2.0.1", trust(P, B)); err != nil || !p.Newer {
		t.Fatalf("documented limit changed: %+v %v", p, err)
	}
	// The new key signs from now on.
	f.publish(t, "2.0.4", []byte("binary 2.0.4"), N)
	if p, err := check("2.0.2", trust(B, N)); err != nil || !p.Newer || p.KeyID != release.KeyID(&N.PublicKey) {
		t.Fatalf("release signed by the new key: %+v %v", p, err)
	}
}
