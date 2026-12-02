// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package updater replaces the running binary with a newer signed release
// (ADR 0007): the manifest signature is checked against the keys built
// into this binary, downgrades are refused, the download must match the
// manifest's size and SHA-256, the new binary must run and report the
// expected version before it replaces the old one, and the old one is kept
// until the next healthy run. It never runs on its own.
package updater

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/release"
)

// Updater holds what an update needs; tests replace the fields.
type Updater struct {
	// Base is where manifest.json, its signature and the binaries are.
	Base   string
	Client *http.Client
	Keys   []*ecdsa.PublicKey
	// Exe is the path of the installed binary to replace.
	Exe     string
	Current string
	OS      string
	Arch    string
	// Probe runs a binary with --version and returns its output (default:
	// executes it).
	Probe func(ctx context.Context, path string) (string, error)
	// AllowPrerelease accepts a pre-release (2.0.0-beta.1). Pre-releases
	// are installed only when the release location was chosen explicitly
	// (LOCAL_HTTPS_RELEASE_BASE): the default "latest" location must never
	// move a stable installation to one.
	AllowPrerelease bool
}

// Plan is the result of Check.
type Plan struct {
	Manifest *release.Manifest
	Asset    release.Asset
	KeyID    string
	// Newer reports whether the release is newer than the running binary.
	Newer bool
}

// CheckBase accepts https URLs and plain http only on loopback (tests).
func CheckBase(base string) error {
	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return nil
		}
	}
	return fmt.Errorf("release URLs must use https: %s", base)
}

// NewClient returns an HTTP client that follows redirects only to https
// (GitHub release downloads redirect to its object storage).
func NewClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			return CheckBase(req.URL.String())
		},
	}
}

func (u *Updater) get(ctx context.Context, name string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(u.Base, "/")+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", name, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("download %s: larger than expected", name)
	}
	return b, nil
}

// Check downloads and verifies the manifest and selects this platform's
// asset. It changes nothing.
func (u *Updater) Check(ctx context.Context) (*Plan, error) {
	if err := CheckBase(u.Base); err != nil {
		return nil, err
	}
	if len(u.Keys) == 0 {
		return nil, errors.New("this build contains no trusted release keys (development build); use the installer instead")
	}
	data, err := u.get(ctx, "manifest.json", release.MaxManifestSize)
	if err != nil {
		return nil, err
	}
	sig, err := u.get(ctx, "manifest.json.sig", 256)
	if err != nil {
		return nil, err
	}
	keyID, err := release.Verify(data, sig, u.Keys)
	if err != nil {
		return nil, err
	}
	m, err := release.Parse(data)
	if err != nil {
		return nil, err
	}
	a, ok := m.Find(u.OS, u.Arch)
	if !ok {
		return nil, fmt.Errorf("release %s has no build for %s/%s", m.Version, u.OS, u.Arch)
	}
	cmp, err := release.CompareVersions(m.Version, u.Current)
	if err != nil {
		return nil, err
	}
	if cmp > 0 && release.IsPrerelease(m.Version) && !u.AllowPrerelease {
		return nil, fmt.Errorf("release %s is a pre-release; pre-releases are installed only when chosen explicitly (LOCAL_HTTPS_RELEASE_BASE)", m.Version)
	}
	return &Plan{Manifest: m, Asset: a, KeyID: keyID, Newer: cmp > 0}, nil
}

func probe(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	return strings.TrimSpace(string(out)), err
}

func (u *Updater) probe(ctx context.Context, path string) (string, error) {
	if u.Probe != nil {
		return u.Probe(ctx, path)
	}
	return probe(ctx, path)
}

// Paths of the files an update leaves next to the binary.
func (u *Updater) newPath() string { return u.Exe + ".new" }

// BackupPath is the previous binary, kept until the next healthy run.
func (u *Updater) BackupPath() string { return u.Exe + ".bak" }

// Apply downloads, verifies, tests and installs the release in p. On any
// failure the installed binary is left (or put back) as it was.
func (u *Updater) Apply(ctx context.Context, p *Plan) error {
	if !p.Newer {
		return fmt.Errorf("release %s is not newer than %s; downgrades are refused", p.Manifest.Version, u.Current)
	}
	b, err := u.get(ctx, p.Asset.Name, p.Asset.Size)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if int64(len(b)) != p.Asset.Size || hex.EncodeToString(sum[:]) != p.Asset.SHA256 {
		return fmt.Errorf("%s does not match the signed manifest (size or SHA-256)", p.Asset.Name)
	}
	newPath := u.newPath()
	_ = os.Remove(newPath)
	f, err := os.OpenFile(newPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	want := "local-https " + p.Manifest.Version
	if out, err := u.probe(ctx, newPath); err != nil || lastLine(out) != want {
		_ = os.Remove(newPath)
		return fmt.Errorf("the new binary did not run correctly (%q, %v); nothing was changed", out, err)
	}
	bak := u.BackupPath()
	_ = os.Remove(bak)
	// On Unix the backup is a hard link and the rename replaces the binary
	// atomically, so the path always holds a working executable (a
	// scheduled run starting meanwhile finds one). Windows cannot replace a
	// running executable but can rename it, so it is moved aside first.
	if runtime.GOOS == "windows" || os.Link(u.Exe, bak) != nil {
		if err := os.Rename(u.Exe, bak); err != nil {
			_ = os.Remove(newPath)
			return fmt.Errorf("move the current binary aside: %w", err)
		}
	}
	if err := os.Rename(newPath, u.Exe); err != nil {
		if _, serr := os.Stat(u.Exe); serr != nil {
			_ = os.Rename(bak, u.Exe)
		}
		return fmt.Errorf("install the new binary: %w", err)
	}
	syncDir(filepath.Dir(u.Exe))
	if out, err := u.probe(ctx, u.Exe); err != nil || lastLine(out) != want {
		// Put the old binary back (a rename replaces the new one in place).
		if rerr := os.Rename(bak, u.Exe); rerr != nil {
			return fmt.Errorf("the installed binary failed (%v) and restoring the previous one failed too: %v (it is at %s)", err, rerr, bak)
		}
		return fmt.Errorf("the installed binary did not run correctly (%q); the previous version was restored", out)
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// Cleanup removes what a previous update left: the backup of the old
// binary and a stale .new. Callers run it only after a successful
// renewal, which is the evidence that the new version works (starting is
// not enough), never from a check-only command.
func Cleanup(exe string) {
	for _, p := range []string{exe + ".bak", exe + ".new"} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			_ = os.Remove(p)
		}
	}
}

// Exe returns the real path of the running binary.
func Exe() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// DefaultBase is the latest-release download URL of repo ("owner/name").
func DefaultBase(repo string) string {
	return "https://github.com/" + repo + "/releases/latest/download"
}
