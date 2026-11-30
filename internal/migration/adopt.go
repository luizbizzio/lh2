// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package migration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/state"
)

// LegacyCertID is the stable ID of the adopted v1 certificate.
const LegacyCertID = "server"

// v1 group (local-https.sh:69).
const v1Group = "certs"

// Options control adoption.
type Options struct {
	Paths    platform.Paths
	Now      time.Time
	Hostname string
	// UnitDir is where v1's systemd units live (normally /etc/systemd/system).
	UnitDir string
	// Services detected by the caller (Pi-hole stack, Technitium).
	Services []config.Kind

	PrivateSpec keystore.FileSpec
	PublicSpec  keystore.FileSpec
	DirSpec     keystore.DirSpec
	OpenDirSpec keystore.DirSpec
	// LookupGroup resolves the v1 group; tests inject it.
	LookupGroup func(name string) (gid int, ok bool)
}

// Result describes what Adopt did.
type Result struct {
	SnapshotDir string
	Config      *config.Config
	State       *state.State
	Adopted     bool // the existing server certificate was adopted
	Notes       []string
}

// ErrBlocked means a problem prevents a safe adoption.
var ErrBlocked = errors.New("the v1 installation cannot be adopted safely")

// Adopt converts a v1 installation into a 2.0 legacy-v1 configuration
// without modifying any v1 file. It is idempotent: running it again (for
// example after an interruption) produces a new snapshot and the same config.
func Adopt(f *Found, o Options) (*Result, error) {
	if !f.Present {
		return nil, errors.New("no v1 installation found")
	}
	if len(f.Problems) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrBlocked, strings.Join(f.Problems, "; "))
	}
	if !f.RootKeyOK {
		return nil, fmt.Errorf("%w: the root CA key could not be verified (run as root)", ErrBlocked)
	}
	p := o.Paths
	res := &Result{}

	// 1. Snapshot everything a later deployment might touch.
	for _, d := range []struct {
		path string
		spec keystore.DirSpec
	}{{p.StateDir, o.OpenDirSpec}, {p.SnapshotDir, o.DirSpec}} {
		if err := keystore.EnsureDir(d.path, d.spec); err != nil {
			return nil, err
		}
	}
	snap := filepath.Join(p.SnapshotDir, "pre-migration-"+o.Now.UTC().Format("20060102T150405Z"))
	files := []string{p.LegacyStateEnv, p.InstallMarker}
	for _, n := range []string{platform.LegacyRootCert, platform.LegacyRootKey, "rootCA.srl", platform.LegacyServerCert,
		platform.LegacyServerKey, platform.LegacyServerPEM, platform.LegacyServerPFX, platform.LegacyPFXPass, "server.csr"} {
		files = append(files, p.Legacy(n))
	}
	if o.UnitDir != "" {
		files = append(files, filepath.Join(o.UnitDir, filepath.Base(V1ServiceUnit)), filepath.Join(o.UnitDir, filepath.Base(V1TimerUnit)))
	}
	if err := Snapshot(files, snap, o.PrivateSpec, o.DirSpec); err != nil {
		return nil, fmt.Errorf("pre-migration snapshot: %w", err)
	}
	res.SnapshotDir = snap

	// 2. Build the legacy-v1 configuration (v1 paths, modes and group).
	cfg := config.NewLegacyV1(f.Domain)
	cfg.Scheduler = config.Scheduler{Method: normalizeSchedule(f.Schedule), Origin: "v1"}
	group := ""
	if o.LookupGroup != nil {
		if _, ok := o.LookupGroup(v1Group); ok {
			group = v1Group
		} else {
			res.Notes = append(res.Notes, "group 'certs' does not exist; files keep their current group")
		}
	}
	owner := ""
	if group != "" {
		owner = "root"
	}
	out := func(fmtName config.OutputFormat, name, mode string) config.Output {
		return config.Output{Format: fmtName, Path: p.Legacy(name), Owner: owner, Group: group, Mode: mode}
	}
	keyType := pki.KeyECDSAP256
	if f.ServerKeyType != "" {
		keyType = f.ServerKeyType
	}
	cfg.Issuer.KeyType = string(pki.KeyECDSAP256)
	cfg.Certificates = []config.Certificate{{
		ID: LegacyCertID, Kind: config.KindLegacyV1, HostIdentity: true, KeyType: string(keyType),
		Services: o.Services,
		Outputs: []config.Output{
			out(config.FormatCert, platform.LegacyServerCert, "0644"),
			out(config.FormatKey, platform.LegacyServerKey, "0640"),
			out(config.FormatLegacyPEM, platform.LegacyServerPEM, "0640"),
			out(config.FormatPFX, platform.LegacyServerPFX, "0640"),
		},
	}}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("generated configuration is invalid: %w", err)
	}

	// 3. Adopt the existing working certificate as the current generation,
	// so nothing is reissued or redeployed until renewal is actually due.
	st := state.New(o.Now)
	if f.Env != nil {
		if t, err := time.Parse(time.RFC3339, f.Env.Value("installed_at")); err == nil {
			st.InstalledAt = t.UTC()
		}
	}
	if f.Server != nil && f.ServerKeyOK {
		cs, err := adoptServer(p, f, o)
		if err != nil {
			res.Notes = append(res.Notes, "existing server certificate not adopted ("+err.Error()+"); a new one will be issued at the next renewal")
		} else {
			st.Certificates[LegacyCertID] = cs
			res.Adopted = true
		}
	}
	st.AddEvent(o.Now, "migrated", "", "v1 installation adopted; snapshot "+snap)
	if err := st.Save(p.StateFile, o.PublicSpec); err != nil {
		return nil, err
	}

	// 4. Commit: config.json marks the installation as migrated.
	if err := keystore.EnsureDir(p.ConfigDir, o.OpenDirSpec); err != nil {
		return nil, err
	}
	if err := cfg.Save(p.ConfigFile, o.PublicSpec); err != nil {
		return nil, err
	}
	res.Config, res.State = cfg, st
	return res, nil
}

func normalizeSchedule(s string) string {
	switch s {
	case "systemd", "cron", "none":
		return s
	}
	return ""
}

func adoptServer(p platform.Paths, f *Found, o Options) (*state.CertState, error) {
	key, err := (keystore.FileKey{Path: p.Legacy(platform.LegacyServerKey)}).Signer()
	if err != nil {
		return nil, err
	}
	srv := f.Server
	serial := pki.SerialHex(srv.SerialNumber)
	base := p.CertDir(LegacyCertID)
	dir := filepath.Join(base, serial)
	for _, d := range []string{p.PrivateDir, filepath.Dir(base), base, dir} {
		if err := keystore.EnsureDir(d, o.DirSpec); err != nil {
			return nil, err
		}
	}
	if err := (keystore.FileKey{Path: filepath.Join(dir, "key.pem"), Spec: o.PrivateSpec}).Store(key); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(filepath.Join(dir, "cert.pem"), formats.EncodeCertificatesPEM(srv), o.PublicSpec); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(filepath.Join(dir, "chain.pem"), formats.EncodeCertificatesPEM(f.Root), o.PublicSpec); err != nil {
		return nil, err
	}
	spki, err := pki.SPKIHash(key.Public())
	if err != nil {
		return nil, err
	}
	cs := &state.CertState{
		Serial: serial, IssuerSerial: pki.SerialHex(f.Root.SerialNumber),
		NotBefore: srv.NotBefore, NotAfter: srv.NotAfter, DNSNames: srv.DNSNames,
		CertSHA256: pki.FingerprintHex(srv), KeySPKISHA256: spki, IssuedAt: srv.NotBefore,
	}
	for _, ip := range srv.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			cs.IPs = append(cs.IPs, a.Unmap().String())
		}
	}
	return cs, nil
}

// Snapshot copies the regular files that exist among paths into dir, writes
// a manifest with their SHA-256, and re-reads every copy to verify it.
// Symlinks and special files are recorded as skipped, never followed.
func Snapshot(paths []string, dir string, fileSpec keystore.FileSpec, dirSpec keystore.DirSpec) error {
	if err := keystore.EnsureDir(dir, dirSpec); err != nil {
		return err
	}
	type entry struct {
		Source string `json:"source"`
		Copy   string `json:"copy,omitempty"`
		SHA256 string `json:"sha256,omitempty"`
		Mode   string `json:"mode,omitempty"`
		Note   string `json:"note,omitempty"`
	}
	var manifest []entry
	for i, src := range paths {
		if src == "" {
			continue
		}
		fi, err := os.Lstat(src)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			manifest = append(manifest, entry{Source: src, Note: "skipped: not a regular file"})
			continue
		}
		b, err := keystore.ReadFileSafe(src, keystore.MaxSecretFile)
		if err != nil {
			return fmt.Errorf("read %s: %w", src, err)
		}
		name := fmt.Sprintf("%02d-%s", i, filepath.Base(src))
		dst := filepath.Join(dir, name)
		if err := keystore.WriteFileAtomic(dst, b, fileSpec); err != nil {
			return err
		}
		back, err := keystore.ReadFileSafe(dst, keystore.MaxSecretFile)
		if err != nil || !bytes.Equal(back, b) {
			return fmt.Errorf("snapshot copy of %s did not verify", src)
		}
		sum := sha256.Sum256(b)
		manifest = append(manifest, entry{Source: src, Copy: name, SHA256: hex.EncodeToString(sum[:]), Mode: fmt.Sprintf("%#o", fi.Mode().Perm())})
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	return keystore.WriteFileAtomic(filepath.Join(dir, "manifest.json"), append(mb, '\n'), fileSpec)
}
