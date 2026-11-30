// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package migration adopts a Local HTTPS 1.x installation without changing
// it: the existing Root CA (same fingerprint), certificate paths, the
// `certs` group, the renewal schedule and the 40/7 policy are preserved.
// Inspect is read-only. Adopt snapshots everything it might later touch,
// then writes only new 2.0 files; config.json is written last and acts as
// the commit marker, so an interrupted adoption simply runs again.
package migration

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/state"
)

// v1 systemd units (local-https.sh:104-105).
const (
	V1ServiceUnit = "/etc/systemd/system/local-https-renew.service"
	V1TimerUnit   = "/etc/systemd/system/local-https-renew.timer"
)

// Found describes a v1 installation.
type Found struct {
	Present bool

	Env         *state.LegacyEnv
	Root        *x509.Certificate
	RootKeyOK   bool
	Server      *x509.Certificate
	ServerKeyOK bool
	// ServerKeyType is the existing leaf key algorithm (kept on renewal).
	ServerKeyType  pki.KeyType
	PFXPresent     bool
	PFXPassPresent bool
	Domain         string
	Schedule       string // systemd, cron, none or unknown
	// Blocking problems prevent adoption; Notes are informational.
	Problems []string
	Notes    []string
}

// Inspect reads a v1 installation. It never writes. Reading the private
// keys requires root; without it RootKeyOK and ServerKeyOK stay false.
func Inspect(p platform.Paths, now time.Time, unitDir string) (*Found, error) {
	f := &Found{}
	if p.LegacyCertDir == "" {
		return f, nil
	}
	exists := func(path string) bool { _, err := os.Lstat(path); return err == nil }
	f.Present = exists(p.Legacy(platform.LegacyRootCert)) || exists(p.InstallMarker) || exists(p.LegacyStateEnv)
	if !f.Present {
		return f, nil
	}

	if b, err := keystore.ReadFileSafe(p.LegacyStateEnv, state.MaxLegacyEnvSize); err == nil {
		env, err := state.ParseLegacyEnv(b)
		if err != nil {
			f.Notes = append(f.Notes, "state.env could not be parsed: "+err.Error())
		} else {
			f.Env = env
			for _, w := range env.Warnings {
				f.Notes = append(f.Notes, "state.env "+w)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		f.Notes = append(f.Notes, "state.env: "+err.Error())
	}

	// Domain: saved v1 value if valid, else v1's default (the Pi-hole
	// lookup happens at run time, as in v1).
	f.Domain = "pi.hole"
	if f.Env != nil {
		if d, err := pki.NormalizeDNSName(f.Env.Value("domain")); err == nil {
			f.Domain = d
		}
	}

	root, err := readCert(p.Legacy(platform.LegacyRootCert))
	switch {
	case errors.Is(err, os.ErrNotExist):
		f.Problems = append(f.Problems, "rootCA.crt is missing; there is no trusted root to preserve")
	case err != nil:
		f.Problems = append(f.Problems, "rootCA.crt: "+err.Error())
	default:
		f.Root = root
		if !root.IsCA || !pki.IsSelfSigned(root) {
			f.Problems = append(f.Problems, "rootCA.crt is not a self-signed CA certificate")
		}
		if err := pki.CheckCA(root, now); err != nil {
			f.Problems = append(f.Problems, "rootCA.crt: "+err.Error())
		}
		if pki.CanIssueIntermediates(root) {
			f.Notes = append(f.Notes, "root CA allows intermediates, but migrated installs keep direct issuance to avoid any trust change")
		} else {
			f.Notes = append(f.Notes, "root CA has pathlen:0 (v1); certificates will be signed by the root directly, as in v1")
		}
		if k, err := (keystore.FileKey{Path: p.Legacy(platform.LegacyRootKey)}).Signer(); err == nil {
			if pki.PublicKeysEqual(k.Public(), root.PublicKey) {
				f.RootKeyOK = true
			} else {
				f.Problems = append(f.Problems, "rootCA.key does not match rootCA.crt")
			}
		} else if errors.Is(err, os.ErrNotExist) {
			f.Problems = append(f.Problems, "rootCA.key is missing; certificates cannot be renewed with the existing root")
		} else {
			f.Notes = append(f.Notes, "rootCA.key not readable (run as root): "+shortErr(err))
		}
	}

	if srv, err := readCert(p.Legacy(platform.LegacyServerCert)); err == nil {
		f.Server = srv
		if f.Root != nil {
			if err := pki.VerifyServerChain(srv, nil, f.Root, now, firstName(srv)); err != nil {
				f.Notes = append(f.Notes, "server.crt does not verify against rootCA.crt ("+shortErr(err)+"); it will be replaced at the next renewal")
				f.Server = nil
			}
		}
		if f.Server != nil {
			if k, err := (keystore.FileKey{Path: p.Legacy(platform.LegacyServerKey)}).Signer(); err == nil {
				if pki.PublicKeysEqual(k.Public(), srv.PublicKey) {
					f.ServerKeyOK = true
					f.ServerKeyType, _ = pki.KeyTypeOf(k.Public())
				} else {
					f.Notes = append(f.Notes, "server.key does not match server.crt; a new certificate will be issued")
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		f.Notes = append(f.Notes, "server.crt: "+shortErr(err))
	}
	f.PFXPresent = exists(p.Legacy(platform.LegacyServerPFX))
	f.PFXPassPresent = exists(p.Legacy(platform.LegacyPFXPass))

	f.Schedule = "unknown"
	if f.Env != nil && f.Env.Value("autorenew_method") != "" {
		f.Schedule = f.Env.Value("autorenew_method")
	}
	if unitDir != "" && exists(filepath.Join(unitDir, filepath.Base(V1TimerUnit))) {
		f.Schedule = "systemd"
	}
	return f, nil
}

func readCert(path string) (*x509.Certificate, error) {
	b, err := keystore.ReadFileSafe(path, keystore.MaxSecretFile)
	if err != nil {
		return nil, err
	}
	return formats.ParseCertificate(b)
}

func firstName(c *x509.Certificate) string {
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	if len(c.IPAddresses) > 0 {
		return c.IPAddresses[0].String()
	}
	return c.Subject.CommonName
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 120 {
		return s[i+2:]
	}
	return s
}

// Summary is a human-readable description for previews.
func (f *Found) Summary() []string {
	var out []string
	if f.Root != nil {
		out = append(out, fmt.Sprintf("Root CA: %s (SHA-256 %s), kept unchanged", f.Root.Subject.CommonName, pki.FingerprintColon(f.Root)))
	}
	if f.Server != nil {
		out = append(out, fmt.Sprintf("Server certificate: valid until %s, kept until renewal is due", f.Server.NotAfter.UTC().Format("2006-01-02")))
	}
	out = append(out, "Domain: "+f.Domain, "Renewal schedule: "+f.Schedule+" (kept as is)",
		"Policy: 40-day certificates renewed 7 days before expiry (kept)",
		"Files: /etc/ssl/servercerts/* and the 'certs' group (kept)")
	return out
}
