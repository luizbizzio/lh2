// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package renewal

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
)

// outputPlan is one output file rendered for a candidate certificate.
type outputPlan struct {
	Output  config.Output
	Spec    keystore.FileSpec
	Data    []byte // nil when the file already holds the wanted content
	Changed bool
}

func (e *Engine) outputSpec(o config.Output) (keystore.FileSpec, error) {
	mode := uint32(0o644)
	if o.Format.HasPrivateKey() {
		mode = 0o600
	}
	if o.Mode != "" {
		m, err := config.ParseMode(o.Mode)
		if err != nil {
			return keystore.FileSpec{}, err
		}
		mode = m
	}
	uid, gid, err := platform.LookupIDs(o.Owner, o.Group)
	if err != nil {
		return keystore.FileSpec{}, err
	}
	spec := keystore.FileSpec{
		Mode: os.FileMode(mode), UID: uid, GID: gid,
		WindowsReadSIDs: o.WindowsReadSIDs, AllowGroupWritableParent: true,
	}
	if e.OutputSpecHook != nil {
		e.OutputSpecHook(&spec)
	}
	return spec, nil
}

// planOutputs renders every output for the given material and marks the
// ones whose current content differs. Nothing is written.
func (e *Engine) planOutputs(c *config.Certificate, leaf *x509.Certificate, chain []*x509.Certificate, key crypto.Signer) ([]outputPlan, error) {
	var plans []outputPlan
	for _, o := range c.Outputs {
		spec, err := e.outputSpec(o)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", o.Path, err)
		}
		if _, err := os.Stat(filepath.Dir(o.Path)); err != nil {
			return nil, fmt.Errorf("%s: output directory does not exist: %w", o.Path, err)
		}
		existing, readErr := keystore.ReadFileSafe(o.Path, keystore.MaxSecretFile)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", o.Path, readErr)
		}
		p := outputPlan{Output: o, Spec: spec}
		if o.Format == config.FormatPFX {
			pass, err := e.pfxPassword(c)
			if err != nil {
				return nil, err
			}
			// PFX bytes differ on every encoding (random salts); compare the
			// decoded content so an unchanged certificate is not redeployed.
			if readErr == nil {
				if k, l, ch, derr := formats.DecodePFX(existing, pass); derr == nil && l.Equal(leaf) &&
					pki.PublicKeysEqual(k.Public(), key.Public()) && sameChain(ch, chain) {
					plans = append(plans, p)
					continue
				}
			}
			profile, _ := formats.ParsePFXProfile(e.Cfg.Policy.PFXProfile)
			data, err := formats.EncodePFX(key, leaf, chain, pass, profile)
			if err != nil {
				return nil, err
			}
			if _, l, _, derr := formats.DecodePFX(data, pass); derr != nil || !l.Equal(leaf) {
				return nil, fmt.Errorf("generated PFX failed validation: %v", derr)
			}
			p.Data, p.Changed = data, true
			plans = append(plans, p)
			continue
		}
		data, err := renderPEM(o.Format, leaf, chain, key)
		if err != nil {
			return nil, err
		}
		if readErr == nil && (sha256.Sum256(existing) == sha256.Sum256(data) || sameContent(existing, o.Format, leaf, chain, key)) {
			plans = append(plans, p)
			continue
		}
		p.Data, p.Changed = data, true
		plans = append(plans, p)
	}
	return plans, nil
}

func renderPEM(f config.OutputFormat, leaf *x509.Certificate, chain []*x509.Certificate, key crypto.Signer) ([]byte, error) {
	switch f {
	case config.FormatCert:
		return formats.EncodeCertificatesPEM(leaf), nil
	case config.FormatChain:
		return formats.EncodeCertificatesPEM(chain...), nil
	case config.FormatFullChain:
		return formats.FullChainPEM(leaf, chain), nil
	case config.FormatDER:
		return leaf.Raw, nil
	case config.FormatKey:
		return formats.EncodePrivateKeyPEM(key)
	case config.FormatBundle:
		return formats.BundlePEM(leaf, chain, key)
	case config.FormatLegacyPEM:
		return formats.LegacyServerPEM(leaf, key)
	}
	return nil, fmt.Errorf("unsupported output format %q", f)
}

// pfxPassword returns the PFX password for c, creating it if needed. v1's
// LOCAL_HTTPS_PFX_PASSWORD / LOCAL_HTTPS_PFX_PASSWORD_FILE are honoured
// when the password is first created (local-https.sh:1298-1312). A
// migrated installation keeps v1's .pfx-pass file and password.
func (e *Engine) pfxPassword(c *config.Certificate) (secret.Value, error) { return e.PFXPassword(c) }

// PFXPassword returns (creating if needed) the PFX password of c.
func (e *Engine) PFXPassword(c *config.Certificate) (secret.Value, error) {
	path := e.Paths.SecretFile(c.ID)
	if c.Kind == config.KindLegacyV1 {
		path = e.Paths.Legacy(platform.LegacyPFXPass)
	}
	b, err := keystore.ReadFileSafe(path, 4096)
	if err == nil && len(b) > 0 {
		v := secret.New(b)
		secret.Wipe(b)
		return v, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return secret.Value{}, err
	}
	var v secret.Value
	getenv := e.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if p := getenv("LOCAL_HTTPS_PFX_PASSWORD"); p != "" {
		v = secret.FromString(p)
	} else if f := getenv("LOCAL_HTTPS_PFX_PASSWORD_FILE"); f != "" {
		fb, err := keystore.ReadFileSafe(f, 4096)
		if err != nil {
			return secret.Value{}, fmt.Errorf("LOCAL_HTTPS_PFX_PASSWORD_FILE: %w", err)
		}
		v = secret.New(fb)
		secret.Wipe(fb)
	} else if v, err = secret.Random(32); err != nil {
		return secret.Value{}, err
	}
	if c.Kind == config.KindLegacyV1 {
		// v1's shared directory (0750 root:certs) also holds the files the
		// services in the certs group read: its mode and group are never
		// changed here, only checked (R12-01).
		if fi, err := os.Stat(filepath.Dir(path)); err != nil || !fi.IsDir() {
			return secret.Value{}, fmt.Errorf("the v1 certificate directory %s is missing", filepath.Dir(path))
		}
		if err := keystore.CheckSafeDir(filepath.Dir(path)); err != nil {
			return secret.Value{}, err
		}
	} else if err := keystore.EnsureDir(filepath.Dir(path), e.DirSpec); err != nil {
		return secret.Value{}, err
	}
	raw := v.Bytes()
	defer secret.Wipe(raw)
	if err := keystore.WriteFileAtomic(path, raw, e.PrivateSpec); err != nil {
		return secret.Value{}, err
	}
	return v, nil
}

// sameContent reports whether an existing PEM output already holds exactly
// the wanted certificates and key, even if encoded differently (for example
// a v1 key written by OpenSSL). Rewriting it would only cause a needless
// service restart.
func sameContent(existing []byte, f config.OutputFormat, leaf *x509.Certificate, chain []*x509.Certificate, key crypto.Signer) bool {
	var wantCerts []*x509.Certificate
	wantKey := false
	switch f {
	case config.FormatCert:
		wantCerts = []*x509.Certificate{leaf}
	case config.FormatChain:
		wantCerts = chain
	case config.FormatFullChain:
		wantCerts = append([]*x509.Certificate{leaf}, chain...)
	case config.FormatKey:
		wantKey = true
	case config.FormatBundle:
		wantCerts, wantKey = append([]*x509.Certificate{leaf}, chain...), true
	case config.FormatLegacyPEM:
		wantCerts, wantKey = []*x509.Certificate{leaf}, true
	default:
		return false
	}
	certs, k, err := formats.ParseBundle(existing)
	if err != nil || !sameChain(certs, wantCerts) {
		return false
	}
	if wantKey {
		return k != nil && pki.PublicKeysEqual(k.Public(), key.Public())
	}
	return k == nil
}

func sameChain(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

// HashFile returns the hex SHA-256 of a file (used by status and doctor).
func HashFile(path string) (string, error) {
	b, err := keystore.ReadFileSafe(path, keystore.MaxSecretFile)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
