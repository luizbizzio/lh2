// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package ca

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
)

// CAKeyMaterial identifies one CA certificate and its key for the
// compromise ledger.
type CAKeyMaterial struct {
	Cert       *x509.Certificate
	SPKISHA256 string
	CertSHA256 string
}

func material(c *x509.Certificate) (CAKeyMaterial, error) {
	spki, err := pki.SPKIHash(c.PublicKey)
	if err != nil {
		return CAKeyMaterial{}, err
	}
	return CAKeyMaterial{Cert: c, SPKISHA256: spki, CertSHA256: pki.FingerprintHex(c)}, nil
}

// Intermediates lists every intermediate generation stored on this host
// (current and older ones), for recording them as compromised.
func (s Store) Intermediates() ([]CAKeyMaterial, error) {
	entries, err := os.ReadDir(s.Paths.CADir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []CAKeyMaterial
	for _, e := range entries {
		name := e.Name()
		_, strict := lineSerial(Strict, name)
		_, compat := lineSerial(Compatibility, name)
		if !(strict || compat) || filepath.Ext(name) != ".crt" {
			continue
		}
		b, err := keystore.ReadFileSafe(filepath.Join(s.Paths.CADir, name), keystore.MaxSecretFile)
		if err != nil {
			return nil, err
		}
		c, err := formats.ParseCertificate(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		m, err := material(c)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// RootMaterial returns the ledger identity of the root for profile.
func (s Store) RootMaterial(profile config.Profile) (CAKeyMaterial, error) {
	root, err := s.LoadRoot(profile)
	if err != nil {
		return CAKeyMaterial{}, err
	}
	return material(root)
}

// RetireStandardHierarchy deletes the private keys of the standard
// hierarchy and moves its certificates to a "retired" directory, so a new
// hierarchy can be created. It is used only after the root was declared
// compromised, when the old keys must never sign again. It returns the
// directory that keeps the retired public certificates.
func (s Store) RetireStandardHierarchy(now time.Time) (string, error) {
	entries, err := os.ReadDir(s.Paths.CADir)
	if err != nil {
		return "", err
	}
	var errs []error
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".key") {
			errs = append(errs, keystore.RemoveFile(filepath.Join(s.Paths.CADir, e.Name())))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return "", fmt.Errorf("remove old CA keys: %w", err)
	}
	retired := s.Paths.CADir + ".retired-" + now.UTC().Format("20060102T150405Z")
	if err := os.Rename(s.Paths.CADir, retired); err != nil {
		return "", err
	}
	if err := keystore.RemoveFile(s.Paths.PublicRoot); err != nil {
		return retired, err
	}
	return retired, nil
}

// ReplaceLegacyRoot creates a new root in v1's location for a migrated
// installation whose root was declared compromised. Like v1's root it has
// pathlen:0 and signs leaf certificates directly, so every v1 path and
// consumer keeps working; devices must trust the new root. The old key is
// deleted first and the file owner, group and mode are kept.
func (s Store) ReplaceLegacyRoot(hostname string, kt pki.KeyType, now time.Time) (*x509.Certificate, error) {
	rk := s.RootKey(config.ProfileLegacyV1)
	certPath := s.rootCertPath(config.ProfileLegacyV1)
	keySpec, certSpec := s.PrivateSpec, s.PublicSpec
	if mode, uid, gid, err := keystore.FileMeta(rk.Path); err == nil {
		keySpec.Mode, keySpec.UID, keySpec.GID = os.FileMode(mode&0o600), uid, gid
	}
	if mode, uid, gid, err := keystore.FileMeta(certPath); err == nil {
		certSpec.Mode, certSpec.UID, certSpec.GID = os.FileMode(mode&0o644), uid, gid
	}
	if keySpec.Mode == 0 {
		keySpec.Mode = 0o600
	}
	if certSpec.Mode == 0 {
		certSpec.Mode = 0o644
	}
	if err := keystore.RemoveFile(rk.Path); err != nil {
		return nil, fmt.Errorf("remove the compromised root key: %w", err)
	}
	key, err := pki.GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	root, err := newRoot(key, hostname, now, 0)
	if err != nil {
		return nil, err
	}
	if err := (keystore.FileKey{Path: rk.Path, Spec: keySpec}).Store(key); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(certPath, formats.EncodeCertificatesPEM(root), certSpec); err != nil {
		return nil, err
	}
	return root, nil
}

func newRoot(key crypto.Signer, hostname string, now time.Time, maxPathLen int) (*x509.Certificate, error) {
	ski, err := pki.SubjectKeyID(key.Public())
	if err != nil {
		return nil, err
	}
	return pki.CreateRoot(key, pki.RootParams{
		CommonName: RootCommonName(hostname, ski), Now: now, Validity: pki.DefaultRootValidity, MaxPathLen: maxPathLen,
	})
}
