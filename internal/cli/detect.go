// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
)

// installKind describes what is installed on this host.
type installKind int

const (
	installNone installKind = iota
	// installV2 has a 2.0 config.json (standard or migrated legacy profile).
	installV2
	// installV1 has v1 files but no 2.0 config (not migrated yet).
	installV1
)

type installation struct {
	kind installKind
	cfg  *config.Config
	err  error // config present but unreadable/invalid
}

func (a *App) detect() installation {
	cfg, err := config.Load(a.Paths.ConfigFile)
	switch {
	case err == nil:
		return installation{kind: installV2, cfg: cfg}
	case !errors.Is(err, os.ErrNotExist):
		return installation{kind: installV2, err: err}
	}
	if a.Paths.LegacyCertDir != "" {
		for _, p := range []string{a.Paths.Legacy(platform.LegacyRootCert), a.Paths.InstallMarker, a.Paths.LegacyStateEnv} {
			if _, err := os.Lstat(p); err == nil {
				return installation{kind: installV1}
			}
		}
	}
	return installation{kind: installNone}
}

func (a *App) store() ca.Store {
	s := ca.NewStore(a.Paths)
	s.PrivateSpec, s.PublicSpec, s.DirSpec = a.PrivateSpec, a.PublicSpec, a.DirSpec
	return s
}

// rootCertPath returns the public Root CA file for the installation.
func (a *App) rootCertPath(in installation) (string, error) {
	switch {
	case in.kind == installV1:
		return a.Paths.Legacy(platform.LegacyRootCert), nil
	case in.kind == installV2 && in.err != nil:
		return "", in.err
	case in.kind == installV2 && in.cfg.Profile == config.ProfileLegacyV1:
		return a.Paths.Legacy(platform.LegacyRootCert), nil
	case in.kind == installV2:
		return a.Paths.PublicRoot, nil
	}
	return "", errNotInstalled
}

func (a *App) loadRoot(in installation) (*x509.Certificate, []byte, error) {
	p, err := a.rootCertPath(in)
	if err != nil {
		return nil, nil, err
	}
	b, err := keystore.ReadFileSafe(p, keystore.MaxSecretFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("root CA not found: %s", p)
		}
		return nil, nil, err
	}
	c, err := formats.ParseCertificate(b)
	if err != nil {
		return nil, nil, fmt.Errorf("root CA %s: %w", p, err)
	}
	return c, b, nil
}
