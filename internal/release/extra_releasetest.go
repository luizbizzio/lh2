// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build releasetest

package release

import (
	"crypto/ecdsa"
	"os"
)

// extraKeys trusts the throwaway key in LOCAL_HTTPS_TEST_RELEASE_KEY. It
// exists only in builds with the "releasetest" tag, which CI uses for the
// updater end-to-end tests; release builds never use the tag (the release
// workflow checks the build settings).
func extraKeys() []*ecdsa.PublicKey {
	p := os.Getenv("LOCAL_HTTPS_TEST_RELEASE_KEY")
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	k, err := ParsePublicKeyPEM(b)
	if err != nil {
		return nil
	}
	return []*ecdsa.PublicKey{k}
}
