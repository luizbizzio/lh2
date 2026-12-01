// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !releasetest

package release

import "crypto/ecdsa"

// extraKeys is empty in every real build: only the keys in
// internal/release/keys are trusted.
func extraKeys() []*ecdsa.PublicKey { return nil }
