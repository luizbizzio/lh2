// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build windows

package keystore

import "os"

// O_EXCL with CREATE_NEW never opens an existing file or reparse point.
const noFollow = 0

// Windows files inherit the folder's ACL; ownership is not changed.
func chownFile(*os.File, int, int) error { return nil }
