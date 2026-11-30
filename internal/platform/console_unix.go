// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !windows

package platform

import "os"

// EnableColor reports whether colors can be used (always for Unix TTYs).
func EnableColor(*os.File) bool { return true }
