// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !windows

package platform

import "os"

// IsPrivileged reports whether the process runs as root.
func IsPrivileged() bool { return os.Geteuid() == 0 }

// PrivilegeHint tells the user how to rerun with privileges.
func PrivilegeHint() string { return "Run as root (sudo)." }
