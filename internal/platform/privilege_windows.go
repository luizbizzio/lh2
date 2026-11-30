// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build windows

package platform

import "golang.org/x/sys/windows"

// IsPrivileged reports whether the process token is elevated (or SYSTEM).
func IsPrivileged() bool { return windows.GetCurrentProcessToken().IsElevated() }

// PrivilegeHint tells the user how to rerun with privileges.
func PrivilegeHint() string {
	return "Run from an elevated terminal (right-click, Run as administrator)."
}
