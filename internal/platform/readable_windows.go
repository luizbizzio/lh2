// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build windows

package platform

// ReadableBy is not used on Windows, where access is granted by SID in the
// output's ACL (windows_read_sids).
func ReadableBy(string, string) error { return nil }
