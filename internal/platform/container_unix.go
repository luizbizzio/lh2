// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !windows

package platform

import (
	"os"
	"syscall"
)

func dirOwner(dir string) (os.FileMode, int, int, bool) {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return 0, -1, -1, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, -1, -1, false
	}
	return fi.Mode(), int(st.Uid), int(st.Gid), true
}
