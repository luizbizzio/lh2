// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package platform

import (
	"fmt"
	"os/user"
	"runtime"
	"strconv"
)

// LookupIDs resolves a user and group name to numeric IDs (Unix). Empty
// names resolve to -1 (unchanged). With CGO disabled, Go reads /etc/passwd
// and /etc/group directly; NSS-only accounts (LDAP) are not visible, which
// is reported as an error rather than guessed.
func LookupIDs(owner, group string) (uid, gid int, err error) {
	uid, gid = -1, -1
	if runtime.GOOS == "windows" {
		if owner != "" || group != "" {
			return -1, -1, fmt.Errorf("owner/group names are not used on Windows; use windows_read_sids")
		}
		return -1, -1, nil
	}
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return -1, -1, fmt.Errorf("user %q: %w", owner, err)
		}
		if uid, err = strconv.Atoi(u.Uid); err != nil {
			return -1, -1, fmt.Errorf("user %q has non-numeric uid %q", owner, u.Uid)
		}
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return -1, -1, fmt.Errorf("group %q: %w", group, err)
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return -1, -1, fmt.Errorf("group %q has non-numeric gid %q", group, g.Gid)
		}
	}
	return uid, gid, nil
}
