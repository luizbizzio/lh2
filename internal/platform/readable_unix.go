// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !windows

package platform

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// ReadableBy checks, from permission bits and ownership, that username can
// traverse every directory up to path and read path. It does not consider
// ACLs or mandatory access control; it exists to catch the common mistake
// before a service is restarted with a file it cannot read.
func ReadableBy(username, path string) error {
	u, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("user %q: %w", username, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	if uid == 0 {
		return nil
	}
	gids, err := u.GroupIds()
	if err != nil {
		gids = []string{u.Gid}
	}
	if !slices.Contains(gids, u.Gid) {
		gids = append(gids, u.Gid)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	check := func(p string, need os.FileMode) error {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		perm := fi.Mode().Perm()
		var bits os.FileMode
		switch {
		case int(st.Uid) == uid:
			bits = (perm >> 6) & 7
		case slices.Contains(gids, strconv.Itoa(int(st.Gid))):
			bits = (perm >> 3) & 7
		default:
			bits = perm & 7
		}
		if bits&need != need {
			return fmt.Errorf("%s cannot access %s (mode %#o, owner %d:%d)", username, p, perm, st.Uid, st.Gid)
		}
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Dir(abs), "/"), "/")
	cur := "/"
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		if err := check(cur, 1); err != nil {
			return err
		}
	}
	return check(abs, 4)
}
