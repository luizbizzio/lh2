// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build windows

package keystore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// On Windows, protection comes from explicit, protected DACLs on everything
// we create (SYSTEM and Administrators only, plus named readers), not from
// owner/mode bits. Path checks reject reparse points (symlinks, junctions,
// mount points) so a managed path cannot be redirected.

func isReparse(fi os.FileInfo) bool {
	return fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0
}

func openNoFollow(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if isReparse(before) || !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafePath, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, fmt.Errorf("%w: %s changed while opening", ErrUnsafePath, path)
	}
	return f, nil
}

func checkSafeDir(dir string, _ int, _ bool) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	vol := filepath.VolumeName(abs)
	if vol == "" || strings.HasPrefix(abs, `\\`) {
		return fmt.Errorf("%w: %s is not on a local drive", ErrUnsafePath, abs)
	}
	cur := vol + `\`
	rest := strings.TrimPrefix(abs[len(vol):], `\`)
	if rest == "" {
		return nil
	}
	for _, p := range strings.Split(rest, `\`) {
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if isReparse(fi) {
			return fmt.Errorf("%w: %s is a symlink, junction or mount point", ErrUnsafePath, cur)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", ErrUnsafePath, cur)
		}
	}
	return nil
}

func currentUserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// sddlFor builds a protected DACL: full control for SYSTEM and
// Administrators, read for each reader SID.
func sddlFor(readSIDs []string, includeCurrentUser, isDir bool) (string, error) {
	flags := ""
	if isDir {
		flags = "OICI"
	}
	var b strings.Builder
	b.WriteString("D:P")
	fmt.Fprintf(&b, "(A;%s;FA;;;SY)(A;%s;FA;;;BA)", flags, flags)
	for _, sid := range readSIDs {
		if _, err := windows.StringToSid(sid); err != nil {
			return "", fmt.Errorf("invalid SID %q: %w", sid, err)
		}
		fmt.Fprintf(&b, "(A;%s;FR;;;%s)", flags, sid)
	}
	if includeCurrentUser {
		sid, err := currentUserSID()
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "(A;%s;FA;;;%s)", flags, sid)
	}
	return b.String(), nil
}

func applyDACL(path string, readSIDs []string, includeCurrentUser, isDir bool) error {
	sddl, err := sddlFor(readSIDs, includeCurrentUser, isDir)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build security descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("set ACL on %s: %w", path, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, spec FileSpec) error {
	dir := filepath.Dir(path)
	if err := checkSafeDir(dir, 0, false); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && (isReparse(fi) || !fi.Mode().IsRegular()) {
		return fmt.Errorf("%w: %s exists and is not a regular file", ErrUnsafePath, path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if !spec.WindowsInherit {
		if err := applyDACL(tmpName, spec.WindowsReadSIDs, spec.WindowsIncludeCurrentUser, false); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// os.Rename uses MoveFileEx with MOVEFILE_REPLACE_EXISTING.
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func ensureDir(dir string, spec DirSpec) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	if err := checkSafeDir(abs, 0, false); err != nil {
		return err
	}
	return applyDACL(abs, spec.WindowsReadSIDs, spec.WindowsIncludeCurrentUser, true)
}

func applySpec(path string, spec FileSpec) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if isReparse(fi) || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafePath, path)
	}
	if spec.WindowsInherit {
		return nil
	}
	return applyDACL(path, spec.WindowsReadSIDs, spec.WindowsIncludeCurrentUser, false)
}

// FileMeta returns the permission bits (informational on Windows) and -1
// owners; Windows protection is restored through the output's ACL spec.
func FileMeta(path string) (mode uint32, uid, gid int, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, -1, -1, err
	}
	return uint32(fi.Mode().Perm()), -1, -1, nil
}

// syncParent is a no-op: NTFS journals directory changes, and Windows has
// no portable way to flush a directory handle.
func syncParent(string) error { return nil }
