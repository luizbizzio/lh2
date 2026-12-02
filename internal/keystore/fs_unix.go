// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !windows

package keystore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/luizbizzio/local-https/internal/ids"
)

const maxSymlinkDepth = 16

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

func trustedUID(uid uint32) bool {
	return uid == 0 || ids.Same(os.Geteuid(), uid)
}

func statOwner(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// checkSafeDir walks every component of dir from the filesystem root.
// Rules:
//   - every directory is owned by root or by the current effective user;
//   - a directory writable by group or others is allowed only if it has the
//     sticky bit (like /tmp) and is not the final directory; its children
//     are then checked for trusted ownership like everything else;
//   - the final directory is never writable by group or others;
//   - a symlink component must be owned by a trusted user and live in a
//     directory that already passed these checks; its target is then
//     checked with the same rules.
func checkSafeDir(dir string, depth int, relaxLast bool) error {
	if depth > maxSymlinkDepth {
		return fmt.Errorf("%w: too many symlinks resolving %s", ErrUnsafePath, dir)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	cur := "/"
	if err := checkDirComponent(cur, abs == "/", relaxLast); err != nil {
		return err
	}
	for i, p := range parts {
		if p == "" {
			continue
		}
		next := filepath.Join(cur, p)
		last := i == len(parts)-1
		fi, err := os.Lstat(next)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			uid, ok := statOwner(fi)
			if !ok || !trustedUID(uid) {
				return fmt.Errorf("%w: symlink %s is not owned by root", ErrUnsafePath, next)
			}
			target, err := filepath.EvalSymlinks(next)
			if err != nil {
				return err
			}
			if err := checkSafeDir(target, depth+1, relaxLast && last); err != nil {
				return err
			}
			if last {
				// The symlink resolved to a checked final directory.
				return nil
			}
			cur = target
			continue
		}
		if err := checkDirComponent(next, last, relaxLast); err != nil {
			return err
		}
		cur = next
	}
	return nil
}

func checkDirComponent(path string, last, relaxLast bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafePath, path)
	}
	uid, ok := statOwner(fi)
	if !ok || !trustedUID(uid) {
		return fmt.Errorf("%w: %s is owned by uid %d, not root", ErrUnsafePath, path, uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		if last && relaxLast && fi.Mode().Perm()&0o002 == 0 {
			// Group-writable service directory (e.g. /etc/grafana 0775
			// root:grafana). Writes stay safe: O_EXCL temp file, fchmod and
			// fchown on the descriptor, and rename never follows a symlink
			// at the destination.
			return nil
		}
		if last {
			return fmt.Errorf("%w: %s is writable by group or others", ErrUnsafePath, path)
		}
		if fi.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("%w: %s is writable by group or others without the sticky bit", ErrUnsafePath, path)
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, spec FileSpec) error {
	dir := filepath.Dir(path)
	if err := checkSafeDir(dir, 0, spec.AllowGroupWritableParent); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s exists and is not a regular file", ErrUnsafePath, path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// os.CreateTemp uses O_CREATE|O_EXCL with mode 0600, so the temporary
	// file is new, never a pre-planted symlink, and private from the start.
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
	if spec.UID >= 0 || spec.GID >= 0 {
		if err := tmp.Chown(spec.UID, spec.GID); err != nil {
			return fmt.Errorf("set owner of %s: %w", path, err)
		}
	}
	mode := spec.Mode
	if mode == 0 {
		mode = 0o600
	}
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("set mode of %s: %w", path, err)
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

// syncParent makes a new directory entry durable.
func syncParent(dir string) error { return syncDir(dir) }

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Some filesystems do not support fsync on directories; that is not fatal.
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}
	return nil
}

func ensureDir(dir string, spec DirSpec) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	mode := spec.Mode
	if mode == 0 {
		mode = 0o700
	}
	if err := os.Mkdir(abs, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s exists and is not a directory", ErrUnsafePath, abs)
	}
	if spec.UID >= 0 || spec.GID >= 0 {
		if err := os.Lchown(abs, spec.UID, spec.GID); err != nil {
			return fmt.Errorf("set owner of %s: %w", abs, err)
		}
	}
	if err := os.Chmod(abs, mode); err != nil {
		return err
	}
	return checkSafeDir(abs, 0, false)
}

func applySpec(path string, spec FileSpec) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafePath, path)
	}
	if spec.UID >= 0 || spec.GID >= 0 {
		uid, _ := statOwner(fi)
		st, _ := fi.Sys().(*syscall.Stat_t)
		if (spec.UID >= 0 && !ids.Same(spec.UID, uid)) || (spec.GID >= 0 && st != nil && !ids.Same(spec.GID, st.Gid)) {
			if err := f.Chown(spec.UID, spec.GID); err != nil {
				return fmt.Errorf("set owner of %s: %w", path, err)
			}
		}
	}
	mode := spec.Mode
	if mode == 0 {
		mode = 0o600
	}
	if fi.Mode().Perm() != mode {
		if err := f.Chmod(mode); err != nil {
			return fmt.Errorf("set mode of %s: %w", path, err)
		}
	}
	return nil
}

// FileMeta returns the permission bits and numeric owner of a file.
func FileMeta(path string) (mode uint32, uid, gid int, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, -1, -1, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return uint32(fi.Mode().Perm()), -1, -1, nil
	}
	if uid, err = ids.FromUint32(st.Uid); err != nil {
		return 0, -1, -1, fmt.Errorf("%s: %w", path, err)
	}
	if gid, err = ids.FromUint32(st.Gid); err != nil {
		return 0, -1, -1, fmt.Errorf("%s: %w", path, err)
	}
	return uint32(fi.Mode().Perm()), uid, gid, nil
}
