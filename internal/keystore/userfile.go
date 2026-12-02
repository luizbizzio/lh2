// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package keystore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/luizbizzio/local-https/internal/ids"
)

// ErrExists is returned by CreateNewFile when the path already exists.
var ErrExists = errors.New("file already exists")

// CreateNewFile writes data to a new file at a user-chosen location, such
// as an encrypted backup in an administrator's home directory. Unlike
// WriteFileAtomic it does not require root-owned parent directories, so it
// must only be used for data that is safe to hand to that user (public or
// encrypted). It never replaces or follows an existing path: the file is
// created with O_EXCL (and O_NOFOLLOW on Unix), mode 0600, owned by
// uid:gid when they are not -1, and synced before it is closed.
func CreateNewFile(path string, data []byte, uid, gid int) (err error) {
	if err := ids.Check(uid, gid); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w: %s", ErrExists, path)
	}
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if uid >= 0 || gid >= 0 {
		if err := chownFile(f, uid, gid); err != nil {
			return fmt.Errorf("set owner of %s: %w", path, err)
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	// The new directory entry must survive a power cut too: a verified
	// root backup may be the only copy once the root key is removed
	// (R115-01).
	return syncParentFn(filepath.Dir(path))
}

// syncParentFn is replaced by tests.
var syncParentFn = syncParent
