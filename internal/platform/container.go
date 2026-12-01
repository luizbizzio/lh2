// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package platform

import (
	"os"
	"path/filepath"
)

// EnvDataDir selects container mode (the Docker image sets it): every
// file lives under that directory, the process runs as its owner instead
// of root, and the renewal schedule is the foreground "run" loop.
const EnvDataDir = "LOCAL_HTTPS_DATA_DIR"

// DataDir returns the container data directory, or "" on a normal host.
// Only an absolute path counts.
func DataDir() string {
	d := os.Getenv(EnvDataDir)
	if d == "" || !filepath.IsAbs(d) {
		return ""
	}
	return filepath.Clean(d)
}

// ContainerPaths are the locations in container mode.
func ContainerPaths(dataDir, binary string) Paths {
	return build(filepath.Join(dataDir, "config"), filepath.Join(dataDir, "state"), "", binary)
}

// OwnsDir reports whether this process's user owns dir (container mode
// treats the data directory's owner as the administrator).
func OwnsDir(dir string) bool {
	_, uid, _, ok := dirOwner(dir)
	return ok && uid == os.Geteuid()
}
