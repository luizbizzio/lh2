// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package platform

import (
	"path/filepath"
	"testing"
)

func TestContainerPaths(t *testing.T) {
	t.Setenv(EnvDataDir, "relative/data")
	if DataDir() != "" {
		t.Fatal("a relative data directory must be ignored")
	}
	abs, _ := filepath.Abs("data")
	t.Setenv(EnvDataDir, abs)
	if DataDir() != abs {
		t.Fatalf("data dir %q", DataDir())
	}
	p := ContainerPaths(abs, "/local-https")
	if p.ConfigDir != filepath.Join(abs, "config") || p.StateDir != filepath.Join(abs, "state") || p.LegacyCertDir != "" {
		t.Fatalf("paths: %+v", p)
	}
}
