// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package discovery

import (
	"strings"
	"testing"
)

// R22-01: only absolute, OS-specific fallback directories are searched.
func TestTailscaleExtraDirsAreAbsolutePerOS(t *testing.T) {
	for _, goos := range []string{"linux", "freebsd", "darwin", "windows"} {
		for _, d := range tailscaleExtraDirs(goos) {
			abs := strings.HasPrefix(d, "/")
			if goos == "windows" {
				abs = len(d) > 3 && d[1] == ':' && d[2] == '\\'
			}
			if !abs {
				t.Errorf("%s: fallback directory %q is not absolute on that system", goos, d)
			}
		}
	}
	if len(tailscaleExtraDirs("linux")) != 0 || len(tailscaleExtraDirs("freebsd")) != 0 {
		t.Error("Linux and FreeBSD have no extra Tailscale directories")
	}
}
