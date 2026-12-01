// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build crashtest

package renewal

import "os"

// Built only with -tags crashtest (CI integration tests). The process exits
// abruptly at the named step, like a power loss or kill -9, so the next
// normal run must recover from the journal.
func init() {
	at := os.Getenv("LOCAL_HTTPS_CRASH_AT")
	if at == "" {
		return
	}
	crashPoint = func(point string) bool {
		if point == at {
			os.Exit(99)
		}
		return false
	}
}
