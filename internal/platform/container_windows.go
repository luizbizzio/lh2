// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build windows

package platform

import "os"

// Container mode is Linux only.
func dirOwner(string) (os.FileMode, int, int, bool) { return 0, -1, -1, false }
