// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package scheduler

import "time"

func timeAt(h, m int) time.Time { return time.Date(2026, 12, 1, h, m, 0, 0, time.UTC) }
