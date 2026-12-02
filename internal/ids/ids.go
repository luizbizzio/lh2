// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package ids converts Unix user and group IDs without silent wrap-around.
//
// uid_t and gid_t are 32-bit unsigned, while Go's os.Chown takes an int (32
// bits on ARMv6/ARMv7, 64 bits elsewhere), and (uid_t)-1 means "leave
// unchanged" to chown. A wrapped or truncated ID would give a file to the
// wrong owner. IDs from 2^31 up are therefore refused on every platform: an
// int holds them only on 64-bit builds, many tools treat uid_t as signed,
// and systemd's documentation advises against using that range. Every
// conversion here is bounded by math.MaxInt32, so it is exact everywhere.
package ids

import (
	"fmt"
	"math"
	"strconv"
)

// Max is the largest user or group ID Local HTTPS accepts (2147483647).
const Max = math.MaxInt32

// Parse reads a numeric user or group ID, as found in /etc/passwd or in
// SUDO_UID. It refuses negative, oversized and non-decimal values.
func Parse(s string) (int, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return -1, fmt.Errorf("invalid user or group ID %q", s)
	}
	if v > math.MaxInt32 {
		return -1, fmt.Errorf("user or group ID %d is above %d, which Local HTTPS does not support", v, Max)
	}
	return int(v), nil
}

// FromUint32 converts an ID read from the system (for example a file's
// owner) to an int, refusing values above Max.
func FromUint32(v uint32) (int, error) {
	if v > math.MaxInt32 {
		return -1, fmt.Errorf("user or group ID %d is above %d, which Local HTTPS does not support", v, Max)
	}
	return int(v), nil
}

// Check accepts -1 ("leave unchanged") or a valid ID for each value.
func Check(uid, gid int) error {
	for _, id := range []int{uid, gid} {
		if id < -1 || int64(id) > Max {
			return fmt.Errorf("invalid user or group ID %d", id)
		}
	}
	return nil
}

// Same reports whether id (an int, -1 for "any") is exactly the system ID
// v. It widens both sides instead of narrowing either.
func Same(id int, v uint32) bool {
	return id >= 0 && uint64(id) == uint64(v)
}
