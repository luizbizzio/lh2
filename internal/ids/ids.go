// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package ids converts Unix user and group IDs without silent wrap-around.
//
// uid_t and gid_t are 32-bit unsigned, Go's os.Chown takes an int (32 bits
// on ARMv6/ARMv7, 64 bits elsewhere), and (uid_t)-1 = 4294967295 means
// "leave unchanged" to chown. A wrapped or truncated ID would give a file
// to the wrong owner, so every conversion here is bounded and an ID that
// cannot be represented exactly is an error.
package ids

import (
	"fmt"
	"math"
	"strconv"
)

// Max is the largest valid user or group ID (4294967294).
const Max = math.MaxUint32 - 1

// Parse reads a numeric user or group ID, as found in /etc/passwd or in
// SUDO_UID. It refuses negative, reserved and oversized values, and IDs
// above 2147483647 on platforms whose int has 32 bits.
func Parse(s string) (int, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return -1, fmt.Errorf("invalid user or group ID %q", s)
	}
	return FromUint32(uint32(v))
}

// FromUint32 converts an ID read from the system (for example a file's
// owner) to an int, refusing the reserved value and values the platform's
// int cannot hold.
func FromUint32(v uint32) (int, error) {
	if uint64(v) > Max {
		return -1, fmt.Errorf("user or group ID %d is reserved", v)
	}
	if uint64(v) > math.MaxInt {
		return -1, fmt.Errorf("user or group ID %d does not fit this platform's integers", v)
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
