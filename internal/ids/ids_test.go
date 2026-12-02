// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package ids

import (
	"math"
	"strconv"
	"testing"
)

// CodeQL go/incorrect-integer-conversion (alerts #1, #2): IDs must never be
// truncated or wrapped, on 64-bit and on 32-bit (GOARCH=arm, 386) builds.
func TestParse(t *testing.T) {
	for in, want := range map[string]int{"0": 0, "1000": 1000, "65534": 65534, "2147483647": math.MaxInt32} {
		if got, err := Parse(in); err != nil || got != want {
			t.Errorf("Parse(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"-1", "4294967295", "4294967296", "18446744073709551616", "99999999999999999999", "", "1e3", " 1", "0x10"} {
		if got, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %d, want an error", in, got)
		}
	}
	// 4294967294 is a valid ID, but only where int has 64 bits.
	got, err := Parse("4294967294")
	if strconv.IntSize == 64 && (err != nil || int64(got) != 4294967294) {
		t.Errorf("64-bit: Parse(4294967294) = %d, %v", got, err)
	}
	if strconv.IntSize == 32 && err == nil {
		t.Errorf("32-bit: Parse(4294967294) = %d, must be refused (it would wrap to a negative int)", got)
	}
	if _, err := Parse("2147483648"); (strconv.IntSize == 32) != (err != nil) {
		t.Errorf("Parse(2147483648) on %d-bit int: %v", strconv.IntSize, err)
	}
}

func TestFromUint32AndSame(t *testing.T) {
	if _, err := FromUint32(math.MaxUint32); err == nil {
		t.Fatal("(uid_t)-1 is reserved")
	}
	if v, err := FromUint32(1000); err != nil || v != 1000 {
		t.Fatal(v, err)
	}
	if !Same(1000, 1000) || Same(-1, math.MaxUint32) || Same(0, 1) {
		t.Fatal("Same")
	}
	if strconv.IntSize == 64 {
		// The value CodeQL warned about: 2^32 truncated to uint32 is 0 (root).
		shift := 32
		big := int(int64(1) << shift)
		if Same(big, 0) {
			t.Fatal("2^32 must not compare equal to uid 0")
		}
		if Check(big, -1) == nil || Check(-1, big) == nil {
			t.Fatal("IDs above 4294967294 must be refused")
		}
	}
	if Check(-1, -1) != nil || Check(0, 0) != nil || Check(-2, 0) == nil {
		t.Fatal("Check")
	}
}
