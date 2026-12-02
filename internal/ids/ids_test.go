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

// CodeQL go/incorrect-integer-conversion (alerts #1, #2, #7): IDs are never
// truncated or wrapped, and behave the same on 64-bit and 32-bit builds
// (CI also runs these tests with GOARCH=386).
func TestParse(t *testing.T) {
	for in, want := range map[string]int{"0": 0, "1000": 1000, "65534": 65534, "524288": 524288, "2147483647": math.MaxInt32} {
		if got, err := Parse(in); err != nil || got != want {
			t.Errorf("Parse(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"2147483648", "4294967294", "4294967295", "4294967296", "-1",
		"18446744073709551616", "99999999999999999999", "", "1e3", " 1", "0x10", "+5"} {
		if got, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %d, want an error", in, got)
		}
	}
}

func TestFromUint32AndSame(t *testing.T) {
	for _, v := range []uint32{math.MaxInt32 + 1, math.MaxUint32 - 1, math.MaxUint32} {
		if got, err := FromUint32(v); err == nil {
			t.Errorf("FromUint32(%d) = %d, want an error", v, got)
		}
	}
	if v, err := FromUint32(1000); err != nil || v != 1000 {
		t.Fatal(v, err)
	}
	if v, err := FromUint32(math.MaxInt32); err != nil || v != math.MaxInt32 {
		t.Fatal(v, err)
	}
	if !Same(1000, 1000) || Same(-1, math.MaxUint32) || Same(0, 1) {
		t.Fatal("Same")
	}
	if Check(-1, -1) != nil || Check(0, 0) != nil || Check(math.MaxInt32, 0) != nil || Check(-2, 0) == nil {
		t.Fatal("Check")
	}
	if strconv.IntSize == 64 {
		// The value CodeQL warned about: 2^32 truncated to uint32 is 0 (root).
		shift := 32
		big := int(int64(1) << shift)
		if Same(big, 0) {
			t.Fatal("2^32 must not compare equal to uid 0")
		}
		over := int(int64(math.MaxInt32) + int64(shift-31))
		if Check(big, -1) == nil || Check(-1, big) == nil || Check(over, -1) == nil {
			t.Fatal("IDs above 2147483647 must be refused")
		}
	}
}
