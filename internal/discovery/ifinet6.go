// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package discovery

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// parseIfInet6 parses the Linux /proc/net/if_inet6 format:
//
//	<32 hex address> <ifindex> <prefixlen> <scope> <flags> <device>
//
// and returns the flags per address. Malformed lines are ignored.
func parseIfInet6(b []byte) map[netip.Addr]uint32 {
	out := map[netip.Addr]uint32{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 {
			continue
		}
		raw, err := hex.DecodeString(f[0])
		if err != nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			continue
		}
		flags, err := strconv.ParseUint(f[4], 16, 32)
		if err != nil {
			continue
		}
		out[addr] = uint32(flags)
	}
	return out
}
