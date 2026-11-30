// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

//go:build !linux

package discovery

import "net/netip"

// Address flags are only available from /proc on Linux. Elsewhere every
// address is treated as stable; temporary IPv6 addresses on macOS, Windows
// and FreeBSD are filtered by the trusted-prefix policy instead.
func ipv6Flags() map[netip.Addr]uint32 { return nil }
