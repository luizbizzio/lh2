// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package deploy

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

// answer builds a response to q with the given A records (compressed names)
// plus one AAAA record that must be ignored.
func answer(q []byte, ips ...string) []byte {
	m := append([]byte{}, q...)
	m[2] |= 0x80
	m[7] = byte(len(ips) + 1)
	for _, ip := range ips {
		a := netip.MustParseAddr(ip).As4()
		m = append(m, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		m = append(m, a[:]...)
	}
	m = append(m, 0xC0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
	return append(m, make([]byte, 16)...)
}

func TestParseAnswersA(t *testing.T) {
	q, _ := buildQuery(7, "nas.home.arpa")
	got, err := parseAnswersA(answer(q, "192.168.1.10", "10.0.0.2"))
	if err != nil || len(got) != 2 || got[0] != netip.MustParseAddr("192.168.1.10") || got[1] != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("%v %v", got, err)
	}
	full := answer(q, "192.168.1.10")
	for _, cut := range []int{5, 13, len(q) + 3, len(full) - 1} {
		if _, err := parseAnswersA(full[:cut]); err == nil {
			t.Errorf("truncated at %d must be refused", cut)
		}
	}
	loop := append(append([]byte{}, q[:12]...), 0xC0, 12) // pointer to itself
	loop[5] = 1
	if _, err := parseAnswersA(loop); err == nil {
		t.Error("a compression loop must be refused")
	}
}

func TestLookupA(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err == nil {
			_, _ = pc.WriteTo(answer(buf[:n], "192.168.77.10"), from)
		}
	}()
	got, err := LookupA(context.Background(), pc.LocalAddr().String(), "nas.home.arpa")
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("192.168.77.10") {
		t.Fatalf("%v %v", got, err)
	}
}
