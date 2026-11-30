// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package deploy

import (
	"context"
	"net"
	"testing"
	"time"
)

// fakeDNS answers every query with NXDOMAIN after a delay.
func fakeDNS(t *testing.T, startAfter time.Duration) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	ready := time.Now().Add(startAfter)
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if time.Now().Before(ready) || n < 12 {
				continue // "restarting": no answer
			}
			resp := append([]byte{}, buf[:n]...)
			resp[2] |= 0x80 // QR
			resp[3] = 0x03  // NXDOMAIN
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestProbeAndGap(t *testing.T) {
	addr := fakeDNS(t, 0)
	if err := ProbeDNS(context.Background(), addr, "pi.hole"); err != nil {
		t.Fatalf("probe: %v", err)
	}
	slow := fakeDNS(t, 600*time.Millisecond)
	start := time.Now()
	gap, err := WaitForDNS(context.Background(), slow, "pi.hole", start, 5*time.Second)
	if err != nil || gap < 500*time.Millisecond || gap > 3*time.Second {
		t.Fatalf("gap %s err %v", gap, err)
	}
	if _, err := WaitForDNS(context.Background(), "127.0.0.1:1", "pi.hole", time.Now(), 500*time.Millisecond); err == nil {
		t.Fatal("no server: expected timeout")
	}
	if _, err := buildQuery(1, "bad..name"); err == nil {
		t.Fatal("invalid name accepted")
	}
}
