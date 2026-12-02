// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package deploy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// ProbeDNS sends one DNS query (type A) for name to addr over UDP and
// succeeds on any well-formed response with the same ID, including
// NXDOMAIN: the point is to know that the DNS server answers, not what.
func ProbeDNS(ctx context.Context, addr, name string) error {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return err
	}
	q, err := buildQuery(binary.BigEndian.Uint16(idb[:]), name)
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline := time.Now().Add(time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		if n >= 12 && buf[0] == idb[0] && buf[1] == idb[1] && buf[2]&0x80 != 0 {
			return nil
		}
	}
}

func buildQuery(id uint16, name string) ([]byte, error) {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	b[2] = 0x01 // recursion desired
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS name %q", name)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
	return b, nil
}

// WaitForDNS polls until the DNS server at addr answers, and returns how
// long it took since start. It is used to measure the DNS gap caused by a
// service restart.
// RestartDNSService restarts a DNS server with restart and waits for its
// DNS listener at addr. DNS that answered before the restart but not
// within timeout after it is an error, so a deployment cannot report
// success while DNS is down (R21-02); DNS that was not answering before
// (another address, already down) only produces a warning.
func RestartDNSService(ctx context.Context, addr string, timeout time.Duration, restart func() error) (gap time.Duration, warning string, err error) {
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	wasUp := ProbeDNS(pctx, addr, "localhost") == nil
	cancel()
	start := time.Now()
	if err := restart(); err != nil {
		return 0, "", err
	}
	gap, werr := WaitForDNS(ctx, addr, "localhost", start, timeout)
	if werr == nil {
		return gap, "", nil
	}
	if wasUp {
		return gap, "", fmt.Errorf("DNS answered on %s before the restart but not within %s after it", addr, timeout)
	}
	return gap, "DNS did not answer on " + addr + " after the restart (it did not answer before it either)", nil
}

func WaitForDNS(ctx context.Context, addr, name string, start time.Time, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		if err := ProbeDNS(ctx, addr, name); err == nil {
			return time.Since(start), nil
		}
		select {
		case <-ctx.Done():
			return time.Since(start), errors.New("DNS did not answer within " + timeout.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// OutageMeter measures the longest DNS outage seen by repeated probes. An
// outage counts from the last successful answer before it to the first
// answer after it, so the result is an upper bound.
type OutageMeter struct {
	Addr, Name string
	lastOK     time.Time
	down       time.Time
	// Max is the longest outage seen so far.
	Max time.Duration
	// Up reports whether the last probe was answered.
	Up bool
}

// Probe sends one query and updates the measurement.
func (m *OutageMeter) Probe(ctx context.Context) {
	err := ProbeDNS(ctx, m.Addr, m.Name)
	now := time.Now()
	if err != nil {
		if m.down.IsZero() {
			m.down = m.lastOK
			if m.down.IsZero() {
				m.down = now
			}
		}
		m.Up = false
		return
	}
	if !m.down.IsZero() {
		if d := now.Sub(m.down); d > m.Max {
			m.Max = d
		}
		m.down = time.Time{}
	}
	m.lastOK, m.Up = now, true
}

// LookupA asks the DNS server at addr (only that server: no hosts file, no
// system resolver) for the IPv4 addresses of name.
func LookupA(ctx context.Context, addr, name string) ([]netip.Addr, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	q, err := buildQuery(binary.BigEndian.Uint16(idb[:]), name)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && buf[0] == idb[0] && buf[1] == idb[1] && buf[2]&0x80 != 0 {
			return parseAnswersA(buf[:n])
		}
	}
}

// parseAnswersA returns the A records in a DNS response. It is bounded by
// the message and refuses malformed data instead of guessing.
func parseAnswersA(m []byte) ([]netip.Addr, error) {
	errBad := errors.New("malformed DNS response")
	if len(m) < 12 {
		return nil, errBad
	}
	qd, an := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:]))
	off := 12
	skipName := func() bool {
		for steps := 0; off < len(m) && steps < 128; steps++ {
			l := int(m[off])
			switch {
			case l == 0:
				off++
				return true
			case l&0xC0 == 0xC0:
				off += 2
				return off <= len(m)
			case l > 63:
				return false
			}
			off += 1 + l
		}
		return false
	}
	for i := 0; i < qd; i++ {
		if !skipName() || off+4 > len(m) {
			return nil, errBad
		}
		off += 4
	}
	var out []netip.Addr
	for i := 0; i < an; i++ {
		if !skipName() || off+10 > len(m) {
			return nil, errBad
		}
		typ, class := binary.BigEndian.Uint16(m[off:]), binary.BigEndian.Uint16(m[off+2:])
		rdlen := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rdlen > len(m) {
			return nil, errBad
		}
		if typ == 1 && class == 1 && rdlen == 4 {
			out = append(out, netip.AddrFrom4([4]byte(m[off:off+4])))
		}
		off += rdlen
	}
	return out, nil
}
