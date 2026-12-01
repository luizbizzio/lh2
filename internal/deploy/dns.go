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
