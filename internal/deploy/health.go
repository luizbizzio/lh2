// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package deploy installs certificates into services transactionally and
// proves the result with a real TLS handshake.
package deploy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// ErrWrongCertificate means the service is up but still serves another
// certificate (it has not reloaded yet).
var ErrWrongCertificate = errors.New("service serves a different certificate")

// CheckTLS connects to addr, verifies the served chain with root as the
// only trust anchor and serverName (DNS name or IP) as the expected
// identity, and returns the served leaf. TLS verification is never
// disabled; a service that fails it is unhealthy.
func CheckTLS(ctx context.Context, addr, serverName string, root *x509.Certificate) (*x509.Certificate, error) {
	pool := x509.NewCertPool()
	pool.AddCert(root)
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			RootCAs:    pool,
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("no certificate presented")
	}
	return st.PeerCertificates[0], nil
}

// WaitForCertificate polls until addr serves want (verified as in CheckTLS)
// or the timeout expires. It reports the last error seen.
func WaitForCertificate(ctx context.Context, addr, serverName string, root, want *x509.Certificate, interval, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for {
		got, err := CheckTLS(ctx, addr, serverName, root)
		switch {
		case err == nil && got.Equal(want):
			return nil
		case err == nil:
			last = fmt.Errorf("%w (serial %s, expected %s)", ErrWrongCertificate, got.SerialNumber.Text(16), want.SerialNumber.Text(16))
		case ctx.Err() != nil && last != nil:
			// The deadline cut this attempt short; keep the more
			// informative result of the previous attempt.
		default:
			last = err
		}
		select {
		case <-ctx.Done():
			if last == nil {
				last = ctx.Err()
			}
			return fmt.Errorf("%s did not serve the new certificate within %s: %w", addr, timeout, last)
		case <-time.After(interval):
		}
	}
}
