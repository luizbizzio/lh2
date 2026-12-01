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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

// CheckTLSChain connects to addr and verifies only that the served chain
// leads to root (no name check). It is used to recognise a service that
// already serves a certificate from the local CA, never to accept a
// connection for sending data.
func CheckTLSChain(ctx context.Context, addr string, root *x509.Certificate) (*x509.Certificate, error) {
	pool := x509.NewCertPool()
	pool.AddCert(root)
	var leaf *x509.Certificate
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // replaced by VerifyPeerCertificate
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				c, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				inter := x509.NewCertPool()
				for _, r := range raw[1:] {
					if ic, err := x509.ParseCertificate(r); err == nil {
						inter.AddCert(ic)
					}
				}
				if _, err := c.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
					return err
				}
				leaf = c
				return nil
			},
		},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn.Close()
	return leaf, nil
}

// ServedFingerprint returns the SHA-256 (hex) of the leaf certificate
// served at addr. It does not verify the chain: it only tells whether a
// service has switched to a given certificate. Trust is checked separately
// with CheckTLS or WaitForCertificate.
func ServedFingerprint(ctx context.Context, addr, serverName string) (string, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second},
		Config: &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("no certificate served")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}
