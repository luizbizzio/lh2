// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"time"
)

// Backdate is subtracted from NotBefore on every certificate we issue, so
// clients whose clocks run slightly behind still accept new certificates.
const Backdate = time.Hour

// Organization is written into the CA subjects so users can recognize them
// in trust stores.
const Organization = "Local HTTPS (private CA)"

// Default CA lifetimes (ADR 0002).
const (
	DefaultRootValidity         = 10 * 365 * 24 * time.Hour
	DefaultIntermediateValidity = 365 * 24 * time.Hour
)

// RootParams describes a new self-signed root CA.
type RootParams struct {
	CommonName string
	Now        time.Time
	Validity   time.Duration
	// MaxPathLen is the number of intermediate CAs allowed below the root.
	// New hierarchies use 1.
	MaxPathLen int
}

// CreateRoot creates a self-signed root CA certificate for signer.
func CreateRoot(signer crypto.Signer, p RootParams) (*x509.Certificate, error) {
	if p.CommonName == "" {
		return nil, errors.New("root CA common name is required")
	}
	if p.Validity <= 0 {
		return nil, errors.New("root CA validity must be positive")
	}
	if p.MaxPathLen < 0 {
		return nil, errors.New("root CA path length must not be negative")
	}
	serial, err := NewSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(signer.Public())
	if err != nil {
		return nil, err
	}
	now := p.Now.UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: p.CommonName, Organization: []string{Organization}},
		NotBefore:             now.Add(-Backdate),
		NotAfter:              now.Add(p.Validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            p.MaxPathLen,
		MaxPathLenZero:        p.MaxPathLen == 0,
		SubjectKeyId:          ski,
	}
	return createAndParse(tmpl, tmpl, signer.Public(), signer)
}

// IntermediateParams describes a new intermediate CA.
type IntermediateParams struct {
	CommonName string
	Now        time.Time
	Validity   time.Duration
	Scope      Scope
	// NonCriticalConstraints marks the name constraints extension
	// non-critical. Clients that implement name constraints enforce it
	// either way; clients that do not (mbedTLS, used by Pi-hole FTL)
	// reject a certificate with an unknown critical extension.
	NonCriticalConstraints bool
}

// CreateIntermediate issues a name-constrained intermediate CA for pub,
// signed by root. Its expiry never exceeds the root's.
func CreateIntermediate(root *x509.Certificate, rootSigner crypto.Signer, pub crypto.PublicKey, p IntermediateParams) (*x509.Certificate, error) {
	if err := CheckCA(root, p.Now); err != nil {
		return nil, fmt.Errorf("root CA: %w", err)
	}
	if !CanIssueIntermediates(root) {
		return nil, errors.New("root CA has pathlen:0 and cannot sign an intermediate CA (v1 roots must use legacy-direct issuance)")
	}
	if !PublicKeysEqual(root.PublicKey, rootSigner.Public()) {
		return nil, errors.New("root CA key does not match the root CA certificate")
	}
	if p.CommonName == "" {
		return nil, errors.New("intermediate CA common name is required")
	}
	if p.Validity <= 0 {
		return nil, errors.New("intermediate CA validity must be positive")
	}
	scope, err := p.Scope.Normalize()
	if err != nil {
		return nil, err
	}
	serial, err := NewSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	notBefore, notAfter, err := clampValidity(p.Now, p.Validity, root)
	if err != nil {
		return nil, err
	}
	permDNS, permIP, exclIP := constraintsFor(scope)
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: p.CommonName, Organization: []string{Organization}},
		NotBefore:                   notBefore,
		NotAfter:                    notAfter,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		SubjectKeyId:                ski,
		PermittedDNSDomainsCritical: !p.NonCriticalConstraints,
		PermittedDNSDomains:         permDNS,
		PermittedIPRanges:           permIP,
		ExcludedIPRanges:            exclIP,
	}
	c, err := createAndParse(tmpl, root, pub, rootSigner)
	if err != nil {
		return nil, err
	}
	if err := c.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("new intermediate does not verify against the root: %w", err)
	}
	return c, nil
}

// CheckCA verifies that c is usable as an issuing CA at time now.
func CheckCA(c *x509.Certificate, now time.Time) error {
	if !c.BasicConstraintsValid || !c.IsCA {
		return errors.New("certificate is not a CA (basicConstraints CA:TRUE missing)")
	}
	if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("CA certificate lacks the keyCertSign key usage")
	}
	if now.Before(c.NotBefore) {
		return fmt.Errorf("CA certificate is not valid before %s", c.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(c.NotAfter) {
		return fmt.Errorf("CA certificate expired at %s", c.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// CanIssueIntermediates reports whether c's path length allows at least one
// CA certificate below it.
func CanIssueIntermediates(c *x509.Certificate) bool {
	if c.MaxPathLen == 0 && c.MaxPathLenZero {
		return false
	}
	return c.MaxPathLen != 0
}

// IsSelfSigned reports whether c is self-issued and its signature verifies
// with its own key.
func IsSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// clampValidity computes [now-Backdate, now+validity] limited to the
// issuer's own validity window. A child never outlives its issuer.
func clampValidity(now time.Time, validity time.Duration, issuer *x509.Certificate) (time.Time, time.Time, error) {
	now = now.UTC()
	nb := now.Add(-Backdate)
	if nb.Before(issuer.NotBefore) {
		nb = issuer.NotBefore
	}
	na := now.Add(validity)
	if na.After(issuer.NotAfter) {
		na = issuer.NotAfter
	}
	if !na.After(now) {
		return time.Time{}, time.Time{}, fmt.Errorf("issuer %q expires at %s; it cannot issue new certificates", issuer.Subject.CommonName, issuer.NotAfter.UTC().Format(time.RFC3339))
	}
	return nb, na, nil
}

func createAndParse(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse new certificate: %w", err)
	}
	return c, nil
}
