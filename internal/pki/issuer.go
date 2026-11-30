// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// IssuerMode identifies how leaves are signed (ADR 0002).
type IssuerMode string

const (
	// ModeIntermediate: a name-constrained intermediate signs leaves.
	ModeIntermediate IssuerMode = "intermediate"
	// ModeLegacyRootDirect: an imported v1 root (pathlen:0) signs leaves.
	ModeLegacyRootDirect IssuerMode = "legacy-root-direct"
)

// Issuer signs leaf certificates. It only ever receives public keys: leaf
// private keys are generated where they are used, which keeps the door open
// for CSR-based enrollment without moving CA keys (ADR 0009).
type Issuer struct {
	Mode   IssuerMode
	Cert   *x509.Certificate
	Signer crypto.Signer
	Root   *x509.Certificate
	// Served is the chain placed after the leaf in bundles and PFX files.
	Served []*x509.Certificate
	// Scope, when non-nil, is enforced before signing.
	Scope *Scope
}

// NewIntermediateIssuer builds an issuer from a name-constrained intermediate.
// The scope enforced by the policy check is read back from the certificate,
// so policy and X.509 constraints cannot drift apart.
func NewIntermediateIssuer(inter *x509.Certificate, signer crypto.Signer, root *x509.Certificate) (*Issuer, error) {
	if !PublicKeysEqual(inter.PublicKey, signer.Public()) {
		return nil, errors.New("intermediate CA key does not match its certificate")
	}
	if err := inter.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("intermediate CA is not signed by the root CA: %w", err)
	}
	scope, ok := ScopeFromCertificate(inter)
	if !ok {
		return nil, errors.New("intermediate CA has no name constraints; refusing to use it")
	}
	return &Issuer{
		Mode:   ModeIntermediate,
		Cert:   inter,
		Signer: signer,
		Root:   root,
		Served: []*x509.Certificate{inter},
		Scope:  &scope,
	}, nil
}

// NewLegacyRootIssuer builds an issuer for an imported v1 root. v1 PFX files
// carried the root after the leaf (local-https.sh:1417); the same chain is
// served for compatibility.
func NewLegacyRootIssuer(root *x509.Certificate, signer crypto.Signer) (*Issuer, error) {
	if !PublicKeysEqual(root.PublicKey, signer.Public()) {
		return nil, errors.New("root CA key does not match the root CA certificate")
	}
	if !IsSelfSigned(root) {
		return nil, errors.New("legacy root CA certificate is not self-signed")
	}
	return &Issuer{
		Mode:   ModeLegacyRootDirect,
		Cert:   root,
		Signer: signer,
		Root:   root,
		Served: []*x509.Certificate{root},
	}, nil
}

// LeafRequest describes a TLS server certificate.
type LeafRequest struct {
	// CommonName defaults to the first DNS name. It is informational only;
	// clients match SANs.
	CommonName  string
	DNSNames    []string
	IPAddresses []netip.Addr
	Now         time.Time
	Validity    time.Duration
}

// IssueLeaf signs a server certificate for pub. The result is verified
// against the issuer's chain before it is returned.
func (is *Issuer) IssueLeaf(pub crypto.PublicKey, req LeafRequest) (*x509.Certificate, error) {
	if req.Validity <= 0 {
		return nil, errors.New("leaf validity must be positive")
	}
	if err := CheckCA(is.Cert, req.Now); err != nil {
		return nil, fmt.Errorf("issuing CA: %w", err)
	}
	dns, ips, err := normalizeSANs(req.DNSNames, req.IPAddresses)
	if err != nil {
		return nil, err
	}
	cn := req.CommonName
	if cn != "" {
		if cn, err = NormalizeDNSName(cn); err != nil {
			return nil, fmt.Errorf("common name: %w", err)
		}
	} else if len(dns) > 0 {
		cn = dns[0]
	}
	if is.Scope != nil {
		if err := is.Scope.Check(dns, ips); err != nil {
			return nil, fmt.Errorf("refusing to issue: %w", err)
		}
		// Some clients still evaluate host-like CNs against name constraints.
		if cn != "" && !is.Scope.PermitsDNS(cn) {
			return nil, fmt.Errorf("refusing to issue: common name %q is outside the approved scope", cn)
		}
	}
	notBefore, notAfter, err := clampValidity(req.Now, req.Validity, is.Cert)
	if err != nil {
		return nil, err
	}
	if notAfter.After(is.Root.NotAfter) {
		notAfter = is.Root.NotAfter
	}
	serial, err := NewSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	ku := x509.KeyUsageDigitalSignature
	if _, isRSA := pub.(*rsa.PublicKey); isRSA {
		ku |= x509.KeyUsageKeyEncipherment
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              ku,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		DNSNames:              dns,
	}
	for _, a := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(a.AsSlice()))
	}
	leaf, err := createAndParse(tmpl, is.Cert, pub, is.Signer)
	if err != nil {
		return nil, err
	}
	if !PublicKeysEqual(leaf.PublicKey, pub) {
		return nil, errors.New("issued certificate does not carry the requested public key")
	}
	var name string
	if len(dns) > 0 {
		name = dns[0]
	} else {
		name = ips[0].String()
	}
	if err := VerifyServerChain(leaf, is.Served, is.Root, req.Now, name); err != nil {
		return nil, fmt.Errorf("issued certificate failed verification: %w", err)
	}
	return leaf, nil
}

func normalizeSANs(names []string, addrs []netip.Addr) ([]string, []netip.Addr, error) {
	var dns []string
	for _, n := range names {
		d, err := NormalizeDNSName(n)
		if err != nil {
			return nil, nil, err
		}
		if !slices.Contains(dns, d) {
			dns = append(dns, d)
		}
	}
	var ips []netip.Addr
	for _, a := range addrs {
		ip, err := NormalizeIP(a)
		if err != nil {
			return nil, nil, err
		}
		if !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	if len(dns) == 0 && len(ips) == 0 {
		return nil, nil, errors.New("a certificate needs at least one DNS name or IP address")
	}
	return dns, ips, nil
}

// VerifyServerChain verifies leaf for name (a DNS name or IP literal) using
// root as the only trust anchor and chain as untrusted intermediates.
func VerifyServerChain(leaf *x509.Certificate, chain []*x509.Certificate, root *x509.Certificate, at time.Time, name string) error {
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inters := x509.NewCertPool()
	for _, c := range chain {
		if !c.Equal(root) {
			inters.AddCert(c)
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       name,
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}
