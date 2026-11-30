// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package formats encodes and strictly decodes certificates and private keys
// (PEM, DER and PKCS#12). Parsing is strict on purpose: unexpected blocks,
// encrypted PEM, trailing data and oversized inputs are rejected instead of
// being skipped silently.
package formats

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// PEM block types.
const (
	BlockCertificate  = "CERTIFICATE"
	BlockPrivateKey   = "PRIVATE KEY"     // PKCS#8 (v1 `openssl genpkey` output)
	BlockECPrivateKey = "EC PRIVATE KEY"  // SEC 1
	BlockRSAKey       = "RSA PRIVATE KEY" // PKCS#1
	blockECParameters = "EC PARAMETERS"   // emitted by `openssl ecparam -genkey`
)

// MaxPEMInput bounds every PEM/DER input we parse. Certificates and keys used
// here are a few KiB; anything larger is not ours.
const MaxPEMInput = 1 << 20

// MaxChainCertificates bounds how many certificates one file may contain.
const MaxChainCertificates = 8

// ErrEncryptedKey is returned for password-protected PEM keys, which
// local-https never produces and does not accept.
var ErrEncryptedKey = errors.New("encrypted PEM private keys are not supported")

// EncodeCertificatesPEM concatenates certificates as PEM, in the given order.
func EncodeCertificatesPEM(certs ...*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: BlockCertificate, Bytes: c.Raw})
	}
	return buf.Bytes()
}

// EncodePrivateKeyPEM encodes a private key as unencrypted PKCS#8 PEM, the
// same format as v1's `openssl genpkey` output.
func EncodePrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: BlockPrivateKey, Bytes: der}), nil
}

// pemBlocks splits data into PEM blocks and rejects any non-whitespace data
// outside the blocks.
func pemBlocks(data []byte) ([]*pem.Block, error) {
	if len(data) > MaxPEMInput {
		return nil, fmt.Errorf("input too large (%d bytes, limit %d)", len(data), MaxPEMInput)
	}
	var blocks []*pem.Block
	rest := data
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("unexpected data outside PEM blocks")
		}
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("malformed PEM block")
		}
		if _, ok := b.Headers["Proc-Type"]; ok {
			return nil, ErrEncryptedKey
		}
		blocks = append(blocks, b)
		if len(blocks) > MaxChainCertificates+2 {
			return nil, errors.New("too many PEM blocks")
		}
	}
	if len(blocks) == 0 {
		return nil, errors.New("no PEM data found")
	}
	return blocks, nil
}

// ParseCertificatesPEM parses one or more CERTIFICATE blocks. Any other block
// type is an error.
func ParseCertificatesPEM(data []byte) ([]*x509.Certificate, error) {
	blocks, err := pemBlocks(data)
	if err != nil {
		return nil, err
	}
	if len(blocks) > MaxChainCertificates {
		return nil, fmt.Errorf("too many certificates (%d, limit %d)", len(blocks), MaxChainCertificates)
	}
	certs := make([]*x509.Certificate, 0, len(blocks))
	for i, b := range blocks {
		if b.Type != BlockCertificate {
			return nil, fmt.Errorf("block %d: unexpected PEM type %q (only CERTIFICATE allowed)", i+1, b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("block %d: %w", i+1, err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// ParseCertificate parses exactly one certificate given as PEM or DER.
func ParseCertificate(data []byte) (*x509.Certificate, error) {
	if len(data) > MaxPEMInput {
		return nil, fmt.Errorf("input too large (%d bytes)", len(data))
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		certs, err := ParseCertificatesPEM(trimmed)
		if err != nil {
			return nil, err
		}
		if len(certs) != 1 {
			return nil, fmt.Errorf("expected exactly one certificate, found %d", len(certs))
		}
		return certs[0], nil
	}
	return x509.ParseCertificate(data)
}

// ParsePrivateKeyPEM parses exactly one unencrypted private key in PKCS#8,
// SEC 1 or PKCS#1 form. A leading "EC PARAMETERS" block (as written by
// `openssl ecparam -genkey`) is tolerated; any other extra block is an error.
func ParsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	blocks, err := pemBlocks(data)
	if err != nil {
		return nil, err
	}
	var keyBlock *pem.Block
	for _, b := range blocks {
		switch b.Type {
		case blockECParameters:
			continue
		case BlockPrivateKey, BlockECPrivateKey, BlockRSAKey:
			if keyBlock != nil {
				return nil, errors.New("more than one private key in file")
			}
			keyBlock = b
		case "ENCRYPTED PRIVATE KEY":
			return nil, ErrEncryptedKey
		default:
			return nil, fmt.Errorf("unexpected PEM type %q in key file", b.Type)
		}
	}
	if keyBlock == nil {
		return nil, errors.New("no private key found")
	}
	var parsed any
	switch keyBlock.Type {
	case BlockPrivateKey:
		parsed, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	case BlockECPrivateKey:
		parsed, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	case BlockRSAKey:
		parsed, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	return asSigner(parsed)
}

func asSigner(k any) (crypto.Signer, error) {
	switch key := k.(type) {
	case *ecdsa.PrivateKey:
		return key, nil
	case *rsa.PrivateKey:
		return key, nil
	case ed25519.PrivateKey:
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported private key type %T", k)
	}
}

// LegacyServerPEM builds v1's server.pem layout: certificate followed by the
// private key (v1 local-https.sh:1237). Pi-hole FTL and Lighttpd read it.
func LegacyServerPEM(leaf *x509.Certificate, key crypto.Signer) ([]byte, error) {
	k, err := EncodePrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}
	return append(EncodeCertificatesPEM(leaf), k...), nil
}

// BundlePEM is leaf, then the chain (issuer first), then the private key. The
// leaf must come first: civetweb/mbedTLS in Pi-hole FTL treats the first
// certificate in the file as its own certificate.
func BundlePEM(leaf *x509.Certificate, chain []*x509.Certificate, key crypto.Signer) ([]byte, error) {
	k, err := EncodePrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}
	all := append([]*x509.Certificate{leaf}, chain...)
	return append(EncodeCertificatesPEM(all...), k...), nil
}

// FullChainPEM is the leaf followed by its chain.
func FullChainPEM(leaf *x509.Certificate, chain []*x509.Certificate) []byte {
	return EncodeCertificatesPEM(append([]*x509.Certificate{leaf}, chain...)...)
}

// ParseBundle splits a PEM file holding certificates and at most one
// private key (server.pem, bundle.pem, key.pem). It is strict like the other
// parsers: unknown block types and data outside blocks are errors.
func ParseBundle(data []byte) ([]*x509.Certificate, crypto.Signer, error) {
	blocks, err := pemBlocks(data)
	if err != nil {
		return nil, nil, err
	}
	var certs []*x509.Certificate
	var keyPEM []byte
	for _, b := range blocks {
		switch b.Type {
		case BlockCertificate:
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, nil, err
			}
			certs = append(certs, c)
		case BlockPrivateKey, BlockECPrivateKey, BlockRSAKey, blockECParameters:
			if b.Type != blockECParameters && keyPEM != nil {
				return nil, nil, errors.New("more than one private key in file")
			}
			keyPEM = append(keyPEM, pem.EncodeToMemory(b)...)
		default:
			return nil, nil, fmt.Errorf("unexpected PEM type %q", b.Type)
		}
	}
	if len(certs) > MaxChainCertificates {
		return nil, nil, errors.New("too many certificates")
	}
	var key crypto.Signer
	if keyPEM != nil {
		if key, err = ParsePrivateKeyPEM(keyPEM); err != nil {
			return nil, nil, err
		}
	}
	return certs, key, nil
}
