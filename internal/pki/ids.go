// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// NewSerial returns a random positive serial number with 128 bits of entropy.
// RFC 5280 limits serials to 20 octets; 16 random bytes encode to at most 17.
func NewSerial() (*big.Int, error) {
	b := make([]byte, 16)
	for {
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("generate serial: %w", err)
		}
		n := new(big.Int).SetBytes(b)
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

// SPKIDER returns the DER SubjectPublicKeyInfo of a public key.
func SPKIDER(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	return der, nil
}

// SubjectKeyID derives the key identifier from the SHA-256 of the full
// SubjectPublicKeyInfo, truncated to 160 bits (RFC 7093, method 4).
func SubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := SPKIDER(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:20], nil
}

// SPKIHash is the lowercase hex SHA-256 of the SubjectPublicKeyInfo. The
// compromise ledger identifies keys by this value.
func SPKIHash(pub crypto.PublicKey) (string, error) {
	der, err := SPKIDER(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// Fingerprint is the SHA-256 over a certificate's DER encoding, the value
// operating systems and browsers display.
func Fingerprint(cert *x509.Certificate) [32]byte { return sha256.Sum256(cert.Raw) }

// FingerprintHex is the lowercase hex fingerprint without separators.
func FingerprintHex(cert *x509.Certificate) string {
	f := Fingerprint(cert)
	return hex.EncodeToString(f[:])
}

// FingerprintColon is the uppercase colon-separated fingerprint, the format
// of `openssl x509 -fingerprint -sha256` and of v1's state.env
// (rootca_fingerprint_sha256).
func FingerprintColon(cert *x509.Certificate) string {
	return ColonHex(Fingerprint(cert))
}

// ColonHex formats a digest as uppercase colon-separated hex.
func ColonHex(sum [32]byte) string {
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}

// NormalizeFingerprint accepts hex with or without ':' or spaces, any case,
// and returns lowercase hex. It is used to compare user-supplied values.
func NormalizeFingerprint(s string) (string, error) {
	r := strings.NewReplacer(":", "", " ", "", "-", "")
	h := strings.ToLower(r.Replace(strings.TrimSpace(s)))
	if len(h) != 64 {
		return "", fmt.Errorf("SHA-256 fingerprint must have 64 hex digits, got %d", len(h))
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", fmt.Errorf("fingerprint is not hex: %w", err)
	}
	return h, nil
}

// SerialHex formats a serial number as lowercase hex.
func SerialHex(n *big.Int) string { return strings.ToLower(n.Text(16)) }
