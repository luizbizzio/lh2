// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package formats

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/luizbizzio/local-https/internal/secret"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// PFXProfile selects the PKCS#12 algorithms (ADR 0005).
type PFXProfile string

const (
	// PFXModern2023 is PBES2/PBKDF2-SHA256/AES-256-CBC with an HMAC-SHA256
	// MAC, the OpenSSL 3 default and readable by .NET (Technitium).
	PFXModern2023 PFXProfile = "modern2023"
	// PFXLegacyDES is PBE-SHA1-3DES with an HMAC-SHA1 MAC, for old consumers.
	PFXLegacyDES PFXProfile = "legacy-des"
)

// MaxPFXPasswordLen matches Technitium's limit (DnsWebService.cs,
// SetWebServiceTlsCertificate).
const MaxPFXPasswordLen = 255

// ParsePFXProfile validates a profile name; empty means the default.
func ParsePFXProfile(s string) (PFXProfile, error) {
	switch PFXProfile(s) {
	case "", PFXModern2023:
		return PFXModern2023, nil
	case PFXLegacyDES:
		return PFXLegacyDES, nil
	}
	return "", fmt.Errorf("unknown PFX profile %q (use %q or %q)", s, PFXModern2023, PFXLegacyDES)
}

// EncodePFX writes key, leaf and chain into a password-protected PKCS#12 file.
// The encoder is referenced explicitly (not pkcs12.Modern) so a library
// default change cannot silently alter compatibility.
func EncodePFX(key crypto.Signer, leaf *x509.Certificate, chain []*x509.Certificate, password secret.Value, profile PFXProfile) ([]byte, error) {
	if password.IsZero() {
		return nil, errors.New("PFX password must not be empty")
	}
	if password.Len() > MaxPFXPasswordLen {
		return nil, fmt.Errorf("PFX password longer than %d bytes", MaxPFXPasswordLen)
	}
	var enc *pkcs12.Encoder
	switch profile {
	case PFXModern2023, "":
		enc = pkcs12.Modern2023
	case PFXLegacyDES:
		enc = pkcs12.LegacyDES
	default:
		return nil, fmt.Errorf("unknown PFX profile %q", profile)
	}
	data, err := enc.Encode(key, leaf, chain, password.Reveal())
	if err != nil {
		return nil, fmt.Errorf("encode PFX: %w", err)
	}
	return data, nil
}

// DecodePFX decodes a PKCS#12 file. It is used to validate every PFX we write
// before it is deployed, and to import existing v1 files.
func DecodePFX(data []byte, password secret.Value) (crypto.Signer, *x509.Certificate, []*x509.Certificate, error) {
	if len(data) > MaxPEMInput {
		return nil, nil, nil, fmt.Errorf("PFX too large (%d bytes)", len(data))
	}
	k, leaf, chain, err := pkcs12.DecodeChain(data, password.Reveal())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode PFX: %w", err)
	}
	signer, err := asSigner(k)
	if err != nil {
		return nil, nil, nil, err
	}
	return signer, leaf, chain, nil
}
