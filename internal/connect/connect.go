// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package connect builds and reads /connect links (ADR 0008). A link
// carries only the PUBLIC Root CA certificate, in the URL fragment (which
// browsers never send to the server):
//
//	https://local-https.luizbizzio.com/connect#v=1&ca=<base64url DER>
//
// The same code runs in the CLI and, compiled to WebAssembly, in the
// /connect page, so the browser uses Go's crypto/x509 instead of a custom
// parser. Nothing here performs I/O.
package connect

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// MaxDER bounds the certificate size in a link or an imported file.
const MaxDER = 4096

// Version is the link format version.
const Version = "1"

// Errors shown by the page; they never include input bytes.
var (
	ErrFormat      = errors.New("this is not a Local HTTPS /connect link")
	ErrTooLarge    = errors.New("the certificate is larger than a Root CA certificate should be")
	ErrNotCert     = errors.New("the data is not a single X.509 certificate")
	ErrNotRoot     = errors.New("this certificate is not a self-signed Root CA (CA:TRUE, keyCertSign, valid self-signature)")
	ErrPrivateKey  = errors.New("the data contains a private key; never share a private key. Only the public Root CA certificate belongs here")
	ErrNotYetValid = errors.New("this Root CA is not valid yet (check the clock on this device)")
	ErrExpired     = errors.New("this Root CA has expired")
)

// Link returns base + "#v=1&ca=" + base64url(DER) for a root certificate.
func Link(base string, root *x509.Certificate) (string, error) {
	if err := checkRoot(root); err != nil {
		return "", err
	}
	if len(root.Raw) > MaxDER {
		return "", ErrTooLarge
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Fragment != "" || u.RawQuery != "" {
		return "", fmt.Errorf("invalid /connect base URL %q", base)
	}
	return base + "#v=" + Version + "&ca=" + base64.RawURLEncoding.EncodeToString(root.Raw), nil
}

// Result is what the page shows and offers for download.
type Result struct {
	Subject      string
	Organization string
	NotBefore    time.Time
	NotAfter     time.Time
	// SHA256 is the fingerprint over the DER, colon-separated upper-case
	// hex: the value operating systems display.
	SHA256 string
	DER    []byte
	PEM    []byte
	// Mobileconfig is an UNSIGNED iOS/macOS profile with only a
	// com.apple.security.root payload.
	Mobileconfig []byte
}

// ParseFragment reads the fragment of a /connect link ("#v=1&ca=..." with
// or without the "#") and validates the certificate at time now.
func ParseFragment(fragment string, now time.Time) (*Result, error) {
	f := strings.TrimPrefix(fragment, "#")
	if len(f) > 2*MaxDER {
		return nil, ErrTooLarge
	}
	var v, ca string
	seen := map[string]bool{}
	for _, part := range strings.Split(f, "&") {
		k, val, ok := strings.Cut(part, "=")
		if !ok || seen[k] {
			return nil, ErrFormat
		}
		seen[k] = true
		switch k {
		case "v":
			v = val
		case "ca":
			ca = val
		default:
			return nil, ErrFormat
		}
	}
	if v != Version || ca == "" {
		return nil, ErrFormat
	}
	der, err := base64.RawURLEncoding.DecodeString(ca)
	if err != nil {
		return nil, ErrFormat
	}
	return parseDER(der, now)
}

// ParseFile reads an imported file: one PEM CERTIFICATE block (and nothing
// else) or raw DER.
func ParseFile(data []byte, now time.Time) (*Result, error) {
	if len(data) > 4*MaxDER {
		return nil, ErrTooLarge
	}
	if bytes.Contains(data, []byte("-----BEGIN")) && bytes.Contains(data, []byte("PRIVATE KEY")) {
		return nil, ErrPrivateKey
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		blk, rest := pem.Decode(trimmed)
		if blk == nil || blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, ErrNotCert
		}
		return parseDER(blk.Bytes, now)
	}
	return parseDER(data, now)
}

func parseDER(der []byte, now time.Time) (*Result, error) {
	if len(der) > MaxDER {
		return nil, ErrTooLarge
	}
	if _, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return nil, ErrPrivateKey
	}
	if _, err := x509.ParseECPrivateKey(der); err == nil {
		return nil, ErrPrivateKey
	}
	if _, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return nil, ErrPrivateKey
	}
	// ParseCertificate rejects trailing data, so this is exactly one.
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrNotCert
	}
	if err := checkRoot(c); err != nil {
		return nil, err
	}
	switch {
	case now.Before(c.NotBefore):
		return nil, ErrNotYetValid
	case now.After(c.NotAfter):
		return nil, ErrExpired
	}
	sum := sha256.Sum256(c.Raw)
	r := &Result{
		Subject: c.Subject.CommonName, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		SHA256: colon(sum[:]), DER: c.Raw,
		PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}),
	}
	if len(c.Subject.Organization) > 0 {
		r.Organization = c.Subject.Organization[0]
	}
	r.Mobileconfig = Mobileconfig(c)
	return r, nil
}

func checkRoot(c *x509.Certificate) error {
	if c == nil || !c.BasicConstraintsValid || !c.IsCA || c.KeyUsage&x509.KeyUsageCertSign == 0 {
		return ErrNotRoot
	}
	if !bytes.Equal(c.RawSubject, c.RawIssuer) || c.CheckSignatureFrom(c) != nil {
		return ErrNotRoot
	}
	return nil
}

func colon(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	var s strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			s.WriteByte(':')
		}
		s.WriteString(h[i : i+2])
	}
	return s.String()
}

// uuidFrom derives a stable UUID (version 4 layout) from the fingerprint,
// so the same root always produces the same profile.
func uuidFrom(sum []byte, salt byte) string {
	b := make([]byte, 16)
	copy(b, sum[:16])
	b[0] ^= salt
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return strings.ToUpper(h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32])
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// Mobileconfig returns an unsigned configuration profile that installs
// only the root certificate (iOS then asks the user to enable full trust).
func Mobileconfig(c *x509.Certificate) []byte {
	sum := sha256.Sum256(c.Raw)
	name := c.Subject.CommonName
	if name == "" {
		name = "Local HTTPS Root CA"
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>local-https-root.cer</string>
      <key>PayloadContent</key><data>` + base64.StdEncoding.EncodeToString(c.Raw) + `</data>
      <key>PayloadDisplayName</key><string>` + xmlEscape(name) + `</string>
      <key>PayloadIdentifier</key><string>com.luizbizzio.local-https.root.` + strings.ToLower(hex.EncodeToString(sum[:8])) + `</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>` + uuidFrom(sum[:], 1) + `</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key><string>Installs the Local HTTPS Root CA ` + xmlEscape(colon(sum[:])) + `. UNSIGNED profile: compare the fingerprint with your server before installing.</string>
  <key>PayloadDisplayName</key><string>` + xmlEscape(name) + ` (unsigned)</string>
  <key>PayloadIdentifier</key><string>com.luizbizzio.local-https.profile.` + strings.ToLower(hex.EncodeToString(sum[:8])) + `</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>` + uuidFrom(sum[:], 2) + `</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
`)
}
