// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package formats

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/secret"
)

func testCert(t *testing.T, key crypto.Signer, isCA bool, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPrivateKeyRoundTrip(t *testing.T) {
	ec := ecKey(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []crypto.Signer{ec, rk} {
		p, err := EncodePrivateKeyPEM(k)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(p, []byte("BEGIN PRIVATE KEY")) {
			t.Fatal("expected PKCS#8 PEM")
		}
		got, err := ParsePrivateKeyPEM(p)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(k.Public()) {
			t.Fatal("parsed key differs")
		}
	}
}

func TestParsePrivateKeyAcceptsSEC1AndPKCS1(t *testing.T) {
	ec := ecKey(t)
	sec1, _ := x509.MarshalECPrivateKey(ec)
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})
	in := append(params, pem.EncodeToMemory(&pem.Block{Type: BlockECPrivateKey, Bytes: sec1})...)
	if _, err := ParsePrivateKeyPEM(in); err != nil {
		t.Fatalf("SEC1 with EC PARAMETERS: %v", err)
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	pk1 := pem.EncodeToMemory(&pem.Block{Type: BlockRSAKey, Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	if _, err := ParsePrivateKeyPEM(pk1); err != nil {
		t.Fatalf("PKCS#1: %v", err)
	}
}

func TestParsePrivateKeyRejects(t *testing.T) {
	k1, _ := EncodePrivateKeyPEM(ecKey(t))
	k2, _ := EncodePrivateKeyPEM(ecKey(t))
	cert := EncodeCertificatesPEM(testCert(t, ecKey(t), false, nil, nil))
	encrypted := []byte("-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00000000000000000000000000000000\n\nAAAA\n-----END EC PRIVATE KEY-----\n")
	cases := map[string][]byte{
		"empty":           {},
		"two keys":        append(append([]byte{}, k1...), k2...),
		"cert only":       cert,
		"garbage prefix":  append([]byte("hello\n"), k1...),
		"garbage suffix":  append(append([]byte{}, k1...), []byte("trailing")...),
		"encrypted pem":   encrypted,
		"pkcs8 encrypted": pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"truncated":       k1[:len(k1)/2],
		"bad der":         pem.EncodeToMemory(&pem.Block{Type: BlockPrivateKey, Bytes: []byte("not der")}),
	}
	for name, in := range cases {
		if _, err := ParsePrivateKeyPEM(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := ParsePrivateKeyPEM(encrypted); !errors.Is(err, ErrEncryptedKey) {
		t.Errorf("encrypted PEM should return ErrEncryptedKey, got %v", err)
	}
}

func TestParseCertificates(t *testing.T) {
	root := ecKey(t)
	rc := testCert(t, root, true, nil, nil)
	leaf := testCert(t, ecKey(t), false, rc, root)
	both := EncodeCertificatesPEM(leaf, rc)
	certs, err := ParseCertificatesPEM(both)
	if err != nil || len(certs) != 2 || !certs[0].Equal(leaf) || !certs[1].Equal(rc) {
		t.Fatalf("order/contents wrong: %v", err)
	}
	if _, err := ParseCertificate(both); err == nil {
		t.Fatal("ParseCertificate must reject two certificates")
	}
	one, err := ParseCertificate(rc.Raw)
	if err != nil || !one.Equal(rc) {
		t.Fatalf("DER parse: %v", err)
	}
	keyPEM, _ := EncodePrivateKeyPEM(root)
	if _, err := ParseCertificatesPEM(append(append([]byte{}, both...), keyPEM...)); err == nil {
		t.Fatal("a private key block inside a certificate file must be rejected")
	}
	var many []byte
	for i := 0; i < MaxChainCertificates+1; i++ {
		many = append(many, EncodeCertificatesPEM(rc)...)
	}
	if _, err := ParseCertificatesPEM(many); err == nil {
		t.Fatal("too many certificates must be rejected")
	}
	if _, err := ParseCertificate(make([]byte, MaxPEMInput+1)); err == nil {
		t.Fatal("oversize input must be rejected")
	}
}

func TestBundleLayouts(t *testing.T) {
	rk := ecKey(t)
	rc := testCert(t, rk, true, nil, nil)
	lk := ecKey(t)
	leaf := testCert(t, lk, false, rc, rk)

	legacy, err := LegacyServerPEM(leaf, lk)
	if err != nil {
		t.Fatal(err)
	}
	// v1 order: certificate first, then key.
	ci := bytes.Index(legacy, []byte("BEGIN CERTIFICATE"))
	ki := bytes.Index(legacy, []byte("BEGIN PRIVATE KEY"))
	if ci < 0 || ki < 0 || ci > ki {
		t.Fatal("legacy server.pem must be cert then key")
	}

	b, err := BundlePEM(leaf, []*x509.Certificate{rc}, lk)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), "BEGIN CERTIFICATE") != 2 {
		t.Fatal("bundle must contain leaf and chain")
	}
	first, _ := pem.Decode(b)
	if first == nil || !bytes.Equal(first.Bytes, leaf.Raw) {
		t.Fatal("leaf must be the first block in the bundle")
	}
}

func TestPFXRoundTrip(t *testing.T) {
	rk := ecKey(t)
	rc := testCert(t, rk, true, nil, nil)
	lk := ecKey(t)
	leaf := testCert(t, lk, false, rc, rk)
	pass, _ := secret.Random(32)

	for _, prof := range []PFXProfile{PFXModern2023, PFXLegacyDES} {
		data, err := EncodePFX(lk, leaf, []*x509.Certificate{rc}, pass, prof)
		if err != nil {
			t.Fatalf("%s: %v", prof, err)
		}
		k, l, chain, err := DecodePFX(data, pass)
		if err != nil {
			t.Fatalf("%s decode: %v", prof, err)
		}
		if !l.Equal(leaf) || len(chain) != 1 || !chain[0].Equal(rc) {
			t.Fatalf("%s: wrong certificates", prof)
		}
		if !k.Public().(*ecdsa.PublicKey).Equal(lk.Public()) {
			t.Fatalf("%s: wrong key", prof)
		}
		if _, _, _, err := DecodePFX(data, secret.FromString("wrong")); err == nil {
			t.Fatalf("%s: wrong password accepted", prof)
		}
	}
	if _, err := EncodePFX(lk, leaf, nil, secret.Value{}, PFXModern2023); err == nil {
		t.Fatal("empty password must be rejected")
	}
	if _, err := EncodePFX(lk, leaf, nil, secret.FromString(strings.Repeat("a", 256)), PFXModern2023); err == nil {
		t.Fatal("password over 255 bytes must be rejected (Technitium limit)")
	}
	if _, err := ParsePFXProfile("modern2026"); err == nil {
		t.Fatal("Modern2026 must not be selectable (PBMAC1 not supported by .NET)")
	}
}
