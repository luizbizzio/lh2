// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLhVerify(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pub := func(k *ecdsa.PrivateKey) []byte {
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	data := []byte(`{"schema": 1}`)
	sum := sha256.Sum256(data)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, sum[:])
	f := write("manifest.json", data)
	s := write("manifest.json.sig", sig)
	good := write("good.pem", pub(k))
	bad := write("other.pem", pub(other))

	var out, errb bytes.Buffer
	if code := run([]string{"-pubkey", bad, "-pubkey", good, "-sig", s, f}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "OK ") {
		t.Fatalf("valid signature: %d %s %s", code, out.String(), errb.String())
	}
	if code := run([]string{"-pubkey", bad, "-sig", s, f}, &out, &errb); code != 1 {
		t.Fatal("a signature from an untrusted key must fail")
	}
	tampered := write("tampered.json", append(data, ' '))
	if code := run([]string{"-pubkey", good, "-sig", s, tampered}, &out, &errb); code != 1 {
		t.Fatal("a modified file must fail")
	}
	if code := run([]string{"-sig", s, f}, &out, &errb); code != 2 {
		t.Fatal("a missing key must be a usage error")
	}
}
