// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/pki"
)

func testRootAndLeaf(t *testing.T) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now()
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	root, err := pki.CreateRoot(rk, pki.RootParams{CommonName: "r", Now: now, Validity: time.Hour, MaxPathLen: 0})
	if err != nil {
		t.Fatal(err)
	}
	is, _ := pki.NewLegacyRootIssuer(root, rk)
	lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"},
		IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Now: now, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return root, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: lk, Leaf: leaf}
}

// TestServingVerifiesTheChain guards CodeQL go/disabled-certificate-check
// (alert #4): FTL's own restart is recognised only through a handshake
// verified against the root and name, never by an unverified fingerprint.
func TestServingVerifiesTheChain(t *testing.T) {
	root, cert := testRootAndLeaf(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _ = c.(*tls.Conn).Handshake(); c.Close() }(c)
		}
	}()
	addrs := []string{ln.Addr().String()}
	sum := sha256.Sum256(cert.Leaf.Raw)
	want := hex.EncodeToString(sum[:])
	ctx := context.Background()

	if !(FTL{ServerName: "pi.hole", Root: root}).serving(ctx, addrs, want) {
		t.Fatal("the expected, verified certificate must be recognised")
	}
	other, _ := testRootAndLeaf(t)
	if (FTL{ServerName: "pi.hole", Root: other}).serving(ctx, addrs, want) {
		t.Fatal("the right fingerprint over a chain that does not verify must not count")
	}
	if (FTL{ServerName: "other.home.arpa", Root: root}).serving(ctx, addrs, want) {
		t.Fatal("a certificate not valid for the expected name must not count")
	}
	if (FTL{ServerName: "pi.hole"}).serving(ctx, addrs, want) {
		t.Fatal("without a root nothing can be verified, so nothing counts")
	}
	if (FTL{ServerName: "pi.hole", Root: root}).serving(ctx, addrs, "00"+want[2:]) {
		t.Fatal("a different certificate must not count")
	}
}
