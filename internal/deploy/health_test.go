// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package deploy

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/pki"
)

type pkiSet struct {
	root   *x509.Certificate
	issuer *pki.Issuer
}

func newPKI(t *testing.T) pkiSet {
	t.Helper()
	now := time.Now()
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	root, err := pki.CreateRoot(rk, pki.RootParams{CommonName: "test root", Now: now, Validity: 24 * time.Hour, MaxPathLen: 1})
	if err != nil {
		t.Fatal(err)
	}
	ik, _ := pki.GenerateKey(pki.KeyECDSAP256)
	inter, err := pki.CreateIntermediate(root, rk, ik.Public(), pki.IntermediateParams{CommonName: "test inter", Now: now, Validity: 24 * time.Hour,
		Scope: pki.Scope{DNS: []string{"pi.hole"}, IP: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}})
	if err != nil {
		t.Fatal(err)
	}
	is, err := pki.NewIntermediateIssuer(inter, ik, root)
	if err != nil {
		t.Fatal(err)
	}
	return pkiSet{root: root, issuer: is}
}

func (s pkiSet) leaf(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	k, _ := pki.GenerateKey(pki.KeyECDSAP256)
	c, err := s.issuer.IssueLeaf(k.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Now: time.Now(), Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

// server serves whichever certificate is currently stored in cur.
func server(t *testing.T, cur *atomic.Pointer[tls.Certificate]) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cur.Load(), nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _ = c.(*tls.Conn).Handshake(); c.Close() }(c)
		}
	}()
	return ln.Addr().String()
}

func TestCheckAndWait(t *testing.T) {
	s := newPKI(t)
	oldLeaf, oldKey := s.leaf(t)
	newLeaf, newKey := s.leaf(t)
	var cur atomic.Pointer[tls.Certificate]
	cur.Store(&tls.Certificate{Certificate: [][]byte{oldLeaf.Raw, s.issuer.Cert.Raw}, PrivateKey: oldKey})
	addr := server(t, &cur)
	ctx := context.Background()

	got, err := CheckTLS(ctx, addr, "pi.hole", s.root)
	if err != nil || !got.Equal(oldLeaf) {
		t.Fatalf("CheckTLS: %v", err)
	}
	if _, err := CheckTLS(ctx, addr, "127.0.0.1", s.root); err != nil {
		t.Fatalf("IP identity: %v", err)
	}
	if _, err := CheckTLS(ctx, addr, "other.lan", s.root); err == nil {
		t.Fatal("wrong name must fail verification")
	}
	other := newPKI(t)
	if _, err := CheckTLS(ctx, addr, "pi.hole", other.root); err == nil {
		t.Fatal("untrusted root must fail verification")
	}

	// The service "reloads" after a delay; WaitForCertificate notices.
	go func() {
		time.Sleep(300 * time.Millisecond)
		cur.Store(&tls.Certificate{Certificate: [][]byte{newLeaf.Raw, s.issuer.Cert.Raw}, PrivateKey: newKey})
	}()
	if err := WaitForCertificate(ctx, addr, "pi.hole", s.root, newLeaf, 100*time.Millisecond, 5*time.Second); err != nil {
		t.Fatalf("wait: %v", err)
	}
	err = WaitForCertificate(ctx, addr, "pi.hole", s.root, oldLeaf, 50*time.Millisecond, 300*time.Millisecond)
	if !errors.Is(err, ErrWrongCertificate) {
		t.Fatalf("expected ErrWrongCertificate after timeout, got %v", err)
	}
}

// TestCheckTLSRefusesSelfSigned: a service still on its own self-signed
// certificate (for example Pi-hole FTL before it loads ours) is not healthy.
func TestCheckTLSRefusesSelfSigned(t *testing.T) {
	s := newPKI(t)
	k, _ := pki.GenerateKey(pki.KeyECDSAP256)
	self, err := pki.CreateRoot(k, pki.RootParams{CommonName: "pi.hole", Now: time.Now(), Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	var cur atomic.Pointer[tls.Certificate]
	cur.Store(&tls.Certificate{Certificate: [][]byte{self.Raw}, PrivateKey: k})
	addr := server(t, &cur)
	if _, err := CheckTLS(context.Background(), addr, "pi.hole", s.root); err == nil {
		t.Fatal("a self-signed certificate must fail verification")
	}
}

// TestNoDisabledCertificateChecks guards CodeQL go/disabled-certificate-check
// (alerts #3, #4): product code never turns TLS verification off. The only
// exception is Technitium's explicit, loopback-only opt-in kept from v1
// (LOCAL_HTTPS_TECH_INSECURE_TLS).
func TestNoDisabledCertificateChecks(t *testing.T) {
	allowed := map[string]int{filepath.Join("internal", "integrations", "technitium", "api.go"): 1}
	root := filepath.Join("..", "..")
	found := map[string]int{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if n := strings.Count(string(b), "InsecureSkipVerify"); n > 0 {
			rel, _ := filepath.Rel(root, p)
			found[rel] = n
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for f, n := range found {
		if allowed[f] != n {
			t.Errorf("%s turns TLS verification off (%d occurrences); verify against the local root instead", f, n)
		}
	}
	if len(found) != len(allowed) {
		t.Errorf("unexpected set of files: %v", found)
	}
}
