// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
)

// TestSelftestServer checks the device self-test with Go's verifier, which
// enforces name constraints: the in-scope pages verify, the out-of-scope
// ones fail only because of the constraints, in both modes.
func TestSelftestServer(t *testing.T) {
	host := netip.MustParseAddr("127.0.0.1")
	st, err := newSelftest(host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if st.Root.NotAfter.Sub(st.Root.NotBefore) > 26*time.Hour || !strings.Contains(st.Root.Subject.CommonName, "DELETE AFTER TESTING") {
		t.Fatalf("the test root must be short-lived and clearly labelled: %s", st.Root.Subject.CommonName)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- st.serve(ctx, host, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Skipf("self-test ports unavailable on this machine: %v", err)
	}

	resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(selftestPort) + "/root.crt")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	root, err := formats.ParseCertificate(b)
	if err != nil || !root.Equal(st.Root) {
		t.Fatalf("root download: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	for _, c := range st.Cases {
		conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(c.Port), &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
		if conn != nil {
			conn.Close()
		}
		inter := c.chain.Certificate[1]
		ic, _ := x509.ParseCertificate(inter)
		if ic.PermittedDNSDomainsCritical != (c.Mode == "strict") {
			t.Fatalf("%s: criticality does not match the mode", c.Name)
		}
		switch c.Expect {
		case "loads":
			if err != nil {
				t.Fatalf("%s must verify: %v", c.Name, err)
			}
		default:
			var ce x509.CertificateInvalidError
			if err == nil || !strings.Contains(err.Error(), "not authorized") && !asCertInvalid(err, &ce) {
				t.Fatalf("%s must fail on the name constraints, got %v", c.Name, err)
			}
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func asCertInvalid(err error, ce *x509.CertificateInvalidError) bool {
	for e := err; e != nil; {
		if v, ok := e.(x509.CertificateInvalidError); ok {
			*ce = v
			return v.Reason == x509.CANotAuthorizedForThisName
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}
