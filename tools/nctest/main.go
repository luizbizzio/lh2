// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Command nctest serves the certificates used by the real-browser
// name-constraint tests (CI only). It creates a throwaway hierarchy in a
// temporary directory, writes root.pem for the browsers to trust, and
// serves one certificate per port:
//
//	8441 good  in-scope leaf issued through the normal policy
//	8442 ctrl  in-scope leaf signed directly (bypassing the policy)
//	8443 dns   out-of-scope DNS name (bank.example.com)
//	8444 ip4   out-of-scope IPv4 address (127.0.0.2)
//	8445 ip6   out-of-scope IPv6 address (::1)
//
// Ports 8451-8455 serve the same cases under a second intermediate whose
// name constraints are marked non-critical. It also writes ftl-critical.pem
// and ftl-noncritical.pem (leaf, intermediate, key) for the Pi-hole FTL
// compatibility test.
//
// ctrl and the out-of-scope leaves are built identically, so a browser that
// accepts ctrl and rejects the others is enforcing the name constraints.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/pki"
)

func main() {
	out := flag.String("out", "", "directory for root.pem and root.cer")
	flag.Parse()
	if *out == "" {
		log.Fatal("-out is required")
	}
	now := time.Now()
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	root, err := pki.CreateRoot(rk, pki.RootParams{CommonName: "Local HTTPS NC test root", Now: now, Validity: 7 * 24 * time.Hour, MaxPathLen: 1})
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "root.pem"), formats.EncodeCertificatesPEM(root), 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "root.cer"), root.Raw, 0o644); err != nil {
		log.Fatal(err)
	}
	for _, v := range []struct {
		name        string
		nonCritical bool
		base        int
	}{{"critical", false, 8440}, {"noncritical", true, 8450}} {
		serveVariant(*out, root, rk, now, v.name, v.nonCritical, v.base)
	}
	if err := os.WriteFile(filepath.Join(*out, "ready"), []byte("ok"), 0o644); err != nil {
		log.Fatal(err)
	}
	select {}
}

func serveVariant(out string, root *x509.Certificate, rk crypto.Signer, now time.Time, variant string, nonCritical bool, base int) {
	ik, _ := pki.GenerateKey(pki.KeyECDSAP256)
	scope := pki.Scope{DNS: []string{"pi.hole"}, IP: []netip.Prefix{netip.MustParsePrefix("192.168.250.0/24"), netip.MustParsePrefix("fd00:250::/64")}}
	inter, err := pki.CreateIntermediate(root, rk, ik.Public(), pki.IntermediateParams{CommonName: "Local HTTPS NC test intermediate (" + variant + ")",
		Now: now, Validity: 7 * 24 * time.Hour, Scope: scope, NonCriticalConstraints: nonCritical})
	if err != nil {
		log.Fatal(err)
	}
	is, err := pki.NewIntermediateIssuer(inter, ik, root)
	if err != nil {
		log.Fatal(err)
	}
	leafKey, _ := pki.GenerateKey(pki.KeyECDSAP256)
	good, err := is.IssueLeaf(leafKey.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"},
		IPAddresses: []netip.Addr{netip.MustParseAddr("192.168.250.1"), netip.MustParseAddr("fd00:250::1")}, Now: now, Validity: 24 * time.Hour})
	if err != nil {
		log.Fatal(err)
	}
	bundle, err := formats.BundlePEM(good, []*x509.Certificate{inter}, leafKey)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "ftl-"+variant+".pem"), bundle, 0o644); err != nil {
		log.Fatal(err)
	}
	bypass := func(dns []string, ips []net.IP) *x509.Certificate {
		serial, _ := pki.NewSerial()
		ski, _ := pki.SubjectKeyID(leafKey.Public())
		cn := ""
		if len(dns) > 0 {
			cn = dns[0]
		} else {
			cn = ips[0].String()
		}
		tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true, DNSNames: dns, IPAddresses: ips, SubjectKeyId: ski}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, leafKey.Public(), ik)
		if err != nil {
			log.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	cases := []struct {
		name, host string
		port       int
		cert       *x509.Certificate
	}{
		{"good", "0.0.0.0", base + 1, good},
		{"ctrl", "0.0.0.0", base + 2, bypass([]string{"pi.hole"}, []net.IP{net.ParseIP("192.168.250.1")})},
		{"dns", "0.0.0.0", base + 3, bypass([]string{"bank.example.com"}, nil)},
		{"ip4", "127.0.0.2", base + 4, bypass(nil, []net.IP{net.ParseIP("127.0.0.2")})},
		{"ip6", "::1", base + 5, bypass(nil, []net.IP{net.ParseIP("::1")})},
	}
	for _, c := range cases {
		c := c
		addr := net.JoinHostPort(c.host, fmt.Sprint(c.port))
		tc := tls.Certificate{Certificate: [][]byte{c.cert.Raw, inter.Raw}, PrivateKey: crypto.Signer(leafKey)}
		ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{tc}})
		if err != nil {
			log.Printf("%s/%s: listen %s: %v (case skipped)", variant, c.name, addr, err)
			continue
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, "ok-%s", c.name)
		}), ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		log.Printf("%s/%s listening on %s", variant, c.name, addr)
	}
}
