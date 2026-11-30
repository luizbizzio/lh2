// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

// These tests use the OpenSSL command-line tool as an independent relying
// party and to reproduce v1's exact certificate commands. They run only when
// LOCAL_HTTPS_TEST_OPENSSL=1 (CI sets it on Linux). Local HTTPS itself never
// executes OpenSSL.

import (
	"crypto/x509"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/secret"
)

func requireOpenSSL(t *testing.T) string {
	t.Helper()
	if os.Getenv("LOCAL_HTTPS_TEST_OPENSSL") != "1" {
		t.Skip("set LOCAL_HTTPS_TEST_OPENSSL=1 to run OpenSSL relying-party tests")
	}
	p, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("LOCAL_HTTPS_TEST_OPENSSL=1 but openssl not found: %v", err)
	}
	return p
}

func runOpenSSL(t *testing.T, bin, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func writePEM(t *testing.T, dir, name string, certs ...*x509.Certificate) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, formats.EncodeCertificatesPEM(certs...), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestOpenSSLVerifiesNewHierarchy(t *testing.T) {
	bin := requireOpenSSL(t)
	dir := t.TempDir()
	h := newHierarchy(t, defaultTestScope())
	now := time.Now()
	leaf, err := h.issuer.IssueLeaf(h.leafKey.Public(), LeafRequest{
		DNSNames: []string{"pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00::10")},
		Now: now, Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, dir, "root.pem", h.root)
	writePEM(t, dir, "inter.pem", h.inter)
	writePEM(t, dir, "leaf.pem", leaf)
	for _, extra := range [][]string{
		{"-verify_hostname", "pi.hole"},
		{"-verify_ip", "192.168.1.10"},
		{"-verify_ip", "fd00::10"},
	} {
		args := append([]string{"verify", "-CAfile", "root.pem", "-untrusted", "inter.pem", "-purpose", "sslserver"}, extra...)
		args = append(args, "leaf.pem")
		out, err := runOpenSSL(t, bin, dir, args...)
		if err != nil || !strings.Contains(out, "leaf.pem: OK") {
			t.Errorf("openssl verify %v: %v\n%s", extra, err, out)
		}
	}
}

func TestOpenSSLEnforcesNameConstraints(t *testing.T) {
	bin := requireOpenSSL(t)
	dir := t.TempDir()
	h := newHierarchy(t, defaultTestScope())
	writePEM(t, dir, "root.pem", h.root)
	writePEM(t, dir, "inter.pem", h.inter)
	cases := map[string]*x509.Certificate{
		"dns.pem":  rogueLeaf(t, h, []string{"bank.example.com"}, nil),
		"ip4.pem":  rogueLeaf(t, h, nil, []net.IP{net.ParseIP("8.8.8.8")}),
		"ip6.pem":  rogueLeaf(t, h, nil, []net.IP{net.ParseIP("2001:db8::1")}),
		"good.pem": rogueLeaf(t, h, []string{"pi.hole"}, nil),
	}
	for name, c := range cases {
		writePEM(t, dir, name, c)
		// The rogue leaves are valid relative to testNow; verify at that time.
		out, err := runOpenSSL(t, bin, dir, "verify", "-attime", "1796040000", "-CAfile", "root.pem", "-untrusted", "inter.pem", name)
		if name == "good.pem" {
			if err != nil || !strings.Contains(out, ": OK") {
				t.Errorf("in-scope control rejected: %v\n%s", err, out)
			}
			continue
		}
		if err == nil || !strings.Contains(out, "permitted subtree violation") {
			t.Errorf("%s: expected 'permitted subtree violation', got err=%v\n%s", name, err, out)
		}
	}
}

// v1 configuration, verbatim from local-https.sh:1118-1132 and 1169-1186.
const v1CAConfig = `[ req ]
distinguished_name = req_distinguished_name
prompt = no
x509_extensions = v3_ca

[ req_distinguished_name ]
CN = Local Server Root CA

[ v3_ca ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
`

const v1ServerConfig = `[ req ]
distinguished_name  = req_distinguished_name
req_extensions      = v3_req
prompt = no

[ req_distinguished_name ]
CN = raspberrypi

[ v3_req ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[ alt_names ]
DNS.1 = raspberrypi
DNS.2 = pi.hole
IP.1 = 192.168.1.10
`

// TestOpenSSLV1Import reproduces a v1 installation with v1's own OpenSSL
// commands, then checks that Local HTTPS 2.0 imports it without changing the
// root, issues leaves OpenSSL accepts, and reads v1's PFX.
func TestOpenSSLV1Import(t *testing.T) {
	bin := requireOpenSSL(t)
	dir := t.TempDir()
	must := func(args ...string) string {
		t.Helper()
		out, err := runOpenSSL(t, bin, dir, args...)
		if err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
		return out
	}
	if err := os.WriteFile(filepath.Join(dir, "ca-openssl.cnf"), []byte(v1CAConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server-openssl.cnf"), []byte(v1ServerConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	must("genpkey", "-algorithm", "EC", "-out", "rootCA.key", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve")
	must("req", "-x509", "-new", "-key", "rootCA.key", "-out", "rootCA.crt", "-days", "3650", "-sha256", "-config", "ca-openssl.cnf")
	must("genpkey", "-algorithm", "EC", "-out", "server.key", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve")
	must("req", "-new", "-key", "server.key", "-out", "server.csr", "-config", "server-openssl.cnf")
	must("x509", "-req", "-in", "server.csr", "-CA", "rootCA.crt", "-CAkey", "rootCA.key", "-CAserial", "rootCA.srl", "-CAcreateserial", "-out", "server.crt", "-days", "40", "-sha256", "-extfile", "server-openssl.cnf", "-extensions", "v3_req")
	must("pkcs12", "-export", "-out", "server.pfx", "-inkey", "server.key", "-in", "server.crt", "-certfile", "rootCA.crt", "-passout", "pass:v1-test-password")

	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	root, err := formats.ParseCertificate(read("rootCA.crt"))
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := formats.ParsePrivateKeyPEM(read("rootCA.key"))
	if err != nil {
		t.Fatalf("v1 root key (PKCS#8 from genpkey) must parse: %v", err)
	}
	if CanIssueIntermediates(root) || !root.MaxPathLenZero {
		t.Fatal("v1 root must be detected as pathlen:0")
	}

	// The fingerprint we store must equal OpenSSL's (v1 state.env format).
	fpOut := must("x509", "-in", "rootCA.crt", "-noout", "-fingerprint", "-sha256")
	if got := strings.TrimSpace(fpOut[strings.Index(fpOut, "=")+1:]); got != FingerprintColon(root) {
		t.Fatalf("fingerprint mismatch: openssl %s, ours %s", got, FingerprintColon(root))
	}

	// The existing v1 server certificate verifies under Go.
	v1Leaf, err := formats.ParseCertificate(read("server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyServerChain(v1Leaf, nil, root, time.Now(), "pi.hole"); err != nil {
		t.Fatalf("existing v1 leaf should verify: %v", err)
	}

	// v1's PFX (OpenSSL default algorithms) decodes.
	_, pfxLeaf, pfxChain, err := formats.DecodePFX(read("server.pfx"), secret.FromString("v1-test-password"))
	if err != nil || !pfxLeaf.Equal(v1Leaf) || len(pfxChain) != 1 || !pfxChain[0].Equal(root) {
		t.Fatalf("v1 PFX import failed: %v", err)
	}

	// A 2.0 leaf from the imported root verifies under OpenSSL.
	is, err := NewLegacyRootIssuer(root, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	lk, _ := GenerateKey(KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), LeafRequest{CommonName: "raspberrypi", DNSNames: []string{"raspberrypi", "pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("192.168.1.10")}, Now: time.Now(), Validity: 40 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, dir, "v2leaf.pem", leaf)
	out := must("verify", "-CAfile", "rootCA.crt", "-purpose", "sslserver", "-verify_hostname", "pi.hole", "v2leaf.pem")
	if !strings.Contains(out, "v2leaf.pem: OK") {
		t.Fatalf("openssl rejected the 2.0 leaf:\n%s", out)
	}

	// A 2.0 PFX (Modern2023) decodes with OpenSSL.
	pass := secret.FromString("v2-test-password")
	pfx, err := formats.EncodePFX(lk, leaf, is.Served, pass, formats.PFXModern2023)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "v2.pfx"), pfx, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runOpenSSL(t, bin, dir, "pkcs12", "-in", "v2.pfx", "-passin", "pass:v2-test-password", "-nokeys", "-out", "v2pfx-certs.pem"); err != nil {
		t.Fatalf("openssl could not read our PFX: %v\n%s", err, out)
	}
	certs, err := formats.ParseCertificatesPEM(stripBagAttributes(read("v2pfx-certs.pem")))
	if err != nil || len(certs) != 2 {
		t.Fatalf("PFX should contain leaf and root: %v", err)
	}
}

// stripBagAttributes removes the "Bag Attributes" text OpenSSL prints before
// each PEM block so the strict parser can read the output.
func stripBagAttributes(b []byte) []byte {
	var out []string
	in := false
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "-----BEGIN ") {
			in = true
		}
		if in {
			out = append(out, line)
		}
		if strings.HasPrefix(line, "-----END ") {
			in = false
		}
	}
	return []byte(strings.Join(out, "\n") + "\n")
}
