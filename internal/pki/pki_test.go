// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

type hierarchy struct {
	root     *x509.Certificate
	rootKey  crypto.Signer
	inter    *x509.Certificate
	interKey crypto.Signer
	issuer   *Issuer
	scope    Scope
	leafKey  crypto.Signer
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func newHierarchy(t *testing.T, scope Scope) *hierarchy {
	t.Helper()
	return newHierarchyAt(t, scope, testNow)
}

// testNonCriticalNC runs every test, including the relying-party tests,
// with the name constraints marked non-critical
// (LOCAL_HTTPS_TEST_NC_NONCRITICAL=1; CI runs both variants).
var testNonCriticalNC = os.Getenv("LOCAL_HTTPS_TEST_NC_NONCRITICAL") == "1"

func newHierarchyAt(t *testing.T, scope Scope, testNow time.Time) *hierarchy {
	t.Helper()
	h := &hierarchy{scope: scope}
	var err error
	if h.rootKey, err = GenerateKey(KeyECDSAP256); err != nil {
		t.Fatal(err)
	}
	h.root, err = CreateRoot(h.rootKey, RootParams{CommonName: "Local HTTPS Root CA (test)", Now: testNow, Validity: DefaultRootValidity, MaxPathLen: 1})
	if err != nil {
		t.Fatal(err)
	}
	if h.interKey, err = GenerateKey(KeyECDSAP256); err != nil {
		t.Fatal(err)
	}
	h.inter, err = CreateIntermediate(h.root, h.rootKey, h.interKey.Public(), IntermediateParams{
		CommonName: "Local HTTPS Intermediate CA (test)", Now: testNow, Validity: DefaultIntermediateValidity, Scope: scope,
		NonCriticalConstraints: testNonCriticalNC,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.issuer, err = NewIntermediateIssuer(h.inter, h.interKey, h.root)
	if err != nil {
		t.Fatal(err)
	}
	if h.leafKey, err = GenerateKey(KeyECDSAP256); err != nil {
		t.Fatal(err)
	}
	return h
}

func defaultTestScope() Scope {
	return Scope{
		DNS: []string{"pi.hole", "pihole", "tail1234.ts.net", "home.arpa"},
		IP:  []netip.Prefix{mustPrefix("192.168.0.0/16"), mustPrefix("10.0.0.0/8"), mustPrefix("127.0.0.0/8"), mustPrefix("fc00::/7"), mustPrefix("::1/128")},
	}
}

func TestHierarchyProfile(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	r, i := h.root, h.inter
	if !r.IsCA || r.MaxPathLen != 1 || r.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || !IsSelfSigned(r) {
		t.Fatalf("root profile wrong: %+v", r)
	}
	if len(r.PermittedDNSDomains) != 0 {
		t.Fatal("the root must not carry name constraints")
	}
	if !i.IsCA || i.MaxPathLen != 0 || !i.MaxPathLenZero || i.PermittedDNSDomainsCritical == testNonCriticalNC {
		t.Fatal("intermediate must be pathlen:0 with name constraints of the requested criticality")
	}
	if len(i.ExtKeyUsage) != 1 || i.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("intermediate must be limited to serverAuth")
	}
	if string(i.AuthorityKeyId) != string(r.SubjectKeyId) || len(r.SubjectKeyId) != 20 {
		t.Fatal("AKI/SKI wrong")
	}
	if !i.NotBefore.Equal(testNow.Add(-Backdate)) {
		t.Fatalf("NotBefore must be backdated one hour, got %s", i.NotBefore)
	}
}

func issue(t *testing.T, h *hierarchy, dns []string, ips []string, validity time.Duration) *x509.Certificate {
	t.Helper()
	var addrs []netip.Addr
	for _, s := range ips {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	leaf, err := h.issuer.IssueLeaf(h.leafKey.Public(), LeafRequest{DNSNames: dns, IPAddresses: addrs, Now: testNow, Validity: validity})
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestLeafProfileAndVerification(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	leaf := issue(t, h, []string{"PiHole", "pi.hole", "pi.hole", "pihole.tail1234.ts.net"}, []string{"192.168.1.10", "fd00::10", "::ffff:10.0.0.5"}, 30*24*time.Hour)

	if leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("leaf profile wrong")
	}
	if got := strings.Join(leaf.DNSNames, ","); got != "pihole,pi.hole,pihole.tail1234.ts.net" {
		t.Fatalf("DNS SANs must be normalized, de-duplicated and ordered: %s", got)
	}
	if len(leaf.IPAddresses) != 3 || leaf.IPAddresses[2].String() != "10.0.0.5" {
		t.Fatalf("IPv4-mapped address must become IPv4: %v", leaf.IPAddresses)
	}
	if leaf.Subject.CommonName != "pihole" {
		t.Fatalf("CN should default to the first DNS name, got %q", leaf.Subject.CommonName)
	}
	if !leaf.NotAfter.Equal(testNow.Add(30 * 24 * time.Hour)) {
		t.Fatalf("NotAfter = %s", leaf.NotAfter)
	}
	for _, name := range []string{"pi.hole", "pihole", "pihole.tail1234.ts.net", "192.168.1.10", "fd00::10", "10.0.0.5"} {
		if err := VerifyServerChain(leaf, h.issuer.Served, h.root, testNow, name); err != nil {
			t.Errorf("verify %s: %v", name, err)
		}
	}
	if err := VerifyServerChain(leaf, h.issuer.Served, h.root, testNow, "other.lan"); err == nil {
		t.Error("name absent from SANs must not verify")
	}
	other := newHierarchy(t, defaultTestScope())
	if err := VerifyServerChain(leaf, h.issuer.Served, other.root, testNow, "pi.hole"); err == nil {
		t.Error("leaf must not verify against a different root")
	}
}

func TestPolicyRejectsOutOfScope(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	cases := []LeafRequest{
		{DNSNames: []string{"example.com"}},
		{DNSNames: []string{"pi.hole.evil.com"}},
		{DNSNames: []string{"notpi.hole"}},
		{IPAddresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}},
		{IPAddresses: []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
		{CommonName: "example.com", DNSNames: []string{"pi.hole"}},
	}
	for _, c := range cases {
		c.Now, c.Validity = testNow, 24*time.Hour
		if _, err := h.issuer.IssueLeaf(h.leafKey.Public(), c); err == nil {
			t.Errorf("issued out-of-scope certificate for %+v", c)
		}
	}
}

// rogueLeaf signs directly with x509.CreateCertificate, bypassing the issuance
// policy, to prove relying parties enforce the intermediate's constraints.
func rogueLeaf(t *testing.T, h *hierarchy, dns []string, ips []net.IP) *x509.Certificate {
	t.Helper()
	return rogueLeafAt(t, h, dns, ips, testNow)
}

func rogueLeafAt(t *testing.T, h *hierarchy, dns []string, ips []net.IP, testNow time.Time) *x509.Certificate {
	t.Helper()
	// Identical to a policy-issued leaf (SKI, CN = first SAN, KU/EKU,
	// validity) except for the names, so a relying party's rejection can be
	// attributed to the names alone.
	serial, _ := NewSerial()
	ski, _ := SubjectKeyID(h.leafKey.Public())
	cn := ""
	if len(dns) > 0 {
		cn = dns[0]
	} else if len(ips) > 0 {
		cn = ips[0].String()
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    testNow.Add(-Backdate), NotAfter: testNow.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: dns, IPAddresses: ips, SubjectKeyId: ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, h.inter, h.leafKey.Public(), h.interKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestNameConstraintsEnforcedByGoVerifier(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	check := func(name string, dns []string, ips []net.IP, verifyName string, wantOK bool) {
		t.Helper()
		leaf := rogueLeaf(t, h, dns, ips)
		err := VerifyServerChain(leaf, h.issuer.Served, h.root, testNow, verifyName)
		if wantOK && err != nil {
			t.Errorf("%s: in-scope control rejected: %v", name, err)
		}
		if !wantOK {
			var inv x509.CertificateInvalidError
			if err == nil || !errors.As(err, &inv) || inv.Reason != x509.CANotAuthorizedForThisName {
				t.Errorf("%s: expected name-constraint rejection, got %v", name, err)
			}
		}
	}
	check("public dns", []string{"bank.example.com"}, nil, "bank.example.com", false)
	check("public ipv4", nil, []net.IP{net.ParseIP("8.8.8.8")}, "8.8.8.8", false)
	check("public ipv6", nil, []net.IP{net.ParseIP("2001:db8::1")}, "2001:db8::1", false)
	check("mixed in/out", []string{"pi.hole", "evil.com"}, nil, "pi.hole", false)
	check("in-scope dns", []string{"pi.hole"}, nil, "pi.hole", true)
	check("in-scope single label", []string{"pihole"}, nil, "pihole", true)
	check("in-scope subdomain", []string{"nas.home.arpa"}, nil, "nas.home.arpa", true)
	check("in-scope ula", nil, []net.IP{net.ParseIP("fd12::1")}, "fd12::1", true)
}

func TestEmptyIPScopeExcludesAllAddresses(t *testing.T) {
	h := newHierarchy(t, Scope{DNS: []string{"pi.hole"}})
	if len(h.inter.ExcludedIPRanges) != 2 {
		t.Fatal("an empty IP scope must exclude 0.0.0.0/0 and ::/0")
	}
	leaf := rogueLeaf(t, h, []string{"pi.hole"}, []net.IP{net.ParseIP("192.168.1.1")})
	if err := VerifyServerChain(leaf, h.issuer.Served, h.root, testNow, "pi.hole"); err == nil {
		t.Fatal("IP SAN must be rejected when the scope has no IP prefixes")
	}
	if _, err := (Scope{}).Normalize(); err == nil {
		t.Fatal("a scope without DNS names must be refused (it would be unconstrained)")
	}
}

func TestChildNeverOutlivesIssuer(t *testing.T) {
	rootKey, _ := GenerateKey(KeyECDSAP256)
	root, err := CreateRoot(rootKey, RootParams{CommonName: "r", Now: testNow, Validity: 20 * 24 * time.Hour, MaxPathLen: 1})
	if err != nil {
		t.Fatal(err)
	}
	ik, _ := GenerateKey(KeyECDSAP256)
	inter, err := CreateIntermediate(root, rootKey, ik.Public(), IntermediateParams{CommonName: "i", Now: testNow, Validity: 365 * 24 * time.Hour, Scope: defaultTestScope()})
	if err != nil {
		t.Fatal(err)
	}
	if !inter.NotAfter.Equal(root.NotAfter) {
		t.Fatal("intermediate must be clamped to the root's expiry")
	}
	is, _ := NewIntermediateIssuer(inter, ik, root)
	lk, _ := GenerateKey(KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), LeafRequest{DNSNames: []string{"pi.hole"}, Now: testNow, Validity: 90 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if leaf.NotAfter.After(inter.NotAfter) {
		t.Fatal("leaf outlives its issuer")
	}
	if _, err := is.IssueLeaf(lk.Public(), LeafRequest{DNSNames: []string{"pi.hole"}, Now: root.NotAfter.Add(time.Minute), Validity: time.Hour}); err == nil {
		t.Fatal("an expired issuer must not issue")
	}
}

// v1-like root: CA:TRUE, pathlen:0 (local-https.sh:1128).
func legacyRoot(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	k, _ := GenerateKey(KeyECDSAP256)
	r, err := CreateRoot(k, RootParams{CommonName: "Local Server Root CA", Now: testNow, Validity: 3650 * 24 * time.Hour, MaxPathLen: 0})
	if err != nil {
		t.Fatal(err)
	}
	return r, k
}

func TestLegacyRootDirectIssuance(t *testing.T) {
	root, rk := legacyRoot(t)
	if CanIssueIntermediates(root) {
		t.Fatal("pathlen:0 root must not be able to issue intermediates")
	}
	ik, _ := GenerateKey(KeyECDSAP256)
	if _, err := CreateIntermediate(root, rk, ik.Public(), IntermediateParams{CommonName: "i", Now: testNow, Validity: time.Hour, Scope: defaultTestScope()}); err == nil {
		t.Fatal("CreateIntermediate must refuse a pathlen:0 root")
	}
	// Even if an intermediate were forced under it, verifiers reject the chain.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "forced"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, root, ik.Public(), rk)
	forced, _ := x509.ParseCertificate(der)
	fh := &hierarchy{root: root, inter: forced, interKey: ik, leafKey: ik}
	if err := VerifyServerChain(rogueLeaf(t, fh, []string{"pi.hole"}, nil), []*x509.Certificate{forced}, root, testNow, "pi.hole"); err == nil {
		t.Fatal("chain through a pathlen:0 root must not verify")
	}

	is, err := NewLegacyRootIssuer(root, rk)
	if err != nil {
		t.Fatal(err)
	}
	lk, _ := GenerateKey(KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), LeafRequest{CommonName: "raspberrypi", DNSNames: []string{"raspberrypi", "pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("203.0.113.7")}, Now: testNow, Validity: 40 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "raspberrypi" || !leaf.NotAfter.Equal(testNow.Add(40*24*time.Hour)) {
		t.Fatal("legacy leaf must keep v1 CN and 40-day validity")
	}
	if len(is.Served) != 1 || !is.Served[0].Equal(root) {
		t.Fatal("legacy chain must carry the root, like v1's PFX")
	}
}

func TestRSALeafKeyUsage(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	leaf, err := h.issuer.IssueLeaf(rk.Public(), LeafRequest{DNSNames: []string{"pi.hole"}, Now: testNow, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Fatal("RSA leaves need keyEncipherment for TLS 1.2 RSA key exchange")
	}
}

func TestIssuerKeyMismatch(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	other, _ := GenerateKey(KeyECDSAP256)
	if _, err := NewIntermediateIssuer(h.inter, other, h.root); err == nil {
		t.Fatal("mismatched intermediate key accepted")
	}
	if _, err := NewLegacyRootIssuer(h.root, other); err == nil {
		t.Fatal("mismatched root key accepted")
	}
}

func TestSerials(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		s, err := NewSerial()
		if err != nil {
			t.Fatal(err)
		}
		if s.Sign() <= 0 || len(s.Bytes()) > 16 {
			t.Fatalf("bad serial %s", s)
		}
		if seen[s.String()] {
			t.Fatal("duplicate serial")
		}
		seen[s.String()] = true
	}
}

// TestTLSHandshake is the Phase 1 proof: a certificate issued by this package
// is accepted by a real crypto/tls client that trusts only our root, by DNS
// name and by IP, with no OpenSSL involved.
func TestTLSHandshake(t *testing.T) {
	h := newHierarchy(t, defaultTestScope())
	now := time.Now()
	leaf, err := h.issuer.IssueLeaf(h.leafKey.Public(), LeafRequest{
		DNSNames: []string{"pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
		Now: now, Validity: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{leaf.Raw, h.inter.Raw}, PrivateKey: h.leafKey, Leaf: leaf}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12})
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
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()

	pool := x509.NewCertPool()
	pool.AddCert(h.root)
	dial := func(serverName string, roots *x509.CertPool) error {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
		defer c.Close()
		if !c.ConnectionState().PeerCertificates[0].Equal(leaf) {
			return errors.New("unexpected peer certificate")
		}
		return nil
	}
	for _, name := range []string{"pi.hole", "127.0.0.1"} {
		if err := dial(name, pool); err != nil {
			t.Errorf("handshake as %s: %v", name, err)
		}
	}
	if err := dial("wrong.lan", pool); err == nil {
		t.Error("handshake with a name not in the certificate must fail")
	}
	other := newHierarchy(t, defaultTestScope())
	otherPool := x509.NewCertPool()
	otherPool.AddCert(other.root)
	if err := dial("pi.hole", otherPool); err == nil {
		t.Error("handshake must fail for a client trusting a different root")
	}
}
