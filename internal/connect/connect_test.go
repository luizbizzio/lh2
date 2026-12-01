// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package connect

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/pki"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func root(t testing.TB, cn string) (*x509.Certificate, []byte) {
	t.Helper()
	k, _ := pki.GenerateKey(pki.KeyECDSAP256)
	r, err := pki.CreateRoot(k, pki.RootParams{CommonName: cn, Now: now, Validity: 365 * 24 * time.Hour, MaxPathLen: 1})
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := formats.EncodePrivateKeyPEM(k)
	return r, kp
}

func TestLinkRoundTrip(t *testing.T) {
	r, _ := root(t, "Local HTTPS Root CA (pihole 1234abcd)")
	link, err := Link("https://local-https.luizbizzio.com/connect", r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, "https://local-https.luizbizzio.com/connect#v=1&ca=") || strings.ContainsAny(link[strings.Index(link, "&ca=")+4:], "+/=") {
		t.Fatalf("link: %s", link)
	}
	res, err := ParseFragment(link[strings.Index(link, "#"):], now)
	if err != nil {
		t.Fatal(err)
	}
	if res.SHA256 != pki.FingerprintColon(r) || res.Subject != r.Subject.CommonName {
		t.Fatalf("result: %+v", res)
	}
	if blk, _ := pem.Decode(res.PEM); blk == nil || string(blk.Bytes) != string(r.Raw) {
		t.Fatal("PEM download differs")
	}
	if _, err := Link("https://example.com/connect?x=1", r); err == nil {
		t.Fatal("a base URL with a query must be refused")
	}
}

func TestFragmentRefusals(t *testing.T) {
	r, keyPEM := root(t, "root")
	ok := base64.RawURLEncoding.EncodeToString(r.Raw)
	blk, _ := pem.Decode(keyPEM)
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	r2, _ := pki.CreateRoot(rk, pki.RootParams{CommonName: "r2", Now: now, Validity: 48 * time.Hour, MaxPathLen: 1})
	iss, _ := pki.NewLegacyRootIssuer(r2, rk)
	lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, _ := iss.IssueLeaf(lk.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"}, IPAddresses: []netip.Addr{}, Now: now, Validity: 24 * time.Hour})
	for name, c := range map[string]struct {
		frag string
		want error
	}{
		"version":     {"v=2&ca=" + ok, ErrFormat},
		"unknown key": {"v=1&ca=" + ok + "&x=1", ErrFormat},
		"duplicate":   {"v=1&ca=" + ok + "&ca=" + ok, ErrFormat},
		"padding":     {"v=1&ca=" + base64.URLEncoding.EncodeToString(r.Raw) + "=", ErrFormat},
		"std base64":  {"v=1&ca=" + strings.Repeat("+/", 10), ErrFormat},
		"oversize":    {"v=1&ca=" + strings.Repeat("A", 3*MaxDER), ErrTooLarge},
		"private key": {"v=1&ca=" + base64.RawURLEncoding.EncodeToString(blk.Bytes), ErrPrivateKey},
		"leaf":        {"v=1&ca=" + base64.RawURLEncoding.EncodeToString(leaf.Raw), ErrNotRoot},
		"garbage":     {"v=1&ca=" + base64.RawURLEncoding.EncodeToString([]byte("not a certificate")), ErrNotCert},
	} {
		if _, err := ParseFragment(c.frag, now); !errors.Is(err, c.want) {
			t.Fatalf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if _, err := ParseFragment("v=1&ca="+ok, now.Add(-48*time.Hour)); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("not yet valid: %v", err)
	}
	if _, err := ParseFragment("v=1&ca="+ok, now.Add(400*24*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestParseFile(t *testing.T) {
	r, keyPEM := root(t, "root")
	p := formats.EncodeCertificatesPEM(r)
	if res, err := ParseFile(p, now); err != nil || res.SHA256 != pki.FingerprintColon(r) {
		t.Fatalf("PEM: %v", err)
	}
	if _, err := ParseFile(r.Raw, now); err != nil {
		t.Fatalf("DER: %v", err)
	}
	if _, err := ParseFile(append(append([]byte{}, p...), keyPEM...), now); !errors.Is(err, ErrPrivateKey) {
		t.Fatalf("PEM with a key: %v", err)
	}
	if _, err := ParseFile(append(append([]byte{}, p...), p...), now); !errors.Is(err, ErrNotCert) {
		t.Fatalf("two certificates: %v", err)
	}
}

func TestMobileconfigEscapes(t *testing.T) {
	r, _ := root(t, `<script>alert("x")</script> & co`)
	m := Mobileconfig(r)
	var doc struct {
		Strings []string `xml:"dict>string"`
	}
	if err := xml.Unmarshal(m, &doc); err != nil {
		t.Fatalf("profile is not well formed: %v", err)
	}
	if strings.Contains(string(m), "<script>") {
		t.Fatal("subject must be XML-escaped")
	}
	if !strings.Contains(string(m), base64.StdEncoding.EncodeToString(r.Raw)) || !strings.Contains(string(m), "com.apple.security.root") {
		t.Fatal("profile must carry the root certificate payload")
	}
	if string(Mobileconfig(r)) != string(m) {
		t.Fatal("the profile must be deterministic")
	}
}

func FuzzParseFragment(f *testing.F) {
	r, _ := root(f, "root")
	f.Add("v=1&ca=" + base64.RawURLEncoding.EncodeToString(r.Raw))
	f.Add("#v=1&ca=AAAA")
	f.Add("v=1&&ca==")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseFragment(s, now)
		_, _ = ParseFile([]byte(s), now)
	})
}
