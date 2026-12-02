// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"context"
	"crypto"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
)

// fakeDNS answers every query (sets the response bit), like FTL's DNS.
func fakeDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= 12 {
				buf[2] |= 0x80
				_, _ = pc.WriteTo(buf[:n], addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// TestFTLUsesItsOwnRestart: after a setting change FTL restarts itself
// and serves the new file, so no service restart (which was measured to
// stop DNS for about 60 s) may follow.
func TestFTLUsesItsOwnRestart(t *testing.T) {
	now := time.Now()
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	root, _ := pki.CreateRoot(rk, pki.RootParams{CommonName: "t", Now: now, Validity: 48 * time.Hour, MaxPathLen: 1})
	is, _ := pki.NewLegacyRootIssuer(root, rk)
	lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Now: now, Validity: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	pemFile := filepath.Join(t.TempDir(), "tls.pem")
	b, _ := formats.BundlePEM(leaf, nil, lk)
	if err := os.WriteFile(pemFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// "FTL" already serves the new certificate (it reloaded itself).
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: crypto.Signer(lk)}}})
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
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r := &fakeFTL{cfg: map[string]string{"webserver.tls.cert": "/etc/pihole/tls.pem", "webserver.tls.validity": "47",
		"webserver.port": "127.0.0.1:" + strconv.Itoa(port) + "s"}}
	f := FTL{Runner: r, Services: platform.Services{Runner: r}, CertPath: pemFile, ServerName: "pi.hole", Root: root,
		DNSAddr: fakeDNS(t), SelfRestartWait: 3 * time.Second, SelfRestartMin: 300 * time.Millisecond,
		CheckReadable: func(string, string) error { return nil }}
	rep, err := f.Apply(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if r.restarts != 0 {
		t.Fatal("FTL restarted itself; a service restart must not follow")
	}
	if !rep.Restarted || !strings.Contains(rep.Interruption, "DNS answered throughout") {
		t.Fatalf("report: %+v", rep)
	}
	if r.cfg["webserver.tls.cert"] != pemFile || r.cfg["webserver.tls.validity"] != "0" {
		t.Fatalf("settings: %v", r.cfg)
	}
	// Validity must be set before the certificate path (the path change
	// is the last restart).
	vi, ci := -1, -1
	for i, c := range r.calls {
		if strings.HasPrefix(c, "pihole-FTL --config webserver.tls.validity 0") {
			vi = i
		}
		if strings.HasPrefix(c, "pihole-FTL --config webserver.tls.cert "+pemFile) {
			ci = i
		}
	}
	if vi < 0 || ci < 0 || vi > ci {
		t.Fatalf("order of changes: %v", r.calls)
	}
}
