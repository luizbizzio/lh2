// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package technitium

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
)

type apiState struct {
	settings map[string]string
	logins   int
	logouts  int
}

func fakeAPI(t *testing.T, st *apiState) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/user/login":
			st.logins++
			if r.Form.Get("user") != "admin" || r.Form.Get("pass") != "s3cret" {
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "errorMessage": "Invalid username or password."})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "token": "tok123"})
		case "/api/settings/set":
			if r.Form.Get("token") != "tok123" {
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "invalid-token"})
				return
			}
			for k := range r.Form {
				st.settings[k] = r.Form.Get(k)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case "/api/settings/get":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "response": map[string]any{
				"webServiceEnableTls": st.settings["webServiceEnableTls"] == "true", "webServiceTlsPort": 53443,
				"webServiceTlsCertificatePath": st.settings["webServiceTlsCertificatePath"]}})
		case "/api/user/logout":
			st.logouts++
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	})
}

func TestAPIConfiguresTLS(t *testing.T) {
	st := &apiState{settings: map[string]string{}}
	srv := httptest.NewServer(fakeAPI(t, st))
	defer srv.Close()
	c, err := NewClient(srv.URL, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Login(ctx, "admin", secret.FromString("wrong"), ""); err == nil || !strings.Contains(err.Error(), "Invalid username") {
		t.Fatalf("bad login must surface Technitium's message: %v", err)
	}
	s, err := c.Login(ctx, "admin", secret.FromString("s3cret"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetWebTLS(ctx, "/etc/ssl/servercerts/server.pfx", secret.FromString("pfx-pass")); err != nil {
		t.Fatal(err)
	}
	w, err := s.GetWebTLS(ctx)
	if err != nil || !w.EnableTLS || w.TLSPort != 53443 || w.CertPath != "/etc/ssl/servercerts/server.pfx" {
		t.Fatalf("settings: %+v %v", w, err)
	}
	if st.settings["webServiceUseSelfSignedTlsCertificate"] != "false" || st.settings["webServiceTlsCertificatePassword"] != "pfx-pass" {
		t.Fatalf("v1 settings not applied: %v", st.settings)
	}
	s.Logout(ctx)
	if st.logouts != 1 {
		t.Fatal("session must be logged out")
	}
	if _, err := NewClient("http://192.168.1.2:5380", nil, "", false); err == nil {
		t.Fatal("credentials must never be sent to a non-loopback address")
	}
}

func newLeaf(t *testing.T) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now()
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	root, _ := pki.CreateRoot(rk, pki.RootParams{CommonName: "r", Now: now, Validity: time.Hour, MaxPathLen: 0})
	is, _ := pki.NewLegacyRootIssuer(root, rk)
	lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Now: now, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return root, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: lk, Leaf: leaf}
}

func TestHTTPSClientTrustsOnlyLocalRoot(t *testing.T) {
	st := &apiState{settings: map[string]string{}}
	root, cert := newLeaf(t)
	srv := httptest.NewUnstartedServer(fakeAPI(t, st))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	c, err := NewClient(srv.URL, root, "pi.hole", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Login(context.Background(), "admin", secret.FromString("s3cret"), ""); err != nil {
		t.Fatalf("our root must be accepted: %v", err)
	}
	other, _ := newLeaf(t)
	c2, _ := NewClient(srv.URL, other, "pi.hole", false)
	if _, err := c2.Login(context.Background(), "admin", secret.FromString("s3cret"), ""); err == nil {
		t.Fatal("a server certificate from another CA must be rejected")
	}
	// Our CA, but not issued for the expected name: rejected as well.
	c3, _ := NewClient(srv.URL, root, "other.home.arpa", false)
	if _, err := c3.Login(context.Background(), "admin", secret.FromString("s3cret"), ""); err == nil {
		t.Fatal("a certificate from our CA for another name must be rejected")
	}
	if _, err := NewClient(srv.URL, nil, "pi.hole", false); err == nil {
		t.Fatal("HTTPS without our root and without the explicit opt-in must be refused")
	}
	if _, err := NewClient(srv.URL, root, "", false); err == nil {
		t.Fatal("HTTPS with our root but no expected name must be refused")
	}
}

type rec struct{ restarts int }

func (r *rec) LookPath(n string) (string, error) { return "/usr/bin/" + n, nil }
func (r *rec) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	if name == "systemctl" && args[0] == "restart" {
		r.restarts++
	}
	return execx.Result{}, nil
}

func TestDropinLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd drop-ins exist only on Linux")
	}
	dir := t.TempDir()
	r := &rec{}
	s := platform.Services{Runner: r}
	ctx := context.Background()
	v1 := DropinContent("/etc/ssl/servercerts/server.pfx")
	if changed, err := WriteDropin(ctx, s, dir, "dns.service", v1); err != nil || !changed {
		t.Fatal(err)
	}
	if changed, _ := WriteDropin(ctx, s, dir, "dns.service", v1); changed {
		t.Fatal("rewriting identical content must report no change")
	}
	in := Info{Unit: "dns.service"}
	b, _ := os.ReadFile(DropinPath(dir, "dns.service"))
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "ReadOnlyPaths="); ok {
			in.DropinPaths = append(in.DropinPaths, v)
		}
	}
	if !in.NeedsRestartOnDeploy("/etc/ssl/servercerts/server.pfx") {
		t.Fatal("a per-file drop-in must require a restart on deploy")
	}
	foreign := DropinPath(dir, "other.service")
	_ = os.MkdirAll(filepath.Dir(foreign), 0o755)
	_ = os.WriteFile(foreign, []byte("[Service]\nUser=x\n"), 0o644)
	if _, err := WriteDropin(ctx, s, dir, "other.service", v1); err == nil {
		t.Fatal("an unmanaged drop-in must never be overwritten")
	}
	if err := RemoveDropin(ctx, s, dir, "other.service"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatal("an unmanaged drop-in must never be removed")
	}
	if err := RemoveDropin(ctx, s, dir, "dns.service"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(DropinPath(dir, "dns.service")); !os.IsNotExist(err) {
		t.Fatal("managed drop-in must be removed")
	}
}

// A TLS server whose certificate changes after a "restart".
func TestVerifyFallsBackToOneRestart(t *testing.T) {
	root, oldCert := newLeaf(t)
	_ = root
	// Both certs from the same root.
	now := time.Now()
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	r2, _ := pki.CreateRoot(rk, pki.RootParams{CommonName: "r2", Now: now, Validity: time.Hour, MaxPathLen: 0})
	is, _ := pki.NewLegacyRootIssuer(r2, rk)
	mk := func() tls.Certificate {
		lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
		l, _ := is.IssueLeaf(lk.Public(), pki.LeafRequest{DNSNames: []string{"pi.hole"}, Now: now, Validity: time.Hour})
		return tls.Certificate{Certificate: [][]byte{l.Raw}, PrivateKey: lk, Leaf: l}
	}
	_ = oldCert
	oldC, newC := mk(), mk()
	var cur atomic.Pointer[tls.Certificate]
	cur.Store(&oldC)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cur.Load(), nil }})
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
	restarting := &switchOnRestart{swap: func() { cur.Store(&newC) }}
	svc := Service{Services: platform.Services{Runner: restarting}, Unit: "dns.service", Addr: ln.Addr().String(), ServerName: "pi.hole",
		ReloadTimeout: 300 * time.Millisecond, RestartTimeout: 2 * time.Second, DNSAddr: "127.0.0.1:1", DNSTimeout: 200 * time.Millisecond}
	if err := svc.Verify(context.Background(), newC.Leaf, r2); err != nil {
		t.Fatalf("verify with fallback restart: %v", err)
	}
	if restarting.restarts != 1 {
		t.Fatalf("exactly one fallback restart expected, got %d", restarting.restarts)
	}
	if svc.Disruptive() {
		t.Fatal("auto-reloading Technitium must not be marked disruptive")
	}
	if !(Service{RestartOnDeploy: true}).Disruptive() {
		t.Fatal("a restart-per-deploy Technitium is disruptive (restart stops DNS)")
	}
}

type switchOnRestart struct {
	restarts int
	swap     func()
}

func (s *switchOnRestart) LookPath(n string) (string, error) { return "/usr/bin/" + n, nil }
func (s *switchOnRestart) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	if name == "systemctl" && args[0] == "restart" {
		s.restarts++
		s.swap()
	}
	return execx.Result{}, nil
}

// R3-03: a redirect is never followed. A 307 would make Go resend the
// login form, password included, to the redirect target.
func TestAPIDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("pass") != "" {
			leaked.Store(true)
		}
		_, _ = w.Write([]byte(`{"status":"ok","token":"t"}`))
	}))
	defer target.Close()
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+r.URL.Path, code)
		}))
		c, err := NewClient(src.URL, nil, "", false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Login(context.Background(), "admin", secret.FromString("dummy-password"), ""); err == nil || !strings.Contains(err.Error(), "redirected") {
			t.Errorf("HTTP %d: login through a redirect must fail: %v", code, err)
		}
		src.Close()
	}
	if leaked.Load() {
		t.Fatal("the password reached the redirect target")
	}
}
