// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package adguard

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/secret"
)

const sampleYAML = `http:
  pprof:
    port: 6060
    enabled: false
  address: 0.0.0.0:3000
  session_ttl: 720h
users:
  - name: admin
    password: $2y$10$abcdefghijklmnopqrstuv
dns:
  bind_hosts:
    - 0.0.0.0
  port: 53
tls:
  enabled: true
  server_name: "dns.home.lan"
  force_https: false
  port_https: 8443
  port_dns_over_tls: 853
  certificate_chain: ""
  private_key: ""
  certificate_path: /etc/local-https/deploy/adguard/fullchain.pem
  private_key_path: '/etc/local-https/deploy/adguard/key.pem'
  strict_sni_check: false
schema_version: 29
`

func TestParseYAML(t *testing.T) {
	s, err := ParseYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{HTTPAddress: "0.0.0.0:3000", TLSEnabled: true, HTTPSPort: 8443, ServerName: "dns.home.lan",
		CertPath: "/etc/local-https/deploy/adguard/fullchain.pem", KeyPath: "/etc/local-https/deploy/adguard/key.pem"}
	if s != want {
		t.Fatalf("got %+v\nwant %+v", s, want)
	}
	// Nested keys with the same name ("port" under dns, "enabled" under
	// pprof) must not be taken for the ones we read.
	nested, _ := ParseYAML([]byte("http:\n  pprof:\n    enabled: true\ntls:\n  ports:\n    port_https: 1\n"))
	if nested.TLSEnabled || nested.HTTPSPort != 0 {
		t.Fatalf("nested keys leaked: %+v", nested)
	}
	var in Info
	in.apply(nested)
	if in.HealthAddr() != "" {
		t.Fatal("no health address while TLS is off")
	}
	in.apply(s)
	if in.HealthAddr() != "127.0.0.1:8443" || in.APIURL != "http://127.0.0.1:3000" {
		t.Fatalf("from the sample: %+v", in)
	}
}

func TestParseYAMLRefusesPartialReads(t *testing.T) {
	long := "http:\n  address: 0.0.0.0:3000\nnote: " + strings.Repeat("x", maxConfig+1) + "\ntls:\n  enabled: true\n"
	if _, err := ParseYAML([]byte(long)); err == nil {
		t.Fatal("a line the scanner cannot read must be an error, not a partial result")
	}
}

func TestConfigFromExec(t *testing.T) {
	for exec, want := range map[string]string{
		"{ path=/opt/AdGuardHome/AdGuardHome ; argv[]=/opt/AdGuardHome/AdGuardHome -s run ; ignore_errors=no ; start_time=[n/a] }":                   "",
		"{ path=/opt/AdGuardHome/AdGuardHome ; argv[]=/opt/AdGuardHome/AdGuardHome -s run -c /etc/adguardhome/AdGuardHome.yaml ; ignore_errors=no }": "/etc/adguardhome/AdGuardHome.yaml",
		"/usr/bin/AdGuardHome --config=/srv/agh.yaml -w /srv":                                                                                        "/srv/agh.yaml",
		"/usr/bin/AdGuardHome --config /srv/agh.yaml":                                                                                                "/srv/agh.yaml",
	} {
		if got := ConfigFromExec(exec); got != want {
			t.Errorf("ConfigFromExec(%q) = %q, want %q", exec, got, want)
		}
	}
}

func TestPortInUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	if !PortInUse(l.Addr().(*net.TCPAddr).Port) {
		t.Fatal("a listening port must be reported in use")
	}
}

func TestAPIURL(t *testing.T) {
	for addr, want := range map[string]string{
		"0.0.0.0:3000":   "http://127.0.0.1:3000",
		"[::]:80":        "http://127.0.0.1:80",
		":8080":          "http://127.0.0.1:8080",
		"127.0.0.1:3000": "http://127.0.0.1:3000",
		"[::1]:3000":     "http://[::1]:3000",
		"192.168.1.2:80": "", // bound to a LAN address only: not on loopback
		"":               "http://127.0.0.1:3000",
		"0.0.0.0:99999":  "",
		"not an address": "",
	} {
		if got := apiURL(addr); got != want {
			t.Errorf("apiURL(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestClientRefusesUnsafeAddresses(t *testing.T) {
	for _, base := range []string{"http://192.168.1.2:3000", "https://127.0.0.1:443", "http://user:pw@127.0.0.1:3000", "http://localhost.example.com:3000", "ftp://127.0.0.1"} {
		if _, err := NewClient(base, "admin", secret.FromString("pw")); err == nil {
			t.Errorf("%s must be refused", base)
		}
	}
}

// fake is a minimal AdGuard Home API: Basic auth, tls/status, tls/configure.
type fake struct {
	tls       TLS
	refuse    string // warning_validation when the pair is "invalid"
	posted    []TLS
	redirects bool
}

func (f *fake) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.redirects {
			http.Redirect(w, r, "https://127.0.0.1:8443"+r.URL.Path, http.StatusFound)
			return
		}
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "s3cret" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/control/tls/status":
			_ = json.NewEncoder(w).Encode(f.tls)
		case "/control/tls/configure":
			b, _ := io.ReadAll(r.Body)
			var in TLS
			if err := json.Unmarshal(b, &in); err != nil {
				t.Errorf("configure body: %v", err)
			}
			f.posted = append(f.posted, in)
			out := TLS{}
			for k, v := range in {
				out[k] = v
			}
			out["valid_cert"], out["valid_key"], out["valid_pair"], out["valid_chain"] = true, true, f.refuse == "", false
			out["warning_validation"] = "certificate is not signed by a trusted CA"
			if f.refuse != "" {
				out["warning_validation"] = f.refuse
			} else {
				f.tls = out
			}
			_ = json.NewEncoder(w).Encode(out) // 200 also on refusal, like AdGuard Home
		default:
			http.NotFound(w, r)
		}
	})
}

func TestConfigureKeepsSettingsAndDetectsRefusal(t *testing.T) {
	f := &fake{tls: TLS{"enabled": false, "server_name": "", "force_https": false, "port_https": float64(443),
		"port_dns_over_tls": float64(853), "port_dns_over_quic": float64(853), "serve_plain_dns": true,
		"certificate_chain": "LS0t", "private_key": "", "private_key_saved": true, "future_setting": "keep me",
		"valid_cert": true, "subject": "CN=old", "warning_validation": "self-signed"}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	ctx := context.Background()

	bad, _ := NewClient(srv.URL, "admin", secret.FromString("wrong"))
	if _, err := bad.Status(ctx); err == nil || !strings.Contains(err.Error(), "refused the user name or password") {
		t.Fatalf("wrong password: %v", err)
	}
	c, err := NewClient(srv.URL, "admin", secret.FromString("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	before, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	after, err := c.Configure(ctx, before.WithFiles("/d/fullchain.pem", "/d/key.pem", "dns.home.lan", 0))
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	sent := f.posted[0]
	for k, want := range map[string]any{"enabled": true, "certificate_path": "/d/fullchain.pem", "private_key_path": "/d/key.pem",
		"certificate_chain": "", "private_key": "", "private_key_saved": false, "server_name": "dns.home.lan",
		"serve_plain_dns": true, "future_setting": "keep me", "port_https": float64(443), "port_dns_over_tls": float64(853)} {
		if sent[k] != want {
			t.Errorf("sent %s = %v, want %v", k, sent[k], want)
		}
	}
	for _, k := range statusFields {
		if _, ok := sent[k]; ok {
			t.Errorf("status field %s must not be sent back", k)
		}
	}
	if after.CertificatePath() != "/d/fullchain.pem" || after.HTTPSPort() != 443 || !after.Enabled() {
		t.Fatalf("after: %+v", after)
	}
	// An untrusted chain is only a warning, like in AdGuard Home; a refused
	// pair (answered with 200) is an error.
	f.refuse = "certificate does not match the private key"
	if _, err := c.Configure(ctx, before.WithFiles("/d/fullchain.pem", "/d/key.pem", "", 8443)); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("refusal must be an error: %v", err)
	}
	if f.posted[1]["port_https"] != float64(8443) {
		t.Fatal("explicit port not sent")
	}
	// Rollback keeps an inline key AdGuard Home has saved.
	r := before.Restorable()
	if r["private_key_saved"] != true || r["certificate_chain"] != "LS0t" || r["enabled"] != false {
		t.Fatalf("restorable: %+v", r)
	}
	f.redirects = true
	if _, err := c.Status(ctx); err == nil || !strings.Contains(err.Error(), "redirected") {
		t.Fatalf("redirects must not be followed with credentials: %v", err)
	}
}
