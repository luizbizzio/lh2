// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/platform"
)

func TestTLSEndpoints(t *testing.T) {
	cases := map[string][]string{
		"80o,443os,[::]:80o,[::]:443os": {"127.0.0.1:443", "[::1]:443"},
		"+80,+443s":                     {"127.0.0.1:443"},
		"80r,443s":                      {"127.0.0.1:443"},
		"192.168.1.10:8443s,80":         {"192.168.1.10:8443"},
		"0.0.0.0:4443s":                 {"127.0.0.1:4443"},
		"8080":                          nil,
		"[fd00::1]:443s":                {"[fd00::1]:443"},
	}
	for spec, want := range cases {
		eps, err := TLSEndpoints(spec)
		if err != nil {
			t.Fatalf("%q: %v", spec, err)
		}
		var got []string
		for _, e := range eps {
			got = append(got, e.Addr)
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%q -> %v, want %v", spec, got, want)
		}
	}
	for _, bad := range []string{"443x", "abc", "[::1:443s", "99999s"} {
		if _, err := TLSEndpoints(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// fakeFTL emulates `pihole-FTL --config` and systemctl.
type fakeFTL struct {
	cfg      map[string]string
	calls    []string
	failSet  bool
	restarts int
}

func (f *fakeFTL) LookPath(n string) (string, error) { return "/usr/bin/" + n, nil }
func (f *fakeFTL) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "pihole-FTL" && len(args) == 2 && args[0] == "--config":
		return execx.Result{Stdout: []byte(f.cfg[args[1]] + "\n")}, nil
	case name == "pihole-FTL" && len(args) == 3 && args[0] == "--config":
		if f.failSet {
			return execx.Result{}, errors.New("exit 1")
		}
		f.cfg[args[1]] = args[2]
		return execx.Result{}, nil
	case name == "systemctl" && args[0] == "restart":
		f.restarts++
	}
	return execx.Result{}, nil
}

func TestFTLApplyRestore(t *testing.T) {
	r := &fakeFTL{cfg: map[string]string{"webserver.tls.cert": `"/etc/pihole/tls.pem"`, "webserver.tls.validity": "47", "webserver.port": "80o,443os"}}
	f := FTL{Runner: r, Services: platform.Services{Runner: r}, CertPath: "/etc/ssl/servercerts/server.pem",
		DNSAddr: "127.0.0.1:1", DNSTimeout: 300 * time.Millisecond, SelfRestartWait: 200 * time.Millisecond,
		CheckReadable: func(string, string) error { return nil }}
	ctx := context.Background()
	if d, err := f.Drift(ctx); err != nil || !d {
		t.Fatalf("drift: %v %v", d, err)
	}
	snap, err := f.Snapshot(ctx)
	if err != nil || snap["webserver.tls.cert"] != "/etc/pihole/tls.pem" {
		t.Fatalf("snapshot must unquote values: %v %v", snap, err)
	}
	// No FTL serves the file here, so after the setting change Apply falls
	// back to a service restart, then reports a DNS error (the probe target
	// is closed); settings must have been changed and FTL restarted once.
	_, err = f.Apply(ctx, false)
	if err == nil || !strings.Contains(err.Error(), "DNS did not come back") {
		t.Fatalf("expected DNS wait failure in the fake environment, got %v", err)
	}
	if r.cfg["webserver.tls.cert"] != f.CertPath || r.cfg["webserver.tls.validity"] != "0" || r.restarts != 1 {
		t.Fatalf("apply: %v restarts=%d", r.cfg, r.restarts)
	}
	if d, _ := f.Drift(ctx); d {
		t.Fatal("no drift after apply")
	}
	_ = f.Restore(ctx, snap)
	if r.cfg["webserver.tls.cert"] != "/etc/pihole/tls.pem" || r.cfg["webserver.tls.validity"] != "47" {
		t.Fatalf("restore: %v", r.cfg)
	}
	// Restore without setting changes and without a prior Apply must not
	// restart FTL (no needless DNS gap).
	before := r.restarts
	_ = f.Restore(ctx, map[string]string{"webserver.tls.cert": "/etc/pihole/tls.pem", "webserver.tls.validity": "47"})
	if r.restarts != before {
		t.Fatal("FTL restarted although it never loaded the new files and no setting changed")
	}
	_ = f.Restore(ctx, map[string]string{"webserver.tls.cert": "/etc/pihole/tls.pem", "webserver.tls.validity": "47", "local-https.applied": "true"})
	if r.restarts != before+1 {
		t.Fatal("FTL must restart when it was restarted with the new files")
	}
	// Unreadable file: no setting change, no restart.
	r2 := &fakeFTL{cfg: map[string]string{"webserver.tls.cert": "/x", "webserver.tls.validity": "0"}}
	f2 := f
	f2.Runner, f2.Services = r2, platform.Services{Runner: r2}
	f2.CheckReadable = func(string, string) error { return errors.New("mode 0600") }
	if _, err := f2.Apply(ctx, true); err == nil || r2.restarts != 0 || r2.cfg["webserver.tls.cert"] != "/x" {
		t.Fatal("an unreadable certificate must stop the deployment before any change or restart")
	}
	// Nothing changed: no restart at all.
	r3 := &fakeFTL{cfg: map[string]string{"webserver.tls.cert": f.CertPath, "webserver.tls.validity": "0"}}
	f3 := f
	f3.Runner, f3.Services = r3, platform.Services{Runner: r3}
	if rep, err := f3.Apply(ctx, false); err != nil || rep.Restarted || r3.restarts != 0 {
		t.Fatal("FTL must not be restarted when neither the file nor the settings changed")
	}
}

const v5Config = `server.modules = (
        "mod_access",
        "mod_redirect",
)
server.document-root = "/var/www/html"
server.port = 80
`

func TestLighttpdRender(t *testing.T) {
	block := Block("/etc/ssl/servercerts/server.pem", "pi.hole")
	out, err := Render([]byte(v5Config), block)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "\"mod_openssl\",") || !strings.Contains(s, BeginMarker) || !strings.Contains(s, `ssl.pemfile = "/etc/ssl/servercerts/server.pem"`) {
		t.Fatalf("render:\n%s", s)
	}
	if !strings.Contains(s, `"^/admin(.*)" => "https://pi.hole/admin$1"`) {
		t.Fatal("v1 /admin redirect missing")
	}
	again, _ := Render(out, block)
	if string(again) != s {
		t.Fatal("render must be idempotent")
	}
	other, _ := Render(out, Block("/new.pem", "home.lan"))
	if strings.Count(string(other), BeginMarker) != 1 || strings.Contains(string(other), "/etc/ssl/servercerts/server.pem") {
		t.Fatal("block must be replaced in place")
	}
	if rm := string(Remove(out)); strings.Contains(rm, BeginMarker) || strings.Contains(rm, "ssl.pemfile") || !strings.Contains(rm, `server.document-root = "/var/www/html"`) {
		t.Fatal("remove must drop only the block")
	}
	for _, bad := range []string{v5Config + BeginMarker + "\n", v5Config + EndMarker + "\n" + BeginMarker + "\n", "no modules here\n"} {
		if _, err := Render([]byte(bad), block); err == nil {
			t.Errorf("unsafe input accepted:\n%s", bad)
		}
	}
}

func TestLighttpdApplyRestoresOnFailedTest(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "lighttpd.conf")
	if err := os.WriteFile(conf, []byte(v5Config), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &failingLighttpd{}
	l := Lighttpd{Runner: r, Services: platform.Services{Runner: r}, ConfigFile: conf, PEMPath: "/p.pem", PreferredHost: "pi.hole"}
	if _, err := l.Apply(context.Background(), true); err == nil {
		t.Fatal("a failing lighttpd -tt must fail the apply")
	}
	if b, _ := os.ReadFile(conf); string(b) != v5Config {
		t.Fatal("config must be restored when the test fails")
	}
	if r.restarts != 0 {
		t.Fatal("lighttpd must not be restarted with a failing configuration")
	}
}

type failingLighttpd struct{ restarts int }

func (f *failingLighttpd) LookPath(n string) (string, error) { return "/usr/sbin/" + n, nil }
func (f *failingLighttpd) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	if name == "lighttpd" {
		return execx.Result{Stderr: []byte("syntax error")}, errors.New("exit 255")
	}
	if name == "systemctl" {
		f.restarts++
	}
	return execx.Result{}, nil
}

// restartFails accepts the configuration test but fails every restart.
type restartFails struct{ restarts int }

func (f *restartFails) LookPath(n string) (string, error) { return "/usr/sbin/" + n, nil }
func (f *restartFails) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
		f.restarts++
		return execx.Result{Stderr: []byte("Job failed")}, errors.New("exit 1")
	}
	return execx.Result{}, nil
}

// R32-01: a failed restart is reported as attempted, so the engine's
// rollback restarts Lighttpd with the previous files (it may be stopped).
func TestLighttpdFailedRestartCountsAsApplied(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "lighttpd.conf")
	rendered, err := Render([]byte(v5Config), Block("/p.pem", "pi.hole"))
	if err != nil {
		t.Fatal(err)
	}
	// Configuration already in place: only the certificate files changed.
	if err := os.WriteFile(conf, rendered, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &restartFails{}
	l := Lighttpd{Runner: r, Services: platform.Services{Runner: r}, ConfigFile: conf, PEMPath: "/p.pem", PreferredHost: "pi.hole"}
	rep, err := l.Apply(context.Background(), true)
	if err == nil || !rep.Restarted {
		t.Fatalf("a failed restart must be an error reported as attempted: %+v %v", rep, err)
	}
	if err := l.Restore(context.Background(), map[string]string{deploy.AppliedKey: "true"}); err == nil || r.restarts != 2 {
		t.Fatalf("the rollback must restart Lighttpd again (restarts=%d, %v)", r.restarts, err)
	}
}
