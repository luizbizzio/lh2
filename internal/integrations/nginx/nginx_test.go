// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package nginx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/platform"
)

func TestIncludes(t *testing.T) {
	for dump, want := range map[string]bool{
		"server {\n  listen 443 ssl;\n  include snippets/local-https.conf;\n}\n":         true,
		"server {\n  include /etc/nginx/local-https.conf; # Local HTTPS\n}\n":            true,
		"server {\n  include \"/etc/nginx/snippets/local-https.conf\";\n}\n":             true,
		"server {\n  # include snippets/local-https.conf;\n}\n":                          false,
		"server {\n  include snippets/local-https.conf.bak;\n}\n":                        false,
		"server {\n  include snippets/snakeoil.conf;\n}\n# local-https.conf mentioned\n": false,
		// R31-01: loaded through a wildcard or a directive split over
		// lines; "nginx -T" still names every file it loaded.
		"server {\n  include snippets/*.conf;\n}\n# configuration file /etc/nginx/snippets/local-https.conf:\nssl_certificate /x;\n": true,
		"server { include\n  snippets/local-https.conf; }\n# configuration file /etc/nginx/snippets/local-https.conf:\n":             true,
		"# configuration file /etc/nginx/snippets/local-https.conf.bak:\n":                                                           false,
		"": false,
	} {
		if got := Includes([]byte(dump)); got != want {
			t.Errorf("Includes(%q) = %v, want %v", dump, got, want)
		}
	}
}

func TestWriteSnippet(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Nginx integration is Unix only (keystore applies administrator-only ACLs on Windows)")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, SnippetName)
	content := SnippetContent("/etc/local-https/deploy/nginx/fullchain.pem", "/etc/local-https/deploy/nginx/key.pem")
	if !strings.Contains(content, "ssl_certificate /etc/local-https/deploy/nginx/fullchain.pem;\n") ||
		!strings.Contains(content, "ssl_certificate_key /etc/local-https/deploy/nginx/key.pem;\n") {
		t.Fatalf("snippet: %s", content)
	}
	if changed, err := WriteSnippet(p, content); err != nil || !changed {
		t.Fatalf("first write: %v %v", changed, err)
	}
	if changed, err := WriteSnippet(p, content); err != nil || changed {
		t.Fatalf("same content must not be rewritten: %v %v", changed, err)
	}
	if err := os.WriteFile(p, []byte("ssl_certificate /etc/ssl/mine.pem;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteSnippet(p, content); err == nil {
		t.Fatal("a file local-https did not write must not be replaced")
	}
}

type fakeRunner struct {
	failTest bool
	calls    []string
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if name == "systemctl" {
		return "", execx.ErrNotFound // exercise "nginx -s reload"
	}
	return "/usr/sbin/" + name, nil
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, call)
	if call == "nginx -t" && f.failTest {
		return execx.Result{Stderr: []byte("nginx: [emerg] unknown directive \"bogus\"\nnginx: configuration file /etc/nginx/nginx.conf test failed\n")}, errors.New("exit status 1")
	}
	return execx.Result{}, nil
}

func TestServiceTestsBeforeReload(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{}
	s := Service{Runner: r, Services: platform.Services{Runner: r}}
	if rep, err := s.Apply(ctx, false); err != nil || rep.Reloaded || len(r.calls) != 0 {
		t.Fatalf("unchanged files: nothing to do (%v %v %v)", rep, err, r.calls)
	}
	if rep, err := s.Apply(ctx, true); err != nil || !rep.Reloaded || strings.Join(r.calls, ",") != "nginx -t,nginx -s reload" {
		t.Fatalf("apply: %v %v %v", rep, err, r.calls)
	}
	r.calls, r.failTest = nil, true
	_, err := s.Apply(ctx, true)
	if err == nil || !strings.Contains(err.Error(), "unknown directive") || strings.Join(r.calls, ",") != "nginx -t" {
		t.Fatalf("a failed test must stop before the reload: %v %v", err, r.calls)
	}
	r.calls, r.failTest = nil, false
	if err := s.Restore(ctx, nil); err != nil || len(r.calls) != 0 {
		t.Fatal("restore without a prior apply must not reload")
	}
	if err := s.Restore(ctx, map[string]string{deploy.AppliedKey: "true"}); err != nil || strings.Join(r.calls, ",") != "nginx -t,nginx -s reload" {
		t.Fatalf("restore after apply reloads with the restored files: %v %v", err, r.calls)
	}
}

func TestMayInclude(t *testing.T) {
	p := filepath.Join(t.TempDir(), SnippetName)
	if (Info{Snippet: p}).MayInclude() {
		t.Fatal("no snippet file: nothing can include it")
	}
	if err := os.WriteFile(p, []byte(Marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   Info
		want bool
	}{
		{Info{Snippet: p, Checked: true}, false},
		{Info{Snippet: p, Checked: true, Included: true}, true},
		{Info{Snippet: p}, true}, // nginx -T did not run: cannot rule it out
	} {
		if got := c.in.MayInclude(); got != c.want {
			t.Errorf("%+v: %v, want %v", c.in, got, c.want)
		}
	}
}
