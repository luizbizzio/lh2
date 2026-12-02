// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// site builds a small website next to a secret file outside it.
func site(t *testing.T) (dir, outside string) {
	t.Helper()
	base := t.TempDir()
	dir = filepath.Join(base, "site")
	outside = filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(dir, "connect"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(dir, "_headers"):                "/connect/*\n  Content-Security-Policy: default-src 'none'\n",
		filepath.Join(dir, "index.html"):              "home",
		filepath.Join(dir, "connect", "index.html"):   "connect page",
		filepath.Join(dir, "connect", "connect.wasm"): "\x00asm",
		filepath.Join(dir, ".secret"):                 "dotfile",
		filepath.Join(outside, "secret.txt"):          "SECRET",
		filepath.Join(base, "secret.txt"):             "SECRET",
	}
	for p, c := range files {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, outside
}

func get(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1"+"/", nil)
	req.URL.Path = target // as the server would see it, after any decoding
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServesTheSiteWithHeaders(t *testing.T) {
	dir, _ := site(t)
	h, err := newHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	r := get(t, h, http.MethodGet, "/connect/")
	if r.Code != 200 || r.Body.String() != "connect page" || r.Header().Get("Content-Security-Policy") != "default-src 'none'" {
		t.Fatalf("/connect/: %d %q %v", r.Code, r.Body.String(), r.Header())
	}
	if r := get(t, h, http.MethodGet, "/connect/connect.wasm"); r.Code != 200 || r.Header().Get("Content-Type") != "application/wasm" {
		t.Fatalf("wasm: %d %v", r.Code, r.Header())
	}
	if r := get(t, h, http.MethodGet, "/"); r.Code != 200 || r.Body.String() != "home" {
		t.Fatalf("/: %d %q", r.Code, r.Body.String())
	}
}

// TestStaysInsideTheSite guards CodeQL go/path-injection (alerts #5, #6).
func TestStaysInsideTheSite(t *testing.T) {
	dir, outside := site(t)
	h, err := newHandler(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	for _, target := range []string{
		"/../secret.txt", "../secret.txt", "/../outside/secret.txt", "/connect/../../secret.txt",
		`/..\secret.txt`, `/connect\..\..\secret.txt`, "/_headers", "/.secret", "/nope",
	} {
		if r := get(t, h, http.MethodGet, target); r.Code == 200 || strings.Contains(r.Body.String(), "SECRET") {
			t.Errorf("%s: %d %q", target, r.Code, r.Body.String())
		}
	}
	if r := get(t, h, http.MethodPost, "/connect/"); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", r.Code)
	}

	// Symbolic links inside the site that point outside it.
	fileLink := filepath.Join(dir, "link.txt")
	dirLink := filepath.Join(dir, "linkdir")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), fileLink); err != nil {
		t.Skipf("symbolic links are not available here: %v", err)
	}
	if err := os.Symlink(outside, dirLink); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/link.txt", "/linkdir/secret.txt", "/linkdir/"} {
		if r := get(t, h, http.MethodGet, target); r.Code == 200 || strings.Contains(r.Body.String(), "SECRET") {
			t.Errorf("symlink escape %s: %d %q", target, r.Code, r.Body.String())
		}
	}
	// A relative link that stays inside the site is fine (os.Root refuses
	// absolute link targets altogether).
	if err := os.Symlink("index.html", filepath.Join(dir, "home.html")); err != nil {
		t.Fatal(err)
	}
	if r := get(t, h, http.MethodGet, "/home.html"); r.Code != 200 || r.Body.String() != "home" {
		t.Errorf("inside link: %d %q", r.Code, r.Body.String())
	}
}
