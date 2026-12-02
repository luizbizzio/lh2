// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Command sitepreview serves a built website directory on loopback and
// applies the security headers from its _headers file (Cloudflare Pages
// format), so tests see the same CSP as the deployed site. With -fixture
// it instead writes throwaway test data for the /connect tests.
//
//	sitepreview -dir site -addr 127.0.0.1:8090
//	sitepreview -fixture DIR
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"math/big"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/connect"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/pki"
)

type rule struct {
	pattern string
	headers [][2]string
}

func loadRules(file string) ([]rule, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rules []rule
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		switch {
		case t == "" || strings.HasPrefix(t, "#"):
		case !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t"):
			rules = append(rules, rule{pattern: t})
		case len(rules) > 0:
			k, v, ok := strings.Cut(t, ":")
			if ok {
				rules[len(rules)-1].headers = append(rules[len(rules)-1].headers, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
			}
		}
	}
	return rules, sc.Err()
}

func (r rule) matches(p string) bool {
	if prefix, ok := strings.CutSuffix(r.pattern, "*"); ok {
		return strings.HasPrefix(p, prefix)
	}
	return p == r.pattern
}

// maxFile bounds a served file (connect.wasm is about 5.5 MB).
const maxFile = 64 << 20

// siteHandler serves the files under one directory. Every file is opened
// through an os.Root for it, so neither ".." nor a symbolic link can reach
// a file outside it; dotfiles and _headers are never served.
type siteHandler struct {
	root  *os.Root
	rules []rule
}

func newHandler(dir string) (*siteHandler, error) {
	rules, err := loadRules(filepath.Join(dir, "_headers"))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &siteHandler{root: root, rules: rules}, nil
}

// Close releases the directory handle.
func (h *siteHandler) Close() error { return h.root.Close() }

func (h *siteHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	root, rules := h.root, h.rules
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := path.Clean("/" + req.URL.Path)
	if strings.Contains(p, "/.") || p == "/_headers" {
		http.NotFound(w, req)
		return
	}
	name := strings.TrimPrefix(p, "/")
	if name == "" {
		name = "."
	}
	if fi, err := root.Stat(filepath.FromSlash(name)); err == nil && fi.IsDir() {
		name = path.Join(name, "index.html")
	}
	f, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		http.NotFound(w, req)
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		http.NotFound(w, req)
		return
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	for _, r := range rules {
		if r.matches(p) || r.matches(req.URL.Path) {
			for _, kv := range r.headers {
				w.Header().Set(kv[0], kv[1])
			}
		}
	}
	_, _ = w.Write(b)
}

func serve(dir, addr string) error {
	h, err := newHandler(dir)
	if err != nil {
		return err
	}
	defer h.Close()
	log.Printf("serving %s on http://%s", dir, addr)
	return http.ListenAndServe(addr, h)
}

func fixture(dir string) error {
	now := time.Now()
	key, err := pki.GenerateKey(pki.KeyECDSAP256)
	if err != nil {
		return err
	}
	root, err := pki.CreateRoot(key, pki.RootParams{CommonName: "Local HTTPS Root CA (fixture)", Now: now, Validity: 30 * 24 * time.Hour, MaxPathLen: 1})
	if err != nil {
		return err
	}
	// A root whose name is an XSS attempt: the page must show it as text.
	xkey, _ := pki.GenerateKey(pki.KeyECDSAP256)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	xt := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: `<img src=x onerror=alert(1)>"'&`},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	xder, err := x509.CreateCertificate(rand.Reader, xt, xt, xkey.Public(), xkey)
	if err != nil {
		return err
	}
	keyPEM, _ := formats.EncodePrivateKeyPEM(key)
	frag := func(der []byte) string { return "#v=1&ca=" + base64.RawURLEncoding.EncodeToString(der) }
	sum := sha256.Sum256(root.Raw)
	mc := connect.Mobileconfig(root)
	out := map[string]any{
		"fragment":     frag(root.Raw),
		"sha256":       pki.FingerprintColon(root),
		"sha256hex":    hex.EncodeToString(sum[:]),
		"derB64":       base64.StdEncoding.EncodeToString(root.Raw),
		"derB64url":    base64.RawURLEncoding.EncodeToString(root.Raw),
		"pem":          string(formats.EncodeCertificatesPEM(root)),
		"mobileconfig": string(mc),
		"xssFragment":  frag(xder),
		"xssSubject":   xt.Subject.CommonName,
		"keyFragment":  "#v=1&ca=" + base64.RawURLEncoding.EncodeToString(mustDER(keyPEM)),
		"badFragments": []string{"#v=2&ca=AAAA", "#v=1&ca=%3Cscript%3E", "#v=1&ca=" + strings.Repeat("A", 20000), "#<img src=x onerror=alert(1)>"},
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "fixture.json"), b, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "root.crt"), formats.EncodeCertificatesPEM(root), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "withkey.pem"), append(formats.EncodeCertificatesPEM(root), keyPEM...), 0o644)
}

func mustDER(pemBytes []byte) []byte {
	s := string(pemBytes)
	s = s[strings.Index(s, "\n")+1 : strings.Index(s, "-----END")]
	b, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(s, "\n", ""))
	return b
}

func init() {
	_ = mime.AddExtensionType(".wasm", "application/wasm")
	_ = mime.AddExtensionType(".js", "text/javascript; charset=utf-8")
}

func main() {
	dir := flag.String("dir", "", "built website directory")
	addr := flag.String("addr", "127.0.0.1:8090", "listen address (loopback)")
	fix := flag.String("fixture", "", "write /connect test data to this directory and exit")
	flag.Parse()
	if *fix != "" {
		if err := fixture(*fix); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *dir == "" {
		log.Fatal("-dir is required")
	}
	log.Fatal(serve(*dir, *addr))
}
