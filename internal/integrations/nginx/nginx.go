// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package nginx deploys certificates to Nginx.
//
// Local HTTPS never edits server blocks. It writes the key and certificate
// and a snippet with the two ssl_certificate directives; the user includes
// the snippet in the server blocks that should use it. Every change is
// checked with "nginx -t" before Nginx is reloaded, which is graceful: the
// master process starts new workers with the new certificate and open
// connections finish on the old ones. A failed check leaves Nginx running
// as it was and the engine restores the previous files.
package nginx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
)

// Marker identifies the snippet local-https manages.
const Marker = "# Managed by local-https: include this file in a server block to use the Local HTTPS certificate."

// SnippetName is the snippet's file name.
const SnippetName = "local-https.conf"

// Info describes a detected Nginx.
type Info struct {
	Present bool
	ConfDir string
	Unit    string
	// Snippet is where the snippet lives (snippets/ on Debian and Ubuntu).
	Snippet string
	// Included reports whether the loaded configuration includes it.
	Included bool
	// Checked reports whether "nginx -T" ran, so Included is known.
	Checked bool
}

// MayInclude reports whether the snippet exists and Nginx may use it: it
// is included, or "nginx -T" could not run to rule that out.
func (in Info) MayInclude() bool {
	if in.Snippet == "" {
		return false
	}
	if _, err := os.Stat(in.Snippet); err != nil {
		return false
	}
	return in.Included || !in.Checked
}

// Detect finds Nginx and whether its configuration includes the snippet.
// It runs "nginx -T", which only reads the configuration.
func Detect(ctx context.Context, r execx.Runner, s platform.Services, confDir string) Info {
	in := Info{ConfDir: confDir}
	_, lerr := r.LookPath("nginx")
	if _, err := os.Stat(filepath.Join(confDir, "nginx.conf")); err != nil && lerr != nil {
		return in
	}
	in.Present = true
	in.Snippet = filepath.Join(confDir, SnippetName)
	if fi, err := os.Stat(filepath.Join(confDir, "snippets")); err == nil && fi.IsDir() {
		in.Snippet = filepath.Join(confDir, "snippets", SnippetName)
	}
	if load, err := s.Show(ctx, "nginx.service", "LoadState"); err == nil && load == "loaded" {
		in.Unit = "nginx.service"
	}
	if lerr == nil {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if res, err := r.Run(ctx, "nginx", "-T"); err == nil {
			in.Included, in.Checked = Includes(res.Stdout), true
		}
	}
	return in
}

// Includes reports whether an "nginx -T" dump includes the snippet in an
// active (not commented out) include directive.
func Includes(dump []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(dump))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		// "nginx -T" names every file it loaded, however it was included
		// (wildcards, several directives on a line, a directive split over
		// lines): this is the reliable evidence (R31-01).
		if f, ok := strings.CutPrefix(line, "# configuration file "); ok {
			f = strings.TrimSuffix(f, ":")
			if f == SnippetName || strings.HasSuffix(f, "/"+SnippetName) || strings.HasSuffix(f, `\`+SnippetName) {
				return true
			}
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "include" && strings.HasSuffix(strings.Trim(f[1], `;"'`), SnippetName) {
			return true
		}
	}
	return false
}

// SnippetContent is the managed snippet for the given files.
func SnippetContent(cert, key string) string {
	return Marker + "\n" +
		"# Renewed and reloaded by local-https; do not edit.\n" +
		"ssl_certificate " + cert + ";\n" +
		"ssl_certificate_key " + key + ";\n"
}

// WriteSnippet installs or updates the snippet. A file at that path that
// local-https did not write is never touched.
func WriteSnippet(path, content string) (bool, error) {
	if b, err := keystore.ReadFileSafe(path, 1<<16); err == nil {
		if string(b) == content {
			return false, nil
		}
		if !strings.HasPrefix(string(b), Marker) {
			return false, fmt.Errorf("%s exists and is not managed by local-https; not touching it", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, keystore.WriteFileAtomic(path, []byte(content), keystore.FileSpec{Mode: 0o644, UID: -1, GID: -1})
}

// Test runs "nginx -t".
func Test(ctx context.Context, r execx.Runner) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := r.Run(ctx, "nginx", "-t")
	if err != nil {
		return fmt.Errorf("nginx -t failed: %s", lastLines(string(res.Stderr), 4))
	}
	return nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " / ")
}

// Reload tests the configuration and reloads Nginx gracefully.
func Reload(ctx context.Context, r execx.Runner, s platform.Services, unit string) error {
	if err := Test(ctx, r); err != nil {
		return err
	}
	if unit != "" {
		return s.Reload(ctx, unit)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if res, err := r.Run(ctx, "nginx", "-s", "reload"); err != nil {
		return fmt.Errorf("nginx -s reload: %w: %s", err, lastLines(string(res.Stderr), 4))
	}
	return nil
}

// Service is the renewal-time adapter.
type Service struct {
	Runner   execx.Runner
	Services platform.Services
	Unit     string
	// Addr is checked after a reload; "" when no server block that uses the
	// snippet has been confirmed to answer on loopback.
	Addr       string
	ServerName string
	Timeout    time.Duration // default 30 s
}

func (s Service) Name() string                                        { return "Nginx" }
func (s Service) Disruptive() bool                                    { return false }
func (s Service) Drift(context.Context) (bool, error)                 { return false, nil }
func (s Service) Snapshot(context.Context) (map[string]string, error) { return nil, nil }

// Apply checks the configuration with the new files and reloads Nginx. A
// failed check is an error, so the engine restores the previous files.
func (s Service) Apply(ctx context.Context, filesChanged bool) (deploy.Report, error) {
	if !filesChanged {
		return deploy.Report{}, nil
	}
	if err := Reload(ctx, s.Runner, s.Services, s.Unit); err != nil {
		return deploy.Report{}, err
	}
	return deploy.Report{Reloaded: true}, nil
}

func (s Service) Verify(ctx context.Context, want, root *x509.Certificate) error {
	if s.Addr == "" {
		return nil
	}
	t := s.Timeout
	if t == 0 {
		t = 30 * time.Second
	}
	return deploy.WaitForCertificate(ctx, s.Addr, s.ServerName, root, want, 500*time.Millisecond, t)
}

// Restore reloads Nginx with the files the engine put back, if Apply ran.
func (s Service) Restore(ctx context.Context, settings map[string]string) error {
	if !deploy.Applied(settings) {
		return nil
	}
	return Reload(ctx, s.Runner, s.Services, s.Unit)
}
