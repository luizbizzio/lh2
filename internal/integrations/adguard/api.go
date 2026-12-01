// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/secret"
)

// Client calls the AdGuard Home API on loopback with HTTP Basic
// authentication. Credentials live only as long as the client.
type Client struct {
	base string
	user string
	pass secret.Value
	http *http.Client
}

// NewClient refuses anything but a plain-HTTP loopback URL, so the
// credentials never leave this host, and never follows redirects.
func NewClient(base, user string, pass secret.Value) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid AdGuard Home API address %q", base)
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("refusing to send AdGuard Home credentials to non-loopback address %q", u.Hostname())
	}
	return &Client{base: strings.TrimRight(base, "/"), user: user, pass: pass, http: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("AdGuard Home redirected the API request (is force_https on?); set LOCAL_HTTPS_ADGUARD_URL to its HTTP address")
		},
	}}, nil
}

// TLS is AdGuard Home's TLS settings as returned by GET /control/tls/status
// and accepted by POST /control/tls/configure. Unknown fields are kept, so
// settings that a newer AdGuard Home adds are sent back unchanged.
type TLS map[string]any

// Fields that describe the loaded certificate; they are not settings.
var statusFields = []string{"valid_cert", "valid_chain", "valid_key", "valid_pair", "key_type", "subject", "issuer",
	"not_before", "not_after", "dns_names", "warning_validation"}

func (t TLS) str(k string) string { s, _ := t[k].(string); return s }
func (t TLS) flag(k string) bool  { b, _ := t[k].(bool); return b }
func (t TLS) num(k string) int    { f, _ := t[k].(float64); return int(f) }

// CertificatePath, KeyPath, Enabled, HTTPSPort and ServerName read t.
func (t TLS) CertificatePath() string { return t.str("certificate_path") }
func (t TLS) KeyPath() string         { return t.str("private_key_path") }
func (t TLS) Enabled() bool           { return t.flag("enabled") }
func (t TLS) HTTPSPort() int          { return t.num("port_https") }
func (t TLS) ServerName() string      { return t.str("server_name") }

// Problem explains why AdGuard Home refused a configuration, or "".
func (t TLS) Problem() string {
	for _, k := range []string{"valid_cert", "valid_key", "valid_pair"} {
		if v, ok := t[k].(bool); ok && !v {
			if w := t.str("warning_validation"); w != "" {
				return w
			}
			return "AdGuard Home reports " + k + "=false"
		}
	}
	return ""
}

// WithFiles returns the settings to send: t with the status fields
// removed, TLS enabled and the certificate and key read from files.
// Inline PEM data is cleared (AdGuard Home refuses both at once).
func (t TLS) WithFiles(certPath, keyPath, serverName string, port int) TLS {
	out := t.settings()
	out["enabled"] = true
	out["certificate_path"], out["private_key_path"] = certPath, keyPath
	out["certificate_chain"], out["private_key"] = "", ""
	out["private_key_saved"] = false
	if serverName != "" {
		out["server_name"] = serverName
	}
	if port > 0 {
		out["port_https"] = port
	}
	return out
}

// Restorable returns t as settings to send back on rollback. A key that
// was stored inline is kept by AdGuard Home (private_key_saved), since the
// API never returns it.
func (t TLS) Restorable() TLS {
	out := t.settings()
	if t.KeyPath() == "" && t.flag("private_key_saved") {
		out["private_key"], out["private_key_saved"] = "", true
	}
	return out
}

func (t TLS) settings() TLS {
	out := TLS{}
	for k, v := range t {
		out[k] = v
	}
	for _, k := range statusFields {
		delete(out, k)
	}
	return out
}

func (c *Client) do(ctx context.Context, method, path string, body any) (TLS, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.SetBasicAuth(c.user, c.pass.Reveal())
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, errors.New("AdGuard Home refused the user name or password")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("AdGuard Home %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	var t TLS
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("AdGuard Home %s: unexpected answer: %w", path, err)
	}
	return t, nil
}

// Status returns the current TLS settings.
func (c *Client) Status(ctx context.Context) (TLS, error) {
	return c.do(ctx, http.MethodGet, "/control/tls/status", nil)
}

// Configure applies settings and returns AdGuard Home's verdict. AdGuard
// Home answers 200 also when it refuses the pair; that is an error here.
func (c *Client) Configure(ctx context.Context, settings TLS) (TLS, error) {
	t, err := c.do(ctx, http.MethodPost, "/control/tls/configure", settings)
	if err != nil {
		return nil, err
	}
	if p := t.Problem(); p != "" {
		return t, fmt.Errorf("AdGuard Home did not accept the certificate: %s", p)
	}
	return t, nil
}
