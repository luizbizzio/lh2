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

// Client talks to the Technitium HTTP API on loopback. Credentials are used
// for one session and never stored (v1 behaviour).
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient builds a client for a loopback base URL. Over HTTPS the server
// must present a chain to root (our CA); TLS verification is never turned
// off unless insecureLoopback is set, which is honoured only for loopback
// addresses (LOCAL_HTTPS_TECH_INSECURE_TLS, kept from v1 with a warning).
func NewClient(base string, root *x509.Certificate, insecureLoopback bool) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("refusing to send Technitium credentials to non-loopback address %q", host)
	}
	tr := &http.Transport{Proxy: nil}
	if u.Scheme == "https" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		switch {
		case insecureLoopback:
			cfg.InsecureSkipVerify = true //nolint:gosec // explicit opt-in, loopback only
		case root != nil:
			// The certificate is checked against our root; the host name is
			// not, because the loopback address is not one of its SANs.
			pool := x509.NewCertPool()
			pool.AddCert(root)
			cfg.InsecureSkipVerify = true //nolint:gosec // replaced by VerifyPeerCertificate below
			cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				leaf, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				inter := x509.NewCertPool()
				for _, r := range raw[1:] {
					if c, err := x509.ParseCertificate(r); err == nil {
						inter.AddCert(c)
					}
				}
				_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
				return err
			}
		default:
			return nil, errors.New("Technitium HTTPS API is not signed by the local CA; use the HTTP API on port 5380 or set LOCAL_HTTPS_TECH_INSECURE_TLS=1")
		}
		tr.TLSClientConfig = cfg
	}
	return &Client{BaseURL: strings.TrimSuffix(base, "/"), HTTP: &http.Client{Transport: tr, Timeout: 20 * time.Second}}, nil
}

type apiResponse struct {
	Status       string          `json:"status"`
	Token        string          `json:"token"`
	ErrorMessage string          `json:"errorMessage"`
	InnerError   string          `json:"innerErrorMessage"`
	Response     json.RawMessage `json:"response"`
}

func (c *Client) call(ctx context.Context, path string, form url.Values) (*apiResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var r apiResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: unexpected response (HTTP %d)", path, resp.StatusCode)
	}
	if r.Status != "ok" {
		msg := r.ErrorMessage
		if msg == "" {
			msg = r.InnerError
		}
		if msg == "" {
			msg = r.Status
		}
		return &r, fmt.Errorf("%s: %s", path, msg)
	}
	return &r, nil
}

// Session is a logged-in API session.
type Session struct {
	c     *Client
	token secret.Value
}

// Login authenticates (TOTP optional).
func (c *Client) Login(ctx context.Context, user string, pass secret.Value, totp string) (*Session, error) {
	form := url.Values{"user": {user}, "pass": {pass.Reveal()}, "includeInfo": {"false"}}
	if totp != "" {
		form.Set("totp", totp)
	}
	r, err := c.call(ctx, "/api/user/login", form)
	if err != nil {
		return nil, err
	}
	if r.Token == "" {
		return nil, errors.New("Technitium login returned no token")
	}
	return &Session{c: c, token: secret.FromString(r.Token)}, nil
}

// Logout ends the session (best effort).
func (s *Session) Logout(ctx context.Context) {
	_, _ = s.c.call(ctx, "/api/user/logout", url.Values{"token": {s.token.Reveal()}})
	s.token.Destroy()
}

// WebTLS are the web service TLS settings we read back.
type WebTLS struct {
	EnableTLS bool   `json:"webServiceEnableTls"`
	TLSPort   int    `json:"webServiceTlsPort"`
	CertPath  string `json:"webServiceTlsCertificatePath"`
}

// GetWebTLS reads the web service TLS settings.
func (s *Session) GetWebTLS(ctx context.Context) (WebTLS, error) {
	r, err := s.c.call(ctx, "/api/settings/get", url.Values{"token": {s.token.Reveal()}})
	if err != nil {
		return WebTLS{}, err
	}
	var w WebTLS
	if err := json.Unmarshal(r.Response, &w); err != nil {
		return WebTLS{}, fmt.Errorf("parse settings: %w", err)
	}
	return w, nil
}

// SetWebTLS applies the same settings as v1 (local-https.sh:1841-1847).
func (s *Session) SetWebTLS(ctx context.Context, pfxPath string, pfxPass secret.Value) error {
	if len(pfxPath) > 255 || pfxPass.Len() > 255 {
		return errors.New("Technitium limits the PFX path and password to 255 characters")
	}
	_, err := s.c.call(ctx, "/api/settings/set", url.Values{
		"token":                                 {s.token.Reveal()},
		"webServiceEnableTls":                   {"true"},
		"webServiceUseSelfSignedTlsCertificate": {"false"},
		"webServiceTlsCertificatePath":          {pfxPath},
		"webServiceTlsCertificatePassword":      {pfxPass.Reveal()},
	})
	return err
}
