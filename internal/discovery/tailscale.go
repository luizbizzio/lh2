// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/pki"
)

// Tailscale is what v1 read from `tailscale status -json` (local-https.sh:1092-1104).
// Tailscale is optional: it is never required and never replaces the
// private CA; its DNS names are only added to certificate SANs.
type Tailscale struct {
	// FQDN is Self.DNSName without the trailing dot, e.g. "pi.tail1234.ts.net".
	FQDN string
	// Short is the first label of FQDN, e.g. "pi".
	Short string
	// Suffix is the tailnet DNS suffix, e.g. "tail1234.ts.net".
	Suffix string
	IPs    []netip.Addr
}

// ErrNoTailscale means the tailscale CLI is not installed.
var ErrNoTailscale = errors.New("tailscale is not installed")

// tailscaleExtraDirs are the locations of the tailscale CLI outside the
// trusted PATH directories, for this operating system only. On Unix a
// Windows path such as C:\Program Files\Tailscale is a relative name, which
// would be resolved against the working directory (R22-01).
func tailscaleExtraDirs(goos string) []string {
	switch goos {
	case "windows":
		return []string{`C:\Program Files\Tailscale`}
	case "darwin":
		return []string{"/Applications/Tailscale.app/Contents/MacOS"}
	}
	return nil
}

// DetectTailscale runs `tailscale status --json` and extracts this node's
// names. It returns ErrNoTailscale if the CLI is missing, and an error if
// Tailscale is installed but not logged in.
func DetectTailscale(ctx context.Context, r execx.Runner) (Tailscale, error) {
	if _, err := r.LookPath("tailscale"); err != nil {
		sys, ok := r.(execx.System)
		if !ok {
			return Tailscale{}, ErrNoTailscale
		}
		sys.ExtraDirs = append(sys.ExtraDirs, tailscaleExtraDirs(runtime.GOOS)...)
		if _, err := sys.LookPath("tailscale"); err != nil {
			return Tailscale{}, ErrNoTailscale
		}
		r = sys
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res, err := r.Run(ctx, "tailscale", "status", "--json")
	if err != nil && len(res.Stdout) == 0 {
		return Tailscale{}, fmt.Errorf("tailscale status: %w", err)
	}
	return parseTailscaleStatus(res.Stdout)
}

func parseTailscaleStatus(b []byte) (Tailscale, error) {
	var st struct {
		MagicDNSSuffix string
		Self           *struct {
			DNSName      string
			TailscaleIPs []string
		}
		CurrentTailnet *struct {
			MagicDNSSuffix string
		}
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return Tailscale{}, fmt.Errorf("parse tailscale status: %w", err)
	}
	if st.Self == nil || strings.TrimSpace(st.Self.DNSName) == "" {
		return Tailscale{}, errors.New("tailscale is installed but this node has no DNS name (not logged in?)")
	}
	fqdn, err := pki.NormalizeDNSName(st.Self.DNSName)
	if err != nil {
		return Tailscale{}, fmt.Errorf("tailscale DNS name: %w", err)
	}
	ts := Tailscale{FQDN: fqdn, Short: strings.SplitN(fqdn, ".", 2)[0]}
	suffix := st.MagicDNSSuffix
	if st.CurrentTailnet != nil && st.CurrentTailnet.MagicDNSSuffix != "" {
		suffix = st.CurrentTailnet.MagicDNSSuffix
	}
	if suffix == "" {
		if i := strings.IndexByte(fqdn, '.'); i > 0 {
			suffix = fqdn[i+1:]
		}
	}
	if s, err := pki.NormalizeDNSName(suffix); err == nil {
		ts.Suffix = s
	}
	for _, s := range st.Self.TailscaleIPs {
		if ip, err := pki.ParseIP(s); err == nil {
			ts.IPs = append(ts.IPs, ip)
		}
	}
	return ts, nil
}
