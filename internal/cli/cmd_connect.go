// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"net"
	"net/url"
	"strings"

	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/connect"
	"github.com/luizbizzio/local-https/internal/pki"
)

// cmdConnect prints a /connect link carrying the PUBLIC Root CA in its
// fragment (ADR 0008), and, separately, the fingerprint the user compares
// with what the page shows. The fingerprint is not part of the link: a link
// can be swapped, this terminal cannot.
func (a *App) cmdConnect(o *opts) int {
	c, _, err := a.loadRoot(a.detect())
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	base := o.value("--base")
	if base == "" {
		base = buildinfo.WebsiteBase + "/connect/"
	}
	link, err := connect.Link(base, c)
	if err != nil {
		a.ui.Error("%v", err)
		return ExitError
	}
	fp := pki.FingerprintColon(c)
	if a.ui.json {
		_ = a.ui.JSON(map[string]string{"link": link, "sha256": fp, "subject": c.Subject.String()})
		return ExitOK
	}
	if u, _ := url.Parse(base); u != nil && u.Scheme != "https" && !loopbackHost(u.Hostname()) {
		a.ui.Warn("%s is not HTTPS: someone on the network could change the page. Then only the check of the downloaded certificate on the device protects you.", base)
	}
	a.ui.Println("Open this link on the phone or computer that should trust your services.")
	a.ui.Println("It carries only the PUBLIC Root CA certificate, after the #, which browsers do not send to the website:")
	a.ui.Println()
	a.ui.Println("  " + link)
	a.ui.Println()
	a.ui.Println("The page must show exactly this SHA-256 fingerprint. A changed page could show it and still")
	a.ui.Println("give you another certificate, so also check it where the device shows the downloaded")
	a.ui.Println("certificate's details (before you trust it). If either differs, stop:")
	a.ui.Println()
	a.ui.Println("  " + fp)
	a.ui.Println()
	a.ui.Println("Without the website: copy the certificate itself (local-https --export-ca --out rootCA.crt) to the device.")
	return ExitOK
}

func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
