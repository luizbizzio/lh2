// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package pihole deploys certificates to Pi-hole: the FTL web server
// (Pi-hole 6+) and Lighttpd (Pi-hole 5 and older). Configuration is read
// and changed only through the official `pihole-FTL --config` command; the
// TOML file is never edited directly.
package pihole

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/execx"
)

// Stack is the Pi-hole web stack.
type Stack string

const (
	StackNone     Stack = ""
	StackFTL      Stack = "ftl"
	StackLighttpd Stack = "lighttpd"
)

// Files v1 used to recognise the Lighttpd stack (local-https.sh:1423-1427).
var lighttpdMarkers = []string{"/etc/lighttpd/conf-enabled/15-pihole-admin.conf", "/etc/lighttpd/conf-enabled/10-pihole.conf"}

// Info is what Detect found. Detection never changes anything.
type Info struct {
	Present    bool
	Stack      Stack
	FTLVersion string
	Domain     string // webserver.domain
	TLSCert    string // webserver.tls.cert
	Port       string // webserver.port
}

func ftlConfig(ctx context.Context, r execx.Runner, key string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := r.Run(ctx, "pihole-FTL", "--config", key)
	if err != nil {
		return "", fmt.Errorf("pihole-FTL --config %s: %w: %s", key, err, strings.TrimSpace(string(res.Stderr)))
	}
	v := strings.TrimSpace(strings.SplitN(string(res.Stdout), "\n", 2)[0])
	// Some FTL versions print string values in quotes.
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	return v, nil
}

func ftlSet(ctx context.Context, r execx.Runner, key, value string) error {
	if strings.ContainsAny(value, "\n\r\x00") {
		return fmt.Errorf("refusing to set %s to a value with control characters", key)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := r.Run(ctx, "pihole-FTL", "--config", key, value)
	if err != nil {
		return fmt.Errorf("pihole-FTL --config %s: %w: %s", key, err, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

var versionRE = regexp.MustCompile(`v?(\d+)\.(\d+)`)

// Detect finds Pi-hole and its web stack using v1's rules: Lighttpd if its
// Pi-hole config snippets exist (or Lighttpd runs on a Pi-hole host),
// otherwise FTL when pihole-FTL is version 6 or newer.
func Detect(ctx context.Context, r execx.Runner, lighttpdActive func() bool) (Info, error) {
	var in Info
	if _, err := r.LookPath("pihole"); err != nil {
		return in, nil
	}
	in.Present = true
	for _, m := range lighttpdMarkers {
		if _, err := os.Stat(m); err == nil {
			in.Stack = StackLighttpd
		}
	}
	if in.Stack == StackNone && lighttpdActive != nil && lighttpdActive() {
		in.Stack = StackLighttpd
	}
	if _, err := r.LookPath("pihole-FTL"); err == nil {
		res, err := r.Run(ctx, "pihole-FTL", "--version")
		if err == nil {
			in.FTLVersion = strings.TrimSpace(string(res.Stdout))
		}
		if in.Stack == StackNone {
			if major := ftlMajor(in.FTLVersion); major >= 6 {
				in.Stack = StackFTL
			} else if major > 0 {
				return in, fmt.Errorf("pihole-FTL %s has no built-in web server; Pi-hole 5 uses Lighttpd but none was found", in.FTLVersion)
			}
		}
		if in.Stack == StackFTL {
			in.Domain, _ = ftlConfig(ctx, r, "webserver.domain")
			in.TLSCert, _ = ftlConfig(ctx, r, "webserver.tls.cert")
			in.Port, _ = ftlConfig(ctx, r, "webserver.port")
		}
	}
	return in, nil
}

func ftlMajor(v string) int {
	m := versionRE.FindStringSubmatch(v)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// TLSEndpoint is one HTTPS listener of the FTL web server.
type TLSEndpoint struct {
	// Addr is host:port to connect to for a health check.
	Addr string
}

// TLSEndpoints parses webserver.port (for example
// "80o,443os,[::]:80o,[::]:443os" or "+80,+443s" or
// "192.168.1.10:8443s") and returns the TLS listeners, mapped to loopback
// addresses when they listen on all interfaces.
func TLSEndpoints(spec string) ([]TLSEndpoint, error) {
	var out []TLSEndpoint
	seen := map[string]bool{}
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		host := "127.0.0.1"
		rest := strings.TrimPrefix(item, "+")
		switch {
		case strings.HasPrefix(rest, "["):
			end := strings.Index(rest, "]:")
			if end < 0 {
				return nil, fmt.Errorf("cannot parse webserver.port entry %q", item)
			}
			h := rest[1:end]
			host = "[" + h + "]"
			if h == "::" || h == "" {
				host = "[::1]"
			}
			rest = rest[end+2:]
		case strings.Contains(rest, ":"):
			i := strings.LastIndex(rest, ":")
			if h := rest[:i]; h != "0.0.0.0" && h != "" {
				host = h
			}
			rest = rest[i+1:]
		}
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		port, err := strconv.Atoi(rest[:j])
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("cannot parse webserver.port entry %q", item)
		}
		flags := rest[j:]
		if strings.Trim(flags, "osr") != "" {
			return nil, fmt.Errorf("unknown flags in webserver.port entry %q", item)
		}
		if !strings.Contains(flags, "s") {
			continue
		}
		addr := host + ":" + strconv.Itoa(port)
		if !seen[addr] {
			seen[addr] = true
			out = append(out, TLSEndpoint{Addr: addr})
		}
	}
	return out, nil
}

// ErrNoTLSPort means Pi-hole has no HTTPS listener configured.
var ErrNoTLSPort = errors.New("Pi-hole has no HTTPS port configured (add a port with the 's' flag, such as 443s, to webserver.port)")

// TLS libraries Pi-hole FTL can be built with.
const (
	TLSMbed    = "mbedtls"
	TLSOpenSSL = "openssl"
)

// TLSLibrary reports which TLS library this FTL build uses, and why. FTL
// 6.x links mbed TLS, which cannot parse certificates with critical name
// constraints (Mbed-TLS/mbedtls#8759); FTL's development branch moved to
// OpenSSL 3 (pi-hole/FTL#2941). The build information of `pihole-FTL -vv`
// decides when it names a library; otherwise a 6.x version means mbed TLS.
// An empty result means unknown.
func TLSLibrary(ctx context.Context, r execx.Runner, version string) (lib, evidence string) {
	if res, err := r.Run(ctx, "pihole-FTL", "-vv"); err == nil {
		out := strings.ToLower(string(res.Stdout) + "\n" + string(res.Stderr))
		switch {
		case strings.Contains(out, "mbed"):
			return TLSMbed, "pihole-FTL -vv reports mbed TLS"
		case strings.Contains(out, "openssl"):
			return TLSOpenSSL, "pihole-FTL -vv reports OpenSSL"
		}
	}
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "6" || strings.HasPrefix(v, "6.") {
		return TLSMbed, "FTL " + strings.TrimSpace(version) + " (6.x releases use mbed TLS)"
	}
	return "", ""
}
