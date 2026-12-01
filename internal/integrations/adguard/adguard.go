// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package adguard deploys certificates to AdGuard Home.
//
// Verified upstream behaviour (AdGuard Home v1.0.0, internal/aghtls
// defaultmanager.go, internal/home/web.go, authhttp.go):
//   - With tls.certificate_path and tls.private_key_path set, AdGuard Home
//     watches both files (since v0.107.72) and, when the certificate file's
//     modification time changes, reloads the pair in memory. New handshakes
//     get the new certificate; no listener restarts and plain DNS is not
//     touched. Only the certificate's mtime is compared and both files are
//     read together, so the key must be written BEFORE the certificate.
//   - POST /control/tls/configure validates the pair (a chain that does not
//     verify against the system roots is only a warning), persists the
//     YAML, restarts the HTTPS server and reconfigures the DNS server. It
//     answers 200 even when the pair is refused; the body says why.
//   - /control/* accepts HTTP Basic authentication when no session cookie
//     is sent.
//
// Credentials are used for one configuration run and never stored.
package adguard

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
)

// ConfigCandidates are AdGuard Home configuration files of native installs
// (the official install script uses /opt/AdGuardHome).
var ConfigCandidates = []string{"/opt/AdGuardHome/AdGuardHome.yaml"}

// SnapConfig is the configuration of the snap package. Its confinement
// cannot read files outside the snap, so it is reported, not configured.
const SnapConfig = "/var/snap/adguard-home/current/AdGuardHome.yaml"

var unitCandidates = []string{"AdGuardHome.service"}

var execRE = regexp.MustCompile(`AdGuardHome`)

// Info describes a detected AdGuard Home installation.
type Info struct {
	Present bool
	Snap    bool
	// ConfigFile is the AdGuardHome.yaml in use.
	ConfigFile string
	// ConfigErr is set when that file could not be read completely.
	ConfigErr error
	Unit      string
	// APIURL is the plain-HTTP web interface on loopback.
	APIURL string
	// Settings read from the YAML (read-only; changes go through the API).
	TLSEnabled bool
	HTTPSPort  int
	CertPath   string
	KeyPath    string
	ServerName string
}

// HealthAddr is the loopback HTTPS address once TLS is enabled.
func (in Info) HealthAddr() string {
	if !in.TLSEnabled || in.HTTPSPort <= 0 {
		return ""
	}
	return "127.0.0.1:" + strconv.Itoa(in.HTTPSPort)
}

// Detect finds a native AdGuard Home installation and reads the settings
// it needs from AdGuardHome.yaml. It changes nothing.
func Detect(ctx context.Context, s platform.Services) Info {
	var in Info
	candidates := ConfigCandidates
	for _, u := range unitCandidates {
		if load, err := s.Show(ctx, u, "LoadState"); err != nil || load != "loaded" {
			continue
		}
		if ex, _ := s.Show(ctx, u, "ExecStart"); execRE.MatchString(ex) {
			in.Unit = u
			// A service started with -c reads its configuration there.
			if c := ConfigFromExec(ex); c != "" {
				candidates = []string{c}
			}
			break
		}
	}
	for _, f := range candidates {
		b, err := keystore.ReadFileSafe(f, maxConfig)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		in.ConfigFile = f
		if err == nil {
			var st Settings
			st, err = ParseYAML(b)
			in.apply(st)
		}
		in.ConfigErr = err
		break
	}
	if in.ConfigFile == "" && in.Unit == "" {
		if _, err := os.Stat(SnapConfig); err == nil {
			in.Present, in.Snap, in.ConfigFile = true, true, SnapConfig
			return in
		}
	}
	if in.ConfigFile == "" && in.Unit != "" {
		in.APIURL = apiURL("") // AdGuard Home's default web address
	}
	in.Present = in.ConfigFile != "" || in.Unit != ""
	return in
}

// maxConfig bounds AdGuardHome.yaml (large client and rule lists included).
const maxConfig = 16 << 20

// ConfigFromExec returns the -c/--config path of a systemd ExecStart value
// ("{ path=... ; argv[]=/opt/AdGuardHome/AdGuardHome -s run -c FILE ; ... }"
// or a plain command line), or "".
func ConfigFromExec(exec string) string {
	if _, rest, ok := strings.Cut(exec, "argv[]="); ok {
		exec, _, _ = strings.Cut(rest, " ;")
	}
	f := strings.Fields(exec)
	for i, a := range f {
		switch {
		case (a == "-c" || a == "--config") && i+1 < len(f):
			return f[i+1]
		case strings.HasPrefix(a, "--config="):
			return strings.TrimPrefix(a, "--config=")
		}
	}
	return ""
}

// Settings are the few AdGuardHome.yaml values local-https reads.
type Settings struct {
	HTTPAddress string // http.address (v0.107.x and later)
	TLSEnabled  bool
	HTTPSPort   int
	CertPath    string
	KeyPath     string
	ServerName  string
}

func (in *Info) apply(s Settings) {
	in.TLSEnabled, in.HTTPSPort, in.CertPath, in.KeyPath, in.ServerName = s.TLSEnabled, s.HTTPSPort, s.CertPath, s.KeyPath, s.ServerName
	in.APIURL = apiURL(s.HTTPAddress)
}

// apiURL turns http.address ("0.0.0.0:3000", "[::]:80", "192.168.1.2:80")
// into a loopback URL. An address bound to one specific non-loopback IP
// is not reachable on loopback; the API is then unknown.
func apiURL(addr string) string {
	if addr == "" {
		return "http://127.0.0.1:3000"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	if p, err := strconv.Atoi(port); err != nil || p <= 0 || p > 65535 {
		return ""
	}
	ip := net.ParseIP(host)
	switch {
	case host == "" || (ip != nil && ip.IsUnspecified()):
		return "http://127.0.0.1:" + port
	case ip != nil && ip.IsLoopback():
		return "http://" + net.JoinHostPort(host, port)
	}
	return ""
}

// ParseYAML reads http.address and the tls settings from AdGuardHome.yaml.
// It understands only the plain "key: value" block layout AdGuard Home
// writes, ignores everything else, and is bounded by the caller's read
// limit. It is used for detection only: changes go through the API. A file
// it cannot read to the end is an error, never a partial result.
func ParseYAML(b []byte) (Settings, error) {
	var s Settings
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), maxConfig)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = unquote(strings.TrimSpace(val))
		if indent == 0 {
			section = key
			continue
		}
		if indent != 2 {
			continue
		}
		switch section + "." + key {
		case "http.address":
			s.HTTPAddress = val
		case "tls.enabled":
			s.TLSEnabled = val == "true"
		case "tls.port_https":
			s.HTTPSPort, _ = strconv.Atoi(val)
		case "tls.certificate_path":
			s.CertPath = val
		case "tls.private_key_path":
			s.KeyPath = val
		case "tls.server_name":
			s.ServerName = val
		}
	}
	if err := sc.Err(); err != nil {
		return Settings{}, fmt.Errorf("read AdGuardHome.yaml: %w", err)
	}
	return s, nil
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// PortInUse reports whether a TCP port is taken on any address (used
// before asking AdGuard Home, which listens on all addresses, to use it).
func PortInUse(port int) bool {
	p := strconv.Itoa(port)
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", p), time.Second); err == nil {
		c.Close()
		return true
	}
	l, err := net.Listen("tcp", ":"+p)
	if err != nil {
		return true // bound on a specific address, or not allowed: do not use it
	}
	l.Close()
	return false
}
