// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pihole

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
)

// v1's markers (local-https.sh:1615).
const (
	BeginMarker = "# BEGIN local-https"
	EndMarker   = "# END local-https"
)

// Lighttpd deploys to Pi-hole 5 (and older) Lighttpd, reproducing v1's
// configuration block (local-https.sh:1583-1635): an HTTPS listener on 443
// using the PEM, and an HTTP redirect for /admin. Restarting Lighttpd does
// not interrupt DNS on Pi-hole 5 (DNS is pihole-FTL), so it is not
// disruptive. Packages are never installed during renewal.
type Lighttpd struct {
	Runner   execx.Runner
	Services platform.Services
	// ConfigFile is /etc/lighttpd/lighttpd.conf.
	ConfigFile string
	PEMPath    string
	// PreferredHost is the host in the /admin redirect (v1 choose_preferred_dns).
	PreferredHost string
	ServerName    string
	// ModuleCheck reports whether mod_openssl is installed (tests inject).
	ModuleCheck func() bool
	Unit        string
}

func (l Lighttpd) unit() string {
	if l.Unit != "" {
		return l.Unit
	}
	return "lighttpd"
}

func (l Lighttpd) Name() string     { return "Pi-hole Lighttpd" }
func (l Lighttpd) Disruptive() bool { return false }

// Block returns v1's configuration block for the PEM and preferred host.
func Block(pem, preferred string) string {
	return fmt.Sprintf(`$SERVER["socket"] == ":443" {
    ssl.engine = "enable"
    ssl.pemfile = %q
}

$SERVER["socket"] == ":80" {
    url.redirect = ( "^/admin(.*)" => "https://%s/admin$1" )
}
`, pem, preferred)
}

var modulesRE = regexp.MustCompile(`(?m)^\s*server\.modules\s*=\s*\(`)

// Render returns the configuration with mod_openssl enabled and the
// local-https block inserted or replaced. Content outside the block is
// preserved byte for byte, apart from the one inserted module line.
func Render(conf []byte, block string) ([]byte, error) {
	s := string(conf)
	b := strings.Count(s, BeginMarker)
	e := strings.Count(s, EndMarker)
	switch {
	case b != e:
		return nil, fmt.Errorf("found %d %q and %d %q markers; fix the file manually", b, BeginMarker, e, EndMarker)
	case b > 1:
		return nil, errors.New("found more than one local-https block; fix the file manually")
	}
	if !strings.Contains(s, `"mod_openssl"`) {
		loc := modulesRE.FindStringIndex(s)
		if loc == nil {
			return nil, errors.New("server.modules not found; cannot enable mod_openssl")
		}
		s = s[:loc[1]] + "\n        \"mod_openssl\"," + s[loc[1]:]
	}
	section := BeginMarker + "\n" + block + EndMarker
	if b == 1 {
		i := strings.Index(s, BeginMarker)
		j := strings.Index(s, EndMarker)
		if j < i {
			return nil, errors.New("END marker appears before BEGIN marker; fix the file manually")
		}
		// v1 writes the block with a blank line before END on first install
		// and without it on updates. Keep an equivalent block byte for byte,
		// so a migrated installation is not rewritten (or restarted).
		if sameBlock(s[i+len(BeginMarker):j], block) {
			return []byte(s), nil
		}
		s = s[:i] + section + s[j+len(EndMarker):]
	} else {
		if !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		s += "\n" + section + "\n"
	}
	return []byte(s), nil
}

// sameBlock compares block contents ignoring blank lines and trailing
// whitespace, which do not change Lighttpd's configuration.
func sameBlock(a, b string) bool {
	norm := func(s string) []string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if l = strings.TrimRight(l, " \t\r"); l != "" {
				out = append(out, l)
			}
		}
		return out
	}
	return slices.Equal(norm(a), norm(b))
}

// Remove deletes the local-https block (uninstall), keeping everything else.
func Remove(conf []byte) []byte {
	s := string(conf)
	i := strings.Index(s, BeginMarker)
	j := strings.Index(s, EndMarker)
	if i < 0 || j < i {
		return conf
	}
	end := j + len(EndMarker)
	if end < len(s) && s[end] == '\n' {
		end++
	}
	if i > 0 && s[i-1] == '\n' && i > 1 && s[i-2] == '\n' {
		i--
	}
	return []byte(s[:i] + s[end:])
}

func (l Lighttpd) read() ([]byte, error) {
	return keystore.ReadFileSafe(l.ConfigFile, 1<<20)
}

func (l Lighttpd) Drift(context.Context) (bool, error) {
	conf, err := l.read()
	if err != nil {
		return false, err
	}
	want, err := Render(conf, Block(l.PEMPath, l.PreferredHost))
	if err != nil {
		return false, err
	}
	return !bytes.Equal(conf, want), nil
}

func (l Lighttpd) Snapshot(context.Context) (map[string]string, error) {
	conf, err := l.read()
	if err != nil {
		return nil, err
	}
	return map[string]string{"lighttpd.conf": base64.StdEncoding.EncodeToString(conf)}, nil
}

func (l Lighttpd) write(conf []byte) error {
	mode, uid, gid, err := keystore.FileMeta(l.ConfigFile)
	if err != nil {
		return err
	}
	return keystore.WriteFileAtomic(l.ConfigFile, conf, keystore.FileSpec{Mode: os.FileMode(mode), UID: uid, GID: gid, WindowsInherit: true})
}

func (l Lighttpd) test(ctx context.Context) error {
	if _, err := l.Runner.LookPath("lighttpd"); err != nil {
		return nil // v1 skipped the test when lighttpd was not in PATH
	}
	res, err := l.Runner.Run(ctx, "lighttpd", "-tt", "-f", l.ConfigFile)
	if err != nil {
		return fmt.Errorf("lighttpd configuration test failed: %s", strings.TrimSpace(string(res.Stderr)+string(res.Stdout)))
	}
	return nil
}

func (l Lighttpd) Apply(ctx context.Context, filesChanged bool) (deploy.Report, error) {
	if l.ModuleCheck != nil && !l.ModuleCheck() {
		return deploy.Report{}, errors.New("lighttpd mod_openssl is not installed; run local-https --configure to install lighttpd-mod-openssl")
	}
	conf, err := l.read()
	if err != nil {
		return deploy.Report{}, err
	}
	want, err := Render(conf, Block(l.PEMPath, l.PreferredHost))
	if err != nil {
		return deploy.Report{}, err
	}
	changed := !bytes.Equal(conf, want)
	if changed {
		if err := l.write(want); err != nil {
			return deploy.Report{}, err
		}
		if err := l.test(ctx); err != nil {
			_ = l.write(conf)
			return deploy.Report{}, err
		}
	}
	if !changed && !filesChanged {
		return deploy.Report{}, nil
	}
	// A failed restart may still have stopped Lighttpd: report it as
	// attempted, so a rollback restarts it with the previous files (R32-01,
	// as FTL does).
	if err := l.Services.Restart(ctx, l.unit()); err != nil {
		return deploy.Report{Restarted: true}, err
	}
	return deploy.Report{Restarted: true}, nil
}

func (l Lighttpd) Verify(ctx context.Context, want, root *x509.Certificate) error {
	return deploy.WaitForCertificate(ctx, "127.0.0.1:443", l.ServerName, root, want, 2*time.Second, 60*time.Second)
}

func (l Lighttpd) Restore(ctx context.Context, s map[string]string) error {
	changed := false
	if enc, ok := s["lighttpd.conf"]; ok {
		old, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return err
		}
		if cur, err := l.read(); err != nil || !bytes.Equal(cur, old) {
			if err := l.write(old); err != nil {
				return err
			}
			changed = true
		}
	}
	if !changed && !deploy.Applied(s) {
		return nil
	}
	return l.Services.Restart(ctx, l.unit())
}
