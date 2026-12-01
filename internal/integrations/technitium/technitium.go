// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package technitium deploys certificates to Technitium DNS Server.
//
// Verified upstream behaviour (DnsServerCore/DnsWebService.cs, v15.6): the
// web service re-reads its PFX when the file's LastWriteTimeUtc changes,
// checked every 60 seconds, and serves every certificate in the PFX as the
// chain. Renewal therefore normally needs no restart (and no DNS
// interruption). Two exceptions keep v1's restart: a v1 drop-in that
// bind-mounts the single PFX file (a replaced file keeps the old inode
// inside the service sandbox), and a reload that does not happen in time.
package technitium

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/deploy"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/platform"
)

// Unit candidates checked by v1 (local-https.sh:504-542).
var unitCandidates = []string{"dns.service", "technitium-dns.service", "technitiumdns.service", "TechnitiumDnsServer.service"}

var execRE = regexp.MustCompile(`(?i)technitium|TechnitiumDnsServer|dnsserver`)

// DropinMarker identifies the drop-in local-https manages (same as v1).
const DropinMarker = "# Managed by local-https: Technitium certificate access"

// Info describes a detected Technitium installation.
type Info struct {
	Present bool
	// HTTPURL is the plain-HTTP API on loopback, if reachable.
	HTTPURL string
	// TLSAddr is the HTTPS web service on loopback, if reachable.
	TLSAddr string
	Unit    string
	User    string // "root" when User= is empty (systemd default)
	// Dropin is the managed drop-in path, if present; DropinPaths its
	// ReadOnlyPaths entries.
	Dropin      string
	DropinPaths []string
}

func reachable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// Detect finds Technitium on loopback (ports 5380 and 53443, as v1) and its
// systemd unit and user. It changes nothing.
func Detect(ctx context.Context, s platform.Services, unitDir string) Info {
	var in Info
	if reachable("127.0.0.1:5380") {
		in.HTTPURL = "http://127.0.0.1:5380"
	}
	if reachable("127.0.0.1:53443") {
		in.TLSAddr = "127.0.0.1:53443"
	}
	for _, u := range unitCandidates {
		if load, err := s.Show(ctx, u, "LoadState"); err != nil || load != "loaded" {
			continue
		}
		if ex, _ := s.Show(ctx, u, "ExecStart"); execRE.MatchString(ex) {
			in.Unit = u
			break
		}
	}
	in.Present = in.HTTPURL != "" || in.TLSAddr != "" || in.Unit != ""
	if in.Unit != "" {
		in.User, _ = s.Show(ctx, in.Unit, "User")
		if in.User == "" {
			in.User = "root"
		}
		p := DropinPath(unitDir, in.Unit)
		if b, err := keystore.ReadFileSafe(p, 1<<16); err == nil && strings.Contains(string(b), DropinMarker) {
			in.Dropin = p
			for _, line := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ReadOnlyPaths="); ok {
					in.DropinPaths = append(in.DropinPaths, strings.TrimSpace(v))
				}
			}
		}
	}
	return in
}

// WaitReachable waits until the web service accepts connections again
// (after a restart), up to timeout.
func WaitReachable(ctx context.Context, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if reachable("127.0.0.1:5380") || reachable("127.0.0.1:53443") {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return false
}

// DropinPath is where the managed drop-in lives for unit.
func DropinPath(unitDir, unit string) string {
	return filepath.Join(unitDir, unit+".d", "local-https.conf")
}

// NeedsRestartOnDeploy reports whether the drop-in bind-mounts the PFX
// file itself (v1 style), which hides a replaced file from the running
// service until it restarts.
func (in Info) NeedsRestartOnDeploy(pfx string) bool {
	for _, p := range in.DropinPaths {
		if filepath.Clean(p) == filepath.Clean(pfx) {
			return true
		}
	}
	return false
}

// DropinContent is the drop-in granting read-only access to dir.
func DropinContent(dir string) string {
	return DropinMarker + "\n[Service]\nReadOnlyPaths=" + dir + "\n"
}

// WriteDropin installs or updates the drop-in and reloads systemd. It
// returns true when the file changed (a service restart is then needed for
// the sandbox change to take effect).
func WriteDropin(ctx context.Context, s platform.Services, unitDir, unit, content string) (bool, error) {
	if !platform.ValidUnitName(unit) {
		return false, fmt.Errorf("invalid unit %q", unit)
	}
	p := DropinPath(unitDir, unit)
	if b, err := keystore.ReadFileSafe(p, 1<<16); err == nil {
		if string(b) == content {
			return false, nil
		}
		if !strings.Contains(string(b), DropinMarker) {
			return false, fmt.Errorf("%s exists and is not managed by local-https; not touching it", p)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := keystore.EnsureDir(filepath.Dir(p), keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1}); err != nil {
		return false, err
	}
	if err := keystore.WriteFileAtomic(p, []byte(content), keystore.FileSpec{Mode: 0o644, UID: -1, GID: -1}); err != nil {
		return false, err
	}
	return true, s.DaemonReload(ctx)
}

// RemoveDropin deletes the managed drop-in (only if it carries the marker).
func RemoveDropin(ctx context.Context, s platform.Services, unitDir, unit string) error {
	p := DropinPath(unitDir, unit)
	b, err := keystore.ReadFileSafe(p, 1<<16)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.Contains(string(b), DropinMarker) {
		return nil
	}
	if err := keystore.RemoveFile(p); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(p))
	return s.DaemonReload(ctx)
}

var userRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// EnsureGroupMember adds user to group with usermod -aG, as v1 did for the
// shared certs group (legacy installations only).
func EnsureGroupMember(ctx context.Context, r execx.Runner, user, group string) error {
	if !userRE.MatchString(user) || !userRE.MatchString(group) {
		return fmt.Errorf("invalid user or group name %q/%q", user, group)
	}
	res, err := r.Run(ctx, "id", "-nG", "--", user)
	if err == nil {
		for _, g := range strings.Fields(string(res.Stdout)) {
			if g == group {
				return nil
			}
		}
	}
	if _, err := r.Run(ctx, "usermod", "-aG", group, "--", user); err != nil {
		return fmt.Errorf("add %s to group %s: %w", user, group, err)
	}
	return nil
}

// Service is the renewal-time adapter.
type Service struct {
	Services platform.Services
	Unit     string
	// Addr is the HTTPS web service address checked after deployment.
	Addr       string
	ServerName string
	// RestartOnDeploy keeps v1's restart (per-file drop-in).
	RestartOnDeploy bool
	ReloadTimeout   time.Duration // default 150 s (the reloader runs every 60 s)
	RestartTimeout  time.Duration // default 90 s
	DNSAddr         string        // default 127.0.0.1:53
	DNSTimeout      time.Duration // default 90 s
	Log             func(string)
}

func (s Service) Name() string { return "Technitium DNS" }

// Disruptive is true only when a restart is required: Technitium is a DNS
// server, so restarting it interrupts DNS.
func (s Service) Disruptive() bool                                    { return s.RestartOnDeploy }
func (s Service) Drift(context.Context) (bool, error)                 { return false, nil }
func (s Service) Snapshot(context.Context) (map[string]string, error) { return nil, nil }

func (s Service) restart(ctx context.Context) (deploy.Report, error) {
	if s.Unit == "" {
		return deploy.Report{}, errors.New("Technitium service unit not found; restart it manually")
	}
	dnsAddr := s.DNSAddr
	if dnsAddr == "" {
		dnsAddr = "127.0.0.1:53"
	}
	start := time.Now()
	if err := s.Services.Restart(ctx, s.Unit); err != nil {
		return deploy.Report{}, err
	}
	rep := deploy.Report{Restarted: true}
	dt := s.DNSTimeout
	if dt == 0 {
		dt = 90 * time.Second
	}
	if gap, err := deploy.WaitForDNS(ctx, dnsAddr, "localhost", start, dt); err == nil {
		rep.Interruption = fmt.Sprintf("DNS unavailable for at most %.1f s during the Technitium restart", gap.Seconds())
	} else {
		rep.Warning = "DNS did not answer on " + dnsAddr + " after the restart"
	}
	return rep, nil
}

func (s Service) Apply(ctx context.Context, filesChanged bool) (deploy.Report, error) {
	if !filesChanged {
		return deploy.Report{}, nil
	}
	if s.RestartOnDeploy {
		return s.restart(ctx)
	}
	return deploy.Report{}, nil // Technitium reloads the PFX by itself
}

func (s Service) Verify(ctx context.Context, want, root *x509.Certificate) error {
	if s.Addr == "" {
		return nil // HTTPS web service not enabled; nothing to check
	}
	rt := s.ReloadTimeout
	if rt == 0 {
		rt = 150 * time.Second
	}
	err := deploy.WaitForCertificate(ctx, s.Addr, s.ServerName, root, want, 5*time.Second, rt)
	if err == nil || s.RestartOnDeploy || s.Unit == "" {
		return err
	}
	if s.Log != nil {
		s.Log("Technitium did not reload the certificate automatically; restarting it once")
	}
	if _, rerr := s.restart(ctx); rerr != nil {
		return errors.Join(err, rerr)
	}
	t := s.RestartTimeout
	if t == 0 {
		t = 90 * time.Second
	}
	return deploy.WaitForCertificate(ctx, s.Addr, s.ServerName, root, want, 2*time.Second, t)
}

func (s Service) Restore(ctx context.Context, settings map[string]string) error {
	if s.RestartOnDeploy && deploy.Applied(settings) {
		_, err := s.restart(ctx)
		return err
	}
	return nil
}
