// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package renewal

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/ca"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

type quietLog struct{}

func (quietLog) Info(string) {}
func (quietLog) Warn(string) {}

type countingRunner struct{ calls [][]string }

func (r *countingRunner) LookPath(n string) (string, error) { return n, nil }
func (r *countingRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	return execx.Result{}, nil
}

type fixture struct {
	paths  platform.Paths
	cfg    *config.Config
	st     *state.State
	store  ca.Store
	outDir string
	runner *countingRunner
	host   Host
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	p := platform.Under(root)
	dspec := keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	for _, d := range []string{p.ConfigDir, p.StateDir, p.PrivateDir} {
		if err := keystore.EnsureDir(d, dspec); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(root, "out")
	if err := keystore.EnsureDir(out, dspec); err != nil {
		t.Fatal(err)
	}
	st := ca.NewStore(p)
	st.PrivateSpec.WindowsIncludeCurrentUser = true
	st.PublicSpec.WindowsIncludeCurrentUser = true
	st.DirSpec.WindowsIncludeCurrentUser = true

	cfg := config.NewStandard("pi.hole")
	cfg.Issuer.ScopeDNS = []string{"pihole"}
	cfg.Certificates = []config.Certificate{{
		ID: "web", Kind: config.KindManual, HostIdentity: true,
		Outputs: []config.Output{
			{Format: config.FormatBundle, Path: filepath.Join(out, "bundle.pem"), Mode: "0640"},
			{Format: config.FormatPFX, Path: filepath.Join(out, "server.pfx"), Mode: "0640"},
			{Format: config.FormatCert, Path: filepath.Join(out, "cert.pem")},
			{Format: config.FormatChain, Path: filepath.Join(out, "chain.pem")},
			{Format: config.FormatKey, Path: filepath.Join(out, "key.pem")},
		},
		Reload: []string{"/bin/true"},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(cfg, "pihole", t0); err != nil {
		t.Fatal(err)
	}
	return &fixture{
		paths: p, cfg: cfg, st: state.New(t0), store: st, outDir: out, runner: &countingRunner{},
		host: Host{Hostname: "pihole", Addrs: []discovery.Addr{
			{IP: netip.MustParseAddr("192.168.1.10"), Iface: "eth0"},
			{IP: netip.MustParseAddr("2001:db8::10"), Iface: "eth0"},
			{IP: netip.MustParseAddr("172.17.0.1"), Iface: "docker0"},
		}},
	}
}

func (f *fixture) engine(t *testing.T, now time.Time) *Engine {
	t.Helper()
	is, _, err := f.store.Issuer(f.cfg, now, true)
	if err != nil {
		t.Fatal(err)
	}
	return &Engine{
		Paths: f.paths, Cfg: f.cfg, State: f.st, Issuer: is, Now: now, Runner: f.runner,
		Getenv: func(string) string { return "" }, Log: quietLog{},
		PrivateSpec:    keystore.FileSpec{Mode: 0o600, UID: -1, GID: -1, WindowsIncludeCurrentUser: true},
		PublicSpec:     keystore.FileSpec{Mode: 0o644, UID: -1, GID: -1, WindowsIncludeCurrentUser: true},
		DirSpec:        keystore.DirSpec{Mode: 0o700, UID: -1, GID: -1, WindowsIncludeCurrentUser: true},
		OutputSpecHook: func(s *keystore.FileSpec) { s.WindowsIncludeCurrentUser = true },
	}
}

func (f *fixture) run(t *testing.T, now time.Time, mod func(*Engine)) Result {
	t.Helper()
	e := f.engine(t, now)
	if mod != nil {
		mod(e)
	}
	rs, err := e.Run(context.Background(), f.host, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected one result, got %d", len(rs))
	}
	if rs[0].Err != nil {
		t.Fatal(rs[0].Err)
	}
	return rs[0]
}

func TestIssueThenIdempotent(t *testing.T) {
	f := newFixture(t)
	r := f.run(t, t0, nil)
	if !r.Issued || len(r.ChangedOutputs) != 5 || len(r.Reports) != 1 || !r.Deployed {
		t.Fatalf("first run: %+v", r)
	}
	cs := f.st.Certificates["web"]
	if strings.Join(cs.DNSNames, ",") != "pi.hole,pihole" || strings.Join(cs.IPs, ",") != "192.168.1.10" {
		t.Fatalf("SANs: %v %v (GUA and docker must be excluded by default)", cs.DNSNames, cs.IPs)
	}
	if !cs.NotAfter.Equal(t0.Add(7 * 24 * time.Hour)) { // ADR 0003: 7 days for new installations
		t.Fatalf("validity: %s", cs.NotAfter)
	}

	// Same day, nothing changed: no issuance, no file changes, no reload.
	r2 := f.run(t, t0.Add(time.Hour), nil)
	if r2.Issued || len(r2.ChangedOutputs) != 0 || len(r2.Reports) != 0 {
		t.Fatalf("second run must be a no-op: %+v", r2)
	}
	if len(f.runner.calls) != 1 {
		t.Fatalf("reload ran %d times", len(f.runner.calls))
	}

	// The bundle verifies and the PFX decodes with the stored password.
	b, _ := os.ReadFile(filepath.Join(f.outDir, "bundle.pem"))
	key, err := formats.ParsePrivateKeyPEM(b[strings.Index(string(b), "-----BEGIN PRIVATE KEY"):])
	if err != nil {
		t.Fatal(err)
	}
	certs, _ := formats.ParseCertificatesPEM([]byte(string(b)[:strings.Index(string(b), "-----BEGIN PRIVATE KEY")]))
	if len(certs) != 2 || !pki.PublicKeysEqual(certs[0].PublicKey, key.Public()) {
		t.Fatal("bundle must hold leaf, intermediate and the matching key")
	}
	if err := pki.VerifyServerChain(certs[0], certs[1:], f.engine(t, t0).Issuer.Root, t0, "pi.hole"); err != nil {
		t.Fatal(err)
	}
	pass, _ := os.ReadFile(f.paths.SecretFile("web"))
	pfx, _ := os.ReadFile(filepath.Join(f.outDir, "server.pfx"))
	if _, l, ch, err := formats.DecodePFX(pfx, secret.New(pass)); err != nil || !l.Equal(certs[0]) || len(ch) != 1 || !ch[0].Equal(certs[1]) {
		t.Fatalf("PFX: %v", err)
	}
}

func TestRenewalWindowRotatesKey(t *testing.T) {
	f := newFixture(t)
	f.run(t, t0, nil)
	first := *f.st.Certificates["web"]
	later := t0.Add(20*24*time.Hour + time.Minute) // inside the 10-day window
	r := f.run(t, later, nil)
	// The intermediate did not change, so chain.pem is correctly left alone.
	if !r.Issued || len(r.ChangedOutputs) != 4 {
		t.Fatalf("renewal window must reissue and redeploy the leaf files: %+v", r)
	}
	for _, p := range r.ChangedOutputs {
		if strings.HasSuffix(p, "chain.pem") {
			t.Fatal("an unchanged chain must not be rewritten")
		}
	}
	now := f.st.Certificates["web"]
	if now.Serial == first.Serial || now.KeySPKISHA256 == first.KeySPKISHA256 {
		t.Fatal("renewal must use a new serial and a new key by default")
	}
}

func TestKeyReuseWhenRotationDisabled(t *testing.T) {
	f := newFixture(t)
	no := false
	f.cfg.Certificates[0].RotateKey = &no
	f.run(t, t0, nil)
	first := *f.st.Certificates["web"]
	f.run(t, t0.Add(time.Hour), func(e *Engine) { e.Force = true })
	if f.st.Certificates["web"].KeySPKISHA256 != first.KeySPKISHA256 || f.st.Certificates["web"].Serial == first.Serial {
		t.Fatal("rotate_key=false must keep the key but still issue a new certificate")
	}
}

func TestSANChangeTriggersRenewal(t *testing.T) {
	f := newFixture(t)
	f.run(t, t0, nil)
	f.host.Addrs = append(f.host.Addrs, discovery.Addr{IP: netip.MustParseAddr("10.0.0.5"), Iface: "eth1"})
	r := f.run(t, t0.Add(time.Hour), nil)
	if !r.Issued || !strings.Contains(strings.Join(r.Decision.Reasons, ";"), "changed") {
		t.Fatalf("new address must trigger renewal: %+v", r.Decision)
	}
	// A temporary IPv6 address must not cause churn.
	f.host.Addrs = append(f.host.Addrs, discovery.Addr{IP: netip.MustParseAddr("fd00::abcd"), Iface: "eth0", Temporary: true})
	if r := f.run(t, t0.Add(2*time.Hour), nil); r.Issued {
		t.Fatal("temporary IPv6 addresses must be ignored")
	}
}

func TestOutputDriftIsRepairedWithoutReissue(t *testing.T) {
	f := newFixture(t)
	f.run(t, t0, nil)
	if err := os.Remove(filepath.Join(f.outDir, "cert.pem")); err != nil {
		t.Fatal(err)
	}
	r := f.run(t, t0.Add(time.Hour), nil)
	if r.Issued || len(r.ChangedOutputs) != 1 || len(r.Reports) != 1 {
		t.Fatalf("deleted output must be restored without reissuing: %+v", r)
	}
}

func TestOutOfScopeNamesAreSkippedAndReported(t *testing.T) {
	f := newFixture(t)
	f.host.Tailscale = &discovery.Tailscale{FQDN: "pihole.tail1234.ts.net", Short: "pihole", Suffix: "tail1234.ts.net"}
	r := f.run(t, t0, nil)
	if strings.Contains(strings.Join(f.st.Certificates["web"].DNSNames, ","), "ts.net") {
		t.Fatal("a Tailscale name outside the approved scope must not be issued")
	}
	if !strings.Contains(strings.Join(r.Decision.Desired.Skipped, ";"), "pihole.tail1234.ts.net: outside the approved scope") {
		t.Fatalf("skipped names must be reported: %v", r.Decision.Desired.Skipped)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	f := newFixture(t)
	r := f.run(t, t0, func(e *Engine) { e.DryRun = true })
	if !r.Decision.Due || r.Issued {
		t.Fatalf("dry run must report but not issue: %+v", r)
	}
	if entries, _ := os.ReadDir(f.outDir); len(entries) != 0 {
		t.Fatal("dry run must not write outputs")
	}
	if _, err := os.Stat(f.paths.CertDir("web")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run must not create key material")
	}
}

func TestClockGuard(t *testing.T) {
	f := newFixture(t)
	f.run(t, t0, nil)
	e := f.engine(t, t0.Add(-2*time.Hour))
	if _, err := e.Run(context.Background(), f.host, nil); !errors.Is(err, ErrClock) {
		t.Fatalf("clock earlier than the last run must be refused, got %v", err)
	}
	if err := CheckClock(t0, time.Time{}, t0.Add(48*time.Hour)); !errors.Is(err, ErrClock) {
		t.Fatal("clock before the build date must be refused")
	}
	if err := CheckClock(t0, t0.Add(5*time.Minute), time.Time{}); err != nil {
		t.Fatal("small backwards NTP steps must be tolerated")
	}
}

func TestPFXPasswordFromEnvironment(t *testing.T) {
	f := newFixture(t)
	f.run(t, t0, func(e *Engine) {
		e.Getenv = func(k string) string {
			if k == "LOCAL_HTTPS_PFX_PASSWORD" {
				return "from-env-password"
			}
			return ""
		}
	})
	b, _ := os.ReadFile(f.paths.SecretFile("web"))
	if string(b) != "from-env-password" {
		t.Fatal("LOCAL_HTTPS_PFX_PASSWORD must be used when the password is created (v1 parity)")
	}
}

func TestLegacyDesireMatchesV1Order(t *testing.T) {
	cfg := config.NewLegacyV1("pi.hole")
	c := &config.Certificate{ID: "legacy", Kind: config.KindLegacyV1, HostIdentity: true}
	h := Host{Hostname: "raspberrypi", Tailscale: &discovery.Tailscale{FQDN: "raspberrypi.tail1.ts.net", Short: "raspberrypi"},
		Addrs: []discovery.Addr{
			{IP: netip.MustParseAddr("192.168.1.10"), Iface: "eth0"},
			{IP: netip.MustParseAddr("172.18.0.1"), Iface: "br-x"},
			{IP: netip.MustParseAddr("203.0.113.5"), Iface: "eth1"},
		}}
	d := Desire(cfg, c, h, nil)
	if d.CommonName != "raspberrypi" || strings.Join(d.DNS, ",") != "raspberrypi,pi.hole,raspberrypi.tail1.ts.net" {
		t.Fatalf("v1 order: CN=%s DNS=%v", d.CommonName, d.DNS)
	}
	var ips []string
	for _, a := range d.IPs {
		ips = append(ips, a.String())
	}
	if strings.Join(ips, ",") != "192.168.1.10,203.0.113.5" {
		t.Fatalf("v1 IP filter: %v", ips)
	}
	// v1 drops the Tailscale short name when it equals the domain's first label.
	h.Tailscale = &discovery.Tailscale{FQDN: "pi.tail1.ts.net", Short: "pi"}
	if d := Desire(cfg, c, h, nil); strings.Contains(strings.Join(d.DNS, ","), ",pi,") || d.DNS[len(d.DNS)-1] == "pi" {
		t.Fatalf("short name equal to the domain's first label must be skipped: %v", d.DNS)
	}
}
