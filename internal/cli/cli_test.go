// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/connect"
	"github.com/luizbizzio/local-https/internal/discovery"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/scheduler"
	"github.com/luizbizzio/local-https/internal/updater"
)

type noTools struct{ reloads int }

func (n *noTools) LookPath(name string) (string, error) {
	if strings.HasPrefix(name, "/") || strings.Contains(name, `\`) {
		return name, nil
	}
	return "", execx.ErrNotFound
}

// Run succeeds for every command and counts the test reload command (other
// commands, such as the Windows scheduler's schtasks, are not reloads).
func (n *noTools) Run(_ context.Context, name string, _ ...string) (execx.Result, error) {
	if name == "/usr/bin/true" {
		n.reloads++
	}
	return execx.Result{}, nil
}

type harness struct {
	t      *testing.T
	root   string
	paths  platform.Paths
	now    time.Time
	priv   bool
	env    map[string]string
	runner *noTools
	sched  func(context.Context) (string, error)
	upd    func() (*updater.Updater, error)
	hsched func() scheduler.Installer
}

func newHarness(t *testing.T) *harness {
	return &harness{t: t, root: t.TempDir(), now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC), priv: true,
		env: map[string]string{"LOCAL_HTTPS_NONINTERACTIVE": "1"}, runner: &noTools{},
		// A schedule is always "installed" unless a test replaces this.
		sched: func(context.Context) (string, error) { return "systemd", nil }}
}

func (h *harness) app(stdout, stderr *bytes.Buffer) *App {
	h.paths = platform.Under(h.root)
	rel := func(s keystore.FileSpec) keystore.FileSpec { s.WindowsIncludeCurrentUser = true; return s }
	return &App{
		Stdout: stdout, Stderr: stderr, Stdin: strings.NewReader(""),
		Getenv: func(k string) string { return h.env[k] }, Paths: h.paths,
		Now: func() time.Time { return h.now }, Runner: h.runner,
		Privileged: func() bool { return h.priv }, Hostname: func() string { return "pihole" },
		Addresses: func() ([]discovery.Addr, error) {
			return []discovery.Addr{{IP: netip.MustParseAddr("192.168.1.10"), Iface: "eth0"}}, nil
		},
		PrivateSpec: rel(keystore.Private()), PublicSpec: rel(keystore.Public()),
		DirSpec:        keystore.DirSpec{Mode: 0o700, UID: -1, GID: -1, WindowsIncludeCurrentUser: true},
		OpenDirSpec:    keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1, WindowsIncludeCurrentUser: true},
		OutputSpecHook: func(s *keystore.FileSpec) { s.WindowsIncludeCurrentUser = true },
		UnitDir:        filepath.Join(h.root, "units"),
		Scheduler:      h.sched,
		Executable:     func() (string, error) { return filepath.Join(h.root, "local-https"), nil },
		Updater:        h.upd,
		HostScheduler:  h.hsched,
	}
}

func (h *harness) run(args ...string) (int, string, string) {
	h.t.Helper()
	var out, errb bytes.Buffer
	code := h.app(&out, &errb).Run(args)
	return code, out.String(), errb.String()
}

func TestVersionAndHelpCompatibility(t *testing.T) {
	h := newHarness(t)
	for _, f := range []string{"--version", "--v", "-V", "version"} {
		code, out, _ := h.run(f)
		fields := strings.Fields(out)
		// v1's updater compares the last field with the remote version.
		if code != 0 || len(fields) != 2 || fields[0] != "local-https" || fields[1] != "2.0.0-dev" {
			t.Fatalf("%s: code %d output %q", f, code, out)
		}
	}
	for _, args := range [][]string{{}, {"--help"}, {"-h"}, {"--definitely-unknown"}} {
		if code, out, _ := h.run(args...); code != 0 || !strings.Contains(out, "Usage:") {
			t.Fatalf("%v must print help and exit 0 like v1 (code %d)", args, code)
		}
	}
	if code, _, errOut := h.run("--install", "--domain"); code != ExitUsage || !strings.Contains(errOut, "missing value for --domain") {
		t.Fatalf("missing --domain value: %d %q", code, errOut)
	}
	if code, _, _ := h.run("--install", "--domain", "--yes"); code != ExitUsage {
		t.Fatal("a flag is not a valid --domain value (v1 behaviour)")
	}
}

func TestInstallRequiresPrivilege(t *testing.T) {
	h := newHarness(t)
	h.priv = false
	if code, _, _ := h.run("--install", "--domain", "home.lan"); code != ExitError {
		t.Fatal("install must require root")
	}
	if _, err := os.Stat(platform.Under(h.root).ConfigDir); !os.IsNotExist(err) {
		t.Fatal("nothing may be written without privileges")
	}
}

func TestEndToEndStandard(t *testing.T) {
	h := newHarness(t)
	if code, out, errOut := h.run("--install", "--domain", "home.lan", "--dry-run"); code != 0 || !strings.Contains(out, "Dry run") {
		t.Fatalf("dry-run install: %d %s %s", code, out, errOut)
	}
	if _, err := os.Stat(platform.Under(h.root).ConfigFile); !os.IsNotExist(err) {
		t.Fatal("dry run must not create config")
	}
	code, out, errOut := h.run("--install", "--domain", "home.lan")
	if code != 0 {
		t.Fatalf("install: %d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{"ONLINE", "ANY website", "do NOT limit the root key", "BEGIN CERTIFICATE"} {
		if !strings.Contains(out, want) {
			t.Fatalf("install output lacks %q:\n%s", want, out)
		}
	}
	if code, out, _ := h.run("--install"); code != 0 || !strings.Contains(out, "Already installed") {
		t.Fatal("second install must report 'Already installed' and exit 0 (v1)")
	}

	outDir := filepath.Join(h.root, "svc")
	if err := keystore.EnsureDir(outDir, keystore.DirSpec{Mode: 0o755, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(outDir, "tls.pem")
	pfx := filepath.Join(outDir, "server.pfx")
	code, out, errOut = h.run("--add-cert", "web", "--out", "bundle:"+bundle, "--out", "pfx:"+pfx, "--mode", "0640", "--reload", "/usr/bin/true")
	if code != 0 {
		t.Fatalf("add-cert: %d\n%s\n%s", code, out, errOut)
	}
	if h.runner.reloads != 1 {
		t.Fatalf("reload should run once after the first deployment, ran %d", h.runner.reloads)
	}
	b, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := formats.ParseCertificatesPEM([]byte(string(b)[:strings.Index(string(b), "-----BEGIN PRIVATE KEY")]))
	if err != nil || len(certs) != 2 || certs[0].DNSNames[0] != "home.lan" {
		t.Fatalf("bundle contents: %v", err)
	}

	if code, out, _ := h.run("--renew"); code != 0 || !strings.Contains(out, "No renewal needed") || h.runner.reloads != 1 {
		t.Fatalf("renew must be a no-op without reload: %d %s (reloads %d)", code, out, h.runner.reloads)
	}
	if code, _, _ := h.run("--check"); code != 0 {
		t.Fatalf("check right after issuance must exit 0, got %d", code)
	}

	// --print-ca and --fingerprint agree with the public root.
	_, pem, _ := h.run("--print-ca")
	root, err := formats.ParseCertificate([]byte(pem))
	if err != nil || !root.IsCA || certs[1].CheckSignatureFrom(root) != nil {
		t.Fatalf("--print-ca must print the root that signed the intermediate: %v", err)
	}
	_, fp, _ := h.run("--fingerprint")
	if strings.TrimSpace(fp) != pki.FingerprintColon(root) {
		t.Fatalf("fingerprint %q does not match --print-ca", fp)
	}

	// --connect: the link carries exactly this root; the fingerprint is
	// printed separately and is not in the link.
	code, out, errOut = h.run("--connect")
	var link string
	for _, f := range strings.Fields(out) {
		if strings.HasPrefix(f, "https://local-https.luizbizzio.com/connect/#v=1&ca=") {
			link = f
		}
	}
	if code != 0 || link == "" || !strings.Contains(out, pki.FingerprintColon(root)) || errOut != "" {
		t.Fatalf("--connect: %d %q %q", code, out, errOut)
	}
	if res, err := connect.ParseFragment(link[strings.Index(link, "#"):], h.now); err != nil || !bytes.Equal(res.DER, root.Raw) {
		t.Fatalf("--connect link does not carry the root: %v", err)
	}
	if strings.Contains(strings.ToUpper(link), strings.ReplaceAll(pki.FingerprintColon(root), ":", "")) {
		t.Fatal("the fingerprint must not travel in the link")
	}
	code, js, _ := h.run("--connect", "--base", "http://192.168.1.10:8080/connect/", "--json")
	var cj map[string]string
	if code != 0 || json.Unmarshal([]byte(js), &cj) != nil || !strings.HasPrefix(cj["link"], "http://192.168.1.10:8080/connect/#v=1&ca=") || cj["sha256"] != pki.FingerprintColon(root) {
		t.Fatalf("--connect --base --json: %d %s", code, js)
	}
	if code, out, _ := h.run("--connect", "--base", "http://192.168.1.10/connect/"); code != 0 || !strings.Contains(out, "not HTTPS") {
		t.Fatalf("a plain-HTTP base on the LAN must warn: %d %q", code, out)
	}
	for _, bad := range []string{"ftp://x/connect", "https://x/connect?a=b", "https://x/connect#old", "javascript:alert(1)"} {
		if code, _, _ := h.run("--connect", "--base", bad); code != ExitError {
			t.Fatalf("--connect --base %q must be refused, got %d", bad, code)
		}
	}
	der := filepath.Join(h.root, "root.cer")
	if code, _, _ := h.run("--export-ca", "--out", der, "--der"); code != 0 {
		t.Fatal("export-ca failed")
	}
	if db, _ := os.ReadFile(der); !bytes.Equal(db, root.Raw) {
		t.Fatal("exported DER differs from the root")
	}

	// JSON status is machine-readable and lists the certificate.
	code, js, _ = h.run("--status", "--json")
	var rep statusReport
	if code != 0 || json.Unmarshal([]byte(js), &rep) != nil || len(rep.Certificates) != 1 || rep.Root == nil || rep.Root.KeyOnline == nil || !*rep.Root.KeyOnline {
		t.Fatalf("status --json: %d %s", code, js)
	}

	// Into the renewal window: --check says 10, --renew rotates.
	h.now = h.now.Add(21 * 24 * time.Hour)
	if code, _, _ := h.run("--check"); code != ExitRenewalDue {
		t.Fatalf("check inside the renewal window must exit 10, got %d", code)
	}
	if code, out, _ := h.run("--renew"); code != 0 || !strings.Contains(out, "certificate issued") || h.runner.reloads != 2 {
		t.Fatalf("renew in window: %d %s", code, out)
	}

	// --renew --domain persists the domain and widens the approved scope.
	if code, out, errOut := h.run("--renew", "--domain", "lab.home.arpa"); code != 0 {
		t.Fatalf("renew --domain: %d %s %s", code, out, errOut)
	}
	cfg, err := config.Load(platform.Under(h.root).ConfigFile)
	if err != nil || cfg.Identity.Domain != "lab.home.arpa" {
		t.Fatalf("domain not persisted: %v", err)
	}

	if code, _, errOut := h.run("--add-cert", "bad", "--out", "bundle:"+bundle+".2", "--reload", "systemctl reload nginx; rm -rf /"); code != ExitUsage || !strings.Contains(errOut, "shell syntax") {
		t.Fatalf("shell syntax in --reload must be refused: %d %s", code, errOut)
	}
	if code, out, _ := h.run("--remove-cert", "web"); code != 0 || !strings.Contains(out, "No files were deleted") {
		t.Fatal("remove-cert must keep files")
	}
	if _, err := os.Stat(bundle); err != nil {
		t.Fatal("remove-cert deleted a deployed file")
	}
}

func writeLegacyV1(t *testing.T, root string, expiresIn time.Duration, now time.Time) platform.Paths {
	t.Helper()
	p := platform.Under(root)
	spec := keystore.DirSpec{Mode: 0o750, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	for _, d := range []string{p.LegacyCertDir, p.StateDir} {
		if err := keystore.EnsureDir(d, spec); err != nil {
			t.Fatal(err)
		}
	}
	rk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	r, _ := pki.CreateRoot(rk, pki.RootParams{CommonName: "Local Server Root CA", Now: now.Add(-400 * 24 * time.Hour), Validity: 3650 * 24 * time.Hour, MaxPathLen: 0})
	is, _ := pki.NewLegacyRootIssuer(r, rk)
	lk, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, err := is.IssueLeaf(lk.Public(), pki.LeafRequest{CommonName: "pihole", DNSNames: []string{"pihole", "pi.hole"}, Now: now.Add(expiresIn - 40*24*time.Hour), Validity: 40 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	fs := keystore.FileSpec{Mode: 0o644, UID: -1, GID: -1, WindowsIncludeCurrentUser: true}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(keystore.WriteFileAtomic(p.Legacy(platform.LegacyRootCert), formats.EncodeCertificatesPEM(r), fs))
	must(keystore.WriteFileAtomic(p.Legacy(platform.LegacyServerCert), formats.EncodeCertificatesPEM(leaf), fs))
	must(keystore.WriteFileAtomic(p.LegacyStateEnv, []byte("domain='pi.hole'\nautorenew_method='systemd'\napplied_targets='pihole'\n"), fs))
	return p
}

func TestV1InstallationIsDetectedAndUntouched(t *testing.T) {
	h := newHarness(t)
	p := writeLegacyV1(t, h.root, 5*24*time.Hour, h.now)
	before, _ := os.ReadFile(p.Legacy(platform.LegacyServerCert))

	if code, out, _ := h.run("--check"); code != ExitRenewalDue || !strings.Contains(out, "Renew needed") {
		t.Fatalf("v1 --check with 5 days left must exit 10: %d %s", code, out)
	}
	if code, out, _ := h.run("--print-ca"); code != 0 || !strings.Contains(out, "BEGIN CERTIFICATE") {
		t.Fatal("--print-ca must work on a v1 installation")
	}
	// The v1 root (pathlen:0) is a valid /connect root as well.
	code, js, _ := h.run("--connect", "--json")
	var cj map[string]string
	if code != 0 || json.Unmarshal([]byte(js), &cj) != nil || !strings.HasPrefix(cj["link"], "https://local-https.luizbizzio.com/connect/#v=1&ca=") {
		t.Fatalf("--connect on a v1 installation: %d %s", code, js)
	}
	if res, err := connect.ParseFragment(cj["link"][strings.Index(cj["link"], "#"):], h.now); err != nil || res.SHA256 != cj["sha256"] {
		t.Fatalf("v1 /connect link: %v", err)
	}
	if code, out, _ := h.run("--status"); code != 0 || !strings.Contains(out, "v1 installation") || !strings.Contains(out, "autorenew_method: systemd") {
		t.Fatalf("status on v1: %s", out)
	}
	if code, _, errOut := h.run("--renew"); code != ExitError || !strings.Contains(errOut, "not changed") {
		t.Fatalf("renew on unmigrated v1 must refuse safely: %d %s", code, errOut)
	}
	if code, _, _ := h.run("--install", "--domain", "x.lan"); code != ExitError {
		t.Fatal("install over v1 must refuse until migration exists")
	}
	after, _ := os.ReadFile(p.Legacy(platform.LegacyServerCert))
	if !bytes.Equal(before, after) {
		t.Fatal("v1 files were modified")
	}
	if _, err := os.Stat(p.ConfigFile); !os.IsNotExist(err) {
		t.Fatal("no 2.0 config may be created over v1 in this phase")
	}

	h2 := newHarness(t)
	writeLegacyV1(t, h2.root, 30*24*time.Hour, h2.now)
	if code, _, _ := h2.run("--check"); code != 0 {
		t.Fatalf("v1 cert with 30 days left: --check must exit 0, got %d", code)
	}
}

func TestDNSRecordWithoutPihole(t *testing.T) {
	h := newHarness(t)
	if code, _, errOut := h.run("--install", "--domain", "home.lan"); code != 0 {
		t.Fatalf("install: %d %s", code, errOut)
	}
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "fe80::1", "224.0.0.1", "not-an-ip"} {
		if code, _, _ := h.run("--dns-record", "--ip", bad); code != ExitUsage {
			t.Fatalf("--ip %s must be refused, got %d", bad, code)
		}
	}
	// No Pi-hole here: nothing is changed and the record to add is shown.
	if code, _, errOut := h.run("--dns-record"); code != ExitError || !strings.Contains(errOut, "add: 192.168.1.10 home.lan") {
		t.Fatalf("--dns-record without Pi-hole: %d %q", code, errOut)
	}
	h.priv = false
	if code, _, _ := h.run("--dns-record"); code != ExitError {
		t.Fatal("--dns-record needs root")
	}
}

func TestRecordAddress(t *testing.T) {
	h := newHarness(t)
	a := h.app(&bytes.Buffer{}, &bytes.Buffer{})
	trusted := config.DefaultTrustedPrefixes
	set := func(addrs ...discovery.Addr) {
		a.Addresses = func() ([]discovery.Addr, error) { return addrs, nil }
	}
	eth := discovery.Addr{IP: netip.MustParseAddr("192.168.1.10"), Iface: "eth0"}
	set(discovery.Addr{IP: netip.MustParseAddr("172.17.0.1"), Iface: "docker0"}, discovery.Addr{IP: netip.MustParseAddr("192.168.122.1"), Iface: "virbr0"}, eth)
	if ip, err := a.recordAddress("", trusted); err != nil || ip != eth.IP {
		t.Fatalf("bridges must be skipped: %v %v", ip, err)
	}
	set(eth, discovery.Addr{IP: netip.MustParseAddr("10.0.0.5"), Iface: "wlan0"})
	if _, err := a.recordAddress("", trusted); err == nil || !strings.Contains(err.Error(), "--ip") {
		t.Fatalf("two real addresses must not be guessed: %v", err)
	}
	if ip, err := a.recordAddress("10.0.0.5", trusted); err != nil || ip.String() != "10.0.0.5" {
		t.Fatalf("--ip: %v %v", ip, err)
	}
	set(discovery.Addr{IP: netip.MustParseAddr("100.101.102.103"), Iface: "tailscale0"})
	if _, err := a.recordAddress("", trusted); err == nil {
		t.Fatal("no private address: --ip must be asked for")
	}
	// Without the test hook the real interfaces are read (no nil call).
	a.Addresses = nil
	if _, err := a.addresses(); err != nil {
		t.Logf("interfaces unavailable here: %v", err)
	}
}

// TestInstallRecommendsOfflineRoot: the install recommends taking the Root
// CA key offline and offers it interactively, but never requires it.
func TestInstallRecommendsOfflineRoot(t *testing.T) {
	h := newHarness(t)
	code, out, errOut := h.run("--install", "--domain", "home.lan")
	if code != 0 || !strings.Contains(out, "Recommended: keep the Root CA key offline") || !strings.Contains(out, "local-https --offline-root") {
		t.Fatalf("non-interactive install must recommend an offline root: %d\n%s%s", code, out, errOut)
	}
	interactive := func(answers string) (string, *App) {
		var o, e bytes.Buffer
		a := h.app(&o, &e)
		a.StdinTTY = true
		a.Stdin = strings.NewReader(answers)
		a.Getenv = func(string) string { return "" }
		a.setupUI(nil)
		a.recommendOfflineRoot()
		return o.String() + e.String(), a
	}
	rootKey := filepath.Join(h.paths.CADir, "root.key")
	if _, err := os.Stat(rootKey); err != nil {
		t.Fatalf("root key expected online after install: %v", err)
	}
	if out, _ := interactive("\n"); !strings.Contains(out, "(y/N)") || !strings.Contains(out, "You can do it any time") {
		t.Fatalf("the default answer must be no:\n%s", out)
	}
	// Yes starts the guided procedure; without a verified backup it stops
	// and the root key stays.
	out, _ = interactive("y\n")
	if !strings.Contains(out, "Take the Root CA key offline") || !strings.Contains(out, "still on this host") {
		t.Fatalf("yes must start the guided procedure, which cannot finish here:\n%s", out)
	}
	if _, err := os.Stat(rootKey); err != nil {
		t.Fatal("the root key must never be removed without a verified backup")
	}
}
