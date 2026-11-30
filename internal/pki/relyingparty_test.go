// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package pki

// Independent relying parties beyond Go and OpenSSL: the Windows chain
// engine (through .NET X509Chain), NSS (vfychain) and the macOS Security
// framework (security verify-cert). Each test is opt-in through an
// environment variable that CI sets on the matching runner. None of them
// installs anything into a system trust store: trust is passed per call.

import (
	"crypto/x509"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/secret"
)

type x509Cert = x509.Certificate

type rpCase struct {
	file    string
	name    string // DNS name or IP the client checks
	inScope bool
}

// rpFixture writes a hierarchy valid now, an in-scope leaf issued through
// the policy, and policy-bypassing out-of-scope leaves.
func rpFixture(t *testing.T) (dir string, h *hierarchy, cases []rpCase) {
	t.Helper()
	dir = t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	h = newHierarchyAt(t, defaultTestScope(), now)
	good, err := h.issuer.IssueLeaf(h.leafKey.Public(), LeafRequest{
		DNSNames: []string{"pi.hole", "pihole"}, IPAddresses: []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00::10")},
		Now: now, Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, der []byte) {
		if err := os.WriteFile(filepath.Join(dir, name+".der"), der, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".pem"), formats.EncodeCertificatesPEM(mustParse(t, der)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("root", h.root.Raw)
	write("inter", h.inter.Raw)
	write("good", good.Raw)
	write("dns", rogueLeafAt(t, h, []string{"bank.example.com"}, nil, now).Raw)
	write("ip4", rogueLeafAt(t, h, nil, []net.IP{net.ParseIP("8.8.8.8")}, now).Raw)
	write("ip6", rogueLeafAt(t, h, nil, []net.IP{net.ParseIP("2001:db8::1")}, now).Raw)
	cases = []rpCase{
		{"good", "pi.hole", true}, {"dns", "bank.example.com", false},
		{"ip4", "8.8.8.8", false}, {"ip6", "2001:db8::1", false},
	}
	return dir, h, cases
}

func mustParse(t *testing.T, der []byte) *x509Cert {
	t.Helper()
	c, err := formats.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func optIn(t *testing.T, env, tool string) string {
	t.Helper()
	if os.Getenv(env) != "1" {
		t.Skipf("set %s=1 to run this relying-party test", env)
	}
	p, err := exec.LookPath(tool)
	if err != nil {
		t.Fatalf("%s=1 but %s is not installed: %v", env, tool, err)
	}
	return p
}

const dotnetScript = `param([string]$Dir, [string]$Pass)
$ErrorActionPreference = 'Stop'
$ns = 'System.Security.Cryptography.X509Certificates'
function Load($n) { New-Object "$ns.X509Certificate2" -ArgumentList (Join-Path $Dir "$n.der") }
$root = Load 'root'; $inter = Load 'inter'
foreach ($n in 'good','dns','ip4','ip6') {
  $chain = New-Object "$ns.X509Chain"
  $chain.ChainPolicy.TrustMode = [System.Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
  [void]$chain.ChainPolicy.CustomTrustStore.Add($root)
  [void]$chain.ChainPolicy.ExtraStore.Add($inter)
  $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
  $ok = $chain.Build((Load $n))
  $flags = ($chain.ChainStatus | ForEach-Object { $_.Status.ToString() }) -join ','
  Write-Output "chain|$n|$ok|$flags"
}
$flagsKS = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
$pfx = Join-Path $Dir 'server.pfx'
$loader = 'System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]
if ($loader) {
  $coll = $loader::LoadPkcs12CollectionFromFile($pfx, $Pass, $flagsKS)
  $how = 'X509CertificateLoader'
} else {
  $coll = New-Object "$ns.X509Certificate2Collection"
  $coll.Import($pfx, $Pass, $flagsKS)
  $how = 'X509Certificate2Collection.Import'
}
$withKey = @($coll | Where-Object { $_.HasPrivateKey }).Count
Write-Output "pfx|$how|$($coll.Count)|$withKey"
`

// TestDotNetRelyingParty uses the platform chain engine through .NET: on
// Windows this is CryptoAPI (what Edge and Chrome use for path building on
// Windows), on Linux it is OpenSSL. It also loads our PFX the way
// Technitium does.
func TestDotNetRelyingParty(t *testing.T) {
	pwsh := optIn(t, "LOCAL_HTTPS_TEST_DOTNET", "pwsh")
	dir, h, cases := rpFixture(t)
	pass := secret.FromString("dotnet-test-pass")
	good, _ := formats.ParseCertificate(mustRead(t, filepath.Join(dir, "good.der")))
	pfx, err := formats.EncodePFX(h.leafKey, good, []*x509Cert{h.inter}, pass, formats.PFXModern2023)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.pfx"), pfx, 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "rp.ps1")
	if err := os.WriteFile(script, []byte(dotnetScript), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", script, dir, pass.Reveal()).CombinedOutput()
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, out)
	}
	results := map[string][]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n") {
		f := strings.Split(line, "|")
		if len(f) >= 3 {
			results[f[0]+"|"+f[1]] = f[2:]
		}
	}
	for _, c := range cases {
		r, ok := results["chain|"+c.file]
		if !ok {
			t.Fatalf("no result for %s:\n%s", c.file, out)
		}
		built := strings.EqualFold(r[0], "True")
		if c.inScope && !built {
			t.Errorf("%s: in-scope chain rejected: %v", c.file, r)
		}
		if !c.inScope && (built || !strings.Contains(strings.Join(r, ","), "NameConstraint")) {
			t.Errorf("%s: expected a name-constraint rejection, got %v", c.file, r)
		}
		t.Logf(".NET %s: %v", c.file, r)
	}
	var pfxRes []string
	for k, v := range results {
		if strings.HasPrefix(k, "pfx|") {
			pfxRes = append([]string{strings.TrimPrefix(k, "pfx|")}, v...)
		}
	}
	if len(pfxRes) != 3 || pfxRes[1] != "2" || pfxRes[2] != "1" {
		t.Fatalf("PFX via .NET must yield 2 certificates, 1 with a private key: %v\n%s", pfxRes, out)
	}
	t.Logf(".NET PFX load via %s: %s certificates, %s with key", pfxRes[0], pfxRes[1], pfxRes[2])
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestNSSRelyingParty uses NSS's vfychain without any database; the root is
// trusted only for this invocation (-t). This exercises the NSS library
// verifier, which is not the same code as Firefox's mozilla::pkix (Firefox
// is covered by the browser matrix).
func TestNSSRelyingParty(t *testing.T) {
	vfy := optIn(t, "LOCAL_HTTPS_TEST_NSS", "vfychain")
	dir, _, cases := rpFixture(t)
	for _, mode := range [][]string{{}, {"-pp"}} {
		for _, c := range cases {
			args := append(append([]string{}, mode...), "-u", "1", "-a", filepath.Join(dir, c.file+".pem"),
				"-a", filepath.Join(dir, "inter.pem"), "-t", "-a", filepath.Join(dir, "root.pem"))
			out, err := exec.Command(vfy, args...).CombinedOutput()
			good := err == nil && strings.Contains(string(out), "Chain is good")
			if c.inScope != good {
				t.Errorf("vfychain %v %s: in-scope=%v but good=%v\n%s", mode, c.file, c.inScope, good, out)
			}
			t.Logf("NSS %v %s: %s", mode, c.file, strings.TrimSpace(lastLine(string(out))))
		}
	}
}

// TestMacOSSecurityRelyingParty uses the macOS Security framework with an
// explicit anchor (-r) and local certificates only (-L).
func TestMacOSSecurityRelyingParty(t *testing.T) {
	sec := optIn(t, "LOCAL_HTTPS_TEST_MACOS_SECURITY", "security")
	dir, _, cases := rpFixture(t)
	for _, c := range cases {
		out, err := exec.Command(sec, "verify-cert", "-c", filepath.Join(dir, c.file+".pem"), "-c", filepath.Join(dir, "inter.pem"),
			"-r", filepath.Join(dir, "root.pem"), "-p", "ssl", "-s", c.name, "-L").CombinedOutput()
		good := err == nil
		if c.inScope != good {
			t.Errorf("security verify-cert %s: in-scope=%v but good=%v\n%s", c.file, c.inScope, good, out)
		}
		t.Logf("macOS %s: %s", c.file, strings.TrimSpace(lastLine(string(out))))
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
