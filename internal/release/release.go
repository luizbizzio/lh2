// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package release defines the signed release manifest (ADR 0007): its
// format, ECDSA P-256 signature verification against the trusted keys
// compiled into the binary, version comparison and asset selection.
//
// The manifest is written with a fixed layout (one asset per line) so the
// POSIX installer can read it with grep and sed after verifying the
// signature over its exact bytes.
package release

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Schema is the manifest format version.
const Schema = 1

// Product is the manifest product name.
const Product = "local-https"

// MaxManifestSize bounds manifest downloads.
const MaxManifestSize = 64 << 10

// Asset is one downloadable binary.
type Asset struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest describes one release.
type Manifest struct {
	Schema  int       `json:"schema"`
	Product string    `json:"product"`
	Version string    `json:"version"`
	Date    time.Time `json:"date"`
	Assets  []Asset   `json:"assets"`
}

var (
	versionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})(-[0-9A-Za-z.-]{1,40})?$`)
	nameRE    = regexp.MustCompile(`^local-https-[a-z0-9]+-[a-z0-9]+(\.exe)?$`)
	hexRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	platforms = map[string][]string{
		"linux":   {"amd64", "arm64", "armv7", "armv6"},
		"darwin":  {"amd64", "arm64"},
		"freebsd": {"amd64", "arm64"},
		"windows": {"amd64", "arm64"},
	}
)

// AssetName is the file name of a binary for os/arch.
func AssetName(osName, arch string) string {
	n := "local-https-" + osName + "-" + arch
	if osName == "windows" {
		n += ".exe"
	}
	return n
}

// Validate checks every field. Parse calls it.
func (m *Manifest) Validate() error {
	if m.Schema != Schema {
		return fmt.Errorf("unsupported manifest schema %d", m.Schema)
	}
	if m.Product != Product {
		return fmt.Errorf("manifest is for %q, not %s", m.Product, Product)
	}
	if !versionRE.MatchString(m.Version) {
		return fmt.Errorf("invalid version %q", m.Version)
	}
	if len(m.Assets) == 0 || len(m.Assets) > 64 {
		return errors.New("manifest must list 1-64 assets")
	}
	seen := map[string]bool{}
	for _, a := range m.Assets {
		archs, ok := platforms[a.OS]
		switch {
		case !ok:
			return fmt.Errorf("unknown OS %q", a.OS)
		case !contains(archs, a.Arch):
			return fmt.Errorf("unknown architecture %s/%s", a.OS, a.Arch)
		case a.Name != AssetName(a.OS, a.Arch) || !nameRE.MatchString(a.Name):
			return fmt.Errorf("asset name %q does not match %s/%s", a.Name, a.OS, a.Arch)
		case a.Size <= 0 || a.Size > 256<<20:
			return fmt.Errorf("asset %s has an invalid size", a.Name)
		case !hexRE.MatchString(a.SHA256):
			return fmt.Errorf("asset %s has an invalid SHA-256", a.Name)
		case seen[a.Name]:
			return fmt.Errorf("duplicate asset %s", a.Name)
		}
		seen[a.Name] = true
	}
	return nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Marshal writes the manifest with its fixed layout: one field per line
// at the top level and one asset per line, so install.sh can read it.
func (m *Manifest) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	str := func(s string) string { j, _ := json.Marshal(s); return string(j) }
	b.WriteString("{\n")
	fmt.Fprintf(&b, "\"schema\": %d,\n", m.Schema)
	fmt.Fprintf(&b, "\"product\": %s,\n", str(m.Product))
	fmt.Fprintf(&b, "\"version\": %s,\n", str(m.Version))
	fmt.Fprintf(&b, "\"date\": %s,\n", str(m.Date.UTC().Format(time.RFC3339)))
	b.WriteString("\"assets\": [\n")
	for i, a := range m.Assets {
		sep := ","
		if i == len(m.Assets)-1 {
			sep = ""
		}
		fmt.Fprintf(&b, "{\"os\": %s, \"arch\": %s, \"name\": %s, \"size\": %d, \"sha256\": %s}%s\n",
			str(a.OS), str(a.Arch), str(a.Name), a.Size, str(a.SHA256), sep)
	}
	b.WriteString("]\n}\n")
	return b.Bytes(), nil
}

// ErrNotCanonical means the manifest is valid JSON but not byte for byte
// the layout Marshal writes.
var ErrNotCanonical = errors.New("manifest is not in the canonical layout")

// Parse decodes and validates a manifest. Only the exact bytes Marshal
// produces are accepted: install.sh reads the manifest line by line and
// install.ps1 and Go read it as JSON, so a single canonical form guarantees
// that all three see the same version, names and hashes (no duplicate
// keys, other key orders, escapes or whitespace that parsers could read
// differently).
func Parse(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestSize {
		return nil, errors.New("manifest too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("manifest: trailing data")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if canon, err := m.Marshal(); err != nil || !bytes.Equal(canon, data) {
		return nil, ErrNotCanonical
	}
	return &m, nil
}

// Find returns the asset for os/arch.
func (m *Manifest) Find(osName, arch string) (Asset, bool) {
	for _, a := range m.Assets {
		if a.OS == osName && a.Arch == arch {
			return a, true
		}
	}
	return Asset{}, false
}

// CurrentPlatform returns the manifest OS and architecture of this binary
// (linux/arm is armv6 or armv7 according to the GOARM it was built with).
func CurrentPlatform() (osName, arch string) {
	osName, arch = runtime.GOOS, runtime.GOARCH
	if arch == "arm" {
		arch = "armv7"
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "GOARM" && strings.HasPrefix(s.Value, "6") {
					arch = "armv6"
				}
			}
		}
	}
	return osName, arch
}

// CompareVersions compares semantic versions: -1 if a < b, 0 if equal,
// 1 if a > b. A pre-release sorts before its release.
func CompareVersions(a, b string) (int, error) {
	pa, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if pa.n[i] != pb.n[i] {
			if pa.n[i] < pb.n[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	switch {
	case pa.pre == pb.pre:
		return 0, nil
	case pa.pre == "":
		return 1, nil
	case pb.pre == "":
		return -1, nil
	}
	return comparePrerelease(pa.pre, pb.pre), nil
}

// comparePrerelease orders pre-release labels as SemVer 2.0.0 section 11
// does: dot-separated identifiers compared left to right, numeric ones by
// value and below alphanumeric ones, and a shorter label first when all of
// its identifiers are equal (so beta.2 < beta.10 and beta < beta.1).
func comparePrerelease(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		if c := compareIdentifier(x[i], y[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(x) < len(y):
		return -1
	case len(x) > len(y):
		return 1
	}
	return 0
}

func compareIdentifier(a, b string) int {
	na, nb := isNumeric(a), isNumeric(b)
	switch {
	case na && nb:
		// Compare by length first (no leading zeros are expected, and the
		// version regexp bounds the length), then digit by digit.
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if len(a) != len(b) {
			if len(a) < len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	case na:
		return -1
	case nb:
		return 1
	}
	return strings.Compare(a, b)
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// IsPrerelease reports whether v (a valid version) has a pre-release label.
func IsPrerelease(v string) bool {
	p, err := parseVersion(v)
	return err == nil && p.pre != ""
}

type version struct {
	n   [3]int
	pre string
}

func parseVersion(s string) (version, error) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return version{}, fmt.Errorf("invalid version %q", s)
	}
	var v version
	for i := 0; i < 3; i++ {
		v.n[i], _ = strconv.Atoi(m[i+1])
	}
	v.pre = strings.TrimPrefix(m[4], "-")
	return v, nil
}

// ParsePublicKeyPEM parses a P-256 public key ("PUBLIC KEY" PEM).
func ParsePublicKeyPEM(b []byte) (*ecdsa.PublicKey, error) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PUBLIC KEY PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("release keys must be ECDSA P-256")
	}
	return pub, nil
}

// KeyID is the first 16 hex digits of the SHA-256 of the key's SPKI.
func KeyID(pub *ecdsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:8])
}

// ErrBadSignature means no trusted key verified the signature.
var ErrBadSignature = errors.New("the release signature is not valid for any trusted key")

// Verify checks an ASN.1 DER ECDSA signature over SHA-256(data) against
// the keys and returns the ID of the key that verified it.
func Verify(data, sig []byte, keys []*ecdsa.PublicKey) (string, error) {
	if len(keys) == 0 {
		return "", errors.New("no trusted release keys are built into this binary")
	}
	sum := sha256.Sum256(data)
	for _, k := range keys {
		if ecdsa.VerifyASN1(k, sum[:], sig) {
			return KeyID(k), nil
		}
	}
	return "", ErrBadSignature
}

// P1363 converts an ASN.1 DER signature to IEEE P1363 (r||s, 64 bytes),
// the format .NET's ECDsaCng verifies (install.ps1).
func P1363(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1Unmarshal(der, &sig)
	// R and S are in [1, N-1] for P-256, so each fits in 32 bytes.
	n := elliptic.P256().Params().N
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 ||
		sig.R.Cmp(n) >= 0 || sig.S.Cmp(n) >= 0 {
		return nil, errors.New("malformed ECDSA signature")
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out, nil
}

//go:embed keys
var keysFS embed.FS

// TrustedKeys returns the release keys built into this binary (the PEM
// files in internal/release/keys). A development build may have none;
// --update then refuses to run.
func TrustedKeys() ([]*ecdsa.PublicKey, error) {
	entries, err := keysFS.ReadDir("keys")
	if err != nil {
		return nil, err
	}
	var keys []*ecdsa.PublicKey
	for _, e := range entries {
		if path.Ext(e.Name()) != ".pem" {
			continue
		}
		b, err := keysFS.ReadFile("keys/" + e.Name())
		if err != nil {
			return nil, err
		}
		k, err := ParsePublicKeyPEM(b)
		if err != nil {
			return nil, fmt.Errorf("built-in key %s: %w", e.Name(), err)
		}
		keys = append(keys, k)
	}
	return append(keys, extraKeys()...), nil
}
