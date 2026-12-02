// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Command releasesign is the maintainer's offline release tool (ADR 0007,
// docs/release/signing.md). Private keys live only in age-encrypted files
// on the maintainer's machine; CI never holds them.
//
//	releasesign keygen   -name primary [-out DIR] [-passphrase-file F]
//	releasesign manifest -version 2.0.0 -dir dist [-date RFC3339] [-out dist/manifest.json]
//	releasesign sign     -key primary.key.age [-passphrase-file F] -in dist/manifest.json
//	releasesign verify   -pub KEY.pub.pem [-pub ...] -in dist/manifest.json
//	releasesign pins     -dir helpers
//	releasesign embed    [-check]
//	releasesign testkey  -out DIR        (throwaway, unencrypted; CI tests only)
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/luizbizzio/local-https/internal/release"
	"golang.org/x/term"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "keygen":
		err = keygen(args)
	case "manifest":
		err = manifest(args)
	case "sign":
		err = sign(args)
	case "verify":
		err = verify(args)
	case "pins":
		err = pins(args)
	case "embed":
		err = embed(args)
	case "testkey":
		err = testkey(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasesign:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: releasesign keygen|manifest|sign|verify|pins|embed|testkey [flags]")
	os.Exit(2)
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func passphrase(file string, confirm bool) ([]byte, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		line, _, _ := bytes.Cut(b, []byte("\n"))
		line = bytes.TrimRight(line, "\r")
		if len(line) < 16 {
			return nil, errors.New("the passphrase must have at least 16 characters")
		}
		return line, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("no terminal: use -passphrase-file")
	}
	fmt.Fprint(os.Stderr, "Key passphrase (at least 16 characters): ")
	p1, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if len(p1) < 16 {
		return nil, errors.New("the passphrase must have at least 16 characters")
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Repeat the passphrase: ")
		p2, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(p1, p2) {
			return nil, errors.New("the passphrases do not match")
		}
	}
	return p1, nil
}

func pubPEM(pub *ecdsa.PublicKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("name", "", "key name, e.g. primary or backup")
	out := fs.String("out", ".", "output directory (keep it offline)")
	pf := fs.String("passphrase-file", "", "read the passphrase from this file")
	_ = fs.Parse(args)
	if *name == "" {
		return errors.New("-name is required")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	pass, err := passphrase(*pf, true)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	r, err := age.NewScryptRecipient(string(pass))
	if err != nil {
		return err
	}
	var enc bytes.Buffer
	w, err := age.Encrypt(&enc, r)
	if err != nil {
		return err
	}
	if _, err := w.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	keyPath := filepath.Join(*out, *name+".key.age")
	pubPath := filepath.Join(*out, *name+".pub.pem")
	if err := writeNew(keyPath, enc.Bytes(), 0o600); err != nil {
		return err
	}
	if err := writeNew(pubPath, pubPEM(&k.PublicKey), 0o644); err != nil {
		return err
	}
	// Prove the encrypted file opens before reporting success.
	if _, err := loadKey(keyPath, pass); err != nil {
		return fmt.Errorf("verification of %s failed: %w", keyPath, err)
	}
	fmt.Printf("Private key (encrypted): %s\nPublic key: %s\nKey ID: %s\n", keyPath, pubPath, release.KeyID(&k.PublicKey))
	fmt.Println("Keep the encrypted private key and its passphrase offline and apart.")
	fmt.Println("Commit only the public key: cp " + pubPath + " internal/release/keys/ && go run ./tools/releasesign embed")
	return nil
}

func loadKey(path string, pass []byte) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pemBytes []byte
	if bytes.HasPrefix(b, []byte("age-encryption.org/v1")) {
		id, err := age.NewScryptIdentity(string(pass))
		if err != nil {
			return nil, err
		}
		r, err := age.Decrypt(bytes.NewReader(b), id)
		if err != nil {
			return nil, fmt.Errorf("decrypt %s: %w", path, err)
		}
		if pemBytes, err = io.ReadAll(r); err != nil {
			return nil, err
		}
	} else {
		pemBytes = b
	}
	blk, _ := pem.Decode(pemBytes)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PKCS#8 private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 key")
	}
	return ek, nil
}

func testkey(args []string) error {
	fs := flag.NewFlagSet("testkey", flag.ExitOnError)
	out := fs.String("out", "", "directory for test.key.pem and test.pub.pem")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := writeNew(filepath.Join(*out, "test.key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	return writeNew(filepath.Join(*out, "test.pub.pem"), pubPEM(&k.PublicKey), 0o644)
}

// releasePlatforms are the ten binaries of a full release.
var releasePlatforms = [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"linux", "armv7"}, {"linux", "armv6"}, {"darwin", "amd64"}, {"darwin", "arm64"},
	{"freebsd", "amd64"}, {"freebsd", "arm64"}, {"windows", "amd64"}, {"windows", "arm64"}}

func manifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	version := fs.String("version", "", "release version, e.g. 2.0.0")
	dir := fs.String("dir", "", "directory with the release binaries")
	date := fs.String("date", "", "release date (RFC 3339; default now)")
	out := fs.String("out", "", "output file (default <dir>/manifest.json)")
	all := fs.Bool("all", false, "fail if any of the ten release binaries is missing (use for a real release)")
	_ = fs.Parse(args)
	if *version == "" || *dir == "" {
		return errors.New("-version and -dir are required")
	}
	m := release.Manifest{Schema: release.Schema, Product: release.Product, Version: *version, Date: time.Now().UTC().Truncate(time.Second)}
	if *date != "" {
		t, err := time.Parse(time.RFC3339, *date)
		if err != nil {
			return err
		}
		m.Date = t
	}
	for _, p := range releasePlatforms {
		name := release.AssetName(p[0], p[1])
		b, err := os.ReadFile(filepath.Join(*dir, name))
		if errors.Is(err, os.ErrNotExist) {
			if *all {
				return fmt.Errorf("%s is missing: a full release has all %d binaries", name, len(releasePlatforms))
			}
			continue
		}
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		m.Assets = append(m.Assets, release.Asset{OS: p[0], Arch: p[1], Name: name, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])})
	}
	data, err := m.Marshal()
	if err != nil {
		return err
	}
	if *out == "" {
		*out = filepath.Join(*dir, "manifest.json")
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: version %s, %d assets\n", *out, m.Version, len(m.Assets))
	return nil
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key (.key.age; a plain PEM only with -test)")
	pf := fs.String("passphrase-file", "", "read the passphrase from this file")
	in := fs.String("in", "", "manifest.json to sign")
	test := fs.Bool("test", false, "allow an unencrypted throwaway test key")
	_ = fs.Parse(args)
	if *keyPath == "" || *in == "" {
		return errors.New("-key and -in are required")
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	m, err := release.Parse(data)
	if err != nil {
		return fmt.Errorf("refusing to sign an invalid manifest: %w", err)
	}
	var pass []byte
	raw, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(raw, []byte("age-encryption.org/v1")) {
		if pass, err = passphrase(*pf, false); err != nil {
			return err
		}
	} else if !*test {
		return errors.New("the key is not encrypted; real release keys are always age-encrypted (use -test only for throwaway CI keys)")
	}
	k, err := loadKey(*keyPath, pass)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		return err
	}
	if _, err := release.Verify(data, sig, []*ecdsa.PublicKey{&k.PublicKey}); err != nil {
		return err
	}
	p1363, err := release.P1363(sig)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*in+".sig", sig, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(*in+".sig.p1363", p1363, 0o644); err != nil {
		return err
	}
	fmt.Printf("Signed %s (version %s, %d assets) with key %s\n", *in, m.Version, len(m.Assets), release.KeyID(&k.PublicKey))
	return nil
}

func loadPubs(paths []string) ([]*ecdsa.PublicKey, error) {
	var keys []*ecdsa.PublicKey
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		k, err := release.ParsePublicKeyPEM(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	var pubs multi
	fs.Var(&pubs, "pub", "trusted public key (repeatable; default: internal/release/keys)")
	in := fs.String("in", "", "manifest.json")
	dir := fs.String("dir", "", "also rehash the binaries in this directory against the manifest")
	all := fs.Bool("all", false, "with -dir: require all ten release binaries, and no other local-https-* file")
	_ = fs.Parse(args)
	keys, err := loadPubs(pubs)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		if keys, err = release.TrustedKeys(); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	m, err := release.Parse(data)
	if err != nil {
		return err
	}
	if *dir != "" {
		if err := checkAssets(m, *dir, *all); err != nil {
			return err
		}
	}
	sig, err := os.ReadFile(*in + ".sig")
	if err != nil {
		return err
	}
	id, err := release.Verify(data, sig, keys)
	if err != nil {
		return err
	}
	p, err := os.ReadFile(*in + ".sig.p1363")
	if err != nil {
		return err
	}
	if want, _ := release.P1363(sig); !bytes.Equal(p, want) {
		return errors.New(".sig.p1363 does not match .sig")
	}
	if *dir != "" {
		fmt.Printf("OK %s (signature; %d binaries in %s match the manifest)\n", id, len(m.Assets), *dir)
	} else {
		fmt.Println("OK", id, "(signature only: the binaries were not checked; use -dir)")
	}
	return nil
}

// checkAssets rehashes every asset of the manifest in dir. With all, the
// manifest must list the ten release binaries and dir must hold no other
// local-https-* file (R29-01).
func checkAssets(m *release.Manifest, dir string, all bool) error {
	if all && len(m.Assets) != len(releasePlatforms) {
		return fmt.Errorf("the manifest lists %d binaries; a full release has %d", len(m.Assets), len(releasePlatforms))
	}
	listed := map[string]bool{}
	for _, a := range m.Assets {
		listed[a.Name] = true
		b, err := os.ReadFile(filepath.Join(dir, a.Name))
		if err != nil {
			return fmt.Errorf("%s: %w", a.Name, err)
		}
		sum := sha256.Sum256(b)
		if int64(len(b)) != a.Size || hex.EncodeToString(sum[:]) != a.SHA256 {
			return fmt.Errorf("%s does not match the manifest (size or SHA-256)", a.Name)
		}
	}
	if all {
		extra, _ := filepath.Glob(filepath.Join(dir, "local-https-*"))
		for _, f := range extra {
			if !listed[filepath.Base(f)] && !strings.HasSuffix(f, ".sig") && !strings.HasSuffix(f, ".p1363") && !strings.HasSuffix(f, ".cdx.json") {
				return fmt.Errorf("%s is in the directory but not in the manifest", filepath.Base(f))
			}
		}
	}
	return nil
}

func pins(args []string) error {
	fs := flag.NewFlagSet("pins", flag.ExitOnError)
	dir := fs.String("dir", "", "directory with lh-verify-<os>-<arch> binaries")
	write := fs.String("write", "", "update the pin block in this install.sh instead of printing it")
	check := fs.String("check", "", "fail unless the pin block in this install.sh matches the binaries")
	_ = fs.Parse(args)
	entries, err := os.ReadDir(*dir)
	if err != nil {
		return err
	}
	var lines []string
	for _, e := range entries {
		n, ok := strings.CutPrefix(e.Name(), "lh-verify-")
		if !ok {
			continue
		}
		b, err := os.ReadFile(filepath.Join(*dir, e.Name()))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		v := strings.ReplaceAll(strings.TrimSuffix(n, ".exe"), "-", "_")
		lines = append(lines, fmt.Sprintf("LH_VERIFY_SHA256_%s=%s", v, hex.EncodeToString(sum[:])))
	}
	sort.Strings(lines)
	// Writing an empty pin block is valid (a fixture for platforms without
	// helpers, such as Windows); checking against nothing is not.
	if len(lines) == 0 && *check != "" {
		return fmt.Errorf("%s: no lh-verify-* binaries to check", *dir)
	}
	target := *write
	if *check != "" {
		target = *check
	}
	if target == "" {
		fmt.Println(strings.Join(lines, "\n"))
		return nil
	}
	b, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	s := string(b)
	begin := "# BEGIN LH-VERIFY PINS (generated by tools/releasesign pins -write)\n"
	end := "# END LH-VERIFY PINS"
	bi, ei := strings.Index(s, begin), strings.Index(s, end)
	if bi < 0 || ei < bi {
		return fmt.Errorf("%s: pin markers not found", target)
	}
	want := strings.Join(lines, "\n") + "\n"
	if *check != "" {
		if s[bi+len(begin):ei] != want {
			return fmt.Errorf("%s: the lh-verify pins do not match these binaries; expected:\n%s", target, want)
		}
		fmt.Printf("%s: %d lh-verify pins match\n", target, len(lines))
		return nil
	}
	out := s[:bi+len(begin)] + want + s[ei:]
	if err := os.WriteFile(*write, []byte(out), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d lh-verify pins\n", *write, len(lines))
	return nil
}

// Markers delimit the generated key blocks in the installers.
const (
	beginKeys = "BEGIN TRUSTED RELEASE KEYS (generated by tools/releasesign embed)"
	endKeys   = "END TRUSTED RELEASE KEYS"
)

func embed(args []string) error {
	fs := flag.NewFlagSet("embed", flag.ExitOnError)
	check := fs.Bool("check", false, "only check that the installers are up to date")
	root := fs.String("root", ".", "repository root")
	_ = fs.Parse(args)
	matches, _ := filepath.Glob(filepath.Join(*root, "internal", "release", "keys", "*.pem"))
	sort.Strings(matches)
	keys, err := loadPubs(matches)
	if err != nil {
		return err
	}
	var sh, ps strings.Builder
	sh.WriteString("TRUSTED_KEYS='\n")
	ps.WriteString("$TrustedKeys = @(\n")
	for i, k := range keys {
		sh.Write(pubPEM(k))
		pt, err := k.Bytes() // uncompressed point: 0x04 || X || Y
		if err != nil || len(pt) != 65 {
			return fmt.Errorf("key %s: cannot encode the public point", release.KeyID(k))
		}
		sep := ","
		if i == len(keys)-1 {
			sep = ""
		}
		fmt.Fprintf(&ps, "    '%s'%s # %s\n", base64.StdEncoding.EncodeToString(pt[1:]), sep, release.KeyID(k))
	}
	sh.WriteString("'\n")
	ps.WriteString(")\n")
	stale := false
	for _, f := range []struct{ path, comment, body string }{
		{filepath.Join(*root, "install.sh"), "# ", sh.String()},
		{filepath.Join(*root, "install.ps1"), "# ", ps.String()},
	} {
		b, err := os.ReadFile(f.path)
		if err != nil {
			return err
		}
		s := string(b)
		bi := strings.Index(s, f.comment+beginKeys+"\n")
		ei := strings.Index(s, f.comment+endKeys)
		if bi < 0 || ei < bi {
			return fmt.Errorf("%s: key markers not found", f.path)
		}
		head := s[:bi+len(f.comment+beginKeys+"\n")]
		out := head + f.body + s[ei:]
		if out == s {
			continue
		}
		stale = true
		if *check {
			fmt.Printf("%s: trusted keys are out of date\n", f.path)
			continue
		}
		if err := os.WriteFile(f.path, []byte(out), 0o644); err != nil {
			return err
		}
		fmt.Printf("%s: updated (%d keys)\n", f.path, len(keys))
	}
	if *check && stale {
		return errors.New("run: go run ./tools/releasesign embed")
	}
	return nil
}
