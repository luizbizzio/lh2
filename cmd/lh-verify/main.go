// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Command lh-verify checks an ECDSA P-256 / SHA-256 signature for
// install.sh on hosts without OpenSSL or LibreSSL (ADR 0007):
//
//	lh-verify -pubkey KEY.pem [-pubkey KEY2.pem] -sig FILE.sig FILE
//
// It exits 0 and prints "OK <key id>" when one of the keys verifies the
// ASN.1 DER signature, and exits 1 otherwise. It uses only Go's standard
// library and deliberately imports nothing else from Local HTTPS, so its
// binary (whose SHA-256 is pinned in install.sh) changes only when this
// file or the Go toolchain changes.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const maxFile = 1 << 20

type keyList []string

func (k *keyList) String() string     { return fmt.Sprint(*k) }
func (k *keyList) Set(v string) error { *k = append(*k, v); return nil }

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return b, nil
}

func parseKey(b []byte) (*ecdsa.PublicKey, error) {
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
		return nil, errors.New("not an ECDSA P-256 key")
	}
	return pub, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lh-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var keys keyList
	fs.Var(&keys, "pubkey", "trusted public key (PEM); repeatable")
	sigPath := fs.String("sig", "", "ASN.1 DER signature file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(keys) == 0 || *sigPath == "" || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: lh-verify -pubkey KEY.pem [-pubkey KEY2.pem] -sig FILE.sig FILE")
		return 2
	}
	data, err := readSmall(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "lh-verify:", err)
		return 1
	}
	sig, err := readSmall(*sigPath)
	if err != nil {
		fmt.Fprintln(stderr, "lh-verify:", err)
		return 1
	}
	sum := sha256.Sum256(data)
	for _, p := range keys {
		b, err := readSmall(p)
		if err != nil {
			fmt.Fprintln(stderr, "lh-verify:", err)
			return 1
		}
		pub, err := parseKey(b)
		if err != nil {
			fmt.Fprintf(stderr, "lh-verify: %s: %v\n", p, err)
			return 1
		}
		if ecdsa.VerifyASN1(pub, sum[:], sig) {
			der, _ := x509.MarshalPKIXPublicKey(pub)
			id := sha256.Sum256(der)
			fmt.Fprintln(stdout, "OK", hex.EncodeToString(id[:8]))
			return 0
		}
	}
	fmt.Fprintln(stderr, "lh-verify: signature is NOT valid for any trusted key")
	return 1
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
