// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package renewal

import (
	"crypto"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/state"
)

// Each issued certificate lives in its own generation directory:
// <PrivateDir>/certs/<id>/<serial>/{key.pem,cert.pem,chain.pem}. state.json
// says which generation is current; the transaction journal names the
// candidate. Generations are never modified after creation.

func (e *Engine) genDir(id, serial string) string {
	return filepath.Join(e.Paths.CertDir(id), serial)
}

// loadGeneration reads and cross-checks a stored generation.
func (e *Engine) loadGeneration(id string, cs *state.CertState) (*x509.Certificate, []*x509.Certificate, crypto.Signer, error) {
	if cs == nil || cs.Serial == "" {
		return nil, nil, nil, os.ErrNotExist
	}
	dir := e.genDir(id, cs.Serial)
	b, err := keystore.ReadFileSafe(filepath.Join(dir, "cert.pem"), keystore.MaxSecretFile)
	if err != nil {
		return nil, nil, nil, err
	}
	leaf, err := formats.ParseCertificate(b)
	if err != nil {
		return nil, nil, nil, err
	}
	cb, err := keystore.ReadFileSafe(filepath.Join(dir, "chain.pem"), keystore.MaxSecretFile)
	if err != nil {
		return nil, nil, nil, err
	}
	chain, err := formats.ParseCertificatesPEM(cb)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := (keystore.FileKey{Path: filepath.Join(dir, "key.pem")}).Signer()
	if err != nil {
		return nil, nil, nil, err
	}
	if !pki.PublicKeysEqual(leaf.PublicKey, key.Public()) {
		return nil, nil, nil, errors.New("stored key does not match the stored certificate")
	}
	if pki.FingerprintHex(leaf) != cs.CertSHA256 {
		return nil, nil, nil, errors.New("stored certificate does not match the state record")
	}
	return leaf, chain, key, nil
}

func (e *Engine) issue(c *config.Certificate, d Desired, cur *state.CertState) (*state.CertState, error) {
	var key crypto.Signer
	if !e.Cfg.RotateKeyFor(c) && cur != nil {
		if _, _, k, err := e.loadGeneration(c.ID, cur); err == nil {
			spki, _ := pki.SPKIHash(k.Public())
			kt, _ := pki.KeyTypeOf(k.Public())
			// A key recorded as compromised is never reused.
			if kt == d.KeyType && e.mayReuse(spki, "") == nil {
				key = k
			}
		}
	}
	if key == nil {
		var err error
		if key, err = pki.GenerateKey(d.KeyType); err != nil {
			return nil, err
		}
	}
	is := e.issuerFor(c)
	leaf, err := is.IssueLeaf(key.Public(), pki.LeafRequest{
		CommonName: d.CommonName, DNSNames: d.DNS, IPAddresses: d.IPs,
		Now: e.Now, Validity: e.Cfg.Policy.LeafValidity.Std(),
	})
	if err != nil {
		return nil, err
	}
	serial := pki.SerialHex(leaf.SerialNumber)
	dir := e.genDir(c.ID, serial)
	for _, d := range []string{e.Paths.PrivateDir, filepath.Dir(e.Paths.CertDir(c.ID)), e.Paths.CertDir(c.ID), dir} {
		if err := keystore.EnsureDir(d, e.DirSpec); err != nil {
			return nil, err
		}
	}
	if err := (keystore.FileKey{Path: filepath.Join(dir, "key.pem"), Spec: e.PrivateSpec}).Store(key); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(filepath.Join(dir, "chain.pem"), formats.EncodeCertificatesPEM(is.Served...), e.PublicSpec); err != nil {
		return nil, err
	}
	// cert.pem last: a generation without it is incomplete and ignored.
	if err := keystore.WriteFileAtomic(filepath.Join(dir, "cert.pem"), formats.EncodeCertificatesPEM(leaf), e.PublicSpec); err != nil {
		return nil, err
	}
	spki, err := pki.SPKIHash(key.Public())
	if err != nil {
		return nil, err
	}
	cs := &state.CertState{
		Serial: serial, IssuerSerial: pki.SerialHex(is.Cert.SerialNumber),
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		DNSNames: leaf.DNSNames, CertSHA256: pki.FingerprintHex(leaf), KeySPKISHA256: spki,
		IssuedAt: e.Now.UTC(),
	}
	for _, ip := range leaf.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			cs.IPs = append(cs.IPs, a.Unmap().String())
		}
	}
	return cs, nil
}

// dropGeneration deletes a candidate generation that will never be used.
func (e *Engine) dropGeneration(id string, cs *state.CertState) {
	if cs == nil || cs.Serial == "" {
		return
	}
	dir := e.genDir(id, cs.Serial)
	for _, f := range []string{"key.pem", "cert.pem", "chain.pem"} {
		_ = keystore.RemoveFile(filepath.Join(dir, f))
	}
	_ = os.Remove(dir)
}

// pruneGenerations keeps the given serials (current, previous for
// rollback, and any staged candidate) and removes older generations.
func (e *Engine) pruneGenerations(id string, keep ...string) {
	base := e.Paths.CertDir(id)
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	type gen struct {
		name string
		mod  time.Time
	}
	var gens []gen
	for _, en := range entries {
		if !en.IsDir() {
			continue
		}
		skip := false
		for _, k := range keep {
			if en.Name() == k {
				skip = true
			}
		}
		if skip {
			continue
		}
		if fi, err := en.Info(); err == nil {
			gens = append(gens, gen{en.Name(), fi.ModTime()})
		}
	}
	sort.Slice(gens, func(i, j int) bool { return gens[i].mod.After(gens[j].mod) })
	for _, g := range gens {
		e.dropGeneration(id, &state.CertState{Serial: g.name})
	}
}
