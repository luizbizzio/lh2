// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package ca manages the CA certificates and keys on disk: creating a new
// hierarchy, loading the issuer for either profile, and rotating the
// intermediate crash-safely.
package ca

import (
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
)

// IntermediateRenewBefore is when an intermediate is replaced (ADR 0002).
const IntermediateRenewBefore = 60 * 24 * time.Hour

// ErrRootOffline means an operation needs the root key, which is not on
// this host (offline-root mode or a deliberately removed key).
var ErrRootOffline = errors.New("the Root CA private key is not on this host (offline root)")

// ErrNotInitialized means no CA exists yet.
var ErrNotInitialized = errors.New("no Root CA found; run: local-https --install")

// Store locates CA material for one host.
type Store struct {
	Paths platform.Paths
	// Specs used for writing (tests may relax Windows ACLs).
	PrivateSpec keystore.FileSpec
	PublicSpec  keystore.FileSpec
	DirSpec     keystore.DirSpec
}

// NewStore returns a Store with production file protections.
func NewStore(p platform.Paths) Store {
	return Store{Paths: p, PrivateSpec: keystore.Private(), PublicSpec: keystore.Public(), DirSpec: keystore.PrivateDir()}
}

func (s Store) rootCertPath(profile config.Profile) string {
	if profile == config.ProfileLegacyV1 {
		return s.Paths.Legacy(platform.LegacyRootCert)
	}
	return filepath.Join(s.Paths.CADir, "root.crt")
}

// RootKey returns the root key handle for the profile.
func (s Store) RootKey(profile config.Profile) keystore.FileKey {
	if profile == config.ProfileLegacyV1 {
		return keystore.FileKey{Path: s.Paths.Legacy(platform.LegacyRootKey), Spec: s.PrivateSpec}
	}
	return keystore.FileKey{Path: filepath.Join(s.Paths.CADir, "root.key"), Spec: s.PrivateSpec}
}

// LoadRoot reads the root certificate for the profile.
func (s Store) LoadRoot(profile config.Profile) (*x509.Certificate, error) {
	p := s.rootCertPath(profile)
	b, err := keystore.ReadFileSafe(p, keystore.MaxSecretFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, err
	}
	c, err := formats.ParseCertificate(b)
	if err != nil {
		return nil, fmt.Errorf("root CA certificate %s: %w", p, err)
	}
	if !c.IsCA || !pki.IsSelfSigned(c) {
		return nil, fmt.Errorf("root CA certificate %s is not a self-signed CA", p)
	}
	return c, nil
}

// RootOnline reports whether the root private key is present.
func (s Store) RootOnline(profile config.Profile) (bool, error) {
	return s.RootKey(profile).Exists()
}

// RootCommonName builds a recognizable, unique root name.
func RootCommonName(hostname string, ski []byte) string {
	h, err := pki.NormalizeDNSName(hostname)
	if err != nil {
		h = "host"
	}
	if len(h) > 40 {
		h = h[:40]
	}
	return fmt.Sprintf("Local HTTPS Root CA (%s %s)", h, hex.EncodeToString(ski[:4]))
}

// ScopeFor derives the intermediate's scope from the config: the domain,
// the explicitly approved names, and the trusted network prefixes.
func ScopeFor(cfg *config.Config) (pki.Scope, error) {
	dns := append([]string{cfg.Identity.Domain}, cfg.Issuer.ScopeDNS...)
	return pki.Scope{DNS: dns, IP: cfg.TrustedPrefixes()}.Normalize()
}

// Initialize creates a new standard hierarchy (root and intermediate). It
// never replaces an existing root certificate.
func (s Store) Initialize(cfg *config.Config, hostname string, now time.Time) (*pki.Issuer, error) {
	if cfg.Profile != config.ProfileStandard {
		return nil, errors.New("Initialize is only for the standard profile")
	}
	if _, err := s.LoadRoot(config.ProfileStandard); err == nil {
		return nil, errors.New("a Root CA already exists; refusing to replace it")
	} else if !errors.Is(err, ErrNotInitialized) {
		return nil, err
	}
	if err := keystore.EnsureDir(s.Paths.CADir, s.DirSpec); err != nil {
		return nil, err
	}
	kt, err := pki.ParseKeyType(cfg.Issuer.KeyType)
	if err != nil {
		return nil, err
	}
	rk := s.RootKey(config.ProfileStandard)
	rootKey, err := rk.Signer()
	if errors.Is(err, os.ErrNotExist) {
		rootKey, err = rk.Generate(kt)
	}
	// A key without a certificate means an earlier install stopped before
	// writing the certificate; nobody can trust that root yet, so issuing
	// its certificate now is safe.
	if err != nil {
		return nil, err
	}
	ski, err := pki.SubjectKeyID(rootKey.Public())
	if err != nil {
		return nil, err
	}
	root, err := pki.CreateRoot(rootKey, pki.RootParams{
		CommonName: RootCommonName(hostname, ski), Now: now, Validity: pki.DefaultRootValidity, MaxPathLen: 1,
	})
	if err != nil {
		return nil, err
	}
	pemRoot := formats.EncodeCertificatesPEM(root)
	if err := keystore.WriteFileAtomic(s.rootCertPath(config.ProfileStandard), pemRoot, s.PublicSpec); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(s.Paths.PublicRoot, pemRoot, s.PublicSpec); err != nil {
		return nil, err
	}
	if _, err := s.issueIntermediate(cfg, root, now); err != nil {
		return nil, err
	}
	is, _, err := s.Issuer(cfg, now, false)
	return is, err
}

// Line selects one of the intermediate CAs of the standard profile
// (ADR 0012).
type Line string

const (
	// Strict is the default intermediate: critical name constraints over
	// the approved scope.
	Strict Line = "strict"
	// Compatibility is the opt-in intermediate for services that cannot
	// parse critical name constraints: non-critical constraints over the
	// exact names and addresses of its certificates.
	Compatibility Line = "compatibility"
)

func (l Line) prefix() string {
	if l == Compatibility {
		return "compat-intermediate"
	}
	return "intermediate"
}

func (l Line) commonName(now time.Time) string {
	if l == Compatibility {
		return "Local HTTPS Compatibility Intermediate CA " + now.UTC().Format("2006-01-02")
	}
	return "Local HTTPS Intermediate CA " + now.UTC().Format("2006-01-02")
}

// intermediatePointer records which intermediate generation is current. It
// is written last, so a crash while creating a new generation leaves the
// previous intermediate in use.
type intermediatePointer struct {
	Serial    string    `json:"serial"`
	CreatedAt time.Time `json:"created_at"`
}

func (s Store) pointerPath(l Line) string { return filepath.Join(s.Paths.CADir, l.prefix()+".json") }

func (s Store) generationPaths(l Line, serial string) (cert, key string) {
	base := filepath.Join(s.Paths.CADir, l.prefix()+"-"+serial)
	return base + ".crt", base + ".key"
}

func (s Store) issueIntermediate(cfg *config.Config, root *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	signer, err := s.RootKey(config.ProfileStandard).Signer()
	if err != nil {
		return nil, err
	}
	scope, err := ScopeFor(cfg)
	if err != nil {
		return nil, err
	}
	return s.issueLine(cfg, Strict, scope, root, signer, now)
}

// RenewIntermediate issues a new strict intermediate generation signed by
// rootKey, which may come from an offline root backup and is used only in
// memory. The key must belong to this host's root certificate.
func (s Store) RenewIntermediate(cfg *config.Config, rootKey crypto.Signer, now time.Time) (*x509.Certificate, error) {
	scope, err := ScopeFor(cfg)
	if err != nil {
		return nil, err
	}
	return s.RenewLine(cfg, Strict, scope, rootKey, now)
}

// RenewLine issues a new generation of one intermediate line with scope.
func (s Store) RenewLine(cfg *config.Config, l Line, scope pki.Scope, rootKey crypto.Signer, now time.Time) (*x509.Certificate, error) {
	if cfg.Profile != config.ProfileStandard {
		return nil, errors.New("migrated v1 installations have no intermediate CA")
	}
	root, err := s.LoadRoot(config.ProfileStandard)
	if err != nil {
		return nil, err
	}
	if !pki.PublicKeysEqual(root.PublicKey, rootKey.Public()) {
		return nil, errors.New("this key does not belong to the Root CA of this host")
	}
	return s.issueLine(cfg, l, scope, root, rootKey, now)
}

// CurrentIntermediate returns the strict intermediate certificate in use.
func (s Store) CurrentIntermediate() (*x509.Certificate, error) {
	return s.CurrentLine(Strict)
}

// CurrentLine returns the current certificate of an intermediate line.
func (s Store) CurrentLine(l Line) (*x509.Certificate, error) {
	c, _, err := s.loadLine(l)
	return c, err
}

func (s Store) issueLine(cfg *config.Config, l Line, scope pki.Scope, root *x509.Certificate, signer crypto.Signer, now time.Time) (*x509.Certificate, error) {
	kt, err := pki.ParseKeyType(cfg.Issuer.KeyType)
	if err != nil {
		return nil, err
	}
	ik, err := pki.GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	inter, err := pki.CreateIntermediate(root, signer, ik.Public(), pki.IntermediateParams{
		CommonName: l.commonName(now), Now: now, Validity: cfg.Issuer.IntermediateValidity.Std(), Scope: scope,
		NonCriticalConstraints: l == Compatibility,
	})
	if err != nil {
		return nil, err
	}
	serial := pki.SerialHex(inter.SerialNumber)
	certPath, keyPath := s.generationPaths(l, serial)
	if err := (keystore.FileKey{Path: keyPath, Spec: s.PrivateSpec}).Store(ik); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(certPath, formats.EncodeCertificatesPEM(inter), s.PublicSpec); err != nil {
		return nil, err
	}
	ptr, _ := json.Marshal(intermediatePointer{Serial: serial, CreatedAt: now.UTC()})
	if err := keystore.WriteFileAtomic(s.pointerPath(l), append(ptr, '\n'), s.PublicSpec); err != nil {
		return nil, err
	}
	return inter, nil
}

func (s Store) loadLine(l Line) (*x509.Certificate, keystore.FileKey, error) {
	b, err := keystore.ReadFileSafe(s.pointerPath(l), 4096)
	if err != nil {
		return nil, keystore.FileKey{}, fmt.Errorf("%s intermediate pointer: %w", l, err)
	}
	var ptr intermediatePointer
	if err := json.Unmarshal(b, &ptr); err != nil || ptr.Serial == "" {
		return nil, keystore.FileKey{}, fmt.Errorf("%s intermediate pointer is corrupt", l)
	}
	if _, err := hex.DecodeString(padEven(ptr.Serial)); err != nil {
		return nil, keystore.FileKey{}, fmt.Errorf("%s intermediate pointer has an invalid serial", l)
	}
	certPath, keyPath := s.generationPaths(l, ptr.Serial)
	cb, err := keystore.ReadFileSafe(certPath, keystore.MaxSecretFile)
	if err != nil {
		return nil, keystore.FileKey{}, err
	}
	c, err := formats.ParseCertificate(cb)
	if err != nil {
		return nil, keystore.FileKey{}, fmt.Errorf("%s intermediate certificate: %w", l, err)
	}
	return c, keystore.FileKey{Path: keyPath, Spec: s.PrivateSpec}, nil
}

func padEven(s string) string {
	if len(s)%2 == 1 {
		return "0" + s
	}
	return s
}

// IssuerStatus reports what Issuer found or changed.
type IssuerStatus struct {
	Mode                 pki.IssuerMode
	RootOnline           bool
	RootFingerprint      string
	IntermediateNotAfter time.Time
	Reissued             bool
	Reason               string
	Warnings             []string
}

// Issuer loads the leaf issuer for cfg (the strict intermediate on the
// standard profile). When allowReissue is set and the root key is online,
// the intermediate is replaced if it is within IntermediateRenewBefore of
// expiry or no longer covers the configured scope.
func (s Store) Issuer(cfg *config.Config, now time.Time, allowReissue bool) (*pki.Issuer, IssuerStatus, error) {
	st := IssuerStatus{Mode: cfg.Issuer.Mode}
	root, err := s.LoadRoot(cfg.Profile)
	if err != nil {
		return nil, st, err
	}
	st.RootFingerprint = pki.FingerprintColon(root)
	online, err := s.RootOnline(cfg.Profile)
	if err != nil {
		return nil, st, err
	}
	st.RootOnline = online

	if cfg.Profile == config.ProfileLegacyV1 {
		if !online {
			return nil, st, fmt.Errorf("%w: migrated v1 installations sign certificates with the root key directly", ErrRootOffline)
		}
		k, err := s.RootKey(cfg.Profile).Signer()
		if err != nil {
			return nil, st, err
		}
		is, err := pki.NewLegacyRootIssuer(root, k)
		return is, st, err
	}
	scope, err := ScopeFor(cfg)
	if err != nil {
		return nil, st, err
	}
	return s.lineIssuer(cfg, Strict, scope, root, &st, now, allowReissue)
}

// CompatibilityIssuer loads the compatibility-mode issuer whose name
// constraints must equal scope exactly (the names and addresses of the
// certificates in compatibility mode). The intermediate is created when
// missing and replaced when its scope differs or it nears expiry, both
// only when allowReissue is set and the root key is online. It never
// falls back to the strict intermediate or to the root.
func (s Store) CompatibilityIssuer(cfg *config.Config, scope pki.Scope, now time.Time, allowReissue bool) (*pki.Issuer, IssuerStatus, error) {
	st := IssuerStatus{Mode: cfg.Issuer.Mode}
	if cfg.Profile != config.ProfileStandard {
		return nil, st, errors.New("compatibility mode exists only on the standard profile")
	}
	root, err := s.LoadRoot(cfg.Profile)
	if err != nil {
		return nil, st, err
	}
	st.RootFingerprint = pki.FingerprintColon(root)
	if st.RootOnline, err = s.RootOnline(cfg.Profile); err != nil {
		return nil, st, err
	}
	if _, err := os.Lstat(s.pointerPath(Compatibility)); errors.Is(err, os.ErrNotExist) {
		if !allowReissue || !st.RootOnline {
			return nil, st, fmt.Errorf("the compatibility-mode intermediate CA does not exist yet and needs the Root CA key: run local-https --renew-intermediate --root-backup FILE")
		}
		key, err := s.RootKey(cfg.Profile).Signer()
		if err != nil {
			return nil, st, err
		}
		if _, err := s.issueLine(cfg, Compatibility, scope, root, key, now); err != nil {
			return nil, st, fmt.Errorf("create the compatibility-mode intermediate CA: %w", err)
		}
		st.Reissued, st.Reason = true, "compatibility mode enabled"
	}
	return s.lineIssuer(cfg, Compatibility, scope, root, &st, now, allowReissue)
}

func (s Store) lineIssuer(cfg *config.Config, l Line, scope pki.Scope, root *x509.Certificate, st *IssuerStatus, now time.Time, allowReissue bool) (*pki.Issuer, IssuerStatus, error) {
	inter, ikey, err := s.loadLine(l)
	if err != nil {
		return nil, *st, err
	}
	reason := ""
	have, ok := pki.ScopeFromCertificate(inter)
	switch {
	case !ok || !have.Covers(scope):
		reason = "the approved scope changed"
	case l == Compatibility && !scope.Covers(have):
		// Compatibility mode stays exactly as narrow as its certificates.
		reason = "its names or addresses changed"
	case now.Add(IntermediateRenewBefore).After(inter.NotAfter):
		reason = "the intermediate CA expires on " + inter.NotAfter.UTC().Format("2006-01-02")
	}
	label := "intermediate CA"
	if l == Compatibility {
		label = "compatibility-mode intermediate CA"
	}
	if reason != "" {
		switch {
		case allowReissue && st.RootOnline:
			key, err := s.RootKey(config.ProfileStandard).Signer()
			if err != nil {
				return nil, *st, err
			}
			newInter, err := s.issueLine(cfg, l, scope, root, key, now)
			if err != nil {
				return nil, *st, fmt.Errorf("renew %s: %w", label, err)
			}
			inter = newInter
			_, kp := s.generationPaths(l, pki.SerialHex(inter.SerialNumber))
			ikey = keystore.FileKey{Path: kp, Spec: s.PrivateSpec}
			if !st.Reissued {
				st.Reissued, st.Reason = true, reason
			}
		case !st.RootOnline:
			st.Warnings = append(st.Warnings, label+" needs renewal ("+reason+") but the Root CA key is offline: run local-https --renew-intermediate --root-backup FILE")
		default:
			st.Warnings = append(st.Warnings, label+" needs renewal: "+reason)
		}
	}
	st.IntermediateNotAfter = inter.NotAfter
	signer, err := ikey.Signer()
	if err != nil {
		return nil, *st, err
	}
	is, err := pki.NewIntermediateIssuer(inter, signer, root)
	if err != nil {
		return nil, *st, err
	}
	// Policy and X.509 constraints must agree; report an issuer whose
	// constraints are wider than the configuration allows.
	if have, _ := pki.ScopeFromCertificate(inter); !scope.Covers(have) && !st.Reissued {
		st.Warnings = append(st.Warnings, label+" permits names the configuration no longer approves; it will be replaced at the next renewal with the root key online")
	}
	return is, *st, nil
}

// PruneIntermediates removes strict intermediate generations other than
// the current one and keep (best effort; old keys are no longer used).
func (s Store) PruneIntermediates(keep ...string) error {
	return s.PruneLine(Strict, keep...)
}

// PruneLine removes the generations of one line other than its current
// one and keep. The other line is never touched.
func (s Store) PruneLine(l Line, keep ...string) error {
	entries, err := os.ReadDir(s.Paths.CADir)
	if err != nil {
		return err
	}
	b, err := keystore.ReadFileSafe(s.pointerPath(l), 4096)
	if err != nil {
		return err
	}
	var ptr intermediatePointer
	if err := json.Unmarshal(b, &ptr); err != nil {
		return err
	}
	keep = append(keep, ptr.Serial)
	var errs []error
	for _, e := range entries {
		serial, ok := lineSerial(l, e.Name())
		if ok && !slices.Contains(keep, serial) {
			errs = append(errs, keystore.RemoveFile(filepath.Join(s.Paths.CADir, e.Name())))
		}
	}
	return errors.Join(errs...)
}

// RetireLine deletes every generation and the pointer of a line (used when
// no certificate is in compatibility mode any more).
func (s Store) RetireLine(l Line) error {
	entries, err := os.ReadDir(s.Paths.CADir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if _, ok := lineSerial(l, e.Name()); ok {
			errs = append(errs, keystore.RemoveFile(filepath.Join(s.Paths.CADir, e.Name())))
		}
	}
	errs = append(errs, keystore.RemoveFile(s.pointerPath(l)))
	return errors.Join(errs...)
}

// lineSerial parses "<prefix>-<serial>.crt|.key" for line l.
func lineSerial(l Line, name string) (string, bool) {
	ext := filepath.Ext(name)
	if ext != ".crt" && ext != ".key" {
		return "", false
	}
	serial, ok := strings.CutPrefix(strings.TrimSuffix(name, ext), l.prefix()+"-")
	if !ok || serial == "" {
		return "", false
	}
	if _, err := hex.DecodeString(padEven(serial)); err != nil {
		return "", false
	}
	return serial, true
}

// PublicIssuer returns an issuer description built from certificates only
// (no private keys), for read-only commands such as --status and --check
// that must work without root. Its Signer is nil: it cannot sign.
func (s Store) PublicIssuer(cfg *config.Config) (*pki.Issuer, error) {
	root, err := s.LoadRoot(cfg.Profile)
	if err != nil {
		return nil, err
	}
	if cfg.Profile == config.ProfileLegacyV1 {
		return &pki.Issuer{Mode: pki.ModeLegacyRootDirect, Cert: root, Root: root, Served: []*x509.Certificate{root}}, nil
	}
	return s.PublicLineIssuer(cfg, Strict, root)
}

// PublicLineIssuer is PublicIssuer for one intermediate line.
func (s Store) PublicLineIssuer(cfg *config.Config, l Line, root *x509.Certificate) (*pki.Issuer, error) {
	inter, _, err := s.loadLine(l)
	if err != nil {
		return nil, err
	}
	scope, ok := pki.ScopeFromCertificate(inter)
	if !ok {
		return nil, fmt.Errorf("%s intermediate CA has no name constraints", l)
	}
	return &pki.Issuer{Mode: pki.ModeIntermediate, Cert: inter, Root: root, Served: []*x509.Certificate{inter}, Scope: &scope}, nil
}
