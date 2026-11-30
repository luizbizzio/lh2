// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

package renewal

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/luizbizzio/local-https/internal/buildinfo"
	"github.com/luizbizzio/local-https/internal/config"
	"github.com/luizbizzio/local-https/internal/execx"
	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
	"github.com/luizbizzio/local-https/internal/platform"
	"github.com/luizbizzio/local-https/internal/secret"
	"github.com/luizbizzio/local-https/internal/state"
)

// ErrClock means the system clock is not trustworthy enough to issue.
var ErrClock = errors.New("the system clock looks wrong")

// clockSlack tolerates small backwards adjustments (NTP steps).
const clockSlack = 10 * time.Minute

// CheckClock refuses issuance when the clock is earlier than the last
// recorded run or than the binary's build time. Hosts without a real-time
// clock (Raspberry Pi) can boot with a stale date until NTP syncs, and
// certificates issued then would carry wrong validity dates.
func CheckClock(now, lastRun, built time.Time) error {
	if !built.IsZero() && now.Before(built.Add(-24*time.Hour)) {
		return fmt.Errorf("%w: %s is before this program was built (%s); wait for time synchronization", ErrClock, now.UTC().Format(time.RFC3339), built.Format("2006-01-02"))
	}
	if !lastRun.IsZero() && now.Before(lastRun.Add(-clockSlack)) {
		return fmt.Errorf("%w: %s is earlier than the previous run (%s); wait for time synchronization", ErrClock, now.UTC().Format(time.RFC3339), lastRun.UTC().Format(time.RFC3339))
	}
	return nil
}

// Logger receives progress messages.
type Logger interface {
	Info(msg string)
	Warn(msg string)
}

// Engine issues and reconciles certificates for one configuration.
type Engine struct {
	Paths  platform.Paths
	Cfg    *config.Config
	State  *state.State
	Issuer *pki.Issuer
	Now    time.Time
	Force  bool
	DryRun bool
	// ReadOnly decides without reading private keys (for --check and
	// --status run by unprivileged users); it implies DryRun.
	ReadOnly bool
	Runner   execx.Runner
	Getenv   func(string) string
	Log      Logger

	PrivateSpec keystore.FileSpec
	PublicSpec  keystore.FileSpec
	DirSpec     keystore.DirSpec
	// OutputSpecHook lets tests relax Windows ACLs on outputs.
	OutputSpecHook func(*keystore.FileSpec)
}

// Decision explains whether a certificate is due.
type Decision struct {
	ID      string
	Due     bool
	Reasons []string
	Desired Desired
}

// Result is the outcome for one certificate.
type Result struct {
	Decision       Decision
	Issued         bool
	Serial         string
	NotAfter       time.Time
	ChangedOutputs []string
	Reloaded       bool
	Err            error
}

func (e *Engine) scope() *pki.Scope {
	if e.Issuer != nil {
		return e.Issuer.Scope
	}
	return nil
}

// Decide computes the desired SANs and whether c needs a new certificate.
func (e *Engine) Decide(c *config.Certificate, h Host) Decision {
	d := Decision{ID: c.ID, Desired: Desire(e.Cfg, c, h, e.scope())}
	cur := e.State.Certificates[c.ID]
	switch {
	case len(d.Desired.DNS) == 0 && len(d.Desired.IPs) == 0:
		d.Reasons = append(d.Reasons, "no names or addresses are available for this certificate")
		return d
	case cur == nil:
		d.Due, d.Reasons = true, append(d.Reasons, "no certificate issued yet")
		return d
	}
	if e.Force {
		d.Due, d.Reasons = true, append(d.Reasons, "renewal forced")
	}
	if !e.ReadOnly {
		if _, _, err := e.loadMaster(c.ID, cur); err != nil {
			d.Due, d.Reasons = true, append(d.Reasons, "stored certificate is missing or unreadable")
		}
	}
	renewAt := cur.NotAfter.Add(-e.Cfg.Policy.RenewBefore.Std())
	if !e.Now.Before(renewAt) {
		d.Due, d.Reasons = true, append(d.Reasons, "expires "+cur.NotAfter.UTC().Format("2006-01-02 15:04 MST"))
	}
	var curIPs []netip.Addr
	for _, s := range cur.IPs {
		if a, err := netip.ParseAddr(s); err == nil {
			curIPs = append(curIPs, a)
		}
	}
	if SANKey(cur.DNSNames, curIPs) != SANKey(d.Desired.DNS, d.Desired.IPs) {
		d.Due, d.Reasons = true, append(d.Reasons, "names or addresses changed")
	}
	if e.Issuer != nil && cur.IssuerSerial != pki.SerialHex(e.Issuer.Cert.SerialNumber) {
		d.Due, d.Reasons = true, append(d.Reasons, "issuing CA changed")
	}
	if cur.KeySPKISHA256 != "" && !e.ReadOnly {
		if _, key, err := e.loadMaster(c.ID, cur); err == nil {
			if kt, _ := pki.KeyTypeOf(key.Public()); kt != d.Desired.KeyType {
				d.Due, d.Reasons = true, append(d.Reasons, "key type changed to "+string(d.Desired.KeyType))
			}
		}
	}
	return d
}

// generation layout: <PrivateDir>/certs/<id>/<serial>/{key.pem,cert.pem,chain.pem}
func (e *Engine) genDir(id, serial string) string {
	return filepath.Join(e.Paths.CertDir(id), serial)
}

func (e *Engine) loadMaster(id string, cur *state.CertState) (*x509.Certificate, crypto.Signer, error) {
	if cur == nil || cur.Serial == "" {
		return nil, nil, os.ErrNotExist
	}
	dir := e.genDir(id, cur.Serial)
	b, err := keystore.ReadFileSafe(filepath.Join(dir, "cert.pem"), keystore.MaxSecretFile)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := formats.ParseCertificate(b)
	if err != nil {
		return nil, nil, err
	}
	key, err := (keystore.FileKey{Path: filepath.Join(dir, "key.pem")}).Signer()
	if err != nil {
		return nil, nil, err
	}
	if !pki.PublicKeysEqual(leaf.PublicKey, key.Public()) {
		return nil, nil, errors.New("stored key does not match the stored certificate")
	}
	return leaf, key, nil
}

// Run processes every configured certificate (or only those in ids).
func (e *Engine) Run(ctx context.Context, h Host, ids []string) ([]Result, error) {
	if err := CheckClock(e.Now, e.State.LastRunAt, buildinfo.BuildTime()); err != nil {
		return nil, err
	}
	var results []Result
	for i := range e.Cfg.Certificates {
		c := &e.Cfg.Certificates[i]
		if len(ids) > 0 && !slices.Contains(ids, c.ID) {
			continue
		}
		results = append(results, e.runOne(ctx, c, h))
	}
	if !e.DryRun && !e.ReadOnly {
		e.State.LastRunAt = e.Now.UTC()
	}
	return results, nil
}

func (e *Engine) runOne(ctx context.Context, c *config.Certificate, h Host) Result {
	r := Result{Decision: e.Decide(c, h)}
	cur := e.State.Certificates[c.ID]
	if e.DryRun || e.ReadOnly {
		return r
	}
	if r.Decision.Due {
		if e.Issuer == nil {
			r.Err = errors.New("no issuer available")
			return r
		}
		cs, err := e.issue(c, r.Decision.Desired, cur)
		if err != nil {
			r.Err = err
			if cur != nil {
				cur.ConsecutiveErrors++
				cur.LastError = err.Error()
			}
			e.State.AddEvent(e.Now, "issue-failed", c.ID, err.Error())
			return r
		}
		cur = cs
		e.State.Certificates[c.ID] = cs
		r.Issued = true
		e.State.AddEvent(e.Now, "issued", c.ID, fmt.Sprintf("serial %s, expires %s", cs.Serial, cs.NotAfter.UTC().Format(time.RFC3339)))
	}
	if cur == nil {
		return r
	}
	r.Serial, r.NotAfter = cur.Serial, cur.NotAfter
	changed, err := e.reconcileOutputs(c, cur)
	r.ChangedOutputs = changed
	if err != nil {
		r.Err = err
		e.State.AddEvent(e.Now, "deploy-failed", c.ID, err.Error())
		return r
	}
	if len(changed) > 0 && len(c.Reload) > 0 {
		res, err := e.Runner.Run(ctx, c.Reload[0], c.Reload[1:]...)
		if err != nil {
			r.Err = fmt.Errorf("reload command failed (exit %d): %w", res.ExitCode, err)
			e.State.AddEvent(e.Now, "reload-failed", c.ID, r.Err.Error())
			return r
		}
		r.Reloaded = true
	}
	if r.Issued || len(changed) > 0 {
		cur.LastDeploy = &state.DeployResult{At: e.Now.UTC(), OK: true, Message: fmt.Sprintf("%d file(s) updated", len(changed))}
	}
	cur.ConsecutiveErrors, cur.LastError = 0, ""
	if r.Issued {
		e.pruneGenerations(c.ID, cur.Serial)
	}
	return r
}

func (e *Engine) issue(c *config.Certificate, d Desired, cur *state.CertState) (*state.CertState, error) {
	var key crypto.Signer
	if !e.Cfg.RotateKeyFor(c) && cur != nil {
		if _, k, err := e.loadMaster(c.ID, cur); err == nil {
			if kt, _ := pki.KeyTypeOf(k.Public()); kt == d.KeyType {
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
	leaf, err := e.Issuer.IssueLeaf(key.Public(), pki.LeafRequest{
		CommonName: d.CommonName, DNSNames: d.DNS, IPAddresses: d.IPs,
		Now: e.Now, Validity: e.Cfg.Policy.LeafValidity.Std(),
	})
	if err != nil {
		return nil, err
	}
	serial := pki.SerialHex(leaf.SerialNumber)
	dir := e.genDir(c.ID, serial)
	if err := keystore.EnsureDir(filepath.Dir(dir), e.DirSpec); err != nil {
		return nil, err
	}
	if err := keystore.EnsureDir(dir, e.DirSpec); err != nil {
		return nil, err
	}
	if err := (keystore.FileKey{Path: filepath.Join(dir, "key.pem"), Spec: e.PrivateSpec}).Store(key); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(filepath.Join(dir, "cert.pem"), formats.EncodeCertificatesPEM(leaf), e.PublicSpec); err != nil {
		return nil, err
	}
	if err := keystore.WriteFileAtomic(filepath.Join(dir, "chain.pem"), formats.EncodeCertificatesPEM(e.Issuer.Served...), e.PublicSpec); err != nil {
		return nil, err
	}
	spki, err := pki.SPKIHash(key.Public())
	if err != nil {
		return nil, err
	}
	cs := &state.CertState{
		Serial: serial, IssuerSerial: pki.SerialHex(e.Issuer.Cert.SerialNumber),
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

// pruneGenerations keeps the current and the most recent previous
// generation (for rollback) and removes older ones.
func (e *Engine) pruneGenerations(id, current string) {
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
		if !en.IsDir() || en.Name() == current {
			continue
		}
		if fi, err := en.Info(); err == nil {
			gens = append(gens, gen{en.Name(), fi.ModTime()})
		}
	}
	sort.Slice(gens, func(i, j int) bool { return gens[i].mod.After(gens[j].mod) })
	for i, g := range gens {
		if i == 0 {
			continue // previous generation kept for rollback
		}
		dir := filepath.Join(base, g.name)
		for _, f := range []string{"key.pem", "cert.pem", "chain.pem"} {
			_ = keystore.RemoveFile(filepath.Join(dir, f))
		}
		_ = os.Remove(dir)
	}
}

// pfxPassword returns the PFX password for c, creating it if needed. v1's
// LOCAL_HTTPS_PFX_PASSWORD / LOCAL_HTTPS_PFX_PASSWORD_FILE are honoured
// when the password is first created (local-https.sh:1298-1312).
func (e *Engine) pfxPassword(c *config.Certificate) (secret.Value, error) {
	path := e.Paths.SecretFile(c.ID)
	if c.Kind == config.KindLegacyV1 {
		path = e.Paths.Legacy(platform.LegacyPFXPass)
	}
	b, err := keystore.ReadFileSafe(path, 4096)
	if err == nil && len(b) > 0 {
		v := secret.New(b)
		secret.Wipe(b)
		return v, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return secret.Value{}, err
	}
	var v secret.Value
	getenv := e.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if p := getenv("LOCAL_HTTPS_PFX_PASSWORD"); p != "" {
		v = secret.FromString(p)
	} else if f := getenv("LOCAL_HTTPS_PFX_PASSWORD_FILE"); f != "" {
		fb, err := keystore.ReadFileSafe(f, 4096)
		if err != nil {
			return secret.Value{}, fmt.Errorf("LOCAL_HTTPS_PFX_PASSWORD_FILE: %w", err)
		}
		v = secret.New(fb)
		secret.Wipe(fb)
	} else if v, err = secret.Random(32); err != nil {
		return secret.Value{}, err
	}
	if err := keystore.EnsureDir(filepath.Dir(path), e.DirSpec); err != nil {
		return secret.Value{}, err
	}
	raw := v.Bytes()
	defer secret.Wipe(raw)
	if err := keystore.WriteFileAtomic(path, raw, e.PrivateSpec); err != nil {
		return secret.Value{}, err
	}
	return v, nil
}

// reconcileOutputs renders every output from the current master copy and
// writes only files whose content differs. It returns the changed paths.
func (e *Engine) reconcileOutputs(c *config.Certificate, cur *state.CertState) ([]string, error) {
	if len(c.Outputs) == 0 {
		return nil, nil
	}
	leaf, key, err := e.loadMaster(c.ID, cur)
	if err != nil {
		return nil, fmt.Errorf("load stored certificate: %w", err)
	}
	chainPEM, err := keystore.ReadFileSafe(filepath.Join(e.genDir(c.ID, cur.Serial), "chain.pem"), keystore.MaxSecretFile)
	if err != nil {
		return nil, err
	}
	chain, err := formats.ParseCertificatesPEM(chainPEM)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, o := range c.Outputs {
		did, err := e.writeOutput(c, o, leaf, chain, key)
		if err != nil {
			return changed, fmt.Errorf("%s: %w", o.Path, err)
		}
		if did {
			changed = append(changed, o.Path)
		}
	}
	return changed, nil
}

func (e *Engine) outputSpec(o config.Output) (keystore.FileSpec, error) {
	mode := uint32(0o644)
	if o.Format.HasPrivateKey() {
		mode = 0o600
	}
	if o.Mode != "" {
		m, err := config.ParseMode(o.Mode)
		if err != nil {
			return keystore.FileSpec{}, err
		}
		mode = m
	}
	uid, gid, err := platform.LookupIDs(o.Owner, o.Group)
	if err != nil {
		return keystore.FileSpec{}, err
	}
	spec := keystore.FileSpec{
		Mode: os.FileMode(mode), UID: uid, GID: gid,
		WindowsReadSIDs: o.WindowsReadSIDs, AllowGroupWritableParent: true,
	}
	if e.OutputSpecHook != nil {
		e.OutputSpecHook(&spec)
	}
	return spec, nil
}

func (e *Engine) writeOutput(c *config.Certificate, o config.Output, leaf *x509.Certificate, chain []*x509.Certificate, key crypto.Signer) (bool, error) {
	spec, err := e.outputSpec(o)
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(filepath.Dir(o.Path)); err != nil {
		return false, fmt.Errorf("output directory does not exist: %w", err)
	}
	existing, readErr := keystore.ReadFileSafe(o.Path, keystore.MaxSecretFile)
	var data []byte
	switch o.Format {
	case config.FormatCert:
		data = formats.EncodeCertificatesPEM(leaf)
	case config.FormatChain:
		data = formats.EncodeCertificatesPEM(chain...)
	case config.FormatFullChain:
		data = formats.FullChainPEM(leaf, chain)
	case config.FormatDER:
		data = leaf.Raw
	case config.FormatKey:
		data, err = formats.EncodePrivateKeyPEM(key)
	case config.FormatBundle:
		data, err = formats.BundlePEM(leaf, chain, key)
	case config.FormatLegacyPEM:
		data, err = formats.LegacyServerPEM(leaf, key)
	case config.FormatPFX:
		pass, perr := e.pfxPassword(c)
		if perr != nil {
			return false, perr
		}
		// PFX bytes differ on every encoding (random salts). Compare the
		// contents instead so an unchanged certificate is not redeployed.
		if readErr == nil {
			if k, l, ch, derr := formats.DecodePFX(existing, pass); derr == nil && l.Equal(leaf) &&
				pki.PublicKeysEqual(k.Public(), key.Public()) && sameChain(ch, chain) {
				return false, applyMetadata(o.Path, spec)
			}
		}
		profile, _ := formats.ParsePFXProfile(e.Cfg.Policy.PFXProfile)
		data, err = formats.EncodePFX(key, leaf, chain, pass, profile)
		if err == nil {
			// Validate before deploying: the file must decode to the same content.
			if _, l, _, derr := formats.DecodePFX(data, pass); derr != nil || !l.Equal(leaf) {
				return false, fmt.Errorf("generated PFX failed validation: %v", derr)
			}
		}
	default:
		return false, fmt.Errorf("unsupported output format %q", o.Format)
	}
	if err != nil {
		return false, err
	}
	if readErr == nil && (sha256.Sum256(existing) == sha256.Sum256(data) || sameContent(existing, o.Format, leaf, chain, key)) {
		return false, applyMetadata(o.Path, spec)
	}
	if err := keystore.WriteFileAtomic(o.Path, data, spec); err != nil {
		return false, err
	}
	return true, nil
}

// sameContent reports whether an existing PEM output already holds exactly
// the wanted certificates and key, even if encoded differently (for example
// a v1 key written by OpenSSL). Rewriting it would only cause a needless
// service restart.
func sameContent(existing []byte, f config.OutputFormat, leaf *x509.Certificate, chain []*x509.Certificate, key crypto.Signer) bool {
	var wantCerts []*x509.Certificate
	wantKey := false
	switch f {
	case config.FormatCert:
		wantCerts = []*x509.Certificate{leaf}
	case config.FormatChain:
		wantCerts = chain
	case config.FormatFullChain:
		wantCerts = append([]*x509.Certificate{leaf}, chain...)
	case config.FormatKey:
		wantKey = true
	case config.FormatBundle:
		wantCerts, wantKey = append([]*x509.Certificate{leaf}, chain...), true
	case config.FormatLegacyPEM:
		wantCerts, wantKey = []*x509.Certificate{leaf}, true
	default:
		return false
	}
	certs, k, err := formats.ParseBundle(existing)
	if err != nil || !sameChain(certs, wantCerts) {
		return false
	}
	if wantKey {
		return k != nil && pki.PublicKeysEqual(k.Public(), key.Public())
	}
	return k == nil
}

func sameChain(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

// HashFile returns the hex SHA-256 of a file (used by status and doctor).
func HashFile(path string) (string, error) {
	b, err := keystore.ReadFileSafe(path, keystore.MaxSecretFile)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func applyMetadata(path string, spec keystore.FileSpec) error {
	return keystore.ApplySpec(path, spec)
}
