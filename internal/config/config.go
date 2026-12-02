// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) 2024-2026 Luiz Bizzio

// Package config defines the versioned configuration file
// (/etc/local-https/config.json). It contains no secrets. Loading is strict:
// unknown fields, trailing data, oversize files and out-of-bounds policy
// values are errors, never silently ignored.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luizbizzio/local-https/internal/formats"
	"github.com/luizbizzio/local-https/internal/keystore"
	"github.com/luizbizzio/local-https/internal/pki"
)

// SchemaVersion is the current config schema.
const SchemaVersion = 1

// MaxConfigSize bounds config reads.
const MaxConfigSize = 1 << 20

// Profile selects defaults and compatibility rules.
type Profile string

const (
	// ProfileStandard is a new 2.0 installation (root, intermediate, leaves).
	ProfileStandard Profile = "standard"
	// ProfileLegacyV1 is a migrated v1 installation (ADR 0002).
	ProfileLegacyV1 Profile = "legacy-v1"
)

// Defaults (ADR 0003, ADR 0010).
var (
	DefaultTrustedPrefixes = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}
)

const (
	// DefaultRestartWindow matches the standard timer's nightly run
	// (03:00-04:00 plus jitter, see the scheduler).
	DefaultRestartWindow = "02:00-05:00"

	DefaultMaxIPs = 20 // v1 LOCAL_HTTPS_SAN_MAX_IPS default
	MaxMaxIPs     = 64

	day = 24 * time.Hour
)

// Config is the whole configuration file.
type Config struct {
	Schema       int           `json:"schema"`
	Profile      Profile       `json:"profile"`
	Identity     Identity      `json:"identity"`
	Network      Network       `json:"network"`
	Policy       Policy        `json:"policy"`
	Issuer       IssuerConfig  `json:"issuer"`
	Scheduler    Scheduler     `json:"scheduler"`
	Certificates []Certificate `json:"certificates"`
}

// Scheduler records how periodic renewal is triggered.
type Scheduler struct {
	// Method is systemd, cron, launchd, task-scheduler or none ("" = not set up).
	Method string `json:"method,omitempty"`
	// Origin is "v1" when the v1 timer or cron line is kept unchanged.
	Origin string `json:"origin,omitempty"`
}

// Identity describes the names this host is reached by.
type Identity struct {
	// Domain is the friendly name (v1 precedence applies when it is chosen).
	Domain     string   `json:"domain"`
	ExtraNames []string `json:"extra_names,omitempty"`
	ExtraIPs   []string `json:"extra_ips,omitempty"`
	// Tailscale includes the Tailscale DNS names when detected (and, on the
	// standard profile, inside the approved scope).
	Tailscale bool `json:"tailscale"`
	// MaxIPs caps discovered IP SANs.
	MaxIPs int `json:"max_ips"`
}

// Network holds the address policy.
type Network struct {
	// TrustedPrefixes limits which host addresses become IP SANs and, on the
	// standard profile, the intermediate's permitted IP ranges.
	TrustedPrefixes []string `json:"trusted_prefixes"`
	// UseTrustedPrefixes applies TrustedPrefixes on the legacy profile too
	// (standard always applies them).
	UseTrustedPrefixes bool `json:"use_trusted_prefixes,omitempty"`
}

// Policy holds renewal timing and key handling.
type Policy struct {
	LeafValidity  Duration `json:"leaf_validity"`
	RenewBefore   Duration `json:"renew_before"`
	CheckInterval Duration `json:"check_interval"`
	Jitter        Duration `json:"jitter"`
	// RotateKey generates a new leaf key on every issuance (default true).
	RotateKey  *bool  `json:"rotate_key,omitempty"`
	PFXProfile string `json:"pfx_profile,omitempty"`
	// RestartWindow ("HH:MM-HH:MM", local time) delays deployments that
	// interrupt a service (a Pi-hole FTL restart stops DNS briefly) until the
	// window, unless the deployed certificate is close to expiry. Empty means
	// deploy immediately (v1 behaviour).
	RestartWindow string `json:"restart_window,omitempty"`
}

// IssuerConfig selects how leaves are signed.
type IssuerConfig struct {
	Mode                 pki.IssuerMode `json:"mode"`
	KeyType              string         `json:"key_type,omitempty"`
	IntermediateValidity Duration       `json:"intermediate_validity,omitempty"`
	// ScopeDNS lists additional explicitly approved DNS names/suffixes for
	// the intermediate's name constraints (standard profile).
	ScopeDNS []string `json:"scope_dns,omitempty"`
}

// Certificate is one managed certificate with a stable ID.
type Certificate struct {
	ID   string `json:"id"`
	Kind Kind   `json:"kind"`
	// HostIdentity adds the host's names and discovered addresses.
	HostIdentity bool     `json:"host_identity"`
	DNSNames     []string `json:"dns_names,omitempty"`
	IPs          []string `json:"ips,omitempty"`
	KeyType      string   `json:"key_type,omitempty"`
	// RotateKey overrides Policy.RotateKey for this certificate only.
	RotateKey *bool    `json:"rotate_key,omitempty"`
	Outputs   []Output `json:"outputs,omitempty"`
	// Services lists integrations that consume this certificate (used by
	// the legacy-v1 entry, whose single key serves Pi-hole and Technitium).
	Services []Kind `json:"services,omitempty"`
	// Reload is an argv (no shell) run after files change.
	Reload []string `json:"reload,omitempty"`
	Health *Health  `json:"health,omitempty"`
	// Constraints selects the intermediate CA (standard profile only):
	// empty or "strict" uses the intermediate with critical name
	// constraints (default); "compatibility" uses a separate, narrowly
	// scoped intermediate whose constraints are non-critical, for services
	// that cannot parse critical ones. Only set by an explicit opt-in
	// (ADR 0012).
	Constraints string `json:"constraints,omitempty"`
}

// Name-constraint modes (ADR 0012).
const (
	ConstraintsStrict        = "strict"
	ConstraintsCompatibility = "compatibility"
)

// Compatibility reports whether c uses the compatibility intermediate.
func (c *Certificate) Compatibility() bool { return c.Constraints == ConstraintsCompatibility }

// CompatibilityIDs lists the certificates in compatibility mode.
func (cfg *Config) CompatibilityIDs() []string {
	var ids []string
	for i := range cfg.Certificates {
		if cfg.Certificates[i].Compatibility() {
			ids = append(ids, cfg.Certificates[i].ID)
		}
	}
	return ids
}

// Kind names the integration that consumes a certificate.
type Kind string

const (
	KindManual     Kind = "manual"
	KindLegacyV1   Kind = "legacy-v1"
	KindPiholeFTL  Kind = "pihole-ftl"
	KindLighttpd   Kind = "pihole-lighttpd"
	KindTechnitium Kind = "technitium"
	KindAdGuard    Kind = "adguard-home"
	KindNginx      Kind = "nginx"
)

func (k Kind) valid() bool {
	switch k {
	case KindManual, KindLegacyV1, KindPiholeFTL, KindLighttpd, KindTechnitium, KindAdGuard, KindNginx:
		return true
	}
	return false
}

// Output is one file written for a certificate.
type Output struct {
	Format OutputFormat `json:"format"`
	Path   string       `json:"path"`
	Owner  string       `json:"owner,omitempty"`
	Group  string       `json:"group,omitempty"`
	// Mode is an octal string such as "0640" (Unix only).
	Mode string `json:"mode,omitempty"`
	// WindowsReadSIDs are granted read access (Windows only).
	WindowsReadSIDs []string `json:"windows_read_sids,omitempty"`
}

// OutputFormat names a file layout.
type OutputFormat string

const (
	FormatCert      OutputFormat = "cert"       // leaf PEM
	FormatChain     OutputFormat = "chain"      // chain PEM (no leaf)
	FormatFullChain OutputFormat = "fullchain"  // leaf + chain PEM
	FormatKey       OutputFormat = "key"        // PKCS#8 PEM private key
	FormatBundle    OutputFormat = "bundle"     // leaf + chain + key PEM
	FormatLegacyPEM OutputFormat = "legacy-pem" // leaf + key PEM (v1 server.pem)
	FormatPFX       OutputFormat = "pfx"        // PKCS#12
	FormatDER       OutputFormat = "der"        // leaf DER
)

// HasPrivateKey reports whether the format contains private key material.
func (f OutputFormat) HasPrivateKey() bool {
	switch f {
	case FormatKey, FormatBundle, FormatLegacyPEM, FormatPFX:
		return true
	}
	return false
}

func (f OutputFormat) valid() bool {
	switch f {
	case FormatCert, FormatChain, FormatFullChain, FormatKey, FormatBundle, FormatLegacyPEM, FormatPFX, FormatDER:
		return true
	}
	return false
}

// Health is an optional TLS endpoint checked after deployment.
type Health struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name,omitempty"`
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidID reports whether s is a valid certificate ID.
func ValidID(s string) bool { return idRE.MatchString(s) }

// NewStandard returns a new-installation config with approved defaults.
func NewStandard(domain string) *Config {
	t := true
	return &Config{
		Schema:  SchemaVersion,
		Profile: ProfileStandard,
		Identity: Identity{
			Domain: domain, Tailscale: true, MaxIPs: DefaultMaxIPs,
		},
		Network: Network{TrustedPrefixes: slices.Clone(DefaultTrustedPrefixes)},
		Policy: Policy{
			LeafValidity: Duration(7 * day), RenewBefore: Duration(3 * day),
			CheckInterval: Duration(12 * time.Hour), Jitter: Duration(time.Hour),
			RotateKey: &t, PFXProfile: string(formats.PFXModern2023),
			RestartWindow: DefaultRestartWindow,
		},
		Issuer: IssuerConfig{
			Mode: pki.ModeIntermediate, KeyType: string(pki.DefaultKeyType),
			IntermediateValidity: Duration(pki.DefaultIntermediateValidity),
		},
	}
}

// NewLegacyV1 returns the config that reproduces a v1 installation.
func NewLegacyV1(domain string) *Config {
	t := true
	return &Config{
		Schema:  SchemaVersion,
		Profile: ProfileLegacyV1,
		Identity: Identity{
			Domain: domain, Tailscale: true, MaxIPs: DefaultMaxIPs,
		},
		Network: Network{TrustedPrefixes: slices.Clone(DefaultTrustedPrefixes)},
		Policy: Policy{
			LeafValidity: Duration(40 * day), RenewBefore: Duration(7 * day),
			CheckInterval: Duration(24 * time.Hour), Jitter: Duration(30 * time.Minute),
			RotateKey: &t, PFXProfile: string(formats.PFXModern2023),
		},
		Issuer: IssuerConfig{Mode: pki.ModeLegacyRootDirect, KeyType: string(pki.KeyECDSAP256)},
	}
}

// RotateKeyFor returns the effective key rotation setting for c.
func (cfg *Config) RotateKeyFor(c *Certificate) bool {
	if c.RotateKey != nil {
		return *c.RotateKey
	}
	if cfg.Policy.RotateKey != nil {
		return *cfg.Policy.RotateKey
	}
	return true
}

// Find returns the certificate with id, or nil.
func (cfg *Config) Find(id string) *Certificate {
	for i := range cfg.Certificates {
		if cfg.Certificates[i].ID == id {
			return &cfg.Certificates[i]
		}
	}
	return nil
}

// TrustedPrefixes parses Network.TrustedPrefixes (already validated).
func (cfg *Config) TrustedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range cfg.Network.TrustedPrefixes {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// Validate checks every field and the policy bounds.
func (cfg *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if cfg.Schema != SchemaVersion {
		add("schema %d is not supported (expected %d)", cfg.Schema, SchemaVersion)
	}
	if cfg.Profile != ProfileStandard && cfg.Profile != ProfileLegacyV1 {
		add("unknown profile %q", cfg.Profile)
	}
	if _, err := pki.NormalizeDNSName(cfg.Identity.Domain); err != nil {
		add("identity.domain: %v", err)
	}
	for _, n := range cfg.Identity.ExtraNames {
		if _, err := pki.NormalizeDNSName(n); err != nil {
			add("identity.extra_names: %v", err)
		}
	}
	for _, s := range cfg.Identity.ExtraIPs {
		if _, err := pki.ParseIP(s); err != nil {
			add("identity.extra_ips: %v", err)
		}
	}
	if cfg.Identity.MaxIPs < 1 || cfg.Identity.MaxIPs > MaxMaxIPs {
		add("identity.max_ips must be between 1 and %d", MaxMaxIPs)
	}
	for _, s := range cfg.Network.TrustedPrefixes {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			add("network.trusted_prefixes: invalid prefix %q (use CIDR such as 192.168.0.0/16 or 2001:db8:12::/48)", s)
		}
	}
	errs = append(errs, cfg.validatePolicy()...)

	switch cfg.Issuer.Mode {
	case pki.ModeIntermediate:
		if cfg.Profile != ProfileStandard {
			add("issuer.mode intermediate requires the standard profile")
		}
		iv := cfg.Issuer.IntermediateValidity.Std()
		if iv < 30*day || iv > 5*365*day {
			add("issuer.intermediate_validity must be between 30d and 1825d")
		}
	case pki.ModeLegacyRootDirect:
		if cfg.Profile != ProfileLegacyV1 {
			add("issuer.mode legacy-root-direct requires the legacy-v1 profile")
		}
	default:
		add("unknown issuer.mode %q", cfg.Issuer.Mode)
	}
	if _, err := pki.ParseKeyType(cfg.Issuer.KeyType); err != nil {
		add("issuer.key_type: %v", err)
	}
	for _, n := range cfg.Issuer.ScopeDNS {
		if _, err := pki.NormalizeDNSName(n); err != nil {
			add("issuer.scope_dns: %v", err)
		}
	}
	switch cfg.Scheduler.Method {
	case "", "systemd", "cron", "launchd", "task-scheduler", "none":
	default:
		add("unknown scheduler.method %q", cfg.Scheduler.Method)
	}
	if o := cfg.Scheduler.Origin; o != "" && o != "v1" && o != "local-https" {
		add("unknown scheduler.origin %q", o)
	}
	errs = append(errs, cfg.validateCertificates()...)
	return errors.Join(errs...)
}

func (cfg *Config) validatePolicy() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	p := cfg.Policy
	leaf, renew, check, jitter := p.LeafValidity.Std(), p.RenewBefore.Std(), p.CheckInterval.Std(), p.Jitter.Std()
	if leaf < day || leaf > 90*day {
		add("policy.leaf_validity must be between 1d and 90d (got %s)", p.LeafValidity)
	}
	if renew < 12*time.Hour || renew >= leaf {
		add("policy.renew_before must be at least 12h and shorter than leaf_validity (got %s)", p.RenewBefore)
	}
	// New installations keep at least a third of the lifetime as renewal
	// margin (ADR 0003); migrated installations keep v1's 7-day window.
	if cfg.Profile == ProfileStandard && leaf >= day && renew < leaf/3 {
		add("policy.renew_before must be at least a third of leaf_validity (%s for %s)", Duration(leaf/3), p.LeafValidity)
	}
	if check < 15*time.Minute || check > renew/2 {
		add("policy.check_interval must be between 15m and half of renew_before (got %s)", p.CheckInterval)
	}
	if jitter < 0 || jitter > check/2 {
		add("policy.jitter must be between 0 and half of check_interval (got %s)", p.Jitter)
	}
	if _, err := formats.ParsePFXProfile(p.PFXProfile); err != nil {
		add("policy.pfx_profile: %v", err)
	}
	if p.RestartWindow != "" {
		if _, err := ParseWindow(p.RestartWindow); err != nil {
			add("policy.restart_window: %v", err)
		}
	}
	return errs
}

func (cfg *Config) validateCertificates() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	ids := map[string]bool{}
	paths := map[string]string{}
	for i := range cfg.Certificates {
		c := &cfg.Certificates[i]
		where := fmt.Sprintf("certificates[%d] (%s)", i, c.ID)
		if !ValidID(c.ID) {
			add("%s: id must match %s", where, idRE.String())
		}
		if ids[c.ID] {
			add("%s: duplicate id", where)
		}
		ids[c.ID] = true
		switch c.Constraints {
		case "", ConstraintsStrict:
		case ConstraintsCompatibility:
			if cfg.Profile != ProfileStandard {
				add("%s: compatibility mode exists only on the standard profile (migrated v1 installations have no name constraints)", where)
			}
		default:
			add("%s: constraints must be %q or %q", where, ConstraintsStrict, ConstraintsCompatibility)
		}
		if !c.Kind.valid() {
			add("%s: unknown kind %q", where, c.Kind)
		}
		for _, svc := range c.Services {
			if svc != KindPiholeFTL && svc != KindLighttpd && svc != KindTechnitium {
				add("%s: unknown service %q", where, svc)
			}
		}
		if !c.HostIdentity && len(c.DNSNames) == 0 && len(c.IPs) == 0 {
			add("%s: needs host_identity or at least one DNS name or IP", where)
		}
		for _, n := range c.DNSNames {
			if _, err := pki.NormalizeDNSName(n); err != nil {
				add("%s: %v", where, err)
			}
		}
		for _, s := range c.IPs {
			if _, err := pki.ParseIP(s); err != nil {
				add("%s: %v", where, err)
			}
		}
		if _, err := pki.ParseKeyType(c.KeyType); err != nil {
			add("%s: %v", where, err)
		}
		for j, o := range c.Outputs {
			ow := fmt.Sprintf("%s.outputs[%d]", where, j)
			if !o.Format.valid() {
				add("%s: unknown format %q", ow, o.Format)
			}
			if !filepath.IsAbs(o.Path) || filepath.Clean(o.Path) != o.Path {
				add("%s: path must be absolute and clean (got %q)", ow, o.Path)
			}
			if o.Format == FormatPFX && !strings.HasSuffix(strings.ToLower(o.Path), ".pfx") && !strings.HasSuffix(strings.ToLower(o.Path), ".p12") {
				add("%s: PFX output must end in .pfx or .p12", ow)
			}
			if prev, dup := paths[o.Path]; dup {
				add("%s: path %s is already used by %s", ow, o.Path, prev)
			}
			paths[o.Path] = ow
			if o.Mode != "" {
				m, err := ParseMode(o.Mode)
				if err != nil {
					add("%s: %v", ow, err)
				} else if m&0o002 != 0 {
					add("%s: mode %s is world-writable", ow, o.Mode)
				} else if o.Format.HasPrivateKey() && m&0o004 != 0 {
					add("%s: mode %s makes private key material world-readable", ow, o.Mode)
				}
			}
			for _, sid := range o.WindowsReadSIDs {
				if !strings.HasPrefix(sid, "S-1-") {
					add("%s: %q is not a SID", ow, sid)
				}
			}
		}
		if len(c.Reload) > 0 {
			if c.Reload[0] == "" {
				add("%s: reload command is empty", where)
			}
			for _, a := range c.Reload {
				if strings.ContainsRune(a, 0) {
					add("%s: reload argument contains NUL", where)
				}
			}
		}
		if c.Health != nil {
			if _, _, err := splitHostPort(c.Health.Address); err != nil {
				add("%s: health.address: %v", where, err)
			}
			if c.Health.ServerName != "" {
				if _, err := pki.NormalizeDNSName(c.Health.ServerName); err != nil {
					if _, err2 := pki.ParseIP(c.Health.ServerName); err2 != nil {
						add("%s: health.server_name: %v", where, err)
					}
				}
			}
		}
	}
	return errs
}

func splitHostPort(s string) (string, int, error) {
	ap, err := netip.ParseAddrPort(s)
	if err == nil {
		if ap.Port() == 0 {
			return "", 0, fmt.Errorf("%q has an invalid port", s)
		}
		return ap.Addr().String(), int(ap.Port()), nil
	}
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return "", 0, fmt.Errorf("%q must be host:port", s)
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("%q has an invalid port", s)
	}
	host := s[:i]
	if _, err := pki.NormalizeDNSName(host); err != nil {
		return "", 0, fmt.Errorf("%q has an invalid host", s)
	}
	return host, port, nil
}

// ParseMode parses an octal permission string such as "0640".
func ParseMode(s string) (uint32, error) {
	m, err := strconv.ParseUint(s, 8, 32)
	if err != nil || m > 0o777 {
		return 0, fmt.Errorf("mode %q must be an octal permission such as 0640", s)
	}
	return uint32(m), nil
}

// Parse decodes and validates a config document.
func Parse(data []byte) (*Config, error) {
	if len(data) > MaxConfigSize {
		return nil, fmt.Errorf("config is too large (%d bytes)", len(data))
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("parse config: unexpected data after the JSON object")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return &cfg, nil
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	b, err := keystore.ReadFileSafe(path, MaxConfigSize)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Marshal validates and encodes the config.
func (cfg *Config) Marshal() ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Save validates and atomically writes the config (public, no secrets).
func (cfg *Config) Save(path string, spec keystore.FileSpec) error {
	b, err := cfg.Marshal()
	if err != nil {
		return err
	}
	return keystore.WriteFileAtomic(path, b, spec)
}

// Window is a daily local-time interval; it may wrap past midnight.
type Window struct{ start, end int } // minutes after midnight

// ParseWindow parses "HH:MM-HH:MM".
func ParseWindow(s string) (Window, error) {
	a, b, ok := strings.Cut(strings.TrimSpace(s), "-")
	if !ok {
		return Window{}, fmt.Errorf("%q must look like 02:00-05:00", s)
	}
	parse := func(x string) (int, error) {
		t, err := time.Parse("15:04", strings.TrimSpace(x))
		if err != nil {
			return 0, fmt.Errorf("%q is not a time like 02:00", x)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	st, err := parse(a)
	if err != nil {
		return Window{}, err
	}
	en, err := parse(b)
	if err != nil {
		return Window{}, err
	}
	if st == en {
		return Window{}, fmt.Errorf("%q is empty", s)
	}
	return Window{st, en}, nil
}

// Contains reports whether t (in its own location) falls in the window.
func (w Window) Contains(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	if w.start < w.end {
		return m >= w.start && m < w.end
	}
	return m >= w.start || m < w.end
}
